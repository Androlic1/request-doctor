import { diagnose } from './lib/doctor.js';
import { TEMPLATES, byId } from './lib/templates.js';
import { REAL_ATTESTATION } from './lib/real-attestation.js';
import { formatPath } from './lib/jsonpath.js';
import { stringifyJson, isObject } from './lib/json.js';

const $ = (id) => document.getElementById(id);
const els = {
  request: $('request'), response: $('response'), chips: $('chips'), inputState: $('input-state'), fetchNote: $('fetch-note'),
  verdict: $('verdict'), ecg: $('ecg'), findings: $('findings'), sim: $('sim').querySelector('tbody'), dataView: $('data-view'),
  compiled: $('compiled-view'), redact: $('redact'), redactNote: $('redact-note'), snippet: $('snippet'), checklist: $('checklist'),
  expo: $('expo'), group: $('group'), groupPick: $('group-pick'), toast: $('toast'),
};
const FLAT = 'M0 30 H400';
const BEAT = els.ecg.querySelector('path').getAttribute('d');
let last = null;
let timer = null;
let activeChip = null;

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function toast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.add('on');
  clearTimeout(toast.t);
  toast.t = setTimeout(() => els.toast.classList.remove('on'), 2200);
}

// ---------- rendering ----------
function setGauge(id, score, grade) {
  const g = $(id);
  g.classList.toggle('mid', score < 75 && score >= 55);
  g.classList.toggle('low', score < 55);
  g.querySelector('.arc').style.strokeDasharray = `${(score / 100) * 264} 264`;
  $(id + '-n').textContent = score;
  $(id + '-g').textContent = 'Grade ' + grade;
}

function renderFindings(report) {
  if (report.fatal) {
    els.findings.innerHTML = `<li class="finding error"><span class="ic">!</span><div><b>Cannot read the input</b><p>${esc(report.fatal)}</p></div></li>`;
    return;
  }
  if (!report.findings.length) {
    els.findings.innerHTML = '<li class="empty">No findings. This request looks healthy.</li>';
    return;
  }
  const icon = { error: '✕', warn: '!', info: 'i' };
  els.findings.innerHTML = report.findings
    .map(
      (f) =>
        `<li class="finding ${f.severity}"><span class="ic" aria-hidden="true">${icon[f.severity]}</span><div><b>${esc(f.title)}</b><code>${esc(f.id)}</code><p>${esc(f.detail)}</p>${f.fix ? `<p class="fix">${esc(f.fix)}</p>` : ''}</div></li>`,
    )
    .join('');
}

const STATUS = {
  ok: ['OK', 'st-ok'], missing: ['No match', 'st-bad'], ambiguous: ['Several matches', 'st-warn'], 'non-scalar': ['Object / array', 'st-warn'],
  'bad-path': ['Invalid path', 'st-bad'], error: ['Error', 'st-bad'], 'no-sample': ['No sample yet', ''],
};
const DISC = { value: ['Clear text', 'value'], claim: ['Yes / no claim', 'claim'], hash: ['Hash only', 'hash'], 'hash-hex': ['Hash (hex)', 'hash'], unknown: ['Unknown operator', 'none'] };

function renderSimulation(report) {
  const groups = report.groups || [];
  els.groupPick.hidden = groups.length < 2;
  if (groups.length >= 2 && els.group.options.length !== groups.length) {
    els.group.innerHTML = groups.map((_, i) => `<option value="${i}">Request ${i + 1}</option>`).join('');
  }
  const gi = Math.min(Number(els.group.value || 0), Math.max(groups.length - 1, 0));
  const g = groups[gi];
  if (!g) {
    els.sim.innerHTML = '<tr><td colspan="5">Nothing to simulate yet.</td></tr>';
    els.dataView.textContent = '';
    els.compiled.textContent = '';
    return;
  }
  const sim = g.simulation;
  els.sim.innerHTML = sim.rows
    .map((r) => {
      const [stText, stCls] = STATUS[r.status] || [r.status, ''];
      const [dText, dCls] = DISC[r.disclosure] || ['', 'none'];
      let result = r.value !== null ? esc(r.value.length > 70 ? r.value.slice(0, 67) + '…' : r.value) : '<span class="none">–</span>';
      if (r.disclosure === 'claim' && r.verdict !== null) result = `<b class="${r.verdict ? 'st-ok' : 'st-bad'}">${esc(r.op)} ${esc(r.expected ?? '')} → ${r.verdict ? 'true' : 'false'}</b>`;
      return `<tr><td><b>${esc(r.keyName ?? '')}</b></td><td>${esc(r.parsePath ?? '')}</td><td class="${stCls}">${esc(r.matches === null ? '' : r.matches + ' · ') + stText}${r.pathError ? `<br><small>${esc(r.pathError)}</small>` : ''}</td><td>${result}</td><td><span class="badge ${dCls}">${dText}</span></td></tr>`;
    })
    .join('');
  els.dataView.textContent = Object.keys(sim.data).length ? JSON.stringify(sim.data, null, 2) : sim.parsed === null ? '// add a sample response to preview the data' : '// nothing is revealed in clear text';
  els.compiled.textContent = JSON.stringify(sim.compiled, null, 2);
}

function renderRedaction(report) {
  const g = (report.groups || [])[Math.min(Number(els.group.value || 0), (report.groups || []).length - 1)];
  const sim = g && g.simulation;
  if (!sim || sim.parsed === null) {
    els.redact.innerHTML = sim && sim.parseError ? `<span class="leaf hid">${esc(sim.parseError)}</span>` : '<span class="k">Paste a sample response to see which parts leave the device.</span>';
    els.redactNote.textContent = '';
    return;
  }
  const cls = new Map();
  for (const r of sim.rows) {
    if (r.matchedPath && ['ok', 'ambiguous', 'non-scalar'].includes(r.status)) cls.set(r.matchedPath, { c: r.disclosure === 'value' ? 'rev' : r.disclosure === 'claim' ? 'claim' : 'hash', key: r.keyName });
  }
  let budget = 4000;
  const leaf = (text, cur, hit) => `<span class="leaf ${cur || 'hid'}">${esc(text)}</span>${hit ? `<span class="tag">← ${esc(hit.key)}</span>` : ''}`;
  const walk = (v, parts, level, inherited) => {
    if (--budget < 0) return '…';
    const hit = cls.get(formatPath(parts));
    const cur = hit ? hit.c : inherited;
    const pad = '  '.repeat(level);
    if (Array.isArray(v)) {
      if (!v.length) return leaf('[]', cur, hit);
      return '[\n' + v.map((x, i) => pad + '  ' + walk(x, parts.concat([i]), level + 1, cur)).join(',\n') + '\n' + pad + ']';
    }
    if (isObject(v)) {
      const keys = Object.keys(v);
      if (!keys.length) return leaf('{}', cur, hit);
      return '{\n' + keys.map((k) => pad + '  ' + `<span class="k">${esc(JSON.stringify(k))}</span>: ` + walk(v[k], parts.concat([k]), level + 1, cur)).join(',\n') + '\n' + pad + '}';
    }
    return leaf(stringifyJson(v), cur, hit);
  };
  els.redact.innerHTML = walk(sim.parsed, [], 0, null);
  els.redactNote.textContent = 'Hidden values are blurred here only to show what stays private; hover to read them. Keys and structure are never sent to the verifier.';
}

function render(report) {
  last = report;
  const ok = report.fatal ? false : report.counts.error === 0;
  els.inputState.textContent = report.fatal ? report.fatal : report.kind === 'attestation' ? 'Finished attestation · audit mode' : report.source === 'sdk-code' ? 'Read from SDK code' : 'Valid JSON';
  els.inputState.className = 'state ' + (report.fatal ? 'bad' : 'ok');
  if (report.fatal) {
    els.verdict.textContent = 'Cannot read input';
    els.verdict.className = 'verdict bad';
    setEcg('bad');
    renderFindings(report);
    setGauge('g-ready', 0, 'F');
    setGauge('g-priv', 0, 'F');
    ['c-err', 'c-warn', 'c-info'].forEach((id) => ($(id).textContent = id === 'c-err' ? 1 : 0));
    els.expo.textContent = '';
    renderSimulation({ groups: [] });
    renderRedaction({ groups: [] });
    els.snippet.textContent = '';
    els.checklist.textContent = '';
    return;
  }
  const state = !ok ? 'bad' : report.counts.warn ? 'warn' : 'ok';
  els.verdict.textContent = state === 'bad' ? 'Needs treatment' : state === 'warn' ? 'Mostly healthy' : 'Healthy';
  els.verdict.className = 'verdict ' + state;
  setEcg(state);
  setGauge('g-ready', report.scores.readiness, report.scores.readinessGrade);
  setGauge('g-priv', report.scores.privacy, report.scores.privacyGrade);
  $('c-err').textContent = report.counts.error;
  $('c-warn').textContent = report.counts.warn;
  $('c-info').textContent = report.counts.info;
  els.expo.textContent = report.scores.exposurePercent === null ? 'Add a sample response to measure how much of it is revealed.' : `${report.scores.exposurePercent}% of the values in the sample response are revealed in clear text.`;
  renderFindings(report);
  renderSimulation(report);
  renderRedaction(report);
  els.snippet.textContent = report.snippet || '// the request needs a valid URL first';
  els.checklist.textContent = report.checklist ? JSON.stringify(report.checklist, null, 2) : '// the request needs a valid URL first';
}

function setEcg(state) {
  els.ecg.setAttribute('class', 'ecg ' + state);
  els.ecg.querySelector('path').setAttribute('d', state === 'bad' ? FLAT : BEAT);
}

// ---------- actions ----------
function run() {
  clearTimeout(timer);
  const req = els.request.value;
  if (!req.trim()) {
    els.inputState.textContent = 'Paste a request or pick a starter above';
    els.inputState.className = 'state';
    els.verdict.textContent = 'Waiting for a patient';
    els.verdict.className = 'verdict';
    setEcg('ok');
    return;
  }
  render(diagnose(req, els.response.value));
}
const schedule = () => {
  clearTimeout(timer);
  timer = setTimeout(run, 280);
};

function load(request, response, chip) {
  els.request.value = typeof request === 'string' ? request : JSON.stringify(request, null, 2);
  els.response.value = response || '';
  els.fetchNote.textContent = '';
  els.fetchNote.className = 'hint';
  document.querySelectorAll('.chip').forEach((c) => c.classList.toggle('on', c === chip));
  activeChip = chip || null;
  els.group.innerHTML = '';
  run();
}

for (const t of TEMPLATES) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'chip' + (t.id === 'leaky-demo' ? ' warn-chip' : '');
  b.textContent = t.name;
  b.title = t.blurb;
  b.addEventListener('click', () => load(t.request, t.sample, b));
  els.chips.append(b);
}

async function fetchLive() {
  let url;
  try {
    const parsed = JSON.parse(els.request.value);
    const r = Array.isArray(parsed.request) ? parsed.request[0] : parsed.request;
    url = new URL(r.url);
    if (String(r.method || 'GET').toUpperCase() !== 'GET') throw new Error('Only GET requests can be fetched from the browser.');
  } catch (e) {
    els.fetchNote.textContent = e.message && /GET/.test(e.message) ? e.message : 'Add a valid request with an https URL first.';
    els.fetchNote.className = 'hint bad';
    return;
  }
  els.fetchNote.textContent = `Fetching ${url.origin}${url.pathname} (GET, no headers, no cookies)…`;
  els.fetchNote.className = 'hint';
  try {
    const res = await fetch(url, { method: 'GET', credentials: 'omit', headers: { Accept: 'application/json' } });
    const text = await res.text();
    if (!res.ok) throw new Error(`The server answered HTTP ${res.status}.`);
    els.response.value = text;
    els.fetchNote.textContent = `Loaded ${text.length.toLocaleString()} characters from ${url.hostname}.`;
    run();
  } catch (e) {
    els.fetchNote.textContent = /HTTP \d+/.test(e.message) ? e.message : 'The browser could not read that API (it may block cross-origin requests, or needs a login). Paste the response body instead.';
    els.fetchNote.className = 'hint bad';
  }
}

async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast(label + ' copied');
}

const b64 = {
  enc: (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  dec: (s) => new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))),
};

function shareLink() {
  const payload = b64.enc(JSON.stringify({ r: els.request.value, s: els.response.value }));
  if (payload.length > 7000) return toast('Too large for a link. Share the files instead.');
  const url = `${location.origin}${location.pathname}#s=${payload}`;
  copy(url, 'Share link');
  history.replaceState(null, '', '#s=' + payload);
}

function fromHash() {
  const m = /^#s=([\w-]+)$/.exec(location.hash);
  if (!m) return false;
  try {
    const { r, s } = JSON.parse(b64.dec(m[1]));
    if (typeof r !== 'string') return false;
    load(r, typeof s === 'string' ? s : '', null);
    return true;
  } catch {
    return false;
  }
}

// ---------- wiring ----------
els.request.addEventListener('input', () => {
  document.querySelectorAll('.chip').forEach((c) => c.classList.remove('on'));
  schedule();
});
els.response.addEventListener('input', schedule);
els.group.addEventListener('change', () => last && (renderSimulation(last), renderRedaction(last)));
$('btn-run').addEventListener('click', run);
$('btn-fetch').addEventListener('click', fetchLive);
$('btn-share').addEventListener('click', shareLink);
$('btn-clear').addEventListener('click', () => load('', '', null));
$('btn-attest').addEventListener('click', () => {
  load(REAL_ATTESTATION, '', null);
  toast('Loaded a genuine Primus attestation');
});
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
    e.preventDefault();
    run();
    toast('Checkup complete');
  }
});
document.querySelectorAll('[data-copy]').forEach((b) =>
  b.addEventListener('click', () => {
    const k = b.dataset.copy;
    if (!last) return;
    copy(k === 'snippet' ? last.snippet : k === 'checklist' ? JSON.stringify(last.checklist, null, 2) : JSON.stringify(last, (key, v) => (key === 'parsed' ? undefined : v), 2), k === 'report' ? 'Report' : k === 'snippet' ? 'Code' : 'Checklist');
  }),
);

const tabs = [...document.querySelectorAll('.tab')];
function selectTab(tab) {
  tabs.forEach((t) => {
    const on = t === tab;
    t.classList.toggle('on', on);
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    const pane = $(t.getAttribute('aria-controls'));
    pane.classList.toggle('on', on);
    pane.hidden = !on;
  });
}
tabs.forEach((t, i) => {
  t.addEventListener('click', () => selectTab(t));
  t.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      const n = tabs[(i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
      selectTab(n);
      n.focus();
    }
  });
});
selectTab(tabs[0]);

const params = new URLSearchParams(location.search);
if (!fromHash()) {
  const t = byId(params.get('t')) || TEMPLATES[0];
  const chip = [...els.chips.children][TEMPLATES.indexOf(t)];
  load(t.request, t.sample, chip);
  if (params.get('tab')) selectTab(tabs.find((x) => x.id === 't-' + params.get('tab')) || tabs[0]);
}
