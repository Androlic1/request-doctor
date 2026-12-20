// Request Doctor core: normalize any supported input, simulate it, lint it, score it.

import { parseJson, JsonError, stringifyJson, isObject, toPlain } from './json.js';
import { simulateGroup, disclosureOf, conditionFor, KNOWN_OPS } from './simulate.js';
import { leafName } from './jsonpath.js';
import { looksLikeSdkCode, parseSdkCode, SdkCodeError } from './sdkcode.js';
import { lint, RULES } from './lint.js';
import { generateSnippet, generateChecklist } from './snippets.js';

export { RULES, KNOWN_OPS };

const plain = (v) => JSON.parse(JSON.stringify(v));

/** Parse the text of a request file. Returns { value } or { error }. */
export function readInput(text) {
  if (isObject(text) || Array.isArray(text)) return { value: text };
  try {
    return { value: toPlain(parseJson(String(text))) };
  } catch (e) {
    if (!(e instanceof JsonError)) throw e;
    if (looksLikeSdkCode(String(text))) {
      try {
        return { value: parseSdkCode(String(text)), fromCode: true };
      } catch (c) {
        if (c instanceof SdkCodeError) return { error: `Could not read the SDK code: ${c.message} (at character ${c.pos})` };
        throw c;
      }
    }
    return { error: `Input is not valid JSON: ${e.message} (at character ${e.pos})` };
  }
}

function toHeaders(h) {
  if (!h) return {};
  if (typeof h === 'object') return h;
  try {
    const v = JSON.parse(h);
    return v && typeof v === 'object' ? v : {};
  } catch {
    return {};
  }
}

/**
 * Normalize the supported shapes into { kind, groups[], attMode, problems[] }.
 *  - kind "request":     { request, responseResolves, attConditions?, attMode? } as passed to the Primus SDK
 *  - kind "compact":     { request, resolves, mode } a shorter hand-written form
 *  - kind "attestation": a finished attestation object (audit mode)
 */
export function normalize(input) {
  const problems = [];
  if (!isObject(input)) return { kind: 'unknown', groups: [], attMode: null, problems: ['Input must be a JSON object.'] };

  if (Array.isArray(input.reponseResolve) && Array.isArray(input.signatures)) {
    const req = isObject(input.request) ? input.request : {};
    return {
      kind: 'attestation',
      attestation: input,
      groups: [
        {
          request: { url: req.url, method: req.method, header: toHeaders(req.header), body: req.body },
          resolves: input.reponseResolve.map((r) => ({ keyName: r.keyName, parsePath: r.parsePath, parseType: r.parseType })),
          conditions: [],
          conditionsIgnored: false,
          rawConditions: null,
        },
      ],
      attMode: null,
      problems,
    };
  }

  const kind = Array.isArray(input.resolves) && !input.responseResolves ? 'compact' : 'request';
  let requests = input.request;
  if (requests === undefined) problems.push('Missing "request".');
  const reqList = Array.isArray(requests) ? requests : requests ? [requests] : [];
  let resolvesRaw = kind === 'compact' ? input.resolves : input.responseResolves ?? input.responseResolve;
  let groupsResolves;
  if (Array.isArray(resolvesRaw) && resolvesRaw.length && Array.isArray(resolvesRaw[0])) groupsResolves = resolvesRaw;
  else if (Array.isArray(resolvesRaw)) groupsResolves = [resolvesRaw];
  else groupsResolves = [];
  if (reqList.length > 1 && !(Array.isArray(resolvesRaw) && Array.isArray(resolvesRaw[0]))) {
    problems.push('A batch of requests needs responseResolves as an array of arrays, one per request.');
  }
  const raw = input.attConditions;
  const groups = reqList.map((rq, i) => {
    const r = isObject(rq) ? rq : {};
    let effective = [];
    let ignored = false;
    if (raw !== undefined && raw !== null) {
      const at = Array.isArray(raw) ? raw[i] : undefined;
      if (Array.isArray(at)) effective = at;
      else if (!(Array.isArray(raw) && raw.length === 0)) ignored = true;
    }
    return {
      request: { url: r.url, method: r.method, header: toHeaders(r.header), body: r.body },
      resolves: (groupsResolves[i] || []).map((x) => ({ keyName: x && x.keyName, parsePath: x && x.parsePath, parseType: x && x.parseType })),
      conditions: effective,
      conditionsIgnored: ignored,
      rawConditions: raw ?? null,
    };
  });
  const attMode = kind === 'compact' ? (input.mode ? { algorithmType: input.mode } : null) : input.attMode || null;
  return { kind, groups, attMode, problems };
}

const clamp = (n) => Math.max(0, Math.min(100, Math.round(n)));
const HIGH = /(e-?mail|phone|mobile|street|address|postal|zip|ssn|social|passport|licen[cs]e|dob|birth|password|passwd|secret|token|api[_-]?key|session|cookie|card|cvv|iban|salary|income|tax|national[_-]?id|private)/i;
const MED = /(^|[^a-z])(name|balance|age|account|id|username|location|city|country|ip)([^a-z]|$)/i;

function privacyOf(model, sims) {
  let cost = 0;
  const lines = [];
  let revealed = 0;
  let proven = 0;
  model.groups.forEach((g, i) => {
    const rows = sims[i].rows;
    for (const row of rows) {
      const label = `${row.keyName} ${leafName(row.parsePath)}`;
      if (row.disclosure === 'value') {
        const c = row.status === 'non-scalar' ? 35 : HIGH.test(label) ? 30 : MED.test(label) ? 15 : 8;
        cost += c;
        revealed++;
        lines.push({ keyName: row.keyName, mode: 'revealed', cost: c });
      } else {
        proven++;
        lines.push({ keyName: row.keyName, mode: row.disclosure === 'claim' ? 'claim only' : 'hash only', cost: 0 });
      }
    }
  });
  return { score: clamp(100 - cost), revealed, proven, lines };
}

export function grade(score) {
  return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
}

/**
 * Full diagnosis.
 * @param {object|string} input  request object, or its JSON text
 * @param {string|string[]|null} samples  response body text (one per request group)
 */
export function diagnose(input, samples = null) {
  const parsed = readInput(input);
  if (parsed.error) {
    return { ok: false, fatal: parsed.error, findings: [], groups: [], scores: null, counts: { error: 1, warn: 0, info: 0 } };
  }
  const model = normalize(parsed.value);
  const sampleList = Array.isArray(samples) ? samples : samples === null || samples === undefined ? [] : [samples];
  const sims = model.groups.map((g, i) => simulateGroup(sampleList[i] ?? null, g.resolves, g.conditions));
  const findings = lint(model, sims);
  model.problems.forEach((p) => findings.unshift({ id: 'req.url', severity: 'error', title: 'Input shape', detail: p, fix: 'Fix the structure and run again.', group: 0, where: 'input' }));
  if (model.kind === 'attestation') findings.push(...auditAttestation(model.attestation));
  const counts = { error: 0, warn: 0, info: 0 };
  findings.forEach((f) => counts[f.severity]++);
  const privacy = sims.length ? privacyOf(model, sims) : { score: 100, revealed: 0, proven: 0, lines: [] };
  const readiness = clamp(100 - counts.error * 30 - counts.warn * 8 - counts.info);
  const leaves = sims[0] ? sims[0].leaves : null;
  const exposure = leaves ? Math.round((privacy.revealed / leaves) * 1000) / 10 : null;
  const result = {
    ok: counts.error === 0,
    source: parsed.fromCode ? 'sdk-code' : 'json',
    kind: model.kind,
    attMode: model.attMode,
    findings,
    counts,
    groups: model.groups.map((g, i) => ({ request: g.request, resolves: g.resolves, simulation: sims[i] })),
    scores: { readiness, readinessGrade: grade(readiness), privacy: privacy.score, privacyGrade: grade(privacy.score), exposurePercent: exposure, breakdown: privacy.lines },
    snippet: model.groups.length ? generateSnippet(model) : '',
    checklist: model.groups.length && model.groups[0].request.url ? generateChecklist(model) : null,
  };
  return result;
}

/** Extra checks that only make sense for a finished attestation. */
export function auditAttestation(att) {
  const out = [];
  const push = (severity, id, title, detail, fix = '') => out.push({ id, severity, title, detail, fix, group: 0, where: 'attestation' });
  let data = null;
  try {
    data = JSON.parse(att.data);
  } catch {
    push('error', 'audit.data', 'The data field is not valid JSON', 'A verifier cannot read the proven values.');
  }
  const names = (att.reponseResolve || []).map((r) => r.keyName);
  if (data && isObject(data)) {
    for (const k of Object.keys(data)) if (!names.includes(k)) push('warn', 'audit.extra-key', 'Data contains a key that has no resolve', `“${k}” is present in data but is not declared in reponseResolve.`);
    for (const n of names) if (!(n in data)) push('info', 'audit.hidden-key', 'A resolve has no value in data', `“${n}” was resolved but does not appear in data. This is expected for range, equality and hash conditions.`);
  }
  let conds = null;
  try {
    conds = JSON.parse(att.attConditions);
  } catch {
    /* ignore */
  }
  if (Array.isArray(conds)) {
    const ids = conds.map((c) => c.reveal_id);
    for (const n of names) if (!ids.includes(n)) push('warn', 'audit.no-condition', 'A resolve has no matching condition', `“${n}” has no entry in attConditions.`);
  }
  const ts = Number(att.timestamp);
  if (Number.isFinite(ts)) {
    const ageDays = Math.floor((Date.now() - ts) / 86400000);
    push('info', 'audit.age', 'Attestation age', `Created ${new Date(ts).toISOString()} (${ageDays} day${ageDays === 1 ? '' : 's'} ago). Verifiers usually accept only fresh attestations, so ask for a new one when it matters.`);
  }
  const attestor = att.attestors && att.attestors[0] && att.attestors[0].attestorAddr;
  if (attestor) push('info', 'audit.attestor', 'Signed by', `${attestor}. This tool does not check the signature; use the SDK verifyAttestation for that.`);
  return out;
}

export { simulateGroup, generateSnippet, generateChecklist, stringifyJson, disclosureOf, conditionFor };
