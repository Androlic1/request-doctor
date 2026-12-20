import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { diagnose, normalize, readInput, auditAttestation, RULES } from '../public/lib/doctor.js';
import { TEMPLATES } from '../public/lib/templates.js';

const read = (f) => readFileSync(new URL(`../examples/${f}`, import.meta.url), 'utf8');
const base = () => ({
  request: { url: 'https://api.example.com/v1/me', method: 'GET', header: {}, body: '' },
  responseResolves: [{ keyName: 'login', parseType: 'json', parsePath: '$.login' }],
});
const ids = (input, sample) => new Set(diagnose(input, sample).findings.map((f) => f.id));
const mk = (patch) => ({ ...base(), ...patch });
const withReq = (patch) => mk({ request: { ...base().request, ...patch } });

// One case per rule. The final test asserts that every rule in RULES is covered here.
const CASES = {
  'req.url': [() => withReq({ url: 'not a url' })],
  'req.https': [() => withReq({ url: 'http://api.example.com/x' })],
  'req.url-secret': [() => withReq({ url: 'https://api.example.com/x?token=abc123def456ghi' }), () => withReq({ url: 'https://api.example.com/x?api_key=zzz' })],
  'req.url-userinfo': [() => withReq({ url: 'https://user:pw@api.example.com/x' })],
  'req.method': [() => withReq({ method: 'FETCH' })],
  'req.body-get': [() => withReq({ body: '{"a":1}' })],
  'req.body-secret': [() => withReq({ method: 'POST', body: '{"password":"x"}' })],
  'req.header-secret': [() => withReq({ header: { Authorization: 'Bearer x' } })],
  'req.encoding': [() => withReq({ header: { 'Accept-Encoding': 'gzip' } })],
  'req.mode': [() => mk({ attMode: { algorithmType: 'quantum' } })],
  'res.none': [() => mk({ responseResolves: [] })],
  'res.key': [() => mk({ responseResolves: [{ parsePath: '$.a' }] })],
  'res.key-dup': [() => mk({ responseResolves: [{ keyName: 'a', parsePath: '$.a' }, { keyName: 'a', parsePath: '$.b' }] })],
  'res.key-chars': [() => mk({ responseResolves: [{ keyName: 'my key', parsePath: '$.a' }] })],
  'res.path': [() => mk({ responseResolves: [{ keyName: 'a', parsePath: 'a.b' }] })],
  'res.path-unsupported': [() => mk({ responseResolves: [{ keyName: 'a', parsePath: '$.a[?(@.b)]' }] })],
  'res.path-multi': [() => mk({ responseResolves: [{ keyName: 'a', parsePath: '$.a[*]' }] })],
  'res.parse-type': [() => mk({ responseResolves: [{ keyName: 'a', parseType: 'xml', parsePath: '$.a' }] })],
  'cond.shape': [() => mk({ attConditions: [{ field: 'login', op: 'STREQ', value: 'x' }] }), () => mk({ attConditions: 'x' })],
  'cond.orphan': [() => mk({ attConditions: [[{ field: 'nope', op: 'STREQ', value: 'x' }]] }), () => mk({ attConditions: [{ field: '$.login', op: 'STREQ', value: 'x' }] })],
  'cond.op': [() => mk({ attConditions: [[{ field: 'login', op: '~~', value: 'x' }]] })],
  'cond.value': [() => mk({ attConditions: [[{ field: 'login', op: '>' }]] })],
  'cond.numeric': [() => mk({ attConditions: [[{ field: 'login', op: '>', value: 'abc' }]] })],
  'cond.value-type': [() => mk({ attConditions: [[{ field: 'login', op: '>', value: 5 }]] })],
  'cond.dup': [() => mk({ attConditions: [[{ field: 'login', op: 'STREQ', value: 'a' }, { field: 'login', op: 'STRNEQ', value: 'b' }]] })],
  'sample.invalid': [() => base(), '{"x":'],
  'sample.missing': [() => base(), '{"other":1}'],
  'sample.multi': [() => mk({ responseResolves: [{ keyName: 'a', parsePath: '$.a[*]' }] }), '{"a":[1,2]}'],
  'sample.non-scalar': [() => base(), '{"login":{"x":1}}'],
  'sample.null': [() => base(), '{"login":null}'],
  'sample.not-numeric': [() => mk({ attConditions: [[{ field: 'login', op: '>', value: '5' }]] }), '{"login":"abc"}'],
  'sample.bigint': [() => base(), '{"login":12345678901234567890}'],
  'sample.claim-false': [() => mk({ attConditions: [[{ field: 'login', op: '>', value: '50' }]] }), '{"login":7}'],
  'priv.pii': [() => mk({ responseResolves: [{ keyName: 'email', parsePath: '$.email' }] })],
  'priv.sensitive': [() => mk({ responseResolves: [{ keyName: 'username', parsePath: '$.username' }] })],
  'priv.range': [() => mk({ responseResolves: [{ keyName: 'followers', parsePath: '$.followers' }] }), '{"followers": 25723}'],
  'priv.whole-object': [() => base(), '{"login":{"x":1}}'],
};

for (const [id, variants] of Object.entries(CASES)) {
  test(`rule ${id} fires on its trigger`, () => {
    const makers = variants.filter((v) => typeof v === 'function');
    const sample = variants.find((v) => typeof v === 'string') ?? null;
    assert.ok(makers.length >= 1);
    makers.forEach((m, i) => assert.ok(ids(m(), sample).has(id), `${id} not raised by variant ${i}`));
  });
}

test('every rule in the catalogue has a trigger case', () => {
  assert.deepEqual(Object.keys(RULES).sort(), Object.keys(CASES).sort());
});

test('a healthy request is clean and scores well', () => {
  const r = diagnose(read('github-octocat.request.json'), read('github-octocat.response.json'));
  assert.equal(r.counts.error, 0);
  assert.equal(r.counts.warn, 0);
  assert.equal(r.ok, true);
  assert.ok(r.scores.readiness >= 90);
});

test('rules do not fire when the request is correct', () => {
  const r = diagnose(read('github-stars.request.json'), read('github-stars.response.json'));
  for (const bad of ['cond.orphan', 'cond.shape', 'sample.missing', 'priv.pii', 'sample.claim-false']) assert.ok(!r.findings.some((f) => f.id === bad), bad);
  assert.equal(r.groups[0].simulation.claims[0].verdict, true);
});

test('revealing a value costs privacy, proving a claim does not', () => {
  const revealed = diagnose(mk({ responseResolves: [{ keyName: 'balance', parsePath: '$.b' }] }), '{"b": 9000}');
  const proven = diagnose(mk({ responseResolves: [{ keyName: 'balance', parsePath: '$.b' }], attConditions: [[{ field: 'balance', op: '>=', value: '5000' }]] }), '{"b": 9000}');
  assert.ok(proven.scores.privacy > revealed.scores.privacy);
  assert.equal(proven.scores.privacy, 100);
  assert.equal(proven.scores.exposurePercent, 0);
});

test('hashing a sensitive field removes the PII warning', () => {
  const plainReq = diagnose(mk({ responseResolves: [{ keyName: 'iban', parsePath: '$.iban' }] }), '{"iban":"DE89"}');
  const hashed = diagnose(mk({ responseResolves: [{ keyName: 'iban', parsePath: '$.iban' }], attConditions: [[{ field: 'iban', op: 'SHA256' }]] }), '{"iban":"DE89"}');
  assert.ok(plainReq.findings.some((f) => f.id === 'priv.pii'));
  assert.ok(!hashed.findings.some((f) => f.id === 'priv.pii'));
});

test('readInput: invalid JSON is a clean fatal error', () => {
  const r = diagnose('{"request":', null);
  assert.equal(r.ok, false);
  assert.match(r.fatal, /not valid JSON/);
  assert.equal(readInput('[1,2]').value.length, 2);
});

test('normalize: SDK, compact and attestation shapes', () => {
  assert.equal(normalize(base()).kind, 'request');
  const pg = normalize({ request: { url: 'https://a.com/x', method: 'GET', header: { 'User-Agent': 'x' } }, resolves: [{ keyName: 'a', parsePath: '$.a' }], mode: 'mpctls' });
  assert.equal(pg.kind, 'compact');
  assert.equal(pg.attMode.algorithmType, 'mpctls');
  assert.equal(pg.groups[0].resolves[0].keyName, 'a');
  const att = normalize(JSON.parse(read('primus-live-attestation.json')));
  assert.equal(att.kind, 'attestation');
  assert.equal(att.groups[0].resolves.length, 2);
  assert.equal(normalize([1]).kind, 'unknown');
});

test('normalize: header given as a JSON string is understood', () => {
  const m = normalize({ request: { url: 'https://a.com', method: 'GET', header: '{"Authorization":"x"}' }, responseResolves: [[{ keyName: 'a', parsePath: '$.a' }]] });
  assert.equal(m.groups[0].request.header.Authorization, 'x');
});

test('batch requests are linted per group and need nested resolves', () => {
  const batch = { request: [base().request, { ...base().request, url: 'http://x.com/y' }], responseResolves: [[{ keyName: 'a', parsePath: '$.a' }], [{ keyName: 'b', parsePath: '$.b' }]] };
  const r = diagnose(batch, ['{"a":1}', '{"b":2}']);
  assert.equal(r.groups.length, 2);
  assert.ok(r.findings.some((f) => f.id === 'req.https' && f.group === 1));
  assert.deepEqual(r.groups[1].simulation.data, { b: '2' });
  const flat = diagnose({ request: [base().request, base().request], responseResolves: [{ keyName: 'a', parsePath: '$.a' }] });
  assert.ok(flat.findings.some((f) => /nested|array of arrays/i.test(f.detail)));
});

test('audit: the real Primus attestation is described and has no errors', () => {
  const r = diagnose(read('primus-live-attestation.json'));
  assert.equal(r.kind, 'attestation');
  assert.equal(r.counts.error, 0);
  assert.ok(r.findings.some((f) => f.id === 'audit.attestor' && /0x5ed3176045f68617b0958a61ac1868875c98c14d/.test(f.detail)));
  assert.ok(r.findings.some((f) => f.id === 'audit.age'));
});

test('audit: data keys without a resolve are flagged', () => {
  const att = JSON.parse(read('primus-live-attestation.json'));
  att.data = JSON.stringify({ login: 'x', followers: '1', smuggled: 'y' });
  const f = auditAttestation(att);
  assert.ok(f.some((x) => x.id === 'audit.extra-key' && /smuggled/.test(x.detail)));
});

test('snippet: is valid JavaScript, uses env placeholders and never embeds secrets', () => {
  const input = withReq({ header: { Authorization: 'Bearer SUPERSECRET', 'User-Agent': 'x' } });
  const r = diagnose(input);
  assert.ok(!r.snippet.includes('SUPERSECRET'));
  assert.match(r.snippet, /process\.env\.AUTHORIZATION/);
  const dir = mkdtempSync(join(tmpdir(), 'rd-'));
  const f = join(dir, 'snippet.mjs');
  writeFileSync(f, r.snippet);
  const res = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
});

test('snippet: conditions are emitted in the nested form the SDK reads', () => {
  const r = diagnose(JSON.parse(read('github-stars.request.json')));
  assert.match(r.snippet, /setAttConditions\(\[\s*\[/);
  const dir = mkdtempSync(join(tmpdir(), 'rd-'));
  const f = join(dir, 's.mjs');
  writeFileSync(f, r.snippet);
  assert.equal(spawnSync(process.execPath, ['--check', f]).status, 0);
});

test('checklist: pins host, method, path and the values the verifier can rely on', () => {
  const c = diagnose(JSON.parse(read('github-octocat.request.json'))).checklist;
  assert.deepEqual(c.expect, { https: true, host: 'api.github.com', method: 'GET', pathPrefix: '/users/' });
  assert.deepEqual(c.mustContain, ['login', 'followers']);
  assert.deepEqual(c.claims, []);
  assert.equal(c.maxAgeSeconds, 300);
  const claim = diagnose(JSON.parse(read('github-stars.request.json'))).checklist;
  assert.deepEqual(claim.mustContain, ['repo'], 'claim-only fields are not expected in data');
  assert.deepEqual(claim.claims, [{ key: 'stars', op: '>=', value: '1000' }]);
  const hashed = diagnose(JSON.parse(read('balance-claim.request.json'))).checklist;
  assert.deepEqual(hashed.hashed, ['iban']);
  assert.deepEqual(hashed.mustContain, ['currency']);
});

test('checklist: query strings are kept and bad URLs give null', () => {
  const q = diagnose(withReq({ url: 'https://api.example.com/v1/price?ids=bitcoin' })).checklist;
  assert.equal(q.expect.query, '?ids=bitcoin');
  assert.equal(diagnose(withReq({ url: 'nope' })).checklist, null);
});

test('privacy labels use the leaf name, not the whole path', () => {
  const r = diagnose(mk({ responseResolves: [{ keyName: 'currency', parsePath: '$.balance.currency' }] }), '{"balance":{"currency":"EUR"}}');
  assert.ok(!r.findings.some((f) => f.id === 'priv.sensitive' || f.id === 'priv.pii'), 'a currency code is not personal data');
});

test('templates: healthy ones are clean, the broken one is not', () => {
  for (const t of TEMPLATES) {
    const r = diagnose(t.request, t.sample);
    if (t.id === 'leaky-demo') {
      assert.ok(r.counts.error >= 5, 'leaky template must show errors');
    } else {
      assert.equal(r.counts.error, 0, `${t.id}: ${r.findings.filter((f) => f.severity === 'error').map((f) => f.id)}`);
      assert.equal(r.counts.warn, 0, `${t.id}: ${r.findings.filter((f) => f.severity === 'warn').map((f) => f.id)}`);
    }
    assert.doesNotThrow(() => JSON.parse(t.sample));
  }
});

test('diagnose never throws on hostile input', () => {
  const hostile = [null, undefined, 5, 'x', [], {}, { request: 5 }, { request: [] }, { request: {}, responseResolves: 7 }, { request: { url: 5 }, responseResolves: [[]] }, { request: {}, responseResolves: [null] }, { reponseResolve: [], signatures: [] }, { request: base().request, responseResolves: [{ keyName: 5, parsePath: 5 }], attConditions: [[null, 5, { op: 5 }]] }];
  for (const h of hostile) assert.doesNotThrow(() => diagnose(h, '{"a":1}'), JSON.stringify(h));
});

// ---------- CLI ----------
const bin = new URL('../bin/request-doctor.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const run = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });
const ex = (f) => new URL(`../examples/${f}`, import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');

test('cli: exit 0 for a healthy request, 1 for a broken one, 2 for usage errors', () => {
  assert.equal(run('check', ex('github-octocat.request.json'), '--response', ex('github-octocat.response.json')).status, 0);
  assert.equal(run('check', ex('leaky.request.json'), '--response', ex('leaky.response.json')).status, 1);
  assert.equal(run('check', ex('does-not-exist.json')).status, 2);
  assert.equal(run('nope').status, 2);
  assert.equal(run('check').status, 2);
  assert.equal(run('check', ex('leaky.request.json'), '--fail-on', 'bogus').status, 2);
  assert.equal(run().status, 2);
  assert.equal(run('--help').status, 0);
  assert.equal(run('--version').stdout.trim(), '1.0.0');
});

test('cli: --fail-on warn and never', () => {
  const t = TEMPLATES.find((x) => x.id === 'balance-claim');
  const dir = mkdtempSync(join(tmpdir(), 'rd-'));
  const f = join(dir, 'r.json');
  writeFileSync(f, JSON.stringify(withReq({ header: {}, body: '{"password":"x"}', method: 'POST' })));
  assert.equal(run('check', f).status, 0, 'warnings alone pass the default gate');
  assert.equal(run('check', f, '--fail-on', 'warn').status, 1);
  assert.equal(run('check', ex('leaky.request.json'), '--fail-on', 'never').status, 0);
  assert.ok(t);
});

test('cli: --json is valid JSON with scores and findings', () => {
  const out = run('check', ex('leaky.request.json'), '--response', ex('leaky.response.json'), '--json');
  const j = JSON.parse(out.stdout);
  assert.ok(Array.isArray(j.findings) && j.scores.readiness === 0);
});

test('cli: snippet, checklist, templates and init', () => {
  assert.match(run('snippet', ex('github-octocat.request.json')).stdout, /startAttestation/);
  assert.equal(JSON.parse(run('checklist', ex('github-octocat.request.json')).stdout).expect.host, 'api.github.com');
  assert.match(run('templates').stdout, /github-user/);
  const dir = mkdtempSync(join(tmpdir(), 'rd-'));
  assert.equal(run('init', 'btc-price', '--out', dir).status, 0);
  assert.equal(run('init', 'btc-price', '--out', dir).status, 2, 'refuses to overwrite');
  assert.equal(run('init', 'nope', '--out', dir).status, 2);
  const again = run('check', join(dir, 'request.json'), '--response', join(dir, 'response.json'));
  assert.equal(again.status, 0, again.stdout);
});

test('cli: invalid JSON input exits 2 with a clear message', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rd-'));
  const f = join(dir, 'bad.json');
  writeFileSync(f, '{"request":');
  const r = run('check', f);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /not valid JSON/);
});
