import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { simulateGroup, compileGroup, evaluate, disclosureOf, KNOWN_OPS, orphanConditions } from '../public/lib/simulate.js';
import { diagnose } from '../public/lib/doctor.js';

const read = (f) => readFileSync(new URL(`../examples/${f}`, import.meta.url), 'utf8');

test('evaluate: numeric operators incl. big integers and decimals', () => {
  assert.deepEqual(evaluate('>', '10', '9'), { ok: true });
  assert.deepEqual(evaluate('>', '9', '10'), { ok: false });
  assert.deepEqual(evaluate('>=', '10', '10'), { ok: true });
  assert.deepEqual(evaluate('<', '1.5', '1.50001'), { ok: true });
  assert.deepEqual(evaluate('=', '1.0', '1'), { ok: true });
  assert.deepEqual(evaluate('!=', '2', '3'), { ok: true });
  assert.deepEqual(evaluate('<=', '-5', '-5'), { ok: true });
  assert.deepEqual(evaluate('>', '12345678901234567891', '12345678901234567890'), { ok: true });
  assert.deepEqual(evaluate('<', '12345678901234567890', '12345678901234567891'), { ok: true });
  assert.deepEqual(evaluate('>', '1e3', '999'), { ok: true });
});

test('evaluate: non numeric input is an error, not false', () => {
  assert.match(evaluate('>', 'abc', '1').error, /not numeric/);
  assert.match(evaluate('>', '1', 'abc').error, /not numeric/);
  assert.match(evaluate('NOPE', '1', '1').error, /cannot be simulated/);
});

test('evaluate: string operators', () => {
  assert.deepEqual(evaluate('STREQ', 'Active', 'Active'), { ok: true });
  assert.deepEqual(evaluate('STREQ', 'Active', 'active'), { ok: false });
  assert.deepEqual(evaluate('STRCASEEQ', 'Active', 'active'), { ok: true });
  assert.deepEqual(evaluate('STRNEQ', 'a', 'b'), { ok: true });
  assert.deepEqual(evaluate('STRCASENEQ', 'a', 'A'), { ok: false });
});

test('disclosure classes', () => {
  assert.equal(disclosureOf(''), 'value');
  assert.equal(disclosureOf('REVEAL_STRING'), 'value');
  for (const op of ['>', '>=', '=', '!=', '<', '<=', 'STREQ', 'STRNEQ', 'STRCASEEQ', 'STRCASENEQ']) assert.equal(disclosureOf(op), 'claim', op);
  assert.equal(disclosureOf('SHA256'), 'hash');
  assert.equal(disclosureOf('SHA256_EX'), 'hash-hex');
  assert.equal(disclosureOf('SHA256_WITH_SALT'), 'hash');
  assert.equal(disclosureOf('MYSTERY'), 'unknown');
  assert.equal(KNOWN_OPS.length, 14);
});

test('simulate: reproduces the data of a REAL Primus attestation', () => {
  const att = JSON.parse(read('primus-live-attestation.json'));
  const request = JSON.parse(read('github-octocat.request.json'));
  const sim = simulateGroup(read('github-octocat.response.json'), request.responseResolves, []);
  assert.deepEqual(sim.data, JSON.parse(att.data));
  assert.equal(JSON.stringify(sim.data), att.data, 'same key order and string values as the signed data');
});

test('simulate: threshold claim is evaluated and the value stays hidden', () => {
  const req = JSON.parse(read('github-stars.request.json'));
  const sim = simulateGroup(read('github-stars.response.json'), req.responseResolves, req.attConditions[0]);
  assert.equal(sim.data.stars, undefined);
  assert.equal(sim.data.repo, 'octocat/Hello-World');
  assert.deepEqual(sim.claims, [{ keyName: 'stars', op: '>=', expected: '1000', verdict: true }]);
});

test('simulate: a failing claim is reported as false', () => {
  const sim = simulateGroup('{"n": 5}', [{ keyName: 'n', parsePath: '$.n' }], [{ field: 'n', op: '>', value: '10' }]);
  assert.equal(sim.rows[0].verdict, false);
});

test('simulate: missing, ambiguous, non scalar, null, bad path, no sample', () => {
  const body = '{"a":{"b":[1,2]},"n":null}';
  const rows = simulateGroup(
    body,
    [
      { keyName: 'm', parsePath: '$.zzz' },
      { keyName: 'amb', parsePath: '$.a.b[*]' },
      { keyName: 'obj', parsePath: '$.a' },
      { keyName: 'nul', parsePath: '$.n' },
      { keyName: 'bad', parsePath: 'a.b' },
    ],
    [],
  ).rows.map((r) => r.status);
  assert.deepEqual(rows, ['missing', 'ambiguous', 'non-scalar', 'ok', 'bad-path']);
  assert.equal(simulateGroup(null, [{ keyName: 'x', parsePath: '$.x' }], []).rows[0].status, 'no-sample');
});

test('simulate: invalid sample JSON is reported with a position', () => {
  const sim = simulateGroup('{"a":', [{ keyName: 'a', parsePath: '$.a' }], []);
  assert.match(sim.parseError, /character/);
  assert.equal(sim.rows[0].status, 'no-sample');
});

test('simulate: number lexemes are what gets revealed', () => {
  const sim = simulateGroup('{"p":1.50,"big":12345678901234567890}', [{ keyName: 'p', parsePath: '$.p' }, { keyName: 'big', parsePath: '$.big' }], []);
  assert.equal(sim.data.p, '1.50');
  assert.equal(sim.data.big, '12345678901234567890');
  assert.match(sim.rows[1].note, /2\^53/);
});

test('simulate: data keys are sorted like the signed data', () => {
  const sim = simulateGroup('{"z":1,"a":2}', [{ keyName: 'z', parsePath: '$.z' }, { keyName: 'a', parsePath: '$.a' }], []);
  assert.deepEqual(Object.keys(sim.data), ['a', 'z']);
});

test('conditions are matched by keyName, never by path (orphans are detected)', () => {
  const resolves = [{ keyName: 'bal', parsePath: '$.balance' }];
  assert.equal(orphanConditions([{ field: '$.balance', op: '>', value: '1' }], resolves).length, 1);
  assert.equal(orphanConditions([{ field: 'bal', op: '>', value: '1' }], resolves).length, 0);
  assert.equal(orphanConditions([{ type: 'CONDITION_EXPANSION', op: 'MATCH_ONE', key: 'bal', field: '$.x', value: [] }], resolves).length, 0);
  const sim = simulateGroup('{"balance": 9}', resolves, [{ field: '$.balance', op: '>', value: '1' }]);
  assert.equal(sim.data.bal, '9', 'an orphan condition leaves the field revealed');
});

// Cross-check against the real SDK when it is installed next to this project or at SDK_DIR.
const SDK_CANDIDATES = [process.env.PRIMUS_SDK_DIR, 'C:/Users/Ben/.codex/primus-proof-guard/node_modules/@primuslabs/zktls-core-sdk'].filter(Boolean);
const sdkDir = SDK_CANDIDATES.find((d) => existsSync(`${d}/dist/assembly_params.js`));

test('compile matches the official SDK for 40 generated configurations', { skip: !sdkDir && 'SDK not installed (set PRIMUS_SDK_DIR to enable)' }, () => {
  const require = createRequire(import.meta.url);
  const { assemblyParams } = require(`${sdkDir}/dist/assembly_params.js`);
  const ops = ['', '>', '>=', '=', '<=', 'STREQ', 'STRCASEEQ', 'SHA256', 'SHA256_EX', 'SHA256_WITH_SALT', 'REVEAL_STRING'];
  let seed = 12345;
  const next = (n) => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n);
  for (let t = 0; t < 40; t++) {
    const resolves = Array.from({ length: 1 + next(4) }, (_, i) => ({ keyName: `k${i}`, parseType: 'json', parsePath: `$.f${i}` }));
    const conds = [];
    for (const r of resolves) {
      const op = ops[next(ops.length)];
      if (op && next(3)) conds.push({ field: r.keyName, op, value: String(next(100)) });
    }
    const att = {
      attRequest: { appId: '0xapp', request: { url: 'https://example.com/x', method: 'GET', header: {}, body: '' }, responseResolves: resolves, userAddress: '0x0', timestamp: 1, attMode: { algorithmType: 'proxytls' }, attConditions: [conds] },
      appSignature: '0x',
    };
    const sdk = assemblyParams(att, { primusMpcUrl: 'wss://a', primusProxyUrl: 'wss://b', proxyUrl: 'wss://c' }, { proveLargeData: false, offlineTimeout: 0 });
    assert.deepEqual(compileGroup(resolves, conds), sdk.responses[0], JSON.stringify({ resolves, conds }));
  }
});

test('diagnose: leaky request reports every planted mistake', () => {
  const r = diagnose(read('leaky.request.json'), read('leaky.response.json'));
  const ids = new Set(r.findings.map((f) => f.id));
  for (const id of ['cond.shape', 'cond.orphan', 'req.https', 'req.url-secret', 'res.key-dup', 'sample.missing', 'priv.pii', 'priv.whole-object', 'res.path-multi', 'sample.multi', 'sample.non-scalar', 'priv.range', 'req.header-secret']) {
    assert.ok(ids.has(id), `missing ${id}; got ${[...ids].join(', ')}`);
  }
  assert.equal(r.ok, false);
  assert.ok(r.scores.readiness <= 10 && r.scores.privacy <= 20);
});
