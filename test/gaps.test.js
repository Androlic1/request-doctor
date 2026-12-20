// Targeted tests added after mutation testing showed behaviours that were not pinned down.
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate } from '../public/lib/simulate.js';
import { diagnose } from '../public/lib/doctor.js';
import { parseJson, stringifyJson } from '../public/lib/json.js';
import { query, parsePath } from '../public/lib/jsonpath.js';
import { parseSdkCode } from '../public/lib/sdkcode.js';

const ids = (r) => r.findings.map((f) => f.id);
const req = (over = {}, extra = {}) => ({ request: { url: 'https://api.example.com/v1/x', method: 'GET', header: {}, body: '', ...over }, responseResolves: [{ keyName: 'a', parseType: 'json', parsePath: '$.a' }], ...extra });

test('range operators agree with a reference for every sign combination, integers, decimals and big numbers', () => {
  const nums = ['-2', '-1', '0', '1', '2', '0.5', '-0.5', '1.0', '1e2', '100', '9007199254740993', '9007199254740992', '123456789012345678901234567890'];
  const ref = (op, c) => ({ '>': c > 0, '>=': c >= 0, '=': c === 0, '!=': c !== 0, '<': c < 0, '<=': c <= 0 })[op];
  const cmp = (a, b) => {
    if (/^-?\d+$/.test(a) && /^-?\d+$/.test(b)) return BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0;
    return Number(a) < Number(b) ? -1 : Number(a) > Number(b) ? 1 : 0;
  };
  for (const op of ['>', '>=', '=', '!=', '<', '<='])
    for (const a of nums)
      for (const b of nums) assert.equal(evaluate(op, a, b).ok, ref(op, cmp(a, b)), `${a} ${op} ${b}`);
  // The classic boundary: strict operators are false on equality, non strict are true.
  assert.equal(evaluate('>', '5', '5').ok, false);
  assert.equal(evaluate('<', '5', '5').ok, false);
  assert.equal(evaluate('>=', '5', '5').ok, true);
  assert.equal(evaluate('<=', '5', '5').ok, true);
  assert.equal(evaluate('>', '9007199254740993', '9007199254740992').ok, true, 'beyond 2^53 stays exact');
});

test('range operators: non numeric input is an error, with the offending side named', () => {
  assert.match(evaluate('>', 'abc', '1').error, /value "abc" is not numeric/);
  assert.match(evaluate('>', '1', 'x1').error, /comparison value "x1" is not numeric/);
  assert.match(evaluate('>', '1', '').error, /comparison value/);
  assert.match(evaluate('>', '1', undefined).error, /comparison value/);
  assert.match(evaluate('>', '1', null).error, /comparison value/);
  assert.equal(evaluate('>', '1', ' 0 ').ok, true, 'whitespace around the limit is trimmed');
  assert.match(evaluate('>', 'x'.repeat(100), '1').error, /…/, 'long values are shortened in the message');
  for (const bad of ['01', '1.', '.5', '+1', '0x10', 'NaN', 'Infinity', '1,000', '']) assert.ok(evaluate('>', bad, '0').error, bad);
});

test('string operators', () => {
  assert.equal(evaluate('STREQ', 'a', 'a').ok, true);
  assert.equal(evaluate('STREQ', 'a', 'A').ok, false);
  assert.equal(evaluate('STRNEQ', 'a', 'A').ok, true);
  assert.equal(evaluate('STRCASEEQ', 'a', 'A').ok, true);
  assert.equal(evaluate('STRCASENEQ', 'a', 'A').ok, false);
  assert.equal(evaluate('STRCASENEQ', 'a', 'b').ok, true);
  assert.equal(evaluate('STREQ', '', undefined).ok, true, 'a missing expected value is the empty string');
  assert.match(evaluate('SHA256', 'a', '').error, /cannot be simulated/);
});

test('privacy report names claim-only and hash-only fields correctly', () => {
  const r = diagnose(req({}, { responseResolves: [{ keyName: 'a', parsePath: '$.a' }, { keyName: 'b', parsePath: '$.b' }], attConditions: [[{ field: 'a', op: '>', value: '1' }, { field: 'b', op: 'SHA256' }]] }), '{"a":5,"b":"x"}');
  const line = (k) => r.scores.breakdown.find((l) => l.keyName === k);
  assert.equal(line('a').mode, 'claim only');
  assert.equal(line('b').mode, 'hash only');
  assert.equal(r.scores.exposurePercent, 0);
});

test('compact input form is detected only when it really is compact', () => {
  assert.equal(diagnose({ request: { url: 'https://a.com/x', method: 'GET' }, resolves: [{ keyName: 'a', parsePath: '$.a' }] }).kind, 'compact');
  assert.equal(diagnose({ request: { url: 'https://a.com/x', method: 'GET' }, responseResolves: [{ keyName: 'a', parsePath: '$.a' }] }).kind, 'request');
  assert.equal(diagnose({ request: { url: 'https://a.com/x', method: 'GET' }, resolves: [{ keyName: 'a', parsePath: '$.a' }], responseResolves: [{ keyName: 'b', parsePath: '$.b' }] }).kind, 'request');
  assert.equal(diagnose({ request: { url: 'https://a.com/x', method: 'GET' } }).kind, 'request');
});

test('token-like query values are flagged only when they really look like tokens', () => {
  const flagged = (q) => ids(diagnose(req({ url: 'https://api.example.com/v1/x?' + q }), null)).includes('req.url-secret');
  assert.equal(flagged('apikey=abc'), true, 'named credential, any value');
  assert.equal(flagged('mytoken=abc123def456'), true, 'token-like value under a suspicious name');
  assert.equal(flagged('mytoken=abcdefghijkl'), false, 'no digit: a plain word');
  assert.equal(flagged('mytoken=123456789012'), false, 'no letter');
  assert.equal(flagged('mytoken=abc12'), false, 'too short');
  assert.equal(flagged('mytoken=abc123def45'), false, 'eleven characters');
  assert.equal(flagged('mytoken=abc123def456'), true, 'twelve characters');
  assert.equal(flagged('page=abc123def456'), false, 'harmless parameter name');
  assert.equal(flagged('mytoken=abc 123 def456'), false, 'spaces are not token characters');
  assert.equal(flagged('key='), false, 'empty value');
});

test('accept-encoding header is only reported when it is not identity', () => {
  const has = (v) => ids(diagnose(req({ header: { 'Accept-Encoding': v } }), null)).includes('req.encoding');
  assert.equal(has('gzip'), true);
  assert.equal(has('identity'), false);
  assert.equal(has('IDENTITY'), false);
  assert.equal(ids(diagnose(req({ header: { 'X-Other': 'gzip' } }), null)).includes('req.encoding'), false);
});

test('parseType rule: only non-json types are reported', () => {
  const has = (parseType) => ids(diagnose(req({}, { responseResolves: [{ keyName: 'a', parseType, parsePath: '$.a' }] }), null)).includes('res.parse-type');
  assert.equal(has('html'), true);
  assert.equal(has('json'), false);
  assert.equal(has(''), false);
  assert.equal(has(undefined), false);
});

test('condition value rule: missing and empty values are reported for value operators only', () => {
  const has = (cond) => ids(diagnose(req({}, { attConditions: [[cond]] }), '{"a":1}')).includes('cond.value');
  assert.equal(has({ field: 'a', op: '>' }), true);
  assert.equal(has({ field: 'a', op: '>', value: null }), true);
  assert.equal(has({ field: 'a', op: '>', value: '' }), true);
  assert.equal(has({ field: 'a', op: '>', value: 0 }), false, 'zero is a value');
  assert.equal(has({ field: 'a', op: '>', value: '0' }), false);
  assert.equal(has({ field: 'a', op: 'SHA256' }), false, 'hash operators need no value');
});

test('numbers revealed in clear text are suggested for range checks, sensitive names are not downgraded', () => {
  const r = diagnose(req({}, { responseResolves: [{ keyName: 'balance', parsePath: '$.balance' }, { keyName: 'tag', parsePath: '$.tag' }, { keyName: 'iban', parsePath: '$.iban' }] }), '{"balance":10,"tag":5,"iban":"DE00"}');
  const range = r.findings.filter((f) => f.id === 'priv.range').map((f) => f.detail);
  assert.equal(range.length, 1, JSON.stringify(range));
  assert.match(range[0], /10/);
});

test('JSON: unicode escapes, surrogate pairs and indentation', () => {
  assert.equal(parseJson('"\\u0041\\u00e9"'), 'Aé');
  assert.equal(parseJson('"\\ud83d\\ude42"'), '🙂');
  assert.equal(parseJson('"\\uD83D\\uDE42"'), '🙂');
  assert.throws(() => parseJson('"\\u00zz"'));
  assert.throws(() => parseJson('"\\u12"'));
  assert.equal(stringifyJson(parseJson('[1,[2,3],{"a":[4]}]'), 2), '[\n  1,\n  [\n    2,\n    3\n  ],\n  {\n    "a": [\n      4\n    ]\n  }\n]');
  assert.equal(stringifyJson(parseJson('{"a":1,"b":[true,null]}')), '{"a":1,"b":[true,null]}');
});

test('JSON: depth limit is enforced and counts levels correctly', () => {
  assert.doesNotThrow(() => parseJson('['.repeat(200) + ']'.repeat(200)));
  assert.throws(() => parseJson('['.repeat(300) + ']'.repeat(300)));
  assert.throws(() => parseJson('{"a":'.repeat(300) + '1' + '}'.repeat(300)));
});

test('JSONPath slices: negative, zero and out of range bounds', () => {
  const doc = parseJson('[10,20,30,40,50]');
  const vals = (p) => query(doc, p).map((x) => Number(x.value.raw));
  assert.deepEqual(vals('$[0:2]'), [10, 20]);
  assert.deepEqual(vals('$[-2:]'), [40, 50]);
  assert.deepEqual(vals('$[:-3]'), [10, 20]);
  assert.deepEqual(vals('$[-0:2]'), [10, 20]);
  assert.deepEqual(vals('$[3:99]'), [40, 50]);
  assert.deepEqual(vals('$[-99:2]'), [10, 20]);
  assert.deepEqual(vals('$[2:2]'), []);
  assert.deepEqual(vals('$[4:1]'), []);
  assert.ok(parsePath('$..a'));
});

test('SDK code: line comments, block comments, escapes and unicode code points', () => {
  const code = `// leading comment with generateRequestParams(
    x.generateRequestParams({ url: "https://a.com/\\u{1F642}", /* inline */ method: 'GET' }, [ // trailing
    { keyName: 'k', parsePath: '$.k' } ])`;
  const r = parseSdkCode(code);
  assert.equal(r.request.url, 'https://a.com/🙂');
  assert.equal(r.responseResolves[0].keyName, 'k');
  assert.throws(() => parseSdkCode('x.generateRequestParams({url:"\\u{110000}"},[])'));
  assert.doesNotThrow(() => parseSdkCode('x.generateRequestParams({url:"\\u{10FFFF}",method:"GET"},[])'));
  assert.deepEqual(parseSdkCode('x.generateRequestParams({n:-5,m:.5,h:0x10,f:1e3},[])').request, { n: -5, m: 0.5, h: 16, f: 1000 });
  assert.deepEqual(parseSdkCode('x.generateRequestParams({a:null,b:undefined,c:true},[])').request, { a: null, c: true });
});

test('SDK code: a statement before the call does not leak into the data', () => {
  const r = parseSdkCode('const a = 1; const request = { url: "https://q.com" }; foo(); x.generateRequestParams(request, []);');
  assert.equal(r.request.url, 'https://q.com');
});
