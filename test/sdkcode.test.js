import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSdkCode, looksLikeSdkCode, SdkCodeError } from '../public/lib/sdkcode.js';
import { diagnose, normalize } from '../public/lib/doctor.js';
import { generateSnippet } from '../public/lib/snippets.js';
import { TEMPLATES } from '../public/lib/templates.js';
import { rng } from './helpers.js';

const SAMPLE = `
import { PrimusCoreTLS } from '@primuslabs/zktls-core-sdk';
// my request
const url = "https://api.github.com/users/octocat";
const request = {
  url,
  method: 'GET',
  header: { 'User-Agent': "demo", Authorization: process.env.GH_TOKEN, },
  body: '',
};
const responseResolves = [
  { keyName: "login", parseType: "json", parsePath: "$.login" },
  { keyName: 'followers', parseType: 'json', parsePath: '$.followers' }, /* trailing */
];
const attRequest = zkTLS.generateRequestParams(request, responseResolves);
attRequest.setAttMode({ algorithmType: 'mpctls' });
attRequest.setAttConditions([[{ field: 'followers', op: '>=', value: '100' }]]);
`;

test('sdkcode: reads a typical hand written file with consts, comments, env and shorthand', () => {
  assert.ok(looksLikeSdkCode(SAMPLE));
  const r = parseSdkCode(SAMPLE);
  assert.equal(r.request.url, 'https://api.github.com/users/octocat');
  assert.equal(r.request.header.Authorization, '<env:GH_TOKEN>');
  assert.equal(r.responseResolves.length, 2);
  assert.deepEqual(r.attConditions, [[{ field: 'followers', op: '>=', value: '100' }]]);
  assert.deepEqual(r.attMode, { algorithmType: 'mpctls' });
});

test('sdkcode: inline literals, batch requests and template strings', () => {
  const r = parseSdkCode("zk.generateRequestParams([{url:`https://a.com/${id}/x`,method:'GET',header:{},body:''}],[[{keyName:'a',parsePath:'$.a',parseType:'json'}]])");
  assert.equal(r.request[0].url, 'https://a.com/${id}/x');
  assert.equal(r.responseResolves[0][0].keyName, 'a');
});

test('sdkcode: escapes in strings', () => {
  const r = parseSdkCode(String.raw`x.generateRequestParams({url:"https://a.com/A\x42\n\"",method:'GET'},[])`);
  assert.equal(r.request.url, 'https://a.com/AB\n"');
});

test('sdkcode: errors are explicit, positioned and never a guess', () => {
  const bad = [
    ['x', /no generateRequestParams/],
    ['a.generateRequestParams({url:1})', /needs a request/],
    ['a.generateRequestParams({url:fn()},[])', /computed expression/],
    ['a.generateRequestParams({...o},[])', /spread/],
    ['a.generateRequestParams({[k]:1},[])', /computed keys/],
    ['a.generateRequestParams({url:"abc},[])', /unterminated/],
    ['a.generateRequestParams({url:1 2},[])', /expected/],
    ['a.generateRequestParams(', /end of code/],
    ['a.generateRequestParams({a:`x${1},[])', /unterminated/],
  ];
  for (const [code, re] of bad) assert.throws(() => parseSdkCode(code), (e) => e instanceof SdkCodeError && re.test(e.message) && Number.isInteger(e.pos), code);
});

test('sdkcode: deep nesting and huge input are refused, not crashed on', () => {
  assert.throws(() => parseSdkCode('a.generateRequestParams(' + '['.repeat(500) + ']'.repeat(500) + ',[])'), SdkCodeError);
  assert.throws(() => parseSdkCode('a.generateRequestParams(' + 'x'.repeat(500_000) + ')'), SdkCodeError);
});

test('sdkcode: never executes anything', () => {
  globalThis.__pwned = false;
  try {
    parseSdkCode('globalThis.__pwned=true; a.generateRequestParams({url:(globalThis.__pwned=true)},[])');
  } catch {}
  parseSdkCode('a.generateRequestParams({url:"x",method:"GET"},[]); globalThis.__pwned = true');
  assert.equal(globalThis.__pwned, false);
});

test('sdkcode: __proto__ keys do not pollute', () => {
  const r = parseSdkCode('a.generateRequestParams({"__proto__":{"polluted":1},url:"x"},[])');
  assert.equal({}.polluted, undefined);
  assert.equal(Object.getPrototypeOf(r.request), Object.prototype);
});

test('round trip: the code Request Doctor generates is read back to the same request for every template', () => {
  for (const t of TEMPLATES) {
    const model = normalize(t.request);
    const code = generateSnippet(model);
    const back = parseSdkCode(code);
    const g = model.groups[0];
    assert.equal(back.request.url, g.request.url, t.id);
    assert.equal(back.request.method, String(g.request.method || 'GET').toUpperCase());
    assert.deepEqual(back.responseResolves.map((x) => [x.keyName, x.parsePath]), g.resolves.map((x) => [x.keyName, x.parsePath]), t.id);
    if (g.conditions.length) assert.deepEqual(back.attConditions, [g.conditions], t.id);
    // For healthy templates the diagnosis of the code equals the diagnosis of the JSON. (The deliberately
    // broken one is skipped: generated code is normalized, so e.g. its flat conditions are already fixed.)
    if (t.id === 'leaky-demo') continue;
    const a = diagnose(code, t.sample);
    const b = diagnose(t.request, t.sample);
    assert.equal(a.source, 'sdk-code');
    assert.equal(a.scores.breakdown.length, b.scores.breakdown.length, t.id);
    assert.equal(a.counts.error, b.counts.error, t.id);
    assert.equal(a.counts.warn, b.counts.warn, t.id);
  }
});

test('round trip fuzz: random requests survive generate then parse', () => {
  const rand = rng(77);
  const pick = (a) => a[Math.floor(rand() * a.length)];
  const word = () => pick(['a', 'b-c', 'x y', 'q"uote', "it's", 'é', '$.a.b', 'back\\slash', 'line\nbreak', '${x}', '']);
  for (let n = 0; n < 300; n++) {
    const resolves = Array.from({ length: 1 + Math.floor(rand() * 3) }, (_, i) => ({ keyName: 'k' + i + word().replace(/\W/g, ''), parseType: 'json', parsePath: '$.' + word().replace(/[^\w]/g, '_') }));
    const conds = rand() < 0.5 ? [{ field: resolves[0].keyName, op: pick(['>', '>=', '=', 'STREQ', 'SHA256']), value: word() }] : [];
    const input = { request: { url: 'https://example.com/' + word().replace(/[^\w]/g, ''), method: pick(['GET', 'POST']), header: { 'X-T': word() }, body: word() }, responseResolves: resolves, ...(conds.length ? { attConditions: [conds] } : {}) };
    const code = generateSnippet(normalize(input));
    const back = parseSdkCode(code);
    assert.equal(back.request.header['X-T'], input.request.header['X-T']);
    assert.equal(back.request.body, input.request.body);
    assert.deepEqual(back.responseResolves, resolves.map((r) => ({ keyName: r.keyName, parseType: 'json', parsePath: r.parsePath })));
    if (conds.length) assert.deepEqual(back.attConditions, [conds]);
  }
});

test('sdkcode fuzz: random mutations of valid code never throw anything but SdkCodeError', () => {
  const rand = rng(5);
  const chars = ['"', "'", '`', '{', '}', '[', ']', ',', ':', '(', ')', '\\', '/', '*', '$', '\n', '...', '-', '.', '0', 'x'];
  for (let n = 0; n < 3000; n++) {
    let s = SAMPLE;
    for (let k = 0; k < 1 + Math.floor(rand() * 4); k++) {
      const at = Math.floor(rand() * s.length);
      const op = rand();
      s = op < 0.4 ? s.slice(0, at) + chars[Math.floor(rand() * chars.length)] + s.slice(at) : op < 0.7 ? s.slice(0, at) + s.slice(at + 1 + Math.floor(rand() * 8)) : s.slice(0, at);
    }
    try {
      parseSdkCode(s);
    } catch (e) {
      assert.ok(e instanceof SdkCodeError, 'unexpected ' + e + ' for ' + JSON.stringify(s.slice(0, 80)));
    }
    const d = diagnose(s, null);
    assert.ok(typeof d.ok === 'boolean');
  }
});

test('diagnose: SDK code problems surface as a clear fatal error', () => {
  const d = diagnose('a.generateRequestParams({url: fn()}, [])');
  assert.equal(d.ok, false);
  assert.match(d.fatal, /Could not read the SDK code/);
});
