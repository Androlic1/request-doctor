import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseJson, stringifyJson, toPlain, RawNumber, JsonError } from '../public/lib/json.js';
import { parsePath, query, isSingular, formatPath, PathError } from '../public/lib/jsonpath.js';
import { rng, randomValue, allPaths } from './helpers.js';

// ---------- JSON parser ----------
test('json: parses the same values as JSON.parse (400 random documents)', () => {
  const r = rng(7);
  for (let i = 0; i < 400; i++) {
    const v = randomValue(r);
    const text = JSON.stringify(v, null, i % 2 ? 2 : 0);
    assert.deepEqual(toPlain(parseJson(text)), JSON.parse(text), text);
  }
});

test('json: number lexemes are preserved exactly', () => {
  const v = parseJson('{"a":1.50,"b":1e3,"c":-0,"d":12345678901234567890,"e":0.1}');
  assert.deepEqual(Object.keys(v).map((k) => v[k].raw), ['1.50', '1e3', '-0', '12345678901234567890', '0.1']);
  assert.ok(v.d instanceof RawNumber);
});

test('json: stringify keeps lexemes and round trips', () => {
  const text = '{"a":[1.50,{"b":true,"c":null}],"d":"x\\ny"}';
  assert.equal(stringifyJson(parseJson(text)), text);
});

test('json: rejects malformed input with a position', () => {
  const bad = ['', '{', '{"a":}', '[1,]', '{"a":1,}', "{'a':1}", '01', '1.', '-', '"abc', '"\\x"', '"\\u12G4"', 'nul', '[1 2]', '{"a" 1}', '{"a":1} x', '\u0001', '"a\nb"'];
  for (const t of bad) {
    assert.throws(() => parseJson(t), (e) => e instanceof JsonError && Number.isInteger(e.pos), JSON.stringify(t));
  }
});

test('json: accepts BOM, whitespace and bare scalars', () => {
  assert.equal(parseJson('﻿ {"a":1} ').a.raw, '1');
  assert.equal(parseJson(' "x" '), 'x');
  assert.equal(parseJson('true'), true);
  assert.equal(parseJson('null'), null);
});

test('json: deep nesting is rejected instead of crashing', () => {
  assert.throws(() => parseJson('['.repeat(1000) + ']'.repeat(1000)), JsonError);
  assert.doesNotThrow(() => parseJson('['.repeat(200) + ']'.repeat(200)));
});

test('json: __proto__ keys do not pollute', () => {
  const v = parseJson('{"__proto__":{"polluted":true},"a":1}');
  assert.equal({}.polluted, undefined);
  assert.equal(Object.getPrototypeOf(v), null);
  assert.deepEqual(Object.keys(v), ['__proto__', 'a']);
});

test('json: duplicate keys keep the last value like JSON.parse', () => {
  assert.equal(parseJson('{"a":1,"a":2}').a.raw, '2');
});

// ---------- JSONPath ----------
const DOC = parseJson(
  JSON.stringify({ store: { book: [{ title: 'A', price: 8.95, tags: ['x', 'y'] }, { title: 'B', price: 12.99 }, { title: 'C', price: 22.99 }], bicycle: { color: 'red' } }, 'odd key': 1, "it's": 2, 'a.b': 3, list: [10, 20, 30, 40] }),
);
const vals = (p) => query(DOC, p).map((m) => (m.value instanceof RawNumber ? m.value.raw : m.value));

test('jsonpath: dot, bracket and quoted access', () => {
  assert.deepEqual(vals('$.store.bicycle.color'), ['red']);
  assert.deepEqual(vals("$['store']['bicycle']['color']"), ['red']);
  assert.deepEqual(vals('$["store"].bicycle.color'), ['red']);
  assert.deepEqual(vals("$['odd key']"), ['1']);
  assert.deepEqual(vals("$['it\\'s']"), ['2']);
  assert.deepEqual(vals("$['a.b']"), ['3']);
});

test('jsonpath: indexes, negative indexes, wildcard, union and slice', () => {
  assert.deepEqual(vals('$.list[0]'), ['10']);
  assert.deepEqual(vals('$.list[-1]'), ['40']);
  assert.deepEqual(vals('$.list[*]'), ['10', '20', '30', '40']);
  assert.deepEqual(vals('$.list[0,2]'), ['10', '30']);
  assert.deepEqual(vals('$.list[1:3]'), ['20', '30']);
  assert.deepEqual(vals('$.list[:2]'), ['10', '20']);
  assert.deepEqual(vals('$.list[-2:]'), ['30', '40']);
  assert.deepEqual(vals('$.store.book[*].title'), ['A', 'B', 'C']);
  assert.deepEqual(vals('$.store.book.*.title'), ['A', 'B', 'C']);
  assert.deepEqual(vals('$.store.bicycle.*'), ['red']);
});

test('jsonpath: recursive descent', () => {
  assert.deepEqual(vals('$..title'), ['A', 'B', 'C']);
  assert.deepEqual(vals('$..price'), ['8.95', '12.99', '22.99']);
  assert.equal(vals('$..*').length > 10, true);
  assert.deepEqual(vals('$..book[0].title'), ['A']);
});

test('jsonpath: misses return an empty list', () => {
  for (const p of ['$.nope', '$.list[9]', '$.list[-9]', '$.store.book[0].nope', '$.list.x', '$.store[0]']) assert.deepEqual(query(DOC, p), [], p);
});

test('jsonpath: prototype properties are never matched', () => {
  for (const p of ['$.constructor', '$.__proto__', '$.toString', '$.hasOwnProperty', "$['constructor']"]) assert.deepEqual(query(DOC, p), [], p);
});

test('jsonpath: reported match paths are normalized', () => {
  assert.equal(query(DOC, '$.store.book[1].title')[0].path, '$.store.book[1].title');
  assert.equal(query(DOC, "$['odd key']")[0].path, "$['odd key']");
  assert.equal(query(DOC, '$.list[-1]')[0].path, '$.list[3]');
});

test('jsonpath: bad paths fail with a position', () => {
  const bad = ['', 'a.b', '$.', '$..', '$[', '$[]', '$.a[', "$['a", '$.a b', '$.a..', '$[?(@.x>1)]', '$[(@.length-1)]', '$.list[1:x]', '$@', '$.a,b', "$['a'"];
  for (const p of bad) assert.throws(() => parsePath(p), (e) => e instanceof PathError && Number.isInteger(e.pos), JSON.stringify(p));
});

test('jsonpath: filters are reported as unsupported, not misparsed', () => {
  assert.throws(() => parsePath('$.a[?(@.b)]'), /not supported/);
});

test('jsonpath: singular detection', () => {
  for (const p of ['$', '$.a', '$.a.b[0]', "$['a']['b']", '$.a[-1]']) assert.equal(isSingular(p), true, p);
  for (const p of ['$.a[*]', '$.a.*', '$..a', '$.a[0,1]', '$.a[1:2]']) assert.equal(isSingular(p), false, p);
});

test('jsonpath: query agrees with manual traversal for every path of 150 random documents', () => {
  const r = rng(99);
  for (let n = 0; n < 150; n++) {
    const plain = randomValue(r);
    const doc = parseJson(JSON.stringify(plain));
    for (const { path, value } of allPaths(plain)) {
      const hit = query(doc, path);
      assert.equal(hit.length, 1, path);
      assert.deepEqual(toPlain(hit[0].value), value, path);
      assert.equal(parsePath(path).length >= 0, true);
    }
  }
});

test('jsonpath: random garbage never throws anything but PathError', () => {
  const r = rng(5);
  const alphabet = "$.[]*'\"\\,:?()@ab01-_ ";
  for (let i = 0; i < 3000; i++) {
    let s = '$';
    const len = Math.floor(r() * 14);
    for (let k = 0; k < len; k++) s += alphabet[Math.floor(r() * alphabet.length)];
    try {
      query(DOC, s);
    } catch (e) {
      assert.ok(e instanceof PathError, `${JSON.stringify(s)} threw ${e && e.name}: ${e && e.message}`);
    }
  }
});

test('jsonpath: formatPath escapes unusual keys', () => {
  assert.equal(formatPath(['a', 0, 'b c', "d'e"]), "$.a[0]['b c']['d\\'e']");
});
