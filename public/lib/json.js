// Lexeme-preserving JSON parser.
//
// Primus attests the bytes of the HTTP response, so a number is revealed as written in the body
// ("1.50", "1e3", "12345678901234567890"), not as JavaScript would print it. This parser keeps
// the original text of every number so the simulator can show what would really be revealed.

export class JsonError extends Error {
  constructor(message, pos) {
    super(message);
    this.name = 'JsonError';
    this.pos = pos;
  }
}

/** A JSON number that remembers its source text. */
export class RawNumber {
  constructor(raw) {
    this.raw = raw;
    this.num = Number(raw);
  }
  toString() {
    return this.raw;
  }
}

const MAX_DEPTH = 256;
const WS = new Set([' ', '\t', '\n', '\r']);

export function parseJson(text) {
  if (typeof text !== 'string') throw new JsonError('Input must be text', 0);
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  let i = 0;

  const fail = (msg, at = i) => {
    throw new JsonError(msg, at);
  };
  const skip = () => {
    while (i < text.length && WS.has(text[i])) i++;
  };

  function value(depth) {
    if (depth > MAX_DEPTH) fail('Nesting is deeper than ' + MAX_DEPTH);
    skip();
    const c = text[i];
    if (c === undefined) fail('Unexpected end of input');
    if (c === '{') return object(depth);
    if (c === '[') return array(depth);
    if (c === '"') return string();
    if (c === '-' || (c >= '0' && c <= '9')) return number();
    if (text.startsWith('true', i)) return ((i += 4), true);
    if (text.startsWith('false', i)) return ((i += 5), false);
    if (text.startsWith('null', i)) return ((i += 4), null);
    return fail(`Unexpected character ${JSON.stringify(c)}`);
  }

  function object(depth) {
    const out = Object.create(null);
    i++;
    skip();
    if (text[i] === '}') return (i++, out);
    for (;;) {
      skip();
      if (text[i] !== '"') fail('Expected a string key');
      const key = string();
      skip();
      if (text[i] !== ':') fail("Expected ':' after key");
      i++;
      out[key] = value(depth + 1);
      skip();
      if (text[i] === ',') {
        i++;
        continue;
      }
      if (text[i] === '}') return (i++, out);
      fail("Expected ',' or '}'");
    }
  }

  function array(depth) {
    const out = [];
    i++;
    skip();
    if (text[i] === ']') return (i++, out);
    for (;;) {
      out.push(value(depth + 1));
      skip();
      if (text[i] === ',') {
        i++;
        continue;
      }
      if (text[i] === ']') return (i++, out);
      fail("Expected ',' or ']'");
    }
  }

  function string() {
    const start = i;
    i++;
    let out = '';
    for (;;) {
      const c = text[i];
      if (c === undefined) fail('Unterminated string', start);
      if (c === '"') return (i++, out);
      if (c < ' ') fail('Control character in string');
      if (c === '\\') {
        const n = text[i + 1];
        const map = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (n in map) {
          out += map[n];
          i += 2;
        } else if (n === 'u') {
          const hex = text.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('Invalid unicode escape');
          out += String.fromCharCode(parseInt(hex, 16));
          i += 6;
        } else fail('Invalid escape sequence');
      } else {
        out += c;
        i++;
      }
    }
  }

  function number() {
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i, i + 400));
    if (!m) fail('Invalid number');
    i += m[0].length;
    return new RawNumber(m[0]);
  }

  const result = value(0);
  skip();
  if (i < text.length) fail('Unexpected data after the JSON value');
  return result;
}

export const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof RawNumber);

/** Serialize a parsed value back to JSON, keeping number lexemes. */
export function stringifyJson(v, indent = 0, level = 0) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return String(v);
  if (typeof v === 'string') return JSON.stringify(v);
  if (v instanceof RawNumber) return v.raw;
  const pad = indent ? '\n' + ' '.repeat(indent * (level + 1)) : '';
  const end = indent ? '\n' + ' '.repeat(indent * level) : '';
  if (Array.isArray(v)) {
    if (!v.length) return '[]';
    return '[' + pad + v.map((x) => stringifyJson(x, indent, level + 1)).join(',' + pad) + end + ']';
  }
  const keys = Object.keys(v);
  if (!keys.length) return '{}';
  return (
    '{' + pad + keys.map((k) => JSON.stringify(k) + (indent ? ': ' : ':') + stringifyJson(v[k], indent, level + 1)).join(',' + pad) + end + '}'
  );
}

/** Convert to plain JS values (numbers become Number). Used for display only. */
export function toPlain(v) {
  if (v instanceof RawNumber) return v.num;
  if (Array.isArray(v)) return v.map(toPlain);
  if (isObject(v)) {
    const o = {};
    for (const k of Object.keys(v)) o[k] = toPlain(v[k]);
    return o;
  }
  return v;
}
