// Reads the data out of Primus SDK code without running it.
// Understands: const/let/var declarations, object and array literals, strings, template strings,
// numbers, true/false/null, comments, trailing commas, shorthand properties, and process.env.X.
// Anything it cannot evaluate (function calls, spreads, operators) is a clear error, never a guess.

export class SdkCodeError extends Error {
  constructor(message, pos) {
    super(message);
    this.pos = pos;
  }
}

const IDENT = /[A-Za-z_$][\w$]*/y;
const NUMBER = /-?(?:0[xX][\da-fA-F]+|\d[\d_]*\.?\d*(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)/y;

class Parser {
  constructor(src, vars = new Map()) {
    this.s = src;
    this.i = 0;
    this.vars = vars;
    this.depth = 0;
  }

  fail(msg) {
    throw new SdkCodeError(msg, this.i);
  }

  ws() {
    for (;;) {
      const c = this.s[this.i];
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '﻿') this.i++;
      else if (c === '/' && this.s[this.i + 1] === '/') {
        while (this.i < this.s.length && this.s[this.i] !== '\n') this.i++;
      } else if (c === '/' && this.s[this.i + 1] === '*') {
        const end = this.s.indexOf('*/', this.i + 2);
        if (end < 0) this.fail('unterminated comment');
        this.i = end + 2;
      } else return;
    }
  }

  peek() {
    this.ws();
    return this.s[this.i];
  }

  expect(ch) {
    if (this.peek() !== ch) this.fail(`expected "${ch}"`);
    this.i++;
  }

  value() {
    if (++this.depth > 64) this.fail('nesting too deep');
    try {
      const c = this.peek();
      if (c === '{') return this.object();
      if (c === '[') return this.array();
      if (c === '"' || c === "'") return this.string(c);
      if (c === '`') return this.template();
      if (c === '-' || c === '.' || (c >= '0' && c <= '9')) return this.number();
      if (c !== undefined && /[A-Za-z_$]/.test(c)) return this.identifier();
      if (c === undefined) this.fail('unexpected end of code');
      this.fail(`cannot read "${c}" here`);
    } finally {
      this.depth--;
    }
  }

  number() {
    NUMBER.lastIndex = this.i;
    const m = NUMBER.exec(this.s);
    if (!m) this.fail('invalid number');
    this.i += m[0].length;
    const n = Number(m[0].replace(/_/g, ''));
    if (!Number.isFinite(n)) this.fail('invalid number');
    return n;
  }

  string(q) {
    let out = '';
    this.i++;
    for (;;) {
      const c = this.s[this.i++];
      if (c === undefined || c === '\n') this.fail('unterminated string');
      if (c === q) return out;
      if (c === '\\') out += this.escape();
      else out += c;
    }
  }

  escape() {
    const c = this.s[this.i++];
    switch (c) {
      case 'n': return '\n';
      case 't': return '\t';
      case 'r': return '\r';
      case 'b': return '\b';
      case 'f': return '\f';
      case 'v': return '\v';
      case '0': return '\0';
      case '\n': return '';
      case 'x': {
        const h = this.s.slice(this.i, this.i + 2);
        if (!/^[\da-fA-F]{2}$/.test(h)) this.fail('bad \\x escape');
        this.i += 2;
        return String.fromCharCode(parseInt(h, 16));
      }
      case 'u': {
        if (this.s[this.i] === '{') {
          const end = this.s.indexOf('}', this.i);
          const h = this.s.slice(this.i + 1, end);
          if (end < 0 || !/^[\da-fA-F]{1,6}$/.test(h) || parseInt(h, 16) > 0x10ffff) this.fail('bad \\u escape');
          this.i = end + 1;
          return String.fromCodePoint(parseInt(h, 16));
        }
        const h = this.s.slice(this.i, this.i + 4);
        if (!/^[\da-fA-F]{4}$/.test(h)) this.fail('bad \\u escape');
        this.i += 4;
        return String.fromCharCode(parseInt(h, 16));
      }
      case undefined: return this.fail('unterminated string');
      default: return c;
    }
  }

  template() {
    let out = '';
    this.i++;
    for (;;) {
      const c = this.s[this.i++];
      if (c === undefined) this.fail('unterminated template string');
      if (c === '`') return out;
      if (c === '\\') out += this.escape();
      else if (c === '$' && this.s[this.i] === '{') {
        // An interpolation cannot be evaluated; keep a visible placeholder so findings stay honest.
        let depth = 1;
        const start = ++this.i;
        while (this.i < this.s.length && depth) {
          if (this.s[this.i] === '{') depth++;
          else if (this.s[this.i] === '}') depth--;
          this.i++;
        }
        if (depth) this.fail('unterminated ${…}');
        out += '${' + this.s.slice(start, this.i - 1).trim() + '}';
      } else out += c;
    }
  }

  identifier() {
    IDENT.lastIndex = this.i;
    const m = IDENT.exec(this.s);
    this.i += m[0].length;
    let name = m[0];
    if (name === 'true') return true;
    if (name === 'false') return false;
    if (name === 'null') return null;
    if (name === 'undefined') return undefined;
    // member chain: a.b.c
    while (this.s[this.i] === '.') {
      IDENT.lastIndex = this.i + 1;
      const n = IDENT.exec(this.s);
      if (!n || n.index !== this.i + 1) break;
      name += '.' + n[0];
      this.i += 1 + n[0].length;
    }
    const after = this.peek();
    if (after === '(' || after === '`' || after === '[' || after === '?' || after === '+' || after === '*') {
      this.fail(`"${name}${after}" is a computed expression; put the literal value in the code or in a const`);
    }
    if (name.startsWith('process.env.')) return `<env:${name.slice(12)}>`;
    if (this.vars.has(name)) return structuredClone(this.vars.get(name));
    return `<var:${name}>`;
  }

  array() {
    this.i++;
    const out = [];
    for (;;) {
      if (this.peek() === ']') {
        this.i++;
        return out;
      }
      if (this.s.startsWith('...', this.i)) this.fail('spread is not supported');
      out.push(this.value());
      const c = this.peek();
      if (c === ',') this.i++;
      else if (c !== ']') this.fail('expected "," or "]"');
    }
  }

  object() {
    this.i++;
    const out = Object.create(null);
    for (;;) {
      const c = this.peek();
      if (c === '}') {
        this.i++;
        return out;
      }
      if (this.s.startsWith('...', this.i)) this.fail('spread is not supported');
      let key;
      if (c === '"' || c === "'") key = this.string(c);
      else if (c === '[') this.fail('computed keys are not supported');
      else if (c !== undefined && /[\d.-]/.test(c)) key = String(this.number());
      else {
        IDENT.lastIndex = this.i;
        const m = IDENT.exec(this.s);
        if (!m || m.index !== this.i) this.fail('expected a property name');
        key = m[0];
        this.i += key.length;
      }
      const n = this.peek();
      if (n === ':') {
        this.i++;
        out[key] = this.value();
      } else if (n === ',' || n === '}') {
        // shorthand { url }
        out[key] = this.vars.has(key) ? structuredClone(this.vars.get(key)) : `<var:${key}>`;
      } else this.fail('expected ":"');
      const d = this.peek();
      if (d === ',') this.i++;
      else if (d !== '}') this.fail('expected "," or "}"');
    }
  }

  args() {
    this.expect('(');
    const out = [];
    for (;;) {
      if (this.peek() === ')') {
        this.i++;
        return out;
      }
      out.push(this.value());
      const c = this.peek();
      if (c === ',') this.i++;
      else if (c !== ')') this.fail('expected "," or ")"');
    }
  }
}

const plain = (v) => JSON.parse(JSON.stringify(v ?? null));

/** Blank out comments (keeping every offset and newline) so words inside them are never mistaken for code. */
export function blankComments(code) {
  let out = '';
  let i = 0;
  while (i < code.length) {
    const c = code[i];
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < code.length && code[j] !== c) j += code[j] === '\\' ? 2 : 1;
      out += code.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && code[i + 1] === '/') {
      while (i < code.length && code[i] !== '\n') (out += ' '), i++;
    } else if (c === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      const stop = end < 0 ? code.length : end + 2;
      out += code.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/** True if the text looks like SDK code rather than JSON. */
export function looksLikeSdkCode(text) {
  return typeof text === 'string' && /generateRequestParams\s*\(/.test(text);
}

/**
 * Extract { request, responseResolves, attConditions?, attMode? } from SDK code.
 * @throws {SdkCodeError}
 */
export function parseSdkCode(source) {
  if (typeof source !== 'string') throw new SdkCodeError('code must be a string', 0);
  if (source.length > 400_000) throw new SdkCodeError('code is too large', 0);
  const code = blankComments(source);
  const vars = new Map();
  const decl = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g;
  let m;
  while ((m = decl.exec(code))) {
    const p = new Parser(code, vars);
    p.i = m.index + m[0].length;
    try {
      vars.set(m[1], p.value());
      decl.lastIndex = p.i;
    } catch {
      /* not a literal declaration, skip it */
    }
  }
  const call = (name) => {
    const re = new RegExp(`\\b${name}\\s*\\(`, 'g');
    const hit = re.exec(code);
    if (!hit) return null;
    const p = new Parser(code, vars);
    p.i = hit.index + hit[0].length - 1;
    return p.args();
  };
  const gen = call('generateRequestParams');
  if (!gen) throw new SdkCodeError('no generateRequestParams(...) call found', 0);
  if (gen.length < 2) throw new SdkCodeError('generateRequestParams needs a request and the responseResolves', 0);
  const out = { request: plain(gen[0]), responseResolves: plain(gen[1]) };
  const cond = call('setAttConditions');
  if (cond && cond.length) out.attConditions = plain(cond[0]);
  const mode = call('setAttMode');
  if (mode && mode.length) out.attMode = plain(mode[0]);
  return out;
}
