// A small, strict JSONPath implementation (the subset used by zkTLS response resolves).
//
// Supported:  $   .name   ['name']  ["name"]   [0]  [-1]   [*]   .*   [0,2]   ['a','b']   [1:3]   ..name   ..*
// Not supported (reported as such, never guessed):  filter expressions [?(...)]  and script expressions [(...)]

import { isObject } from './json.js';

export class PathError extends Error {
  constructor(message, pos) {
    super(message);
    this.name = 'PathError';
    this.pos = pos;
  }
}

const NAME_CHAR = /[^\s.\[\]()'",:*?@$<>=!]/;

/** Parse a path into steps. Throws PathError with a character position. */
export function parsePath(path) {
  if (typeof path !== 'string') throw new PathError('Path must be a string', 0);
  const s = path;
  if (s[0] !== '$') throw new PathError("A JSONPath must start with '$'", 0);
  const steps = [];
  let i = 1;

  const readQuoted = () => {
    const q = s[i];
    let out = '';
    i++;
    for (;;) {
      const c = s[i];
      if (c === undefined) throw new PathError('Unterminated quoted name', i);
      if (c === '\\') {
        const n = s[i + 1];
        if (n === undefined) throw new PathError('Dangling escape', i);
        out += n;
        i += 2;
      } else if (c === q) {
        i++;
        return out;
      } else {
        out += c;
        i++;
      }
    }
  };

  const readName = () => {
    const start = i;
    while (i < s.length && NAME_CHAR.test(s[i])) i++;
    if (i === start) throw new PathError('Expected a property name', i);
    return s.slice(start, i);
  };

  const bracket = (descend) => {
    // s[i] === '['
    const open = i;
    i++;
    while (s[i] === ' ') i++;
    if (s[i] === '?' || s[i] === '(') {
      throw new PathError('Filter and script expressions are not supported by this simulator', i);
    }
    if (s[i] === '*') {
      i++;
      while (s[i] === ' ') i++;
      if (s[i] !== ']') throw new PathError("Expected ']'", i);
      i++;
      steps.push({ type: 'wild', descend });
      return;
    }
    const picks = [];
    for (;;) {
      while (s[i] === ' ') i++;
      if (s[i] === "'" || s[i] === '"') {
        picks.push({ name: readQuoted() });
      } else {
        const m = /^(-?\d+)?(?::(-?\d+)?)?/.exec(s.slice(i));
        if (!m || m[0] === '') throw new PathError('Expected an index, a quoted name or *', i);
        const text = m[0];
        i += text.length;
        if (text.includes(':')) {
          picks.push({ slice: [m[1] === undefined ? null : Number(m[1]), m[2] === undefined ? null : Number(m[2])] });
        } else {
          picks.push({ index: Number(m[1]) });
        }
      }
      while (s[i] === ' ') i++;
      if (s[i] === ',') {
        i++;
        continue;
      }
      if (s[i] === ']') {
        i++;
        break;
      }
      throw new PathError(open === i ? "Expected ']'" : "Expected ',' or ']'", i);
    }
    steps.push({ type: 'pick', picks, descend });
  };

  while (i < s.length) {
    const c = s[i];
    if (c === '.') {
      if (s[i + 1] === '.') {
        i += 2;
        if (s[i] === '[') bracket(true);
        else if (s[i] === '*') {
          i++;
          steps.push({ type: 'wild', descend: true });
        } else steps.push({ type: 'pick', picks: [{ name: readName() }], descend: true });
      } else {
        i++;
        if (s[i] === '*') {
          i++;
          steps.push({ type: 'wild', descend: false });
        } else steps.push({ type: 'pick', picks: [{ name: readName() }], descend: false });
      }
    } else if (c === '[') {
      bracket(false);
    } else {
      throw new PathError(`Unexpected character ${JSON.stringify(c)}`, i);
    }
  }
  return steps;
}

const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

function children(node) {
  if (Array.isArray(node)) return node.map((v, i) => [i, v]);
  if (isObject(node)) return Object.keys(node).map((k) => [k, node[k]]);
  return [];
}

function descendants(node, acc = [], path = []) {
  acc.push({ node, path });
  for (const [k, v] of children(node)) descendants(v, acc, path.concat([k]));
  return acc;
}

function applyPick(node, picks, path, out) {
  for (const p of picks) {
    if ('name' in p) {
      if (isObject(node) && hasOwn(node, p.name)) out.push({ node: node[p.name], path: path.concat([p.name]) });
    } else if ('index' in p) {
      if (Array.isArray(node)) {
        const idx = p.index < 0 ? node.length + p.index : p.index;
        if (idx >= 0 && idx < node.length) out.push({ node: node[idx], path: path.concat([idx]) });
      }
    } else if (Array.isArray(node)) {
      const len = node.length;
      let [a, b] = p.slice;
      a = a === null ? 0 : a < 0 ? Math.max(len + a, 0) : Math.min(a, len);
      b = b === null ? len : b < 0 ? Math.max(len + b, 0) : Math.min(b, len);
      for (let k = a; k < b; k++) out.push({ node: node[k], path: path.concat([k]) });
    }
  }
}

/** Format a path array back to a normalized JSONPath string. */
export function formatPath(parts) {
  return (
    '$' +
    parts
      .map((p) => (typeof p === 'number' ? `[${p}]` : /^[A-Za-z_][\w-]*$/.test(p) ? `.${p}` : `['${String(p).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}']`))
      .join('')
  );
}

/** Evaluate a path against a parsed JSON value. Returns [{ path, value }]. */
export function query(root, path) {
  const steps = typeof path === 'string' ? parsePath(path) : path;
  let current = [{ node: root, path: [] }];
  for (const step of steps) {
    const next = [];
    for (const item of current) {
      const bases = step.descend ? descendants(item.node, [], item.path).map((d) => ({ node: d.node, path: item.path.concat(d.path) })) : [item];
      for (const b of bases) {
        if (step.type === 'wild') {
          for (const [k, v] of children(b.node)) next.push({ node: v, path: b.path.concat([k]) });
        } else applyPick(b.node, step.picks, b.path, next);
      }
    }
    current = next;
  }
  return current.map((c) => ({ path: formatPath(c.path), value: c.node }));
}

/** The last property name of a path, e.g. "available" for $.balance.available ("" if there is none). */
export function leafName(path) {
  const m = /(?:\.([^.[\]]+)|\['((?:[^'\\]|\\.)*)'\]|\["((?:[^"\\]|\\.)*)"\])\s*$/.exec(String(path || ''));
  return m ? m[1] ?? m[2] ?? m[3] : '';
}

/** True if the path can only ever select a single node. */
export function isSingular(path) {
  const steps = typeof path === 'string' ? parsePath(path) : path;
  return steps.every((s) => s.type === 'pick' && !s.descend && s.picks.length === 1 && !('slice' in s.picks[0]));
}
