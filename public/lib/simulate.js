// Simulates what a Primus response-resolve configuration would prove against a sample response.
//
// The compile step mirrors @primuslabs/zktls-core-sdk (dist/assembly_params.js, v0.3.x) so the tool
// shows exactly what the SDK will send to the attestor, including the quirks of how a condition is
// matched to a resolve (by keyName, never by path).

import { parseJson, isObject, RawNumber, stringifyJson, JsonError } from './json.js';
import { query, parsePath, isSingular, PathError } from './jsonpath.js';

export const RANGE_OPS = ['>', '>=', '=', '!=', '<', '<='];
export const STRING_OPS = ['STREQ', 'STRNEQ', 'STRCASEEQ', 'STRCASENEQ'];
export const HASH_OPS = ['SHA256', 'SHA256_EX', 'SHA256_WITH_SALT'];
export const KNOWN_OPS = ['REVEAL_STRING', ...RANGE_OPS, ...STRING_OPS, ...HASH_OPS];

/** How an operator exposes the value: the value itself, only a yes/no claim, or only a hash. */
export function disclosureOf(op) {
  if (!op || op === 'REVEAL_STRING') return 'value';
  if (RANGE_OPS.includes(op) || STRING_OPS.includes(op)) return 'claim';
  if (op === 'SHA256_EX') return 'hash-hex';
  if (HASH_OPS.includes(op)) return 'hash';
  return 'unknown';
}

const sdkType = (op) => {
  if ([...RANGE_OPS, ...STRING_OPS].includes(op ?? '')) return 'FIELD_RANGE';
  if (op === 'SHA256') return 'FIELD_VALUE';
  return 'FIELD_REVEAL';
};
const sdkOp = (op) => (op === 'SHA256_EX' ? 'REVEAL_HEX_STRING' : op === 'SHA256_WITH_SALT' ? 'REVEAL_SALTTED_HASH' : op ? op : 'REVEAL_STRING');
const sdkField = (path, op) =>
  op === 'SHA256_EX' ? { type: 'FIELD_ARITHMETIC', op: 'SHA256', field: path } : op === 'SHA256_WITH_SALT' ? { type: 'FIELD_ARITHMETIC', op: 'SHA256_WITH_SALT', field: path } : path;

const isMatchOne = (c) => c && c.op === 'MATCH_ONE';

/** Find the condition the SDK would attach to a resolve (same lookup as assembly_params.js). */
export function conditionFor(groupConditions, keyName) {
  if (!Array.isArray(groupConditions)) return undefined;
  return groupConditions.find((c) => c && (isMatchOne(c) ? c.key === keyName : c.field === keyName));
}

/** Conditions the SDK silently ignores because no resolve has that keyName. */
export function orphanConditions(groupConditions, resolves) {
  if (!Array.isArray(groupConditions)) return [];
  const names = new Set(resolves.map((r) => r && r.keyName));
  return groupConditions.filter((c) => c && !names.has(isMatchOne(c) ? c.key : c.field));
}

/** Build the conditions block the SDK sends to the attestor for one request group. */
export function compileGroup(resolves, groupConditions) {
  const subconditions = resolves.map((r) => {
    const cond = conditionFor(groupConditions, r.keyName);
    if (isMatchOne(cond)) {
      return { type: cond.type, op: cond.op, field: cond.field, subconditions: cond.value };
    }
    const op = cond ? cond.op : '';
    const value = cond ? cond.value ?? '' : '';
    return { field: sdkField(r.parsePath, op), reveal_id: r.keyName, op: sdkOp(op), type: sdkType(op), value };
  });
  return { conditions: { type: 'CONDITION_EXPANSION', op: 'BOOLEAN_AND', subconditions } };
}

const NUM = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$/;

/** Text of a parsed value as it would appear in the response body. */
export function valueText(v) {
  if (typeof v === 'string') return v;
  if (v instanceof RawNumber) return v.raw;
  if (v === null) return 'null';
  if (typeof v === 'boolean') return String(v);
  return stringifyJson(v);
}

export function valueType(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (v instanceof RawNumber) return 'number';
  return typeof v;
}

const isScalar = (v) => !Array.isArray(v) && !isObject(v);

function cmpNumbers(a, b) {
  if (/^-?\d+$/.test(a) && /^-?\d+$/.test(b)) {
    const x = BigInt(a);
    const y = BigInt(b);
    return x < y ? -1 : x > y ? 1 : 0;
  }
  const x = Number(a);
  const y = Number(b);
  return x < y ? -1 : x > y ? 1 : 0;
}

/** Evaluate a range/string operator. Returns { ok, error? }. */
export function evaluate(op, actual, expected) {
  const exp = expected === undefined || expected === null ? '' : String(expected);
  if (RANGE_OPS.includes(op)) {
    if (!NUM.test(actual)) return { error: `value "${trim(actual)}" is not numeric` };
    if (!NUM.test(exp.trim())) return { error: `comparison value "${trim(exp)}" is not numeric` };
    const c = cmpNumbers(actual, exp.trim());
    const ok = { '>': c > 0, '>=': c >= 0, '=': c === 0, '!=': c !== 0, '<': c < 0, '<=': c <= 0 }[op];
    return { ok };
  }
  switch (op) {
    case 'STREQ':
      return { ok: actual === exp };
    case 'STRNEQ':
      return { ok: actual !== exp };
    case 'STRCASEEQ':
      return { ok: actual.toLowerCase() === exp.toLowerCase() };
    case 'STRCASENEQ':
      return { ok: actual.toLowerCase() !== exp.toLowerCase() };
    default:
      return { error: `operator ${op} cannot be simulated` };
  }
}

const trim = (s) => (s.length > 40 ? s.slice(0, 37) + '…' : s);

/** Count scalar leaves of a parsed document. */
export function countLeaves(v) {
  if (Array.isArray(v)) return v.reduce((n, x) => n + countLeaves(x), 0);
  if (isObject(v)) return Object.keys(v).reduce((n, k) => n + countLeaves(v[k]), 0);
  return 1;
}

/**
 * Simulate one request group against a sample response body.
 * @param {string|null} responseText  raw response body (JSON text) or null if none supplied
 * @param {Array} resolves            [{keyName, parsePath, parseType?}]
 * @param {Array} groupConditions     SDK style conditions for this group
 */
export function simulateGroup(responseText, resolves, groupConditions) {
  const compiled = compileGroup(resolves, groupConditions);
  const result = { compiled, parsed: null, parseError: null, rows: [], data: {}, claims: [], leaves: null };
  if (responseText !== null && responseText !== undefined && String(responseText).trim() !== '') {
    try {
      result.parsed = parseJson(String(responseText));
      result.leaves = countLeaves(result.parsed);
    } catch (e) {
      if (e instanceof JsonError) result.parseError = `${e.message} (at character ${e.pos})`;
      else throw e;
    }
  }
  for (const r of resolves) {
    const cond = conditionFor(groupConditions, r.keyName);
    const op = isMatchOne(cond) ? 'MATCH_ONE' : cond ? cond.op : '';
    const row = {
      keyName: r.keyName,
      parsePath: r.parsePath,
      op: op || 'REVEAL_STRING',
      expected: cond && !isMatchOne(cond) ? cond.value : undefined,
      disclosure: isMatchOne(cond) ? 'claim' : disclosureOf(op),
      status: 'no-sample',
      matches: null,
      matchedPath: null,
      value: null,
      type: null,
      verdict: null,
      note: null,
      pathError: null,
    };
    let steps = null;
    try {
      steps = parsePath(r.parsePath);
    } catch (e) {
      if (e instanceof PathError) {
        row.status = 'bad-path';
        row.pathError = `${e.message} (at character ${e.pos})`;
        result.rows.push(row);
        continue;
      }
      throw e;
    }
    row.singular = isSingular(steps);
    if (result.parsed === null) {
      result.rows.push(row);
      continue;
    }
    const hits = query(result.parsed, steps);
    row.matches = hits.length;
    if (hits.length === 0) {
      row.status = 'missing';
    } else {
      const first = hits[0];
      row.matchedPath = first.path;
      row.type = valueType(first.value);
      row.value = valueText(first.value);
      row.status = hits.length > 1 ? 'ambiguous' : isScalar(first.value) ? 'ok' : 'non-scalar';
      if (row.disclosure === 'claim' && !isMatchOne(cond)) {
        const ev = evaluate(op, row.value, cond.value);
        if (ev.error) {
          row.status = 'error';
          row.note = ev.error;
        } else row.verdict = ev.ok;
      }
      if (row.type === 'number' && /^-?\d{16,}$/.test(row.value)) row.note = 'integer larger than 2^53: parse it as a string or BigInt on your side';
    }
    result.rows.push(row);
  }
  for (const row of result.rows) {
    if (row.status === 'ok' || row.status === 'ambiguous' || row.status === 'non-scalar') {
      if (row.disclosure === 'value') result.data[row.keyName] = row.value;
      else if (row.disclosure === 'claim') result.claims.push({ keyName: row.keyName, op: row.op, expected: row.expected, verdict: row.verdict });
    }
  }
  result.data = Object.fromEntries(Object.keys(result.data).sort().map((k) => [k, result.data[k]]));
  return result;
}
