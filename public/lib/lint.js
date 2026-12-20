// Rules that inspect a normalized Primus request. Every rule has a stable id so CI can pin them.
// Severity:  error = will fail or silently do the wrong thing   warn = risky   info = good to know

import { parsePath, PathError, isSingular, leafName } from './jsonpath.js';
import { KNOWN_OPS, RANGE_OPS, orphanConditions, conditionFor, disclosureOf } from './simulate.js';

export const RULES = {
  'req.url': ['error', 'Request URL is missing or invalid'],
  'req.https': ['error', 'Request does not use HTTPS'],
  'req.url-secret': ['error', 'A secret is placed in the URL'],
  'req.url-userinfo': ['error', 'Credentials are embedded in the URL'],
  'req.method': ['error', 'Unsupported HTTP method'],
  'req.body-get': ['warn', 'A GET request carries a body'],
  'req.body-secret': ['warn', 'The request body may be recorded in the attestation'],
  'req.header-secret': ['info', 'A credential is sent in a header'],
  'req.encoding': ['info', 'Accept-Encoding is overridden by the SDK'],
  'req.mode': ['error', 'Unknown attestation mode'],
  'res.none': ['error', 'No response resolves defined'],
  'res.key': ['error', 'Resolve has no keyName'],
  'res.key-dup': ['error', 'Two resolves share a keyName'],
  'res.key-chars': ['warn', 'keyName contains unusual characters'],
  'res.path': ['error', 'parsePath is not a valid JSONPath'],
  'res.path-unsupported': ['warn', 'parsePath uses syntax this simulator cannot evaluate'],
  'res.path-multi': ['warn', 'parsePath can select more than one value'],
  'res.parse-type': ['info', 'Unusual parseType'],
  'cond.shape': ['error', 'attConditions has the wrong shape and is silently ignored'],
  'cond.orphan': ['error', 'A condition does not match any keyName and is silently ignored'],
  'cond.op': ['error', 'Unknown condition operator'],
  'cond.value': ['error', 'Condition needs a comparison value'],
  'cond.numeric': ['error', 'Numeric operator with a non-numeric value'],
  'cond.value-type': ['warn', 'Condition value should be a string'],
  'cond.dup': ['warn', 'Several conditions target the same keyName'],
  'sample.invalid': ['error', 'The sample response is not valid JSON'],
  'sample.missing': ['error', 'The path matches nothing in the sample response'],
  'sample.multi': ['warn', 'The path matches several values in the sample response'],
  'sample.non-scalar': ['warn', 'The path selects an object or array, not a single value'],
  'sample.null': ['warn', 'The path selects null'],
  'sample.not-numeric': ['error', 'A numeric condition targets a value that is not a number'],
  'sample.bigint': ['warn', 'Integer too large for a JavaScript number'],
  'sample.claim-false': ['warn', 'The condition would be false for this sample'],
  'priv.pii': ['warn', 'A personal data field is revealed in plain text'],
  'priv.sensitive': ['info', 'A potentially sensitive field is revealed'],
  'priv.range': ['info', 'A numeric value is revealed where a range check would do'],
  'priv.whole-object': ['warn', 'A whole object or array would be revealed'],
};

const HIGH = /(e-?mail|phone|mobile|msisdn|street|address|postal|zip|ssn|social|passport|licen[cs]e|dob|birth|password|passwd|secret|token|api[_-]?key|session|cookie|card|cvv|iban|salary|income|tax|national[_-]?id|private)/i;
const MED = /(^|[^a-z])(name|balance|age|account|id|username|location|city|country|ip)([^a-z]|$)/i;
const SECRET_PARAM = /^(token|access[_-]?token|id[_-]?token|refresh[_-]?token|api[_-]?key|apikey|key|secret|client[_-]?secret|password|passwd|pwd|auth|authorization|sig|signature|session|sid|jwt|bearer)$/i;
const SECRET_HEADER = /^(authorization|cookie|x-api-key|api-key|x-auth-token|proxy-authorization|x-csrf-token)$/i;

const add = (list, id, extra) => {
  const [severity, title] = RULES[id];
  list.push({ id, severity, title, ...extra });
};

function looksLikeSecret(value) {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (v.length < 12) return false;
  return /^[A-Za-z0-9._~+/=-]{12,}$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v);
}

/** Run request level rules. */
function lintRequest(request, i, out) {
  const where = `request[${i}]`;
  const g = i;
  let url = null;
  try {
    url = new URL(request.url);
  } catch {
    /* handled below */
  }
  if (!request.url || !url) {
    add(out, 'req.url', { group: g, where, detail: `“${request.url ?? ''}” cannot be parsed as an absolute URL.`, fix: 'Use a full URL such as https://api.example.com/v1/me.' });
  } else {
    if (url.protocol !== 'https:') add(out, 'req.https', { group: g, where, detail: `The scheme is ${url.protocol.replace(':', '')}. zkTLS proves a TLS session, so the endpoint must be https.`, fix: 'Switch the URL to https://.' });
    if (url.username || url.password) add(out, 'req.url-userinfo', { group: g, where, detail: 'The URL contains a user name or password. The URL is part of the signed attestation and visible to every verifier.', fix: 'Remove the credentials from the URL and send them in a header.' });
    for (const [k, v] of url.searchParams) {
      if (SECRET_PARAM.test(k) && v) {
        add(out, 'req.url-secret', { group: g, where, detail: `Query parameter “${k}” looks like a credential. The request URL is included in the attestation that verifiers see.`, fix: 'Move the credential into a header (headers stay private) or use a public endpoint.' });
      } else if (looksLikeSecret(v) && /key|tok|auth|sig|secret/i.test(k)) {
        add(out, 'req.url-secret', { group: g, where, detail: `Query parameter “${k}” has a token-like value.`, fix: 'Move it into a header.' });
      }
    }
  }
  const method = String(request.method || '').toUpperCase();
  if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(method)) {
    add(out, 'req.method', { group: g, where, detail: `Method “${request.method ?? ''}” is not a valid HTTP method.`, fix: 'Use GET or POST.' });
  }
  const body = request.body;
  const hasBody = body !== undefined && body !== null && body !== '' && !(typeof body === 'object' && !Object.keys(body).length);
  if (hasBody && ['GET', 'HEAD'].includes(method)) add(out, 'req.body-get', { group: g, where, detail: 'GET and HEAD requests normally have no body; some servers reject or ignore it.', fix: 'Use POST or move the data into the query string.' });
  if (hasBody) {
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    if (/(password|secret|token|api[_-]?key|authorization)["']?\s*[:=]/i.test(text)) {
      add(out, 'req.body-secret', { group: g, where, detail: 'The body contains a credential-like field. In real attestations the request header is empty, but this tool cannot confirm the same for the body.', fix: 'Do not put secrets in the body of a request you attest.' });
    }
  }
  const headers = request.header && typeof request.header === 'object' ? request.header : {};
  for (const [k, v] of Object.entries(headers)) {
    if (SECRET_HEADER.test(k)) add(out, 'req.header-secret', { group: g, where: `${where}.header.${k}`, detail: 'Headers are not part of the attestation (in the genuine attestation shipped as an example here the request header field is empty), so this credential stays with the prover. Never commit it to a repository or share the request file.', fix: 'Read it from an environment variable at run time.' });
    if (/^accept-encoding$/i.test(k) && String(v).toLowerCase() !== 'identity') add(out, 'req.encoding', { group: g, where: `${where}.header.${k}`, detail: 'The SDK always sends Accept-Encoding: identity so the attestor can read the body.', fix: 'Remove the header.' });
  }
}

/** Run rules for one request group (its resolves and conditions) and the optional simulation. */
function lintGroup(group, i, sim, out) {
  const { resolves, conditions } = group;
  if (!resolves || resolves.length === 0) {
    add(out, 'res.none', { group: i, where: `responseResolves[${i}]`, detail: 'Without a resolve there is nothing to attest.', fix: 'Add at least one { keyName, parsePath }.' });
    return;
  }
  const seen = new Map();
  resolves.forEach((r, k) => {
    const where = `responseResolves[${i}][${k}]`;
    if (!r || typeof r.keyName !== 'string' || r.keyName === '') {
      add(out, 'res.key', { group: i, where, detail: 'keyName is the name under which the value appears in the attestation data.', fix: 'Give every resolve a short keyName such as “followers”.' });
    } else {
      if (seen.has(r.keyName)) add(out, 'res.key-dup', { group: i, where, detail: `keyName “${r.keyName}” is already used by resolve ${seen.get(r.keyName)}. Only one value would survive in the data object.`, fix: 'Use unique keyNames.' });
      else seen.set(r.keyName, k);
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(r.keyName)) add(out, 'res.key-chars', { group: i, where, detail: `“${r.keyName}” is not a simple identifier. It becomes a JSON key and the field name your verifier code reads.`, fix: 'Prefer letters, digits and underscores.' });
    }
    if (r && r.parseType && !['json', ''].includes(r.parseType)) add(out, 'res.parse-type', { group: i, where, detail: `parseType “${r.parseType}” is not used in any example this tool knows (json or empty).`, fix: 'Use json for JSON APIs.' });
    try {
      const steps = parsePath(r.parsePath);
      if (!isSingular(steps)) add(out, 'res.path-multi', { group: i, where, detail: `“${r.parsePath}” contains a wildcard, slice, union or recursive step and can select several values.`, fix: 'Point at one value, for example $.items[0].id.' });
    } catch (e) {
      if (e instanceof PathError) {
        const id = /not supported/.test(e.message) ? 'res.path-unsupported' : 'res.path';
        add(out, id, { group: i, where, detail: `${e.message} (at character ${e.pos}) in “${r.parsePath}”.`, fix: id === 'res.path' ? 'Use dot or bracket notation, e.g. $.data.items[0].id.' : 'Test this path against the real response.' });
      } else throw e;
    }
  });

  // conditions
  if (group.conditionsIgnored) {
    const flat = Array.isArray(group.rawConditions);
    add(out, 'cond.shape', {
      group: i,
      where: 'attConditions',
      detail: flat
        ? `The SDK reads attConditions[${i}] and uses it only when that is an array. Here it is not, so the conditions are ignored and every field is REVEALED in plain text instead of being range-checked.`
        : 'attConditions must be an array of arrays, one inner array per request.',
      fix: 'Wrap the list: [[{ field, op, value }]].',
    });
  }
  if (group.conditionsIgnored && Array.isArray(group.rawConditions)) {
    for (const c of group.rawConditions.flat()) {
      if (c && typeof c.field === 'string' && c.field.startsWith('$')) {
        add(out, 'cond.orphan', { group: i, where: 'attConditions', detail: `Condition field “${c.field}” is a path. A condition's field must be the keyName of a resolve (for example “${(resolves.find((r) => r.parsePath === c.field) || {}).keyName || 'balance'}”).`, fix: 'Replace the path with the keyName.' });
      }
    }
  }
  const groupConds = Array.isArray(conditions) ? conditions : [];
  for (const c of orphanConditions(groupConds, resolves)) {
    const name = c.op === 'MATCH_ONE' ? c.key : c.field;
    add(out, 'cond.orphan', { group: i, where: 'attConditions', detail: `Condition on “${name ?? ''}” matches no keyName (${resolves.map((r) => r.keyName).join(', ')}). The SDK matches by keyName, not by path, and drops the condition without a warning. The field would be revealed as plain text.`, fix: 'Set field to the keyName of a resolve.' });
  }
  const targets = new Map();
  for (const c of groupConds) {
    if (!c || c.op === 'MATCH_ONE') continue;
    const name = c.field;
    targets.set(name, (targets.get(name) || 0) + 1);
    if (!KNOWN_OPS.includes(c.op)) {
      add(out, 'cond.op', { group: i, where: `condition “${name}”`, detail: `“${c.op}” is not one of ${KNOWN_OPS.join(', ')}.`, fix: 'Use a supported operator.' });
      continue;
    }
    if (c.value !== undefined && typeof c.value !== 'string') add(out, 'cond.value-type', { group: i, where: `condition “${name}”`, detail: `The value is a ${typeof c.value}; the SDK types it as a string.`, fix: `Use "${String(c.value)}".` });
    const needsValue = RANGE_OPS.includes(c.op) || c.op.startsWith('STR');
    if (needsValue && (c.value === undefined || c.value === null || String(c.value) === '')) add(out, 'cond.value', { group: i, where: `condition “${name}”`, detail: `${c.op} compares against a value but none was given.`, fix: 'Add "value".' });
    if (RANGE_OPS.includes(c.op) && c.value !== undefined && String(c.value) !== '' && !/^-?\d+(\.\d+)?$/.test(String(c.value).trim())) add(out, 'cond.numeric', { group: i, where: `condition “${name}”`, detail: `${c.op} is numeric but the value “${c.value}” is not a number.`, fix: 'Use a number, or STREQ for text.' });
  }
  for (const [n, count] of targets) if (count > 1) add(out, 'cond.dup', { group: i, where: `condition “${n}”`, detail: 'Only the first condition per keyName is used.', fix: 'Keep one condition per keyName.' });

  // sample based rules
  if (sim) {
    if (sim.parseError) add(out, 'sample.invalid', { group: i, where: 'sample response', detail: sim.parseError, fix: 'Paste the exact JSON body returned by the API.' });
    for (const row of sim.rows) {
      const where = `resolve “${row.keyName}”`;
      if (row.status === 'missing') add(out, 'sample.missing', { group: i, where, detail: `${row.parsePath} matches nothing in the sample. The attestation would fail.`, fix: 'Check the property names and array indexes against the response.' });
      if (row.status === 'ambiguous') add(out, 'sample.multi', { group: i, where, detail: `${row.parsePath} matches ${row.matches} values; the first (${row.matchedPath}) is shown.`, fix: 'Narrow the path.' });
      if (row.status === 'non-scalar') add(out, 'sample.non-scalar', { group: i, where, detail: `${row.parsePath} selects ${row.type === 'array' ? 'an array' : 'an object'}.`, fix: 'Select a leaf value instead.' });
      if (row.status === 'ok' && row.type === 'null') add(out, 'sample.null', { group: i, where, detail: `${row.parsePath} is null in this sample.`, fix: 'Confirm the field is always present for your users.' });
      if (row.status === 'error' && RANGE_OPS.includes(row.op)) add(out, 'sample.not-numeric', { group: i, where, detail: `${row.note}.`, fix: 'Point the path at a numeric field.' });
      if (row.note && /2\^53/.test(row.note)) add(out, 'sample.bigint', { group: i, where, detail: row.note + '.', fix: 'Handle it as a string.' });
      if (row.verdict === false) add(out, 'sample.claim-false', { group: i, where, detail: `${row.op} ${row.expected ?? ''} is false for the sample value ${row.value}. The attestation would be refused.`, fix: 'Check the threshold or use a different sample.' });
    }
  }

  // privacy
  for (const r of resolves) {
    if (!r || typeof r.keyName !== 'string') continue;
    const cond = conditionFor(groupConds, r.keyName);
    const op = cond && cond.op !== 'MATCH_ONE' ? cond.op : cond ? 'MATCH_ONE' : '';
    if (disclosureOf(op) !== 'value' && op !== '') continue;
    const label = `${r.keyName} ${leafName(r.parsePath)}`;
    if (HIGH.test(label)) {
      add(out, 'priv.pii', { group: i, where: `resolve “${r.keyName}”`, detail: `“${r.keyName}” looks like personal or secret data and would appear in clear text in the attestation.`, fix: 'Prove a property instead of the value: SHA256 for a commitment, or a range / equality condition.' });
    } else if (MED.test(label)) {
      add(out, 'priv.sensitive', { group: i, where: `resolve “${r.keyName}”`, detail: `“${r.keyName}” may identify or profile the user when revealed.`, fix: 'Reveal it only if the verifier really needs it.' });
    }
    const row = sim && sim.rows.find((x) => x.keyName === r.keyName);
    if (row && row.status === 'non-scalar') add(out, 'priv.whole-object', { group: i, where: `resolve “${r.keyName}”`, detail: 'Revealing a whole object also reveals every field inside it.', fix: 'Select the single field you need.' });
    if (row && row.type === 'number' && !HIGH.test(label) && /(balance|amount|total|count|score|followers|stars|age|price|volume|income|salary)/i.test(label)) {
      add(out, 'priv.range', { group: i, where: `resolve “${r.keyName}”`, detail: `The exact number ${row.value} is revealed. Verifiers usually only need to know it is above a threshold.`, fix: `Add { field: "${r.keyName}", op: ">=", value: "…" } to prove it without revealing it.` });
    }
  }
}

export function lint(model, sims) {
  const out = [];
  if (!model.groups.length) {
    add(out, 'res.none', { group: 0, where: 'request', detail: 'The input has no request or no responseResolves.', fix: 'Provide { request, responseResolves }.' });
    return out;
  }
  model.groups.forEach((g, i) => {
    lintRequest(g.request, i, out);
    lintGroup({ ...g, single: model.groups.length === 1 }, i, sims ? sims[i] : null, out);
  });
  const mode = model.attMode && model.attMode.algorithmType;
  if (mode && !['proxytls', 'mpctls'].includes(mode)) add(out, 'req.mode', { group: 0, where: 'attMode.algorithmType', detail: `“${mode}” is not proxytls or mpctls.`, fix: 'Use proxytls (fast) or mpctls (private).' });
  const order = { error: 0, warn: 1, info: 2 };
  const seen = new Set();
  const unique = out.filter((f) => {
    const k = `${f.id}|${f.group}|${f.where}|${f.detail}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  unique.sort((a, b) => order[a.severity] - order[b.severity] || a.id.localeCompare(b.id));
  return unique;
}
