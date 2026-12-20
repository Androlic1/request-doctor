// Code generation from a normalized request: SDK usage and a checklist for the verifying party.

import { disclosureOf, conditionFor } from './simulate.js';

const SECRET_HEADER = /^(authorization|cookie|x-api-key|api-key|x-auth-token|proxy-authorization|x-csrf-token)$/i;
const q = (s) => JSON.stringify(s);

function envName(h) {
  return h.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'SECRET';
}

function renderHeaders(headers, indent) {
  const keys = Object.keys(headers);
  if (!keys.length) return '{}';
  const pad = ' '.repeat(indent + 2);
  const lines = keys.map((k) => `${pad}${q(k)}: ${SECRET_HEADER.test(k) ? `process.env.${envName(k)}` : q(headers[k])}`);
  return '{\n' + lines.join(',\n') + '\n' + ' '.repeat(indent) + '}';
}

/** Node.js example that runs the request through the Primus core SDK. */
export function generateSnippet(model) {
  const g = model.groups[0];
  const r = g.request;
  const mode = (model.attMode && model.attMode.algorithmType) || 'proxytls';
  const resolves = g.resolves.map((x) => `  { keyName: ${q(x.keyName)}, parseType: ${q(x.parseType || 'json')}, parsePath: ${q(x.parsePath)} }`).join(',\n');
  const hasBody = r.body !== undefined && r.body !== null && r.body !== '';
  const body = hasBody ? (typeof r.body === 'string' ? q(r.body) : JSON.stringify(r.body)) : q('');
  const lines = [
    `import { PrimusCoreTLS } from '@primuslabs/zktls-core-sdk';`,
    ``,
    `const zkTLS = new PrimusCoreTLS();`,
    `await zkTLS.init(process.env.PRIMUS_APP_ID, process.env.PRIMUS_APP_SECRET, 'wasm');`,
    ``,
    `const request = {`,
    `  url: ${q(r.url ?? '')},`,
    `  method: ${q(String(r.method || 'GET').toUpperCase())},`,
    `  header: ${renderHeaders(r.header || {}, 2)},`,
    `  body: ${body},`,
    `};`,
    ``,
    `const responseResolves = [`,
    resolves,
    `];`,
    ``,
    `const attRequest = zkTLS.generateRequestParams(request, responseResolves);`,
    `attRequest.setAttMode({ algorithmType: ${q(mode)} });`,
  ];
  if (g.conditions && g.conditions.length) {
    lines.push(`attRequest.setAttConditions(${JSON.stringify([g.conditions], null, 2)});`);
  }
  lines.push(``, `const attestation = await zkTLS.startAttestation(attRequest);`, `console.log('signature valid:', zkTLS.verifyAttestation(attestation));`, `console.log(attestation.data);`, ``, `await zkTLS.close();`);
  return lines.join('\n') + '\n';
}

/**
 * What the party that RECEIVES the attestation should check. The attestation signature only proves
 * that some TLS session returned some bytes; this checklist pins down which session, how recent,
 * and which values, so a valid attestation of the wrong thing is still rejected.
 */
export function generateChecklist(model) {
  const g = model.groups[0];
  let url = null;
  try {
    url = new URL(g.request.url);
  } catch {
    return null;
  }
  const dir = url.pathname.replace(/[^/]*$/, '') || '/';
  const mustContain = [];
  const claims = [];
  const hashed = [];
  for (const r of g.resolves) {
    const cond = conditionFor(g.conditions, r.keyName);
    const op = cond && cond.op !== 'MATCH_ONE' ? cond.op : cond ? 'MATCH_ONE' : '';
    const kind = disclosureOf(op);
    if (kind === 'value') mustContain.push(r.keyName);
    else if (kind === 'claim') claims.push({ key: r.keyName, op, value: cond.value });
    else if (kind === 'hash' || kind === 'hash-hex') hashed.push(r.keyName);
  }
  return {
    expect: {
      https: true,
      host: url.hostname,
      method: String(g.request.method || 'GET').toUpperCase(),
      pathPrefix: dir,
      ...(url.search ? { query: url.search } : {}),
    },
    attestor: 'check attestors[0].attestorAddr and verify the signature with the SDK (verifyAttestation)',
    maxAgeSeconds: 300,
    mustContain,
    claims,
    hashed,
    rejectReplay: 'remember a hash of signature + timestamp and refuse to accept it twice',
    bindToUser: 'put the user wallet in the request recipient so one user cannot reuse another user attestation',
  };
}
