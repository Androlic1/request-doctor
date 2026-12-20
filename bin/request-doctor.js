#!/usr/bin/env node
// request-doctor CLI.  Exit codes: 0 = healthy, 1 = findings at or above --fail-on, 2 = usage or file error.

import { readFileSync, writeFileSync, existsSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { diagnose } from '../public/lib/doctor.js';
import { TEMPLATES, byId } from '../public/lib/templates.js';

const VERSION = '1.0.0';
const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const c = { red: paint('31'), yellow: paint('33'), cyan: paint('36'), green: paint('32'), dim: paint('2'), bold: paint('1') };

const HELP = `request-doctor ${VERSION}
Check a Primus zkTLS request before you spend an attestation.

Usage
  request-doctor check <request.json> [--response sample.json] [--fail-on error|warn|never] [--json]
  request-doctor snippet <request.json>      print Node.js code for the Primus SDK
  request-doctor checklist <request.json>    print what the verifying party should check
  request-doctor templates                   list starter requests
  request-doctor init <template> [--out dir] write request.json and response.json

Exit codes: 0 healthy, 1 findings at or above --fail-on (default: error), 2 usage or file error.
`;

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=');
      if (v !== undefined) args.flags[k] = v;
      else if (['json', 'help', 'version'].includes(k)) args.flags[k] = true;
      else args.flags[k] = argv[++i];
    } else args._.push(a);
  }
  return args;
}

function read(file) {
  try {
    return readFileSync(resolve(file), 'utf8');
  } catch (e) {
    throw new CliError(`Cannot read ${file}: ${e.code || e.message}`);
  }
}

class CliError extends Error {}

const sev = { error: c.red('error'), warn: c.yellow('warn '), info: c.cyan('info ') };

function renderText(report, file) {
  const out = [];
  out.push(c.bold(`Request Doctor — ${file}`));
  if (report.fatal) {
    out.push(c.red(report.fatal));
    return out.join('\n');
  }
  const s = report.scores;
  out.push(`Readiness ${c.bold(s.readiness + ' ' + s.readinessGrade)}   Privacy ${c.bold(s.privacy + ' ' + s.privacyGrade)}` + (s.exposurePercent !== null ? `   Exposure ${s.exposurePercent}% of response values` : ''));
  out.push('');
  report.groups.forEach((g, i) => {
    out.push(c.bold(`Request ${i + 1}: ${g.request.method || ''} ${g.request.url || ''}`));
    const sim = g.simulation;
    if (sim.parseError) out.push(c.red(`  sample response: ${sim.parseError}`));
    for (const r of g.simulation.rows) {
      const state = { ok: c.green('ok'), missing: c.red('missing'), ambiguous: c.yellow('ambiguous'), 'non-scalar': c.yellow('object'), 'bad-path': c.red('bad path'), error: c.red('error'), 'no-sample': c.dim('no sample') }[r.status];
      const shown = r.disclosure === 'value' ? (r.value === null ? '' : ` = ${JSON.stringify(r.value)}`) : r.disclosure === 'claim' ? ` → claim ${r.op} ${r.expected ?? ''}${r.verdict === null ? '' : r.verdict ? ' holds' : ' FAILS'}` : ` → ${r.disclosure}`;
      out.push(`  ${state.padEnd(color ? 18 : 9)} ${r.keyName.padEnd(14)} ${r.parsePath}${shown}`);
    }
    if (Object.keys(sim.data).length) out.push(c.dim(`  verifier would see: ${JSON.stringify(sim.data)}`));
    out.push('');
  });
  if (!report.findings.length) out.push(c.green('No findings.'));
  for (const f of report.findings) {
    out.push(`${sev[f.severity]} ${c.dim(f.id.padEnd(18))} ${f.title}`);
    out.push(`      ${f.detail}`);
    if (f.fix) out.push(c.dim(`      fix: ${f.fix}`));
  }
  out.push('');
  out.push(`${report.counts.error} error(s), ${report.counts.warn} warning(s), ${report.counts.info} note(s)`);
  return out.join('\n');
}

export async function main(argv) {
  const args = parseArgs(argv);
  const cmd = args._[0];
  if (args.flags.version) return console.log(VERSION), 0;
  if (!cmd || args.flags.help || cmd === 'help') return console.log(HELP), cmd || args.flags.help ? 0 : 2;

  try {
    if (cmd === 'templates') {
      for (const t of TEMPLATES) console.log(`${t.id.padEnd(16)} ${t.name} — ${t.blurb}`);
      return 0;
    }
    if (cmd === 'init') {
      const t = byId(args._[1]);
      if (!t) throw new CliError(`Unknown template “${args._[1] ?? ''}”. Run: request-doctor templates`);
      const dir = args.flags.out || '.';
      const req = resolve(dir, 'request.json');
      const res = resolve(dir, 'response.json');
      for (const f of [req, res]) if (existsSync(f)) throw new CliError(`${f} already exists; refusing to overwrite`);
      writeFileSync(req, JSON.stringify(t.request, null, 2) + '\n');
      writeFileSync(res, t.sample + '\n');
      console.log(`Wrote ${req} and ${res}`);
      return 0;
    }
    if (['check', 'snippet', 'checklist'].includes(cmd)) {
      const file = args._[1];
      if (!file) throw new CliError(`Usage: request-doctor ${cmd} <request.json>`);
      const sample = args.flags.response ? read(args.flags.response) : null;
      const failOn = args.flags['fail-on'] || 'error';
      if (!['error', 'warn', 'never'].includes(failOn)) throw new CliError('--fail-on must be error, warn or never');
      const report = diagnose(read(file), sample);
      if (cmd === 'snippet') return process.stdout.write(report.snippet || ''), report.snippet ? 0 : 1;
      if (cmd === 'checklist') return console.log(JSON.stringify(report.checklist, null, 2)), report.checklist ? 0 : 1;
      if (args.flags.json) console.log(JSON.stringify(report, null, 2));
      else console.log(renderText(report, file));
      if (report.fatal) return 2;
      if (failOn === 'never') return 0;
      return report.counts.error > 0 || (failOn === 'warn' && report.counts.warn > 0) ? 1 : 0;
    }
    throw new CliError(`Unknown command “${cmd}”.\n\n${HELP}`);
  } catch (e) {
    if (e instanceof CliError) {
      console.error(e.message);
      return 2;
    }
    throw e;
  }
}

const isMain = (() => {
  try {
    return process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  main(process.argv.slice(2)).then((code) => process.exit(code), (e) => {
    console.error(e && e.stack ? e.stack : e);
    process.exit(2);
  });
}
