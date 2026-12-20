import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStaticServer } from '../scripts/serve.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PUB = join(ROOT, 'public');
const html = readFileSync(join(PUB, 'index.html'), 'utf8');

function walk(dir) {
  return readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [join(dir, n)]));
}

test('index.html: every local reference exists', () => {
  const refs = [...html.matchAll(/(?:src|href)="([^"#?]+)"/g)].map((m) => m[1]).filter((u) => !/^(https?:|mailto:|\.\/$)/.test(u));
  assert.ok(refs.length >= 3);
  for (const r of refs) assert.ok(existsSync(join(PUB, r)), 'missing ' + r);
});

test('web: no third party resources are loaded (only user-clicked links)', () => {
  const loaded = [...html.matchAll(/<(?:script|img|link|iframe)[^>]+(?:src|href)="(https?:[^"]+)"/g)].filter((m) => !/<a /.test(m[0]) && !/rel="noopener"/.test(m[0]));
  assert.deepEqual(loaded.map((m) => m[1]), []);
  for (const f of walk(PUB).filter((p) => /\.(js|css)$/.test(p))) {
    const src = readFileSync(f, 'utf8');
    assert.ok(!/@import\s+url\(\s*['"]?https?:/.test(src), f);
    assert.ok(!/url\(\s*['"]?https?:/.test(src), f);
    assert.ok(!/(?:import|from)\s+['"]https?:/.test(src), f);
  }
});

test('web: every id used by app.js exists in the page', () => {
  const app = readFileSync(join(PUB, 'app.js'), 'utf8');
  const ids = new Set([...app.matchAll(/\$\('([\w-]+)'\)/g)].map((m) => m[1]));
  for (const id of ids) assert.ok(html.includes(`id="${id}"`), 'no #' + id);
  for (const m of html.matchAll(/aria-controls="([\w-]+)"/g)) assert.ok(html.includes(`id="${m[1]}"`), 'aria-controls ' + m[1]);
});

test('web: the page is accessible at a basic level', () => {
  assert.match(html, /<html lang="en"/);
  assert.match(html, /<meta name="viewport"/);
  assert.match(html, /<title>[^<]{10,}/);
  for (const m of html.matchAll(/<img\b[^>]*>/g)) assert.match(m[0], /alt=/);
  for (const m of html.matchAll(/<textarea\b[^>]*>/g)) assert.match(m[0], /id="/);
});

test('web: vercel.json is valid and sets a strict CSP', () => {
  const v = JSON.parse(readFileSync(join(ROOT, 'vercel.json'), 'utf8'));
  assert.equal(v.outputDirectory, 'public');
  const csp = v.headers[0].headers.find((h) => h.key === 'Content-Security-Policy').value;
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.ok(!/unsafe-inline|unsafe-eval/.test(csp.replace(/style-src[^;]*/, '')), 'no unsafe script sources');
  assert.match(csp, /frame-ancestors 'none'/);
});

test('web: no inline scripts or handlers (so the CSP holds)', () => {
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/.test(html));
  assert.ok(!/\son(click|load|error|input)=/i.test(html));
});

test('serve: serves files, blocks traversal, rejects other methods', async () => {
  const server = createStaticServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const ok = await fetch(base + '/');
    assert.equal(ok.status, 200);
    assert.match(ok.headers.get('content-type'), /text\/html/);
    const js = await fetch(base + '/app.js');
    assert.match(js.headers.get('content-type'), /javascript/);
    assert.equal((await fetch(base + '/lib/doctor.js')).status, 200);
    assert.equal((await fetch(base + '/nope.txt')).status, 404);
    for (const p of ['/../package.json', '/%2e%2e/package.json', '/..%2fpackage.json', '/lib/..%2f..%2fpackage.json', '/%00', '/..\\package.json']) {
      const r = await fetch(base + p);
      assert.ok([400, 403, 404].includes(r.status), `${p} -> ${r.status}`);
      assert.ok(!(await r.text()).includes('"request-doctor"'), p + ' leaked a file');
    }
    assert.equal((await fetch(base + '/', { method: 'POST' })).status, 405);
  } finally {
    server.close();
  }
});
