// A4 (2026-11-21): the first notarized 1.2.5 exited on first start — dashboard.mjs imported account-reset.mjs, which the
// hand-kept SOURCE_COMPONENTS list did not stage. Proves (1) the build's import-closure check names a missing module,
// and (2) a BUILT bundle's service actually starts: the bundled Node runs dashboard.mjs from the bundle, given the native
// launch secrets over stdin exactly as ScriptureArmorApp.swift sends them, and prints its loopback URL. Throwaway HOME
// and identity dir; nothing of the developer's state is read or written.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { missingBundleImports } from '../build-standalone.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('import closure: a missing local import (static, re-export or literal dynamic) is named with its importer; a complete tree passes', (t) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-closure-')); t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  fs.mkdirSync(path.join(d, 'sub'));
  fs.writeFileSync(path.join(d, 'dashboard.mjs'), "import { a } from './a.mjs';\n// import x from './commented.mjs'\nconst m = await import('./sub/dyn.mjs');\n");
  fs.writeFileSync(path.join(d, 'a.mjs'), "export { b } from './sub/b.mjs';\nexport const a = 1;\n");
  fs.writeFileSync(path.join(d, 'sub', 'b.mjs'), "import '../c.mjs';\nexport const b = 2;\n");
  fs.writeFileSync(path.join(d, 'c.mjs'), '');
  assert.deepEqual(missingBundleImports(d, ['dashboard.mjs']), [{ missing: 'sub/dyn.mjs', from: 'dashboard.mjs' }]);
  fs.writeFileSync(path.join(d, 'sub', 'dyn.mjs'), 'export default 1;\n');
  assert.deepEqual(missingBundleImports(d, ['dashboard.mjs']), []);
  fs.rmSync(path.join(d, 'c.mjs'));
  assert.deepEqual(missingBundleImports(d, ['dashboard.mjs']), [{ missing: 'c.mjs', from: 'sub/b.mjs' }]);
});

test('a built small-flavor bundle starts: bundled Node runs the bundle\'s dashboard.mjs and prints the loopback URL', { timeout: 240000 }, async (t) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-bundle-start-')); t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  const out = path.join(d, 'armor');
  execFileSync(process.execPath, [path.join(ROOT, 'build-standalone.mjs'), '--out', out, '--flavor', 'small', '--rea-dir', path.join(ROOT, '..', 'lib'), '--node-bin', process.execPath, '--allow-nonportable-node'], { stdio: 'pipe', timeout: 180000 });
  assert.ok(fs.existsSync(path.join(out, 'BUNDLE.json')));
  assert.deepEqual(missingBundleImports(out), []);
  const home = path.join(d, 'home'); fs.mkdirSync(home);
  const child = spawn(path.join(out, 'runtime', 'node', 'bin', 'node'), [path.join(out, 'dashboard.mjs'), '--port', '0', '--identity-dir', path.join(home, 'identity')], {
    cwd: out, env: { PATH: '/usr/bin:/bin', HOME: home, TMPDIR: d, SCRIPTURE_ARMOR_SECRETS_STDIN: '1' }, stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(() => { try { child.kill('SIGKILL'); } catch {} });
  let so = '', se = '';
  const result = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve({ kind: 'timeout' }), 60000);
    child.stdout.on('data', (b) => { so += b; if (/Scripture Armor UI: http:\/\/127\.0\.0\.1:\d+\/\?launch=/.test(so)) { clearTimeout(timer); resolve({ kind: 'url' }); } });
    child.stderr.on('data', (b) => { se += b; });
    child.on('exit', (code) => { clearTimeout(timer); resolve({ kind: 'exit', code }); });
    child.stdin.end(JSON.stringify({ nativeReviewToken: crypto.randomBytes(32).toString('hex'), nativeProof: crypto.randomBytes(32).toString('hex') }) + '\n');
  });
  assert.equal(result.kind, 'url', `bundle service did not start (${JSON.stringify(result)}): ${se.slice(0, 2000)}`);
});
