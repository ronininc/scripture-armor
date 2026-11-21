// recordToolkitSigning (A4, 2026-11-21): a re-signed staged Little Brother binary is recorded ONLY when the change is
// provably the code signature (signature-stripped shipped == signature-stripped admitted original). Uses copies of
// /usr/bin/true and /usr/bin/false, ad-hoc signed; never executes them. macOS only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { recordToolkitSigning, loadPackagedToolkit } from '../lb-toolkit.mjs';

const P = 'darwin-arm64';
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const cs = (...a) => { const r = spawnSync('/usr/bin/codesign', a, { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); };
const skip = process.platform !== 'darwin' || !fs.existsSync('/usr/bin/codesign');

function setup(t, shippedFrom = '/usr/bin/true') {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-sign-')); t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  const src = path.join(d, 'src'); fs.mkdirSync(path.join(src, 'bin', P), { recursive: true });
  const orig = path.join(src, 'bin', P, 'alpha'); fs.copyFileSync('/usr/bin/true', orig); fs.chmodSync(orig, 0o755); cs('--force', '-s', '-', '-i', 'alpha.upstream', orig);
  const out = path.join(d, 'out'); const lb = path.join(out, 'littlebrother'); fs.mkdirSync(path.join(lb, 'bin', P), { recursive: true }); fs.mkdirSync(path.join(lb, 'licenses'));
  const shipped = path.join(lb, 'bin', P, 'alpha'); fs.copyFileSync(shippedFrom === '/usr/bin/true' ? orig : shippedFrom, shipped); fs.chmodSync(shipped, 0o755);
  fs.writeFileSync(path.join(lb, 'licenses', 'alpha.LICENSE'), 'MIT\n');
  const m = { schema: 'scripture-armor.lb-toolkit/1', kind: 'platform', platform: P, tools: [{ name: 'alpha', version: '1.0.0', path: `littlebrother/bin/${P}/alpha`, sha256: sha(orig), size: fs.statSync(orig).size, licence: 'MIT', licenceFile: 'littlebrother/licenses/alpha.LICENSE', sourceUrl: 'https://example.com/alpha.zip', platforms: [P] }] };
  fs.writeFileSync(path.join(lb, 'toolkit.json'), JSON.stringify(m));
  return { d, src, orig, out, shipped };
}

test('a signature-only change is recorded: sha256 = shipped, upstreamSha256 = admitted; the packaged toolkit then verifies', { skip }, (t) => {
  const f = setup(t);
  const admitted = sha(f.orig);
  cs('--force', '-s', '-', '-i', 'alpha.release', f.shipped);
  assert.notEqual(sha(f.shipped), admitted);
  assert.deepEqual(recordToolkitSigning(f.out, f.src, { platform: P }).changed, ['alpha']);
  const m = JSON.parse(fs.readFileSync(path.join(f.out, 'littlebrother', 'toolkit.json'), 'utf8'));
  assert.equal(m.tools[0].sha256, sha(f.shipped)); assert.equal(m.tools[0].upstreamSha256, admitted);
  const files = [];
  const walk = (dir) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const p = path.join(dir, e.name); if (e.isDirectory()) walk(p); else files.push({ path: path.relative(f.out, p), sha256: sha(p), size: fs.statSync(p).size }); } };
  walk(f.out); fs.writeFileSync(path.join(f.out, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files }));
  const v = loadPackagedToolkit({ bundleRoot: f.out, platform: P });
  assert.equal(v.status, 'verified', JSON.stringify(v.reasons)); assert.equal(v.tools.alpha.upstreamSha256, admitted);
  // idempotent: a second record changes nothing
  assert.deepEqual(recordToolkitSigning(f.out, f.src, { platform: P }).changed, []);
});

test('different code under a valid signature is refused; a wrong team is refused; a moved admitted original is refused', { skip }, (t) => {
  const f = setup(t, '/usr/bin/false');
  cs('--force', '-s', '-', '-i', 'alpha.release', f.shipped);
  assert.throws(() => recordToolkitSigning(f.out, f.src, { platform: P }), /differs from the admitted bytes beyond its code signature/);
  const g = setup(t);
  cs('--force', '-s', '-', '-i', 'alpha.release', g.shipped);
  assert.throws(() => recordToolkitSigning(g.out, g.src, { platform: P, team: 'W9DZM3W6QC' }), /not signed by team W9DZM3W6QC/);
  fs.appendFileSync(g.orig, 'x');
  assert.throws(() => recordToolkitSigning(g.out, g.src, { platform: P }), /admitted original no longer matches/);
});

test('a real Go linker-signed binary re-signed with the hardened runtime: codesign moves only the __LINKEDIT vmsize; recorded. A changed code byte beyond it is refused', { skip: skip || spawnSync('go', ['version']).status !== 0 }, (t) => {
  const f = setup(t);
  const gd = path.join(f.d, 'go'); fs.mkdirSync(gd);
  fs.writeFileSync(path.join(gd, 'go.mod'), 'module tiny\ngo 1.22\n'); fs.writeFileSync(path.join(gd, 'main.go'), 'package main\nfunc main(){}\n');
  fs.rmSync(f.orig);
  const b = spawnSync('go', ['build', '-o', f.orig, '.'], { cwd: gd, encoding: 'utf8', env: { ...process.env, GOFLAGS: '' } }); assert.equal(b.status, 0, b.stderr);
  const m = JSON.parse(fs.readFileSync(path.join(f.out, 'littlebrother', 'toolkit.json'), 'utf8'));
  m.tools[0].sha256 = sha(f.orig); m.tools[0].size = fs.statSync(f.orig).size; fs.writeFileSync(path.join(f.out, 'littlebrother', 'toolkit.json'), JSON.stringify(m));
  fs.copyFileSync(f.orig, f.shipped); cs('--force', '-s', '-', '-o', 'runtime', f.shipped);
  assert.deepEqual(recordToolkitSigning(f.out, f.src, { platform: P }).changed, ['alpha']);
  // now tamper one byte in the text segment of a fresh shipped copy: refused
  const g = setup(t);
  fs.copyFileSync(f.orig, g.orig);
  const gm = JSON.parse(fs.readFileSync(path.join(g.out, 'littlebrother', 'toolkit.json'), 'utf8'));
  gm.tools[0].sha256 = sha(g.orig); gm.tools[0].size = fs.statSync(g.orig).size; fs.writeFileSync(path.join(g.out, 'littlebrother', 'toolkit.json'), JSON.stringify(gm));
  const bad = fs.readFileSync(g.orig); bad[0x2000] ^= 0xff; fs.writeFileSync(g.shipped, bad); fs.chmodSync(g.shipped, 0o755); cs('--force', '-s', '-', '-o', 'runtime', g.shipped);
  assert.throws(() => recordToolkitSigning(g.out, g.src, { platform: P }), /beyond its code signature/);
});
