// Regression tests for the 2026-11-16 vault-review fixes in existing code:
//  - L4: constant-time owner-token compare (and that vaultd actually uses it)
//  - M6: activate freshness re-scan temp plaintext removed even when the scan throws
//  - C1/M10 (partial): service templates pass --disable-sigusr1, set core limit 0, and the
//    installers refuse a relative node path or a node that rejects --disable-sigusr1.
// These are mitigations only. They do NOT make vaultd resistant to same-user malware (C1).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ownerTokenMatches, withTempPlaintext } from '../daemon-hardening.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'armor-hardening-'));

test('L4: owner token compare is exact, hash-then-timingSafeEqual, and vaultd uses it', () => {
  const tok = 'a'.repeat(48);
  assert.equal(ownerTokenMatches(tok, tok), true);
  assert.equal(ownerTokenMatches('a'.repeat(47) + 'b', tok), false);
  assert.equal(ownerTokenMatches('a', tok), false, 'shorter token');
  assert.equal(ownerTokenMatches(tok + 'a', tok), false, 'longer token');
  assert.equal(ownerTokenMatches(undefined, tok), false);
  assert.equal(ownerTokenMatches({ toString: () => tok }, tok), false, 'non-string refused');
  assert.equal(ownerTokenMatches('', ''), false, 'empty expected never matches');
  const src = fs.readFileSync(path.join(ROOT, 'vaultd.mjs'), 'utf8');
  assert.match(src, /ownerTokenMatches\(req\.owner_token, ownerToken\)/);
  assert.doesNotMatch(src, /req\.owner_token !== ownerToken/);
});

test('M6: temp plaintext dir is removed when the scan succeeds AND when it throws', async () => {
  const root = temp();
  try {
    const seen = [];
    const out = await withTempPlaintext(root, 'secret.txt', Buffer.from('PLAINTEXT-SENTINEL'), (f) => {
      seen.push(f); assert.equal(fs.readFileSync(f, 'utf8'), 'PLAINTEXT-SENTINEL');
      assert.equal(fs.statSync(f).mode & 0o777, 0o600); return 'ok';
    });
    assert.equal(out, 'ok');
    assert.equal(fs.existsSync(path.dirname(seen[0])), false);
    await assert.rejects(withTempPlaintext(root, 'secret.txt', Buffer.from('PLAINTEXT-SENTINEL'), async (f) => {
      seen.push(f); throw Error('scanner exploded');
    }), /scanner exploded/);
    assert.equal(fs.existsSync(path.dirname(seen[1])), false, 'plaintext left behind after a throwing scan');
    assert.deepEqual(fs.readdirSync(root), []);
    const src = fs.readFileSync(path.join(ROOT, 'vaultd.mjs'), 'utf8');
    assert.match(src, /withTempPlaintext\(cellsRoot, name, pt,/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

function stageRepo() {
  const repo = temp(), home = path.join(repo, 'home');
  fs.mkdirSync(home);
  fs.copyFileSync(path.join(ROOT, 'product-paths.mjs'), path.join(repo, 'product-paths.mjs'));
  fs.writeFileSync(path.join(repo, 'product.json'), JSON.stringify({ schema: 'scripture-armor.product/1', product: 'standalone' }));
  fs.writeFileSync(path.join(repo, 'vaultd.mjs'), '// render-only sentinel');
  for (const p of ['mac', 'linux']) fs.cpSync(path.join(ROOT, p), path.join(repo, p), { recursive: true });
  return { repo, home };
}

test('C1/M10: rendered launchd plist and systemd units carry --disable-sigusr1 and a zero core limit', { skip: process.platform === 'win32' }, () => {
  const { repo, home } = stageRepo();
  try {
    const render = (platform) => execFileSync('/bin/bash', [path.join(repo, platform, 'install-daemon.sh'), '--render-only', '--repo-dir', repo,
      '--owner-user', os.userInfo().username, '--owner-home', home, '--node-bin', process.execPath], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const plist = render('mac');
    const args = plist.slice(plist.indexOf('<key>ProgramArguments</key>'), plist.indexOf('</array>'));
    const strings = [...args.matchAll(/<string>([^<]*)<\/string>/g)].map((m) => m[1]);
    assert.equal(strings[0], process.execPath, 'absolute node path');
    assert.equal(strings[1], '--disable-sigusr1');
    assert.ok(strings[2].endsWith('/vaultd.mjs'));
    assert.match(plist, /<key>SoftResourceLimits<\/key>\s*<dict>\s*<key>Core<\/key>\s*<integer>0<\/integer>/);
    assert.match(plist, /<key>HardResourceLimits<\/key>\s*<dict>\s*<key>Core<\/key>\s*<integer>0<\/integer>/);
    const unit = render('linux');
    assert.ok(unit.includes(`ExecStart=${process.execPath} --disable-sigusr1 `), 'linux ExecStart');
    assert.match(unit, /^LimitCORE=0$/m);
    for (const f of ['scripture-vaultd.service', 'scripture-vaultd-user.service']) {
      const t = fs.readFileSync(path.join(ROOT, 'linux', f), 'utf8');
      assert.match(t, /^ExecStart=__NODE_BIN__ --disable-sigusr1 /m, f);
      assert.match(t, /^LimitCORE=0$/m, f);
    }
  } finally { fs.rmSync(repo, { recursive: true, force: true }); }
});

test('C1: installers refuse a node that rejects --disable-sigusr1 and a relative node path', { skip: process.platform === 'win32' }, () => {
  const { repo, home } = stageRepo();
  try {
    // a fake "node" that runs product-paths.mjs (via the real node) but rejects --disable-sigusr1
    const fake = path.join(repo, 'fake-node');
    fs.writeFileSync(fake, `#!/bin/sh\nif [ "$1" = "--disable-sigusr1" ]; then echo "bad option" >&2; exit 9; fi\nexec "${process.execPath}" "$@"\n`, { mode: 0o755 });
    for (const platform of ['mac', 'linux']) {
      const r = spawnSync('/bin/bash', [path.join(repo, platform, 'install-daemon.sh'), '--render-only', '--repo-dir', repo,
        '--owner-user', os.userInfo().username, '--owner-home', home, '--node-bin', fake], { encoding: 'utf8' });
      assert.notEqual(r.status, 0, platform);
      assert.match(r.stderr, /does not accept --disable-sigusr1/, platform);
      const rel = spawnSync('/bin/bash', [path.join(repo, platform, 'install-daemon.sh'), '--render-only', '--repo-dir', repo,
        '--owner-user', os.userInfo().username, '--owner-home', home, '--node-bin', './fake-node'], { encoding: 'utf8', cwd: repo });
      assert.notEqual(rel.status, 0, `${platform} relative`);
      assert.match(rel.stderr, /must be an absolute path/, `${platform} relative`);
    }
  } finally { fs.rmSync(repo, { recursive: true, force: true }); }
});

test('the installed node accepts --disable-sigusr1 (measured on this machine)', () => {
  const r = spawnSync(process.execPath, ['--disable-sigusr1', '-e', 'process.stdout.write("ok")'], { encoding: 'utf8' });
  assert.equal(r.status, 0); assert.equal(r.stdout, 'ok');
});
