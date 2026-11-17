// Regression (release-gate product-flow run 2026-11-17): `vaultd.mjs log-verify` — documented in README and in the
// daemon's own M.26 comment — was implemented in clientMain but never dispatched by main(), so it printed the usage
// line and exited 2. The packaged-app gate found it while verifying a 1.2.3 testimony log after upgrade.
// Real CLI processes on a disposable identity; no daemon, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const run = (script, args, home) => spawnSync(process.execPath, [path.join(ROOT, script), ...args], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: home } });

test('vaultd.mjs log-verify is reachable: verifies a sealed chain and names the first broken line', (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultd-logverify-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const dir = path.join(home, 'id');
  assert.equal(run('armor.mjs', ['identity', '--label', 'TEST-ONLY log-verify', '--identity-dir', dir], home).status, 0);
  const id = JSON.parse(fs.readFileSync(path.join(dir, 'identity.json'), 'utf8'));
  const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.from(id.seal_priv, 'base64url'), Buffer.from('scripture-armor/log'), Buffer.from('scripture-armor/log/v1'), 32));
  let prev = 'GENESIS'; const lines = [];
  for (const event of ['daemon', 'beacon']) {
    const rec = { ts: new Date().toISOString(), event, prev };
    const line = JSON.stringify({ ...rec, mac: crypto.createHmac('sha256', key).update(JSON.stringify(rec)).digest('hex') });
    prev = crypto.createHash('sha256').update(line).digest('hex'); lines.push(line);
  }
  fs.writeFileSync(path.join(dir, 'vaultd.log'), `${lines.join('\n')}\n`, { mode: 0o600 });
  const ok = run('vaultd.mjs', ['log-verify', '--identity-dir', dir], home);
  assert.equal(ok.status, 0, ok.stderr); assert.match(ok.stdout, /log chain OK: 2 live record\(s\) verified/);
  fs.writeFileSync(path.join(dir, 'vaultd.log'), `${lines[0]}\n${lines[1].replace('"beacon"', '"forged"')}\n`, { mode: 0o600 });
  const bad = run('vaultd.mjs', ['log-verify', '--identity-dir', dir], home);
  assert.equal(bad.status, 1); assert.match(bad.stdout, /CHAIN BREAK at line 2/);
});

test('vaultd.mjs attempts / recovery are dispatched to the owner channel (not the usage line)', (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultd-ownercmd-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const dir = path.join(home, 'id');
  assert.equal(run('armor.mjs', ['identity', '--label', 'TEST-ONLY owner cmds', '--identity-dir', dir], home).status, 0);
  for (const cmd of ['attempts', 'recovery']) {
    const r = run('vaultd.mjs', [cmd, '--identity-dir', dir], home);
    assert.doesNotMatch(r.stderr, /^usage:/m, cmd);
    assert.match(r.stderr, /owner channel unavailable/, `${cmd} reaches the owner-channel client (no daemon running here)`);
  }
});
