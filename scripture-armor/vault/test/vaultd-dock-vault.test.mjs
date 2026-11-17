// End-to-end: a REAL vaultd (this worktree's vaultd.mjs) on a TEST identity in a short /tmp dir with
// HOME and TMPDIR pointed there (macOS unix-socket path limit; nothing in the real HOME is touched).
// The identity has a v5 vault (TEST Argon2id parameters) at <identity>/vault. dock-open must refuse an
// unsigned profile, accept the owner-signed one (vault LOCKED), refuse again after the vault files are
// rolled back, and the approved session must hand the airlock child the signed profile. No peer, no
// scan engines, no network. The daemon is started and killed by this test only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault } from '../vault.mjs';
import { createFileCheckpoint } from '../checkpoint.mjs';
import { KDF_PROFILES } from '../primitives.mjs';
import { authorizeDockProfile, DOCK_PROFILE_CONTEXT } from '../airlock-profiles.mjs';
import { PASS, copyDir } from './helpers.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const profile = { classes: ['text'], plaintext_code: false };

function rpcLines(sock, obj, until, timeoutMs = 15000) {
  return new Promise((resolve) => {
    const c = net.connect(sock); const msgs = []; let buf = '';
    const done = () => { try { c.destroy(); } catch {} resolve(msgs); };
    const to = setTimeout(done, timeoutMs);
    c.on('connect', () => c.write(JSON.stringify(obj) + '\n'));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) msgs.push(JSON.parse(l)); if (until(msgs.at(-1))) { clearTimeout(to); return done(); } } });
    c.on('error', () => { clearTimeout(to); done(); });
  });
}

test('vaultd dock-open: unsigned profile refused, owner-signed profile opens (vault LOCKED) and reaches the airlock child, rolled-back vault refused', { timeout: 60000 }, async (t) => {
  const T = fs.mkdtempSync('/tmp/sa-vd-');
  const env = { PATH: process.env.PATH, HOME: T, TMPDIR: T };
  const ID = path.join(T, 'id');
  let daemon = null;
  t.after(async () => {
    // SIGTERM: vaultd's own shutdown also terminates its airlock children; then make sure.
    if (daemon && daemon.exitCode === null) { daemon.kill('SIGTERM'); for (let i = 0; i < 50 && daemon.exitCode === null; i++) await sleep(100); try { daemon.kill('SIGKILL'); } catch {} }
    spawnSync('/usr/bin/pkill', ['-f', `airlock.mjs serve --session-dir ${T}/`]);
    fs.rmSync(T, { recursive: true, force: true });
  });
  const mk = spawnSync(process.execPath, [path.join(ROOT, 'armor.mjs'), 'identity', '--label', 'TEST-ONLY dock', '--identity-dir', ID], { env, encoding: 'utf8' });
  assert.equal(mk.status, 0, mk.stderr);
  const vdir = path.join(ID, 'vault'); const cpFile = path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json');
  const cp = createFileCheckpoint(cpFile);
  createVault({ dir: vdir, checkpoint: cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  const writePolicy = (p) => fs.writeFileSync(path.join(ID, 'policy.json'), JSON.stringify(p), { mode: 0o600 });
  writePolicy({ airlock: { profiles: { review: profile } } });
  daemon = spawn(process.execPath, [path.join(ROOT, 'vaultd.mjs'), 'serve', '--identity-dir', ID, '--socket', path.join(ID, 'vaultd.sock')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; daemon.stdout.on('data', (d) => { out += d; }); daemon.stderr.on('data', (d) => { out += d; });
  const ownerSock = path.join(ID, 'owner', 'vaultd.sock.owner');
  for (let i = 0; i < 100 && !fs.existsSync(ownerSock); i++) { if (daemon.exitCode !== null) break; await sleep(100); }
  assert.ok(fs.existsSync(ownerSock), out);
  const sock = path.join(ID, 'vaultd.sock');
  const dockOpen = () => rpcLines(sock, { cmd: 'dock-open', profile: 'review' }, (m) => m.ok === false || m.state === 'pending-approval');
  const vaultd = (args, input) => spawnSync(process.execPath, [path.join(ROOT, 'vaultd.mjs'), ...args, '--identity-dir', ID, '--socket', sock, '--passphrase-stdin'], { env, input, encoding: 'utf8' });

  // 0. a vault that is not yet bound to this identity: every dock refused (fail closed)
  let m0 = (await dockOpen()).at(-1);
  assert.equal(m0.ok, false); assert.match(m0.error, /vault-binding-missing/);
  // the owner binds the identity to its vault once, with the passphrase (real CLI)
  const b = vaultd(['vault-bind'], `${PASS}\n`);
  assert.equal(b.status, 0, b.stderr + b.stdout); assert.match(b.stdout, /"bound":"new"/);

  // 1. unsigned profile on an identity that has a vault: refused
  let m = (await dockOpen()).at(-1);
  assert.equal(m.ok, false); assert.match(m.error, /dock-profile-refused: dock-profile-unsigned/);

  // 2. owner signs the profile (needs the passphrase once); the daemon verifies with the vault LOCKED
  const s = openVault({ dir: vdir, checkpoint: cp }).unlock({ passphrase: PASS });
  const authorization = authorizeDockProfile(s, { name: 'review', profile, grant: s.authorize({ action: 'owner-sign', purpose: DOCK_PROFILE_CONTEXT, passphrase: PASS }) });
  s.lock();
  writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: authorization } } });
  const old = path.join(T, 'old-vault'); copyDir(vdir, old); // for the rollback step below
  const opened = new Promise((resolve) => {
    const c = net.connect(sock); let buf = ''; const msgs = [];
    const finish = () => { clearTimeout(to); c.destroy(); resolve(msgs); };
    const to = setTimeout(finish, 20000);
    c.on('connect', () => c.write(JSON.stringify({ cmd: 'dock-open', profile: 'review' }) + '\n'));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) msgs.push(JSON.parse(l)); const last = msgs.at(-1); if (last.state === 'session-open' || last.ok === false) finish(); } });
    c.on('error', finish);
  });
  await sleep(300);
  const token = fs.readFileSync(path.join(ID, 'owner', 'vaultd.sock.owner.token'), 'utf8').trim();
  // the token alone no longer approves a vault-bound dock (C2)
  const bare = await rpcLines(ownerSock, { cmd: 'approve', owner_token: token }, () => true);
  assert.equal(bare[0]?.ok, false); assert.match(bare[0].error, /owner-approval-refused: owner-approval-required/);
  // the owner approves through the real CLI: passphrase -> owner signature over this request
  const ap = vaultd(['approve'], `${PASS}\n`);
  assert.equal(ap.status, 0, ap.stderr + ap.stdout);
  const appr = ap.stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(appr[0]?.ok, true, JSON.stringify(appr));
  const msgs = await opened;
  assert.equal(msgs[0].state, 'pending-approval', JSON.stringify(msgs));
  assert.ok(msgs[0].notices.some((n) => /authorized by the vault owner signature/.test(n)));
  const sess = msgs.at(-1);
  assert.equal(sess.state, 'session-open', `${JSON.stringify(msgs)}\n${out}`);
  // the child received the signed profile and its authorization
  const sdir = path.join(T, 'sa-airlocks', sess.session);
  const cfg = JSON.parse(fs.readFileSync(path.join(sdir, 'config.json'), 'utf8'));
  assert.equal(cfg.profile_mode, 'vault-owner-signed'); assert.equal(cfg.profile_authorization.ownerFp, authorization.ownerFp);
  // the opener's connection is gone: closing is an owner act now (owner channel + token)
  const closed = await rpcLines(ownerSock, { cmd: 'dock-close', session: sess.session, owner_token: token }, () => true);
  assert.equal(closed[0]?.ok, true, JSON.stringify(closed));

  // 3. vault files rolled back alone (older generation restored over a newer one): refused, fail closed
  const s2 = openVault({ dir: vdir, checkpoint: cp }).unlock({ passphrase: PASS });
  s2.setRecord({ name: 'bump', value: 1, grant: s2.authorize({ action: 'record', purpose: 'bump', passphrase: PASS }) });
  s2.lock();
  copyDir(old, vdir);
  m = (await dockOpen()).at(-1);
  assert.equal(m.ok, false); assert.match(m.error, /vault-unavailable:rollback-detected/);
});
