// F-4 / C2 / F-9 (security review 2026-11-17) on the fix branch: vault identity binding, owner-signature
// dock approval, fail-closed OS-backed providers, offline replacement, the residual same-user attack
// (reproduced, so the limit is measured rather than assumed), and airlock supervision after SIGKILL.
// Real vaultd + airlock on TEST identities in disposable /tmp roots (HOME/TMPDIR pointed there), TEST
// KDF, synthetic passphrases. No Keychain, no network, no signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault } from '../../vault/vault.mjs';
import { createFileCheckpoint } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';
import { authorizeDockProfile, DOCK_PROFILE_CONTEXT } from '../../vault/airlock-profiles.mjs';
import {
  signBinding, signDockApproval, verifyDockApproval, readBindingFile, writeBindingFile, bindingTagKey,
  BINDING_CONTEXT, DOCK_APPROVAL_CONTEXT, APPROVAL_PROVIDERS,
} from '../../vault/owner-approval.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const PASS = `synthetic owner passphrase ${crypto.randomBytes(3).toString('hex')}`;
const ATTACKER_PASS = 'synthetic attacker passphrase 7777';
const profile = { classes: ['text'], plaintext_code: false };
const evil = { classes: ['text', 'binary', 'source'], plaintext_code: true };

function rpc(sock, obj, until = () => true, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const c = net.connect(sock); const msgs = []; let buf = '';
    const done = () => { clearTimeout(to); try { c.destroy(); } catch {} resolve(msgs); };
    const to = setTimeout(done, timeoutMs);
    c.on('connect', () => c.write(JSON.stringify(obj) + '\n'));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { msgs.push(JSON.parse(l)); if (until(msgs.at(-1))) return done(); } } });
    c.on('error', (e) => { msgs.push({ ok: false, error: `socket:${e.code}` }); done(); });
  });
}

/** A disposable identity with a vault + a vaultd harness around it. */
function fixture(t) {
  const T = fs.mkdtempSync('/tmp/sa-f4-');
  const env = { PATH: process.env.PATH, HOME: T, TMPDIR: T };
  const ID = path.join(T, 'id');
  const sock = path.join(ID, 'vaultd.sock'), ownerSock = path.join(ID, 'owner', 'vaultd.sock.owner');
  const tokenFile = path.join(ID, 'owner', 'vaultd.sock.owner.token');
  const vdir = path.join(ID, 'vault'), cpFile = path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json');
  const f = { T, env, ID, sock, ownerSock, vdir, cpFile, daemon: null, out: '' };
  t.after(async () => {
    if (f.daemon && f.daemon.exitCode === null) { f.daemon.kill('SIGKILL'); await sleep(200); }
    spawnSync('/usr/bin/pkill', ['-f', `airlock.mjs serve --session-dir ${T}/`]);
    fs.rmSync(T, { recursive: true, force: true });
  });
  const mk = spawnSync(process.execPath, [path.join(ROOT, 'armor.mjs'), 'identity', '--label', 'TEST-ONLY f4', '--identity-dir', ID], { env, encoding: 'utf8' });
  assert.equal(mk.status, 0, mk.stderr);
  f.cp = createFileCheckpoint(cpFile);
  createVault({ dir: vdir, checkpoint: f.cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  f.REAL = { dir: vdir, checkpoint: f.cp, pass: PASS };
  f.token = () => fs.readFileSync(tokenFile, 'utf8').trim();
  f.writePolicy = (p) => fs.writeFileSync(path.join(ID, 'policy.json'), JSON.stringify(p), { mode: 0o600 });
  f.sign = (who, name, prof) => {
    const s = openVault({ dir: who.dir, checkpoint: who.checkpoint }).unlock({ passphrase: who.pass });
    try { return authorizeDockProfile(s, { name, profile: prof, grant: s.authorize({ action: 'owner-sign', purpose: DOCK_PROFILE_CONTEXT, passphrase: who.pass }) }); } finally { s.lock(); }
  };
  f.start = async () => {
    const prev = fs.existsSync(tokenFile) ? f.token() : null;
    f.out = '';
    f.daemon = spawn(process.execPath, [path.join(ROOT, 'vaultd.mjs'), 'serve', '--identity-dir', ID, '--socket', sock], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    f.daemon.stdout.on('data', (d) => { f.out += d; }); f.daemon.stderr.on('data', (d) => { f.out += d; });
    for (let i = 0; i < 150; i++) {
      const tok = fs.existsSync(tokenFile) ? f.token() : null;
      if (tok && tok !== prev && /listening/.test(f.out) && fs.existsSync(ownerSock)) return;
      if (f.daemon.exitCode !== null) break; await sleep(100);
    }
    throw Error(`vaultd did not start: ${f.out.slice(-400)}`);
  };
  f.stop = async () => { f.daemon.kill('SIGTERM'); for (let i = 0; i < 50 && f.daemon.exitCode === null; i++) await sleep(100); };
  f.cli = (args, input) => spawnSync(process.execPath, [path.join(ROOT, 'vaultd.mjs'), ...args, '--identity-dir', ID, '--socket', sock, '--passphrase-stdin'], { env, input, encoding: 'utf8' });
  f.dockPending = async (name) => (await rpc(sock, { cmd: 'dock-open', profile: name }, (m) => m.ok === false || m.state === 'pending-approval')).at(-1);
  // keep a dock-open stream alive: resolves .pend at pending, .final at session-open/refusal
  f.dockOpen = (name) => {
    const c = net.connect(sock); let buf = ''; let pr, fr;
    const pend = new Promise((r) => { pr = r; }); const final = new Promise((r) => { fr = r; });
    c.on('connect', () => c.write(JSON.stringify({ cmd: 'dock-open', profile: name }) + '\n'));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (!l.trim()) continue; const m = JSON.parse(l); if (m.state === 'pending-approval' || m.ok === false) pr(m); if (m.state === 'session-open' || m.ok === false) fr(m); } });
    c.on('close', () => { pr({ ok: false, error: 'closed' }); fr({ ok: false, error: 'closed' }); });
    c.on('error', () => {});
    return { conn: c, pend, final };
  };
  f.approval = async (id, who) => {
    const e = ((await rpc(ownerSock, { cmd: 'pending', owner_token: f.token() }))[0]?.pending || []).find((x) => x.id === id);
    const s = openVault({ dir: who.dir, checkpoint: who.checkpoint }).unlock({ passphrase: who.pass });
    try { return signDockApproval(s, { requestId: e.id, challenge: e.approval_challenge, profileName: e.profile, profile: e.profile_body, grant: s.authorize({ action: 'owner-sign', purpose: DOCK_APPROVAL_CONTEXT, passphrase: who.pass }) }); } finally { s.lock(); }
  };
  f.approve = async (id, who) => (await rpc(ownerSock, { cmd: 'approve', id, owner_token: f.token(), owner_approval: await f.approval(id, who) }))[0];
  f.airlockPids = () => spawnSync('/usr/bin/pgrep', ['-f', `airlock.mjs serve --session-dir ${T}/`], { encoding: 'utf8' }).stdout.trim().split('\n').filter(Boolean);
  return f;
}

test('owner-approval unit: OS-backed providers are declared but FAIL CLOSED; no token-only provider exists', () => {
  assert.deepEqual(Object.keys(APPROVAL_PROVIDERS).sort(), ['macos-user-presence', 'owner-signature', 'peer-codesign']);
  const pin = { approval: 'macos-user-presence', vaultId: '0'.repeat(32), ownerFp: '0'.repeat(64), ownerKeys: { ed25519: 'x', mldsa65: 'y' } };
  const request = { id: 'r', challenge: 'c', profileName: 'n', profile };
  assert.equal(verifyDockApproval({ provider: 'macos-user-presence' }, { pin, request }).reason, 'approval-provider-unavailable:macos-user-presence');
  assert.equal(verifyDockApproval({}, { pin: { ...pin, approval: 'peer-codesign' }, request }).reason, 'approval-provider-unavailable:peer-codesign');
  assert.equal(verifyDockApproval({}, { pin: { ...pin, approval: 'owner-token' }, request }).reason, 'approval-provider-unknown');
  assert.equal(verifyDockApproval(undefined, { pin: { ...pin, approval: 'owner-signature' }, request }).reason, 'owner-approval-required');
});

test('binding file: tag, signature and identity are all checked; any edit is "invalid", never "absent"', (t) => {
  const T = fs.mkdtempSync('/tmp/sa-f4u-'); t.after(() => fs.rmSync(T, { recursive: true, force: true }));
  const cp = createFileCheckpoint(path.join(T, 'cp.json'));
  createVault({ dir: path.join(T, 'v'), checkpoint: cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  const s = openVault({ dir: path.join(T, 'v'), checkpoint: cp }).unlock({ passphrase: PASS });
  const nonce = crypto.randomBytes(16).toString('hex');
  const binding = signBinding(s, { identitySignFp: 'TESTFP', nonce, grant: s.authorize({ action: 'owner-sign', purpose: BINDING_CONTEXT, passphrase: PASS }) });
  s.lock();
  const key = bindingTagKey(crypto.randomBytes(32).toString('base64url'));
  const file = path.join(T, 'vault-binding.json');
  assert.equal(readBindingFile(file, key).state, 'absent');
  writeBindingFile(file, { binding, incidents: [] }, key);
  assert.equal(readBindingFile(file, key, { identitySignFp: 'TESTFP' }).state, 'ok');
  assert.match(readBindingFile(file, key, { identitySignFp: 'OTHER' }).reason, /wrong-identity/);
  assert.match(readBindingFile(file, bindingTagKey(crypto.randomBytes(32).toString('base64url'))).reason, /tag-mismatch/);
  const doc = JSON.parse(fs.readFileSync(file, 'utf8')); doc.binding.body.approval = 'owner-signature'; doc.incidents = [{ kind: 'x', at: 'now', detail: 'd', resolvedAt: null }];
  fs.writeFileSync(file, JSON.stringify(doc));
  assert.equal(readBindingFile(file, key).state, 'invalid');
  // re-tagged with the right key but a body the owner never signed -> bad signature
  const forged = { ...binding, body: { ...binding.body, vaultId: 'f'.repeat(32) } };
  writeBindingFile(file, { binding: forged, incidents: [] }, key);
  assert.match(readBindingFile(file, key).reason, /binding-bad-signature/);
});

test('binding selects macos-user-presence: every dock approval is refused (fail closed), even a valid owner signature', { timeout: 90000 }, async (t) => {
  const f = fixture(t);
  f.writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: f.sign(f.REAL, 'review', profile) } } });
  await f.start();
  const b = f.cli(['vault-bind', '--approval', 'macos-user-presence'], `${PASS}\n`);
  assert.equal(b.status, 0, b.stderr + b.stdout);
  const d = f.dockOpen('review'); const m = await d.pend;
  assert.equal(m.state, 'pending-approval', JSON.stringify(m));
  assert.equal(m.approval_required, 'macos-user-presence');
  const e = ((await rpc(f.ownerSock, { cmd: 'pending', owner_token: f.token() }))[0].pending).find((x) => x.id === m.id);
  const s = openVault({ dir: f.vdir, checkpoint: f.cp }).unlock({ passphrase: PASS });
  const sig = signDockApproval(s, { requestId: e.id, challenge: e.approval_challenge, profileName: e.profile, profile: e.profile_body, grant: s.authorize({ action: 'owner-sign', purpose: DOCK_APPROVAL_CONTEXT, passphrase: PASS }) }); s.lock();
  const a = (await rpc(f.ownerSock, { cmd: 'approve', id: m.id, owner_token: f.token(), owner_approval: sig }))[0];
  assert.equal(a.ok, false); assert.match(a.error, /approval-provider-unavailable:macos-user-presence/);
  // the CLI approval path is refused the same way
  const ap = f.cli(['approve', '--id', m.id], `${PASS}\n`);
  assert.match(ap.stdout, /approval-provider-unavailable/);
  d.conn.destroy();
});

test('offline replacement: refused while vaultd runs and without --replace; after it, docks stay refused until online re-confirmation', { timeout: 120000 }, async (t) => {
  const f = fixture(t);
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  // the owner legitimately moves to a NEW vault (e.g. after rotating owner keys / a new device vault)
  const r1 = f.cli(['vault-bind', '--offline'], `${PASS}\n`);
  assert.notEqual(r1.status, 0); assert.match(r1.stderr, /vaultd is running/);
  await f.stop();
  const oldId = JSON.parse(fs.readFileSync(path.join(f.ID, 'vault-binding.json'), 'utf8')).binding.body.vaultId;
  fs.rmSync(f.vdir, { recursive: true }); fs.rmSync(path.dirname(f.cpFile), { recursive: true });
  createVault({ dir: f.vdir, checkpoint: f.cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  const r2 = f.cli(['vault-bind', '--offline'], `${PASS}\n`);
  assert.notEqual(r2.status, 0); assert.match(r2.stderr, new RegExp(`bound to ${oldId}.*--replace ${oldId}`));
  const r3 = f.cli(['vault-bind', '--offline', '--replace', oldId], `${PASS}\n`);
  assert.equal(r3.status, 0, r3.stderr); assert.match(r3.stdout, /replaced/);
  f.writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: f.sign(f.REAL, 'review', profile) } } });
  await f.start();
  let m = await f.dockPending('review');
  assert.equal(m.ok, false); assert.match(m.error, /incident-unresolved: vault-binding-replaced/);
  assert.match(fs.readFileSync(path.join(f.ID, 'vaultd.log'), 'utf8'), /"kind":"vault-identity-incident-open"/);
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  m = await f.dockPending('review');
  assert.equal(m.state, 'pending-approval', JSON.stringify(m));
});

test('KNOWN LIMIT (measured): a same-user attacker that reads identity.json, forges the binding and RESTARTS vaultd can pin its own vault', { timeout: 120000 }, async (t) => {
  const f = fixture(t);
  f.writePolicy({ airlock: { profiles: { review: profile } } });
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  // attacker: own vault in place of the real one, binding re-signed with its keys and re-tagged with the
  // key derived from the same-user-readable identity.json, then a daemon restart
  const idDoc = JSON.parse(fs.readFileSync(path.join(f.ID, 'identity.json'), 'utf8'));
  const st = JSON.parse(fs.readFileSync(path.join(f.ID, 'vault-binding.json'), 'utf8'));
  f.daemon.kill('SIGKILL'); await sleep(300);
  fs.rmSync(f.vdir, { recursive: true }); fs.rmSync(path.dirname(f.cpFile), { recursive: true });
  createVault({ dir: f.vdir, checkpoint: f.cp, passphrase: ATTACKER_PASS, kdf: KDF_PROFILES.test });
  const ATT = { dir: f.vdir, checkpoint: f.cp, pass: ATTACKER_PASS };
  const s = openVault({ dir: f.vdir, checkpoint: f.cp }).unlock({ passphrase: ATTACKER_PASS });
  const forged = signBinding(s, { identitySignFp: st.binding.body.identitySignFp, nonce: crypto.randomBytes(16).toString('hex'), grant: s.authorize({ action: 'owner-sign', purpose: BINDING_CONTEXT, passphrase: ATTACKER_PASS }) });
  s.lock();
  writeBindingFile(path.join(f.ID, 'vault-binding.json'), { binding: forged, incidents: [] }, bindingTagKey(idDoc.seal_priv));
  f.writePolicy({ airlock: { profiles: { evil }, profile_authorizations: { evil: f.sign(ATT, 'evil', evil) } } });
  await f.start();
  const d = f.dockOpen('evil'); const m = await d.pend;
  const a = await f.approve(m.id, ATT);
  const fin = await d.final;
  // This documents the residual risk: it SUCCEEDS. It needed identity.json, a forged binding and a
  // daemon restart (the live daemon refuses, see airlock-e2e step 8). Closing it needs a pin outside
  // same-user write reach (vault/F4-APPROVAL-OPTIONS.md).
  assert.equal(a?.ok, true, JSON.stringify(a));
  assert.equal(fin.state, 'session-open');
  d.conn.destroy();
});

test('KNOWN LIMIT (measured): deleting the vault AND the binding, then restarting vaultd, downgrades to legacy token-only docks', { timeout: 90000 }, async (t) => {
  const f = fixture(t);
  f.writePolicy({ airlock: { profiles: { evil } } });
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  // live daemon: removing the vault is refused (pinned)
  fs.rmSync(f.vdir, { recursive: true }); fs.rmSync(path.dirname(f.cpFile), { recursive: true });
  const m1 = await f.dockPending('evil');
  assert.equal(m1.ok, false); assert.match(m1.error, /vault-missing/);
  // ... but after the binding file is deleted too and vaultd restarts, nothing is left to pin
  fs.rmSync(path.join(f.ID, 'vault-binding.json'));
  f.daemon.kill('SIGKILL'); await sleep(300);
  await f.start();
  const d = f.dockOpen('evil'); const m2 = await d.pend;
  assert.equal(m2.state, 'pending-approval'); assert.equal(m2.approval_required, 'owner-token');
  const a = (await rpc(f.ownerSock, { cmd: 'approve', id: m2.id, owner_token: f.token() }))[0];
  assert.equal(a.ok, true, JSON.stringify(a));
  assert.equal((await d.final).state, 'session-open');
  d.conn.destroy();
});

test('F-9: SIGKILL of vaultd -> the supervised airlock child exits on its own and removes its session dir', { timeout: 90000 }, async (t) => {
  const f = fixture(t);
  f.writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: f.sign(f.REAL, 'review', profile) } } });
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  const d = f.dockOpen('review'); const m = await d.pend;
  assert.equal((await f.approve(m.id, f.REAL))?.ok, true);
  const sess = await d.final;
  assert.equal(sess.state, 'session-open');
  const sdir = path.join(f.T, 'sa-airlocks', sess.session);
  assert.ok(fs.existsSync(sdir));
  assert.equal(f.airlockPids().length, 1);
  f.daemon.kill('SIGKILL');
  let left = f.airlockPids();
  for (let i = 0; i < 30 && left.length; i++) { await sleep(100); left = f.airlockPids(); }
  assert.deepEqual(left, [], 'airlock child still running 3 s after vaultd SIGKILL');
  assert.equal(fs.existsSync(sdir), false, 'orphaned session dir left behind');
  d.conn.destroy();
});

test('F-9: an UNSUPERVISED airlock (no --supervised, stdin ignored) keeps the old behaviour (no false exit)', { timeout: 30000 }, async (t) => {
  const T = fs.mkdtempSync('/tmp/sa-f9-'); t.after(() => { spawnSync('/usr/bin/pkill', ['-f', `airlock.mjs serve --session-dir ${T}/`]); fs.rmSync(T, { recursive: true, force: true }); });
  const sdir = path.join(T, 's'); fs.mkdirSync(path.join(sdir, 'chamber'), { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(sdir, 'config.json'), JSON.stringify({ session: 'x', profile, profile_name: 'review', limits: {}, profile_mode: 'legacy-unsigned' }));
  fs.writeFileSync(path.join(sdir, 'policy.json'), '{}');
  const p = spawn(process.execPath, [path.join(ROOT, 'airlock.mjs'), 'serve', '--session-dir', sdir], { env: { PATH: process.env.PATH, HOME: sdir }, stdio: ['ignore', 'ignore', 'ignore'] });
  await sleep(1500);
  assert.equal(p.exitCode, null, 'unsupervised airlock exited by itself');
  p.kill('SIGTERM');
  for (let i = 0; i < 30 && p.exitCode === null; i++) await sleep(100);
  assert.notEqual(p.exitCode, null);
});
