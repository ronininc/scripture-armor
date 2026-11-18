// F-4 / C2 / F-9 (security review 2026-11-17) on the fix branch: vault identity binding, owner-signature
// dock approval, fail-closed OS-backed providers, offline replacement, the residual same-user attack
// (reproduced, so the limit is measured rather than assumed), and airlock supervision after SIGKILL.
// Real vaultd + airlock on TEST identities in disposable /tmp roots (HOME/TMPDIR pointed there), TEST
// KDF, synthetic passphrases. No Keychain, no network, no signing.
//
// D1(b) ROOT-OWNED PIN (vault/root-pin.mjs). Each restart/downgrade attack runs in TWO configurations:
//   UNPINNED     no root pin: the same-user limit is still measured and reported (the attack SUCCEEDS).
//   ROOT-PINNED  an admin-installed pin: the attack is REFUSED. On this Mac the pin root is a TEST directory
//                (SCRIPTURE_ARMOR_PIN_ROOT + SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST=1, honoured only because
//                this checkout is user-writable). It proves the LOGIC; the attacker steps here simply never write
//                the pin root. That the attacker CANNOT write it (root-owned) and cannot patch the code (root-
//                owned install) is proven in a Linux container: test/security/f4-rootpin-container.proof.mjs.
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
import { loadIdentity } from '../../armor.mjs';
import { ROOT_PIN_APPROVALS, installProtection, resolvePinRoot, readRootPin, ROOT_PIN_FILE } from '../../vault/root-pin.mjs';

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
function fixture(t, { pinned = false } = {}) {
  const T = fs.mkdtempSync('/tmp/sa-f4-');
  const env = { PATH: process.env.PATH, HOME: T, TMPDIR: T };
  // ROOT-PINNED configuration (logic test; see the header): a test pin root under T
  const PINS = path.join(T, 'pins');
  if (pinned) Object.assign(env, { SCRIPTURE_ARMOR_PIN_ROOT: PINS, SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST: '1' });
  const ID = path.join(T, 'id');
  const sock = path.join(ID, 'vaultd.sock'), ownerSock = path.join(ID, 'owner', 'vaultd.sock.owner');
  const tokenFile = path.join(ID, 'owner', 'vaultd.sock.owner.token');
  const vdir = path.join(ID, 'vault'), cpFile = path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json');
  const f = { T, env, ID, sock, ownerSock, vdir, cpFile, PINS, daemon: null, out: '' };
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
  // the admin step: the owner signs a request (normal user), the "admin" installs it (here: test pin root)
  f.pinRequest = (pass = PASS) => { const r = f.cli(['vault-pin-request'], `${pass}\n`); return { ...r, code: /--expect ([0-9a-f-]+)/.exec(r.stdout)?.[1] ?? null }; };
  f.pinInstall = (code, extra = []) => spawnSync(process.execPath, [path.join(ROOT, 'vaultd.mjs'), 'vault-pin-install', '--identity-dir', ID, '--expect', String(code), ...extra], { env, encoding: 'utf8' });
  f.pin = (pass = PASS, extra = []) => { const q = f.pinRequest(pass); assert.equal(q.status, 0, q.stderr + q.stdout); const i = f.pinInstall(q.code, extra); assert.equal(i.status, 0, i.stderr + i.stdout); return JSON.parse(i.stdout.trim().split('\n').at(-1)); };
  f.signFp = () => loadIdentity(ID).signFp;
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

// The restart-and-forge attack, as one function so both configurations run the SAME attacker steps.
async function forgeBindingAndRestart(f) {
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
  return ATT;
}

test('UNPINNED — KNOWN LIMIT (measured): a same-user attacker that reads identity.json, forges the binding and RESTARTS vaultd can pin its own vault', { timeout: 120000 }, async (t) => {
  const f = fixture(t);
  f.writePolicy({ airlock: { profiles: { review: profile } } });
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  const ATT = await forgeBindingAndRestart(f);
  const d = f.dockOpen('evil'); const m = await d.pend;
  const a = await f.approve(m.id, ATT);
  const fin = await d.final;
  // This documents the residual risk WITHOUT a root pin: it SUCCEEDS. It needed identity.json, a forged binding
  // and a daemon restart (the live daemon refuses, see airlock-e2e step 8). The ROOT-PINNED test below closes it.
  assert.equal(a?.ok, true, JSON.stringify(a));
  assert.equal(fin.state, 'session-open');
  d.conn.destroy();
});

test('ROOT-PINNED: the same forge-binding + restart attack is REFUSED (binding, vault and approval all checked against the root pin)', { timeout: 120000 }, async (t) => {
  const f = fixture(t, { pinned: true });
  f.writePolicy({ airlock: { profiles: { review: profile } } });
  const pin = f.pin();
  assert.equal(pin.epoch, 1);
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  const ATT = await forgeBindingAndRestart(f);
  const m = await f.dockPending('evil');
  assert.equal(m.ok, false, JSON.stringify(m));
  assert.match(m.error, /vault-binding-does-not-match-root-pin/);
  // even with the binding file put back to the owner's, the attacker's vault on disk is refused by the root pin
  // (and the library itself refuses to open it: vault-pin-mismatch)
  assert.match(fs.readFileSync(path.join(f.ID, 'vaultd.log'), 'utf8'), /"kind":"vault-binding-not-root-pinned"/);
  // the attacker cannot re-bind the live daemon to its vault: the CLI's own library open refuses the swapped vault
  const rb = f.cli(['vault-bind'], `${ATTACKER_PASS}\n`);
  assert.notEqual(rb.status, 0); assert.match(rb.stderr + rb.stdout, /vault-pin-mismatch|root-pin-mismatch/);
  // ... and a proposal signed in-process (bypassing the CLI) is refused by the daemon
  const ch = (await rpc(f.ownerSock, { cmd: 'vault-bind-challenge', owner_token: f.token() }))[0];
  assert.equal(ch.root_pin.state, 'ok');
  const s = openVault({ dir: f.vdir, checkpoint: f.cp, rootPin: (await import('../../vault/vault.mjs')).ROOT_PIN_IGNORE }).unlock({ passphrase: ATTACKER_PASS });
  const prop = signBinding(s, { identitySignFp: ch.identity_sign_fp, nonce: ch.nonce, grant: s.authorize({ action: 'owner-sign', purpose: BINDING_CONTEXT, passphrase: ATTACKER_PASS }) }); s.lock();
  const br = (await rpc(f.ownerSock, { cmd: 'vault-bind', binding: prop, owner_token: f.token() }))[0];
  assert.equal(br.ok, false); assert.match(br.error, /root-pin-mismatch|vault-pin-mismatch/);
  void ATT;
});

test('UNPINNED: deleting the vault AND the binding no longer downgrades to token-only (D5); KNOWN LIMIT (measured): the attacker can then first-bind its OWN vault', { timeout: 120000 }, async (t) => {
  const f = fixture(t);
  f.writePolicy({ airlock: { profiles: { evil } } });
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  // live daemon: removing the vault is refused (pinned in memory)
  fs.rmSync(f.vdir, { recursive: true }); fs.rmSync(path.dirname(f.cpFile), { recursive: true });
  const m1 = await f.dockPending('evil');
  assert.equal(m1.ok, false); assert.match(m1.error, /vault-missing/);
  // binding deleted too + restart: D5 — no vault, no dock (no legacy token-only path)
  fs.rmSync(path.join(f.ID, 'vault-binding.json'));
  f.daemon.kill('SIGKILL'); await sleep(300);
  await f.start();
  const m2 = await f.dockPending('evil');
  assert.equal(m2.ok, false, JSON.stringify(m2)); assert.match(m2.error, /create and bind a vault first/);
  // the unpinned mode SAYS what it cannot enforce (owner status + vault-pin-status), instead of implying protection
  const st = (await rpc(f.ownerSock, { cmd: 'status', owner_token: f.token() }))[0];
  assert.equal(st.f4_protection.enforced, false, JSON.stringify(st.f4_protection));
  assert.ok(st.f4_protection.open.some((x) => /first-bind/.test(x)), JSON.stringify(st.f4_protection));
  assert.match(f.out, /F-4 host pin tier: NOT ENFORCED/);
  // KNOWN LIMIT without a root pin: the attacker creates its own vault, binds it (first bind) and signs+approves
  createVault({ dir: f.vdir, checkpoint: f.cp, passphrase: ATTACKER_PASS, kdf: KDF_PROFILES.test });
  const ATT = { dir: f.vdir, checkpoint: f.cp, pass: ATTACKER_PASS };
  assert.equal(f.cli(['vault-bind'], `${ATTACKER_PASS}\n`).status, 0);
  f.writePolicy({ airlock: { profiles: { evil }, profile_authorizations: { evil: f.sign(ATT, 'evil', evil) } } });
  const d = f.dockOpen('evil'); const m3 = await d.pend;
  assert.equal(m3.state, 'pending-approval', JSON.stringify(m3));
  assert.equal((await f.approve(m3.id, ATT))?.ok, true);
  assert.equal((await d.final).state, 'session-open');
  d.conn.destroy();
});

test('ROOT-PINNED: deleting the vault and the binding, then restarting, is REFUSED (no downgrade, no first-bind of another vault, token alone refused)', { timeout: 120000 }, async (t) => {
  const f = fixture(t, { pinned: true });
  f.writePolicy({ airlock: { profiles: { evil } } });
  f.pin();
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  fs.rmSync(f.vdir, { recursive: true }); fs.rmSync(path.dirname(f.cpFile), { recursive: true });
  fs.rmSync(path.join(f.ID, 'vault-binding.json'));
  f.daemon.kill('SIGKILL'); await sleep(300);
  await f.start();
  const m1 = await f.dockPending('evil');
  assert.equal(m1.ok, false, JSON.stringify(m1)); assert.match(m1.error, /vault-binding-missing.*root pin names vault/);
  createVault({ dir: f.vdir, checkpoint: f.cp, passphrase: ATTACKER_PASS, kdf: KDF_PROFILES.test });
  const ATT = { dir: f.vdir, checkpoint: f.cp, pass: ATTACKER_PASS };
  const b = f.cli(['vault-bind'], `${ATTACKER_PASS}\n`);
  assert.notEqual(b.status, 0); assert.match(b.stderr + b.stdout, /vault-pin-mismatch|root-pin-mismatch/);
  f.writePolicy({ airlock: { profiles: { evil }, profile_authorizations: { evil: f.sign(ATT, 'evil', evil) } } });
  const m2 = await f.dockPending('evil');
  assert.equal(m2.ok, false); assert.match(m2.error, /vault-binding-missing|root pin/);
  // the stolen token alone approves nothing: there is no pending dock to approve, and approve without one is refused
  const a = (await rpc(f.ownerSock, { cmd: 'approve', owner_token: f.token() }))[0];
  assert.equal(a.ok, false);
});

test('ROOT-PINNED: recovery needs the admin step — owner re-creates the vault, re-pin with --replace, re-bind, dock approved; stale/foreign codes refused', { timeout: 150000 }, async (t) => {
  const f = fixture(t, { pinned: true });
  f.writePolicy({ airlock: { profiles: { review: profile } } });
  const p1 = f.pin();
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  // the owner loses the vault and creates a new one (new vault id + owner keys)
  fs.rmSync(f.vdir, { recursive: true }); fs.rmSync(path.dirname(f.cpFile), { recursive: true });
  const NEWPASS = `${PASS} new`;
  createVault({ dir: f.vdir, checkpoint: f.cp, passphrase: NEWPASS, kdf: KDF_PROFILES.test });
  const NEW = { dir: f.vdir, checkpoint: f.cp, pass: NEWPASS };
  // the owner cannot just re-bind: the root pin still names the old vault
  const rb = f.cli(['vault-bind'], `${NEWPASS}\n`);
  assert.notEqual(rb.status, 0); assert.match(rb.stderr + rb.stdout, /vault-pin-mismatch/);
  const q = f.pinRequest(NEWPASS); assert.equal(q.status, 0, q.stderr);
  assert.match(q.stdout, new RegExp(`--replace ${p1.vault_id}`));
  // admin step refusals: wrong code, missing --replace
  assert.match(f.pinInstall('0000-0000-0000-0000', ['--replace', p1.vault_id]).stderr, /does not match the request code/);
  assert.match(f.pinInstall(q.code).stderr, new RegExp(`pinned to vault ${p1.vault_id}.*--replace ${p1.vault_id}`));
  const ok = f.pinInstall(q.code, ['--replace', p1.vault_id]);
  assert.equal(ok.status, 0, ok.stderr);
  const p2 = JSON.parse(ok.stdout.trim().split('\n').at(-1));
  assert.equal(p2.epoch, 2); assert.equal(p2.replaced, p1.vault_id);
  // replaying the old (epoch 1) request is refused
  assert.match(f.pinInstall(q.code, ['--replace', p1.vault_id]).stderr, /epoch 2 must be 3/);
  // the owner re-binds the live daemon to the re-pinned vault and the dock works
  const b2 = f.cli(['vault-bind'], `${NEWPASS}\n`);
  assert.equal(b2.status, 0, b2.stderr + b2.stdout);
  f.writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: f.sign(NEW, 'review', profile) } } });
  const d = f.dockOpen('review'); const m = await d.pend;
  assert.equal(m.state, 'pending-approval', JSON.stringify(m));
  assert.equal((await f.approve(m.id, NEW))?.ok, true);
  assert.equal((await d.final).state, 'session-open');
  d.conn.destroy();
});

test('ROOT-PINNED: a missing, tampered or foreign-identity pin REFUSES docks (never "unpinned")', { timeout: 120000 }, async (t) => {
  const f = fixture(t, { pinned: true });
  f.writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: f.sign(f.REAL, 'review', profile) } } });
  f.pin();
  await f.start();
  assert.equal(f.cli(['vault-bind'], `${PASS}\n`).status, 0);
  const d0 = f.dockOpen('review'); const m0 = await d0.pend;
  assert.equal(m0.state, 'pending-approval', JSON.stringify(m0)); d0.conn.destroy();
  const pinFile = path.join(f.PINS, f.signFp(), ROOT_PIN_FILE);
  const good = fs.readFileSync(pinFile, 'utf8');
  // tampered (the body no longer matches the owner signature)
  const doc = JSON.parse(good); doc.body.approval = 'peer-codesign'; fs.writeFileSync(pinFile, JSON.stringify(doc));
  let m = await f.dockPending('review');
  assert.equal(m.ok, false); assert.match(m.error, /root-pin-invalid: root-pin-bad-signature/);
  // missing file, directory still there (the identity is marked pinned)
  fs.rmSync(pinFile);
  m = await f.dockPending('review');
  assert.equal(m.ok, false); assert.match(m.error, /root-pin-invalid: root-pin-missing/);
  assert.equal(readRootPin({ identitySignFp: f.signFp(), env: f.env }).state, 'invalid');
  fs.writeFileSync(pinFile, good);
  // a REPLACED identity.json (another identity in the owner's identity dir) is not "unpinned": the pin names this dir
  const foreign = readRootPin({ identitySignFp: 'b'.repeat(64), identityDir: f.ID, env: f.env });
  assert.equal(foreign.state, 'invalid'); assert.match(foreign.reason, /root-pin-names-another-identity/);
  m = await f.dockPending('review');
  assert.equal(m.state, 'pending-approval', JSON.stringify(m));
});

test('D5: an identity with NO vault refuses docks with "create and bind a vault first" (no legacy token-only docks)', { timeout: 60000 }, async (t) => {
  const f = fixture(t);
  fs.rmSync(f.vdir, { recursive: true }); fs.rmSync(path.dirname(f.cpFile), { recursive: true });
  f.writePolicy({ airlock: { profiles: { review: profile } } });
  await f.start();
  const m = await f.dockPending('review');
  assert.equal(m.ok, false, JSON.stringify(m)); assert.match(m.error, /create and bind a vault first/);
});

test('root pin unit: provider list matches owner-approval; C1 measured — this checkout is user-writable, so the test pin root override is honoured here (and ignored in a root-protected install: container proof)', () => {
  assert.deepEqual([...ROOT_PIN_APPROVALS].sort(), Object.keys(APPROVAL_PROVIDERS).sort());
  const prot = installProtection();
  assert.equal(typeof prot.protected, 'boolean');
  if (process.getuid() !== 0) {
    assert.equal(prot.protected, false, 'a source checkout owned by the user is NOT a protected install (C1)');
    assert.ok(prot.problems.length > 0);
    const r = resolvePinRoot({ env: { SCRIPTURE_ARMOR_PIN_ROOT: '/tmp/x-pins', SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST: '1' } });
    assert.equal(r.root, '/tmp/x-pins'); assert.equal(r.trust, 'insecure-test');
  }
  // without the insecure-test flag a user-owned pin root is judged as root-owned and REFUSED
  const T = fs.mkdtempSync('/tmp/sa-f4p-');
  try {
    const fp = 'a'.repeat(64); fs.mkdirSync(path.join(T, fp)); fs.writeFileSync(path.join(T, fp, ROOT_PIN_FILE), '{}');
    const r = readRootPin({ identitySignFp: fp, env: { SCRIPTURE_ARMOR_PIN_ROOT: T } });
    assert.equal(r.state, 'invalid'); assert.match(r.reason, /root-pin-not-root-owned/);
  } finally { fs.rmSync(T, { recursive: true, force: true }); }
});

test('library-level: openVault REFUSES a swapped vault in a root-pinned directory (vault-pin-mismatch); the pinned vault opens', { timeout: 60000 }, async (t) => {
  const f = fixture(t, { pinned: true });
  f.pin();
  const saved = { a: process.env.SCRIPTURE_ARMOR_PIN_ROOT, b: process.env.SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST };
  process.env.SCRIPTURE_ARMOR_PIN_ROOT = f.env.SCRIPTURE_ARMOR_PIN_ROOT; process.env.SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST = '1';
  t.after(() => { for (const [k, v] of [['SCRIPTURE_ARMOR_PIN_ROOT', saved.a], ['SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST', saved.b]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });
  const st = openVault({ dir: f.vdir, checkpoint: f.cp }).status();
  assert.equal(st.state, 'locked'); assert.equal(st.rootPin, 'ok');
  // same-user swap of vault + checkpoint
  const A = path.join(f.T, 'attacker'); const acp = createFileCheckpoint(path.join(A, 'cp.json'));
  createVault({ dir: path.join(A, 'vault'), checkpoint: acp, passphrase: ATTACKER_PASS, kdf: KDF_PROFILES.test });
  fs.rmSync(f.vdir, { recursive: true }); fs.cpSync(path.join(A, 'vault'), f.vdir, { recursive: true }); fs.copyFileSync(path.join(A, 'cp.json'), f.cpFile);
  assert.throws(() => openVault({ dir: f.vdir, checkpoint: f.cp }), (e) => e.code === 'vault-pin-mismatch');
  // a symlinked vault dir is refused too
  fs.rmSync(f.vdir, { recursive: true }); fs.symlinkSync(path.join(A, 'vault'), f.vdir);
  assert.throws(() => openVault({ dir: f.vdir, checkpoint: acp }), (e) => e.code === 'vault-root-pin-invalid' || e.code === 'vault-pin-mismatch');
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

test('ROOT_PIN_IGNORE: exported once from vault/vault.mjs, frozen, honoured only as that exact object; every consumer takes it from vault.mjs', { timeout: 60000 }, async (t) => {
  const vm = await import('../../vault/vault.mjs');
  assert.ok(Object.isFrozen(vm.ROOT_PIN_IGNORE));
  // a look-alike object does NOT bypass the root pin; only the exported token does
  const f = fixture(t, { pinned: true });
  f.pin();
  const saved = { a: process.env.SCRIPTURE_ARMOR_PIN_ROOT, b: process.env.SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST };
  process.env.SCRIPTURE_ARMOR_PIN_ROOT = f.env.SCRIPTURE_ARMOR_PIN_ROOT; process.env.SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST = '1';
  t.after(() => { for (const [k, v] of [['SCRIPTURE_ARMOR_PIN_ROOT', saved.a], ['SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST', saved.b]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });
  const A = path.join(f.T, 'att'); const acp = createFileCheckpoint(path.join(A, 'cp.json'));
  createVault({ dir: path.join(A, 'vault'), checkpoint: acp, passphrase: ATTACKER_PASS, kdf: KDF_PROFILES.test });
  fs.rmSync(f.vdir, { recursive: true }); fs.cpSync(path.join(A, 'vault'), f.vdir, { recursive: true }); fs.copyFileSync(path.join(A, 'cp.json'), f.cpFile);
  assert.throws(() => openVault({ dir: f.vdir, checkpoint: f.cp, rootPin: { ...vm.ROOT_PIN_IGNORE } }), (e) => e.code === 'vault-pin-mismatch');
  assert.throws(() => openVault({ dir: f.vdir, checkpoint: f.cp, rootPin: true }), (e) => e.code === 'vault-pin-mismatch');
  assert.equal(openVault({ dir: f.vdir, checkpoint: f.cp, rootPin: vm.ROOT_PIN_IGNORE }).status().rootPin, 'ignored');
  // consumers: every file that uses ROOT_PIN_IGNORE obtains it from vault/vault.mjs (no second definition anywhere)
  const files = ['vaultd.mjs', 'test/security/f4-rootpin-container-steps.mjs', 'vault/root-pin.mjs', 'vault/owner-approval.mjs', 'vault/vault.mjs'];
  for (const rel of files) {
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    if (rel === 'vault/vault.mjs') { assert.equal((src.match(/export const ROOT_PIN_IGNORE\b/g) || []).length, 1); continue; }
    assert.doesNotMatch(src, /(const|let|var)\s+ROOT_PIN_IGNORE\s*=/, `${rel} must not define its own ROOT_PIN_IGNORE`);
    for (const m of src.matchAll(/\{([^}]*\bROOT_PIN_IGNORE\b[^}]*)\}\s*(?:,\s*\{[^}]*\})?\]?\s*=\s*await Promise\.all\(\[import\('([^']+)'\)/g)) assert.match(m[2], /vault\/vault\.mjs$/, `${rel} takes ROOT_PIN_IGNORE from ${m[2]}`);
  }
  assert.match(fs.readFileSync(path.join(ROOT, 'test/security/f4-rootpin-container-steps.mjs'), 'utf8'), /'vault\/vault\.mjs'/);
});

test('PORTABLE SESSION mode (ARMOR_RUNTIME_DIR, no host install): the pin tier is reported NOT available/enforced; docks and owner acts still fail closed (token alone refused), the owner signature works', { timeout: 120000 }, async (t) => {
  const { transportFor } = await import('../../daemon-transport.mjs');
  const f = fixture(t);
  const RT = fs.mkdtempSync(path.join(f.T, 'rt-')); fs.chmodSync(RT, 0o700);
  const env = { ...f.env, ARMOR_RUNTIME_DIR: RT };
  const tr = transportFor(fs.realpathSync(f.ID), process.platform, env);
  f.writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: f.sign(f.REAL, 'review', profile) } } });
  const d = spawn(process.execPath, [path.join(ROOT, 'vaultd.mjs'), 'serve', '--identity-dir', f.ID], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; d.stdout.on('data', (x) => { out += x; }); d.stderr.on('data', (x) => { out += x; });
  t.after(() => { try { d.kill('SIGKILL'); } catch {} });
  for (let i = 0; i < 200 && !(fs.existsSync(tr.ownerTokenPath) && /listening/.test(out)); i++) await sleep(100);
  const tok = () => fs.readFileSync(tr.ownerTokenPath, 'utf8').trim();
  assert.ok(!fs.existsSync(path.join(f.ID, 'owner', 'vaultd.sock.owner.token')), 'session mode: no owner token in the identity dir');
  const st = (await rpc(tr.ownerSocket, { cmd: 'status', owner_token: tok() }))[0];
  assert.equal(st.f4_protection.enforced, false); assert.match(st.f4_protection.tier, /portable session/);
  assert.match(out, /F-4 host pin tier: NOT ENFORCED — portable session/);
  const b = spawnSync(process.execPath, [path.join(ROOT, 'vaultd.mjs'), 'vault-bind', '--identity-dir', f.ID, '--passphrase-stdin'], { env, input: `${PASS}\n`, encoding: 'utf8' });
  assert.equal(b.status, 0, b.stderr + b.stdout);
  const c = net.connect(tr.socket); let buf = ''; const msgs = [];
  c.on('data', (x) => { buf += x; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) msgs.push(JSON.parse(l)); } });
  c.on('error', () => {});
  c.write(`${JSON.stringify({ cmd: 'dock-open', profile: 'review' })}\n`);
  for (let i = 0; i < 100 && !msgs.some((m) => m.state === 'pending-approval' || m.ok === false); i++) await sleep(100);
  const pend = msgs.find((m) => m.state === 'pending-approval');
  assert.ok(pend, JSON.stringify(msgs));
  const tokOnly = (await rpc(tr.ownerSocket, { cmd: 'approve', id: pend.id, owner_token: tok() }))[0];
  assert.equal(tokOnly.ok, false); assert.match(tokOnly.error, /owner-approval-required/);
  const ap = spawnSync(process.execPath, [path.join(ROOT, 'vaultd.mjs'), 'approve', '--id', pend.id, '--identity-dir', f.ID, '--passphrase-stdin'], { env, input: `${PASS}\n`, encoding: 'utf8' });
  assert.equal(ap.status, 0, ap.stderr + ap.stdout);
  for (let i = 0; i < 100 && !msgs.some((m) => m.state === 'session-open'); i++) await sleep(100);
  assert.ok(msgs.some((m) => m.state === 'session-open'), JSON.stringify(msgs.at(-1)));
  c.destroy();
});
