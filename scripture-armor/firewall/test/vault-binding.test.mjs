// Firewall <-> v5 vault binding (SOFTWARE TIER). Temp dirs, TEST vault parameters (Argon2id 8 MiB,
// t=1, flagged), TEST issuer keys (mock-issuer.mjs, NOT PRODUCTION). The firewall adapter is a FAKE
// (records which policy it was told to enforce; no kernel firewall is touched) and status runs use the
// SIMULATION coordinator: nothing here is device protection, TPM, Secure Enclave or user presence.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVaultFirewallBinding, POLICY_ANCHOR_RECORD } from '../vault-binding.mjs';
import { provisionVaultDeviceKey, DEVICE_KEY_ENTRY, DEVICE_KEY_RECORD, signPurpose } from '../device-key-custody.mjs';
import { createEnrollmentPort } from '../enrollment.mjs';
import { bundledBaseline } from '../baseline.mjs';
import { acceptRevocationList } from '../trust.mjs';
import { entitlementPermissions } from '../entitlement.mjs';
import { createMockIssuer } from './mock-issuer.mjs';
import { createWorld, simCoordinator, tempProfile } from './fakes.mjs';
import { authorizeOwnerPolicyEdit, OWNER_POLICY_CONTEXT } from '../../vault/firewall-owner.mjs';
import { createVault, openVault, UNPINNED } from '../../vault/vault.mjs';
import { createSimulatedMonotonicCounter } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';
import { PASS, tmp, newVault, copyDir } from '../../vault/test/helpers.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FW = path.resolve(HERE, '..');
const base = bundledBaseline();
const SANDBOX = fs.existsSync('/usr/bin/sandbox-exec');

function fakeAdapter() {
  const a = { applied: [], current: null };
  a.apply = (e) => { a.applied.push(e.revisionTag); a.current = e.revisionTag; return { healthy: true }; };
  a.verify = (e) => ({ healthy: a.current === e.revisionTag, revisionTag: a.current });
  a.remove = () => { a.current = null; };
  a.pendingJournal = () => null;
  return a;
}

/** A vault holding the firewall device key; a profile dir with NO key file; a bound policy store. */
function setup(t, { checkpoint = null } = {}) {
  let v;
  if (checkpoint) {
    const root = tmp(t); const dir = path.join(root, 'vault');
    v = { root, dir, cp: checkpoint, ...createVault({ dir, checkpoint, passphrase: PASS, kdf: KDF_PROFILES.test }) };
    v.open = () => openVault({ dir, checkpoint, pin: UNPINNED });
  } else v = newVault(t);
  const s0 = v.open().unlock({ passphrase: PASS });
  const dk = provisionVaultDeviceKey(s0, {
    addGrant: s0.authorize({ action: 'add', entryId: DEVICE_KEY_ENTRY, passphrase: PASS }),
    recordGrant: s0.authorize({ action: 'record', purpose: DEVICE_KEY_RECORD, passphrase: PASS }),
  });
  s0.lock();
  const profileDir = path.join(tmp(t), 'profile');
  const binding = createVaultFirewallBinding({ vaultDir: v.dir, checkpoint: v.cp });
  const issuer = createMockIssuer();
  const store = (extra = {}) => binding.policyStore({ profileDir, keyset: issuer.keyset(), mode: 'test', fallbackBaseline: bundledBaseline, ...extra });
  const unlock = () => v.open().unlock({ passphrase: PASS });
  const signer = (s, kind = 'local-policy') => ({ session: s, grant: s.authorize({ action: 'release', entryId: DEVICE_KEY_ENTRY, purpose: signPurpose(kind), requester: 'firewall', passphrase: PASS }) });
  const anchor = (s, st) => binding.writeAnchor(s, st, s.authorize({ action: 'record', purpose: POLICY_ANCHOR_RECORD, passphrase: PASS }));
  return { v, dk, profileDir, binding, issuer, store, unlock, signer, anchor };
}
/** One owner approval: vault owner signature over the edit + device-key signature for storage + anchor. */
async function ownerEdit(w, st, adapter, revision) {
  const s = w.unlock();
  const e = { policy: { ...base.policy, revision }, feed: base.feed, source: 'owner-edit' };
  const auth = authorizeOwnerPolicyEdit(s, { policy: e.policy, feed: e.feed, grant: s.authorize({ action: 'owner-sign', purpose: OWNER_POLICY_CONTEXT, passphrase: PASS }) });
  const r = await st.applyLocal(e, { adapter, ownerAuthorization: auth, signer: w.signer(s) });
  if (r.applied) w.anchor(s, st);
  s.lock();
  return r;
}

test('vault custody: the device key is created INSIDE the vault (no key file anywhere in the profile); signing needs an unlocked vault + grant; restore works with the vault LOCKED', async (t) => {
  const w = setup(t);
  const st = w.store();
  const a = fakeAdapter();
  const locked = await st.applyLocal(base, { adapter: a });
  assert.equal(locked.reason, 'device-key-sign-failed'); assert.match(locked.detail, /device-key-locked/);
  assert.deepEqual(a.applied, [], 'adapter untouched when signing fails');
  const s = w.unlock();
  assert.equal((await st.applyLocal(base, { adapter: a, signer: w.signer(s) })).applied, true);
  w.anchor(s, st); s.lock();
  const keyFiles = fs.readdirSync(w.profileDir, { recursive: true }).filter((f) => /\.pem$|device-key/.test(f));
  assert.deepEqual(keyFiles, [], 'one vault, no duplicate key file');
  const b = fakeAdapter();
  const r = st.restore({ adapter: b });
  assert.equal(r.restored, true); assert.equal(r.source, 'bundled-baseline'); assert.equal(b.current, r.revisionTag);
  assert.equal(r.anchor.state, 'ok');
  assert.equal(w.binding.deviceKey.publicKey().fingerprint, w.dk.fingerprint);
  assert.match(w.binding.deviceKey.publicKey().keyStorage, /NOT hardware-backed/);
});

test('denied access: no grant, wrong purpose, wrong requester, replayed or expired grant, locked session: nothing signed, nothing applied', async (t) => {
  const w = setup(t);
  const st = w.store();
  const a = fakeAdapter();
  const s = w.unlock();
  const attempt = (signer) => st.applyLocal(base, { adapter: a, signer });
  assert.match((await attempt({ session: s, grant: null })).detail, /device-key-locked/);
  const wrongPurpose = s.authorize({ action: 'release', entryId: DEVICE_KEY_ENTRY, purpose: signPurpose('enrollment-request'), requester: 'firewall', passphrase: PASS });
  assert.match((await attempt({ session: s, grant: wrongPurpose })).detail, /authorization-mismatch/);
  const wrongRequester = s.authorize({ action: 'release', entryId: DEVICE_KEY_ENTRY, purpose: signPurpose('local-policy'), requester: 'someone-else', passphrase: PASS });
  assert.match((await attempt({ session: s, grant: wrongRequester })).detail, /authorization-mismatch/);
  const g = w.signer(s);
  assert.equal((await attempt(g)).applied, true);
  assert.match((await st.applyLocal({ ...base, policy: { ...base.policy, revision: base.policy.revision + 1 } }, { adapter: a, signer: g })).detail, /authorization-required/, 'grant is single use');
  let clock = 2_000_000_000_000;
  const s2 = openVault({ dir: w.v.dir, checkpoint: w.v.cp, now: () => clock, pin: UNPINNED }).unlock({ passphrase: PASS });
  const short = s2.authorize({ action: 'release', entryId: DEVICE_KEY_ENTRY, purpose: signPurpose('local-policy'), requester: 'firewall', passphrase: PASS, ttlMs: 100 });
  clock += 101;
  assert.match((await st.applyLocal({ ...base, policy: { ...base.policy, revision: base.policy.revision + 1 } }, { adapter: a, signer: { session: s2, grant: short } })).detail, /authorization-expired/);
  s.lock();
  assert.match((await st.applyLocal({ ...base, policy: { ...base.policy, revision: base.policy.revision + 1 } }, { adapter: a, signer: { session: s, grant: 'x' } })).detail, /locked/);
  assert.equal(a.applied.length, 1, 'only the one authorized apply reached the adapter');
  // enrollment requests too
  const port = createEnrollmentPort({ profileDir: w.profileDir, issuer: w.issuer, keyset: w.issuer.keyset(), mode: 'test', clock: { wallNow: () => Date.now() }, custody: w.binding.deviceKey });
  assert.equal((await port.enroll({ installationId: 'TEST-inst' })).reason, 'enrollment-device-key-locked');
  const s3 = w.unlock();
  const ok = await port.enroll({ installationId: 'TEST-inst', signer: w.signer(s3, 'enrollment-request') });
  assert.equal(ok.enrolled, true, 'TEST issuer accepted the vault-signed request');
  assert.equal(ok.deviceBinding, w.dk.fingerprint);
  assert.equal((await port.status()).enrolled, true, 'certificate re-verified against the vault-pinned public key while locked');
});

test('tamper of each stored object: local policy slots, device-key record, device-key entry, anchor record -> detected; enforcement falls back, never fails open', async (t) => {
  const w = setup(t);
  const st = w.store();
  const a = fakeAdapter();
  let s = w.unlock(); await st.applyLocal(base, { adapter: a, signer: w.signer(s) }); s.lock();
  await ownerEdit(w, st, a, base.policy.revision + 1);
  const pol = (n) => path.join(w.profileDir, 'policy', `${n}.json`);
  const savedCur = fs.readFileSync(pol('current'));
  // (1) current slot tampered -> previous verified policy
  const cur = JSON.parse(savedCur); cur.local.payload = Buffer.from(Buffer.from(cur.local.payload, 'base64').toString().replace('"revision":', '"revision": ')).toString('base64');
  fs.writeFileSync(pol('current'), JSON.stringify(cur));
  let r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.slot, 'previous'); assert.equal(r.currentProblem, 'local-policy-tampered');
  assert.equal(r.alert, 'policy-rollback-detected', 'enforcing an OLDER policy than the anchor is reported');
  // (2) both slots tampered -> bundled baseline, alerted
  fs.writeFileSync(pol('previous'), JSON.stringify(cur));
  r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.slot, 'bundled-baseline-fallback'); assert.equal(r.alert, 'stored-policy-not-trusted-baseline-enforced');
  fs.writeFileSync(pol('current'), savedCur);
  assert.equal(st.restore({ adapter: fakeAdapter() }).anchor.state, 'ok');
  // (3) device-key public record altered inside the signed manifest -> vault refuses to open
  const mdir = path.join(w.v.dir, 'manifests');
  const mf = path.join(mdir, fs.readdirSync(mdir)[0]);
  const savedM = fs.readFileSync(mf);
  const m = JSON.parse(savedM); m.body.records[DEVICE_KEY_RECORD].fingerprint = `sha256:${'0'.repeat(64)}`;
  fs.writeFileSync(mf, JSON.stringify(m) + '\n');
  r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.slot, 'bundled-baseline-fallback', 'device key cannot be trusted -> stored local policies cannot be verified -> baseline');
  assert.match(r.currentProblem, /device-key-unavailable/); assert.equal(r.anchor.state, 'anchor-unavailable');
  // (4) anchor record altered -> same detection (signature + MAC + checkpoint digest)
  const m2 = JSON.parse(savedM); m2.body.records[POLICY_ANCHOR_RECORD].revision = 1;
  fs.writeFileSync(mf, JSON.stringify(m2) + '\n');
  assert.throws(() => w.v.open(), /rollback-or-tamper|vault-tamper/);
  fs.writeFileSync(mf, savedM);
  // (5) device-key ENTRY ciphertext altered -> vault refuses (pinned digest); signing impossible; enforcement continues from baseline
  const edir = path.join(w.v.dir, 'entries');
  const ef = path.join(edir, fs.readdirSync(edir).find((f) => f.startsWith(`${DEVICE_KEY_ENTRY}-`)));
  const savedE = fs.readFileSync(ef);
  fs.writeFileSync(ef, savedE.toString().replace(/"ct":"(.)/, (x, c) => `"ct":"${c === 'A' ? 'B' : 'A'}`));
  assert.throws(() => w.v.open(), /vault-tamper/);
  r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.restored, true); assert.equal(r.slot, 'bundled-baseline-fallback');
  fs.writeFileSync(ef, savedE);
  r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.source, 'owner-edit'); assert.equal(r.anchor.state, 'ok');
});

test('rollback (software tier, file checkpoint): policy files alone -> DETECTED; revocation state alone -> DETECTED; vault files alone -> DETECTED; policy + vault + checkpoint file together -> NOT DETECTED', async (t) => {
  const w = setup(t);
  const st = w.store();
  const a = fakeAdapter();
  let s = w.unlock(); await st.applyLocal(base, { adapter: a, signer: w.signer(s) }); w.anchor(s, st); s.lock();
  const old = path.join(tmp(t), 'old');
  copyDir(w.profileDir, path.join(old, 'profile')); copyDir(w.v.dir, path.join(old, 'vault')); fs.cpSync(path.join(w.v.root, 'checkpoint'), path.join(old, 'checkpoint'), { recursive: true });
  await ownerEdit(w, st, a, base.policy.revision + 1);
  await ownerEdit(w, st, a, base.policy.revision + 2);
  // vendor revocation list (epoch 2) accepted and anchored
  acceptRevocationList(w.profileDir, w.issuer.revocationList({ epoch: 2 }), { keyset: w.issuer.keyset(), mode: 'test' });
  s = w.unlock(); w.anchor(s, st); s.lock();
  const savedPolicy = path.join(tmp(t), 'cur'); copyDir(path.join(w.profileDir, 'policy'), savedPolicy);
  // (A) policy files restored alone (older, validly signed)
  copyDir(path.join(old, 'profile', 'policy'), path.join(w.profileDir, 'policy'));
  let r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.restored, true, 'never fails open: the older verified policy keeps enforcing');
  assert.equal(r.alert, 'policy-rollback-detected');
  assert.ok(r.anchor.problems.some((p) => p.startsWith(`policy-rollback-detected:stored-r${base.policy.revision}<anchored-r${base.policy.revision + 2}`)));
  // an older candidate (between the restored and the anchored revision) is refused
  s = w.unlock();
  const mid = { policy: { ...base.policy, revision: base.policy.revision + 1 }, feed: base.feed, source: 'owner-edit' };
  const auth = authorizeOwnerPolicyEdit(s, { policy: mid.policy, feed: mid.feed, grant: s.authorize({ action: 'owner-sign', purpose: OWNER_POLICY_CONTEXT, passphrase: PASS }) });
  assert.equal((await st.applyLocal(mid, { adapter: a, ownerAuthorization: auth, signer: w.signer(s) })).reason, 'stale-revision-anchored');
  s.lock();
  copyDir(savedPolicy, path.join(w.profileDir, 'policy'));
  assert.equal(st.restore({ adapter: fakeAdapter() }).anchor.state, 'ok');
  // (B) revocation state restored alone (un-revokes): detected.
  // F-5 (2026-11-17): the trust state now has two copies (trust-state.json + trust-anchor.json) read as their
  // merge, so restoring ONE copy no longer rolls anything back (asserted first); rolling back BOTH copies is
  // the rollback the vault anchor must still detect.
  const trustFiles = ['trust-state.json', 'trust-anchor.json'];
  const saved = Object.fromEntries(trustFiles.map((f) => [f, fs.readFileSync(path.join(w.profileDir, f))]));
  const rollBack = (f) => { const o = path.join(old, 'profile', f); if (fs.existsSync(o)) fs.copyFileSync(o, path.join(w.profileDir, f)); else fs.rmSync(path.join(w.profileDir, f)); }; // the older state had no revocation list yet
  rollBack('trust-state.json');
  r = st.restore({ adapter: fakeAdapter() });
  assert.ok(!(r.anchor.problems || []).some((p) => p.startsWith('revocation-rollback-detected')), `one copy alone cannot roll back: ${JSON.stringify(r.anchor)}`);
  rollBack('trust-anchor.json');
  r = st.restore({ adapter: fakeAdapter() });
  assert.ok(r.anchor.problems.some((p) => p.startsWith('revocation-rollback-detected')), JSON.stringify(r.anchor));
  for (const f of trustFiles) fs.writeFileSync(path.join(w.profileDir, f), saved[f]);
  // (C) vault files restored alone (older generation) -> vault refuses (checkpoint ahead) -> firewall alerts, baseline enforced
  const savedVault = path.join(tmp(t), 'v'); copyDir(w.v.dir, savedVault);
  copyDir(path.join(old, 'vault'), w.v.dir);
  assert.throws(() => w.v.open(), /rollback-detected|vault-tamper/);
  r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.restored, true); assert.equal(r.anchor.state, 'anchor-unavailable'); assert.match(r.anchor.reason, /rollback|tamper/);
  assert.equal(r.slot, 'bundled-baseline-fallback');
  const boot = w.store().restore({ adapter: fakeAdapter() }); // a fresh boot with the rolled-back vault: never throws, never open
  assert.deepEqual([boot.restored, boot.slot, boot.anchor.state], [true, 'bundled-baseline-fallback', 'anchor-unavailable']);
  copyDir(savedVault, w.v.dir);
  assert.equal(st.restore({ adapter: fakeAdapter() }).anchor.state, 'ok');
  // (D) EVERYTHING restored together: policy files + trust state + vault files + the file checkpoint
  copyDir(path.join(old, 'profile'), w.profileDir); copyDir(path.join(old, 'vault'), w.v.dir);
  fs.cpSync(path.join(old, 'checkpoint'), path.join(w.v.root, 'checkpoint'), { recursive: true, force: true });
  r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.anchor.state, 'ok', 'NOT DETECTED on the software tier: a consistent same-user restore of all files is indistinguishable without a hardware monotonic counter');
  assert.equal(r.revision, base.policy.revision);
});

test('rollback with a SIMULATED monotonic counter (protocol only, in-memory; NOT a TPM): restoring vault files AND policy files together is detected', async (t) => {
  const counter = createSimulatedMonotonicCounter();
  const w = setup(t, { checkpoint: counter });
  const st = w.store();
  const a = fakeAdapter();
  const s = w.unlock(); await st.applyLocal(base, { adapter: a, signer: w.signer(s) }); w.anchor(s, st); s.lock();
  const old = path.join(tmp(t), 'old');
  copyDir(w.profileDir, path.join(old, 'profile')); copyDir(w.v.dir, path.join(old, 'vault'));
  await ownerEdit(w, st, a, base.policy.revision + 1);
  copyDir(path.join(old, 'profile'), w.profileDir); copyDir(path.join(old, 'vault'), w.v.dir);
  assert.throws(() => w.v.open(), /rollback-detected/);
  const r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.anchor.state, 'anchor-unavailable'); assert.match(r.anchor.reason, /rollback-detected/);
  assert.equal(r.restored, true, 'still enforcing (baseline), never open');
});

test('lapse vs revocation: lapse = protected (updates paused), vault + owner edits + enforcement unaffected; revocation = distinct alert, last verified safe policy kept', async (t) => {
  // status side (SIMULATION coordinator)
  const dir = tempProfile(t); const world = createWorld();
  const c = simCoordinator(dir, world); await c.run();
  world.w.membership = 'lapsed';
  const lapsed = (await c.run()).status;
  assert.equal(lapsed.label, 'lapsed-protected'); assert.equal(lapsed.alert, null); assert.equal(lapsed.updatesPaused, true); assert.equal(lapsed.lastKnownGoodKept, true);
  assert.equal(lapsed.simulated, true); assert.equal(lapsed.deviceProtected, false, 'SIMULATION never claims device protection');
  world.w.membership = 'revoked';
  const revoked = (await c.run()).status;
  assert.equal(revoked.state, 'revoked'); assert.equal(revoked.alert, 'security-revocation'); assert.equal(revoked.lastKnownGoodKept, true);
  assert.match(revoked.text, /last verified safe policy is still enforcing/);
  assert.equal(world.w.attached, true, 'neither lapse nor revocation detaches enforcement');
  // store + vault side
  const w = setup(t);
  const st = w.store();
  const a = fakeAdapter();
  let s = w.unlock(); await st.applyLocal(base, { adapter: a, signer: w.signer(s) }); w.anchor(s, st); s.lock();
  const dev = w.binding.deviceKey.publicKey().fingerprint;
  const bundle = (rev) => ({ bundle: w.issuer.policyBundle({ deviceFingerprint: dev, policy: base.policy, revision: rev }), feed: w.issuer.feed(base.feed) });
  assert.equal((await st.update(bundle(base.policy.revision + 1), { adapter: a, permissions: entitlementPermissions('active') })).applied, true);
  for (const state of ['lapsed', 'revoked']) {
    assert.match((await st.update(bundle(base.policy.revision + 5), { adapter: a, permissions: entitlementPermissions(state) })).reason, new RegExp(`updates-not-permitted:${state}`));
    const r = st.restore({ adapter: fakeAdapter() });
    assert.equal(r.revision, base.policy.revision + 1, `${state}: last verified policy kept`);
    assert.equal(r.anchor.state, 'anchor-behind', 'vendor update applied while locked: anchor lags until the next unlock (reported)');
  }
  // owner edit under lapse: vault unlock + signatures unaffected by payment state
  assert.equal((await ownerEdit(w, st, a, base.policy.revision + 2)).applied, true);
  // security revocation of the CURRENT policy: refused at restore; the previous verified policy is enforced
  const vendor = bundle(base.policy.revision + 3);
  s = w.unlock();
  assert.equal((await st.update(vendor, { adapter: a, permissions: entitlementPermissions('active') })).applied, true); w.anchor(s, st); s.lock();
  w.issuer.state.revokedPolicies.add(`TEST-pol-${base.policy.revision + 3}`);
  acceptRevocationList(w.profileDir, w.issuer.revocationList({ epoch: 3 }), { keyset: w.issuer.keyset(), mode: 'test' });
  const r = st.restore({ adapter: fakeAdapter() });
  assert.equal(r.slot, 'previous'); assert.equal(r.currentProblem, 'policy-revoked'); assert.equal(r.source, 'owner-edit');
  assert.equal(r.alert, 'policy-rollback-detected', 'enforcing below the anchor after a revocation is reported, not hidden');
});

test('offline restart: a separate node process (network DENIED by sandbox-exec on macOS) re-verifies and restores the vault-anchored policy with the vault LOCKED and no server', async (t) => {
  const w = setup(t);
  const st = w.store();
  const a = fakeAdapter();
  const s = w.unlock(); await st.applyLocal(base, { adapter: a, signer: w.signer(s) }); s.lock();
  await ownerEdit(w, st, a, base.policy.revision + 7);
  const script = path.join(w.v.root, 'restart.mjs');
  fs.writeFileSync(script, `
    const net = (await import('node:net')).default;
    if (!${SANDBOX}) { net.Socket.prototype.connect = () => { throw Object.assign(Error('net disabled'), { code: 'EPERM' }); }; globalThis.fetch = () => { throw Error('net disabled'); }; }
    const netDenied = await new Promise((res) => { try { const c = net.connect(443, '1.1.1.1'); c.on('error', (e) => res(e.code === 'EPERM')); c.on('connect', () => res(false)); } catch (e) { res(e.code === 'EPERM'); } });
    const { createVaultFirewallBinding } = await import(${JSON.stringify(path.join(FW, 'vault-binding.mjs'))});
    const { bundledBaseline } = await import(${JSON.stringify(path.join(FW, 'baseline.mjs'))});
    const { createKeyset } = await import(${JSON.stringify(path.join(FW, 'signing.mjs'))});
    const [vaultDir, cpFile, profileDir] = process.argv.slice(2);
    const b = createVaultFirewallBinding({ vaultDir, checkpointFile: cpFile });
    const store = b.policyStore({ profileDir, keyset: createKeyset({}), mode: 'production', fallbackBaseline: bundledBaseline });
    const applied = [];
    const adapter = { apply: (e) => applied.push(e.revisionTag), verify: () => ({ healthy: true }), pendingJournal: () => null };
    const r = store.restore({ adapter });
    process.stdout.write(JSON.stringify({ netDenied, restored: r.restored, source: r.source, revision: r.revision, anchor: r.anchor.state, applied: applied.length }));
  `);
  const argv = [script, w.v.dir, path.join(w.v.root, 'checkpoint', 'vault-checkpoint.json'), w.profileDir];
  const r = SANDBOX ? spawnSync('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)(deny network*)', process.execPath, ...argv], { encoding: 'utf8' })
    : spawnSync(process.execPath, argv, { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), { netDenied: true, restored: true, source: 'owner-edit', revision: base.policy.revision + 7, anchor: 'ok', applied: 1 });
});
