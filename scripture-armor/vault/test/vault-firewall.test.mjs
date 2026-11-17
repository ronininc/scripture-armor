// Vault <-> firewall policy store integration: owner policy edits signed by the vault owner keys,
// revoked owner key -> stored edit no longer trusted -> older verified policy; revoked VENDOR key
// -> bundled-baseline fallback (M8); payment lapse never affects unlock or enforcement.
// Fake adapter (SIMULATION: no kernel firewall is touched).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { createPolicyStore } from '../../firewall/policy-store.mjs';
import { bundledBaseline } from '../../firewall/baseline.mjs';
import { ensureDeviceKey } from '../../firewall/enrollment.mjs';
import { acceptRevocationList } from '../../firewall/trust.mjs';
import { createKeyset, publicKeyToB64, signEnvelope } from '../../firewall/signing.mjs';
import { entitlementPermissions } from '../../firewall/entitlement.mjs';
import { authorizeOwnerPolicyEdit, createVaultOwnerVerifier, OWNER_POLICY_CONTEXT } from '../firewall-owner.mjs';
import { openVault, UNPINNED } from '../vault.mjs';
import { PASS, tmp, newVault } from './helpers.mjs';

function fakeAdapter() {
  const a = { applied: [], current: null };
  a.apply = (e) => { a.applied.push(e.revisionTag); a.current = e.revisionTag; return { healthy: true }; };
  a.verify = (e) => ({ healthy: a.current === e.revisionTag, revisionTag: a.current });
  a.remove = () => { a.current = null; };
  a.pendingJournal = () => null;
  return a;
}
const base = bundledBaseline();
const edit = (rev) => ({ policy: { ...base.policy, revision: rev }, feed: base.feed, source: 'owner-edit' });

function setup(t) {
  const v = newVault(t);
  const profileDir = path.join(tmp(t), 'profile');
  const dev = ensureDeviceKey(profileDir);
  const verifier = createVaultOwnerVerifier(() => openVault({ dir: v.dir, checkpoint: v.cp, pin: UNPINNED }).ownerPublicKeys());
  return { v, profileDir, dev, verifier };
}

test('owner policy edit: vault hybrid signature required; tampered or unsigned edits refused; works with the vault LOCKED at boot', async (t) => {
  const { v, profileDir, dev, verifier } = setup(t);
  const store = createPolicyStore({ profileDir, keyset: createKeyset({}), mode: 'production', deviceFingerprint: dev.fingerprint, verifyOwnerAuthorization: verifier, fallbackBaseline: bundledBaseline });
  const a = fakeAdapter();
  assert.equal((await store.applyLocal(base, { adapter: a })).applied, true);
  const plain = await store.applyLocal(edit(base.policy.revision + 1), { adapter: a, ownerAuthorization: { authorizedBy: 'device-owner', method: 'os-admin-prompt' } });
  assert.equal(plain.reason, 'owner-authorization-invalid:owner-proof-missing', 'with the vault hook, an OS-prompt claim alone is not enough');
  const s = v.open().unlock({ passphrase: PASS });
  const e = edit(base.policy.revision + 1);
  const grant = () => s.authorize({ action: 'owner-sign', purpose: OWNER_POLICY_CONTEXT, passphrase: PASS });
  const auth = authorizeOwnerPolicyEdit(s, { policy: e.policy, feed: e.feed, grant: grant() });
  const other = edit(base.policy.revision + 2);
  assert.equal((await store.applyLocal(other, { adapter: a, ownerAuthorization: auth })).reason, 'owner-authorization-invalid:policy-mismatch', 'a signature for one policy cannot authorize another');
  const forged = { ...auth, proof: { ...auth.proof, sig: { ...auth.proof.sig, mldsa65: auth.proof.sig.ed25519 } } };
  assert.equal((await store.applyLocal(e, { adapter: a, ownerAuthorization: forged })).reason, 'owner-authorization-invalid:bad-signature', 'Ed25519 alone is not enough');
  const ok = await store.applyLocal(e, { adapter: a, ownerAuthorization: auth });
  assert.equal(ok.applied, true);
  s.lock();
  const boot = store.restore({ adapter: fakeAdapter() }); // vault locked; verifier uses pinned public keys
  assert.equal(boot.restored, true); assert.equal(boot.source, 'owner-edit'); assert.equal(boot.revision, base.policy.revision + 1);
});

test('compromised owner key: after rotation the stored edit signed by the revoked key is no longer trusted; enforcement falls back to the previous verified policy', async (t) => {
  const { v, profileDir, dev, verifier } = setup(t);
  const store = createPolicyStore({ profileDir, keyset: createKeyset({}), deviceFingerprint: dev.fingerprint, verifyOwnerAuthorization: verifier, fallbackBaseline: bundledBaseline });
  const a = fakeAdapter();
  await store.applyLocal(base, { adapter: a });
  const s = v.open().unlock({ passphrase: PASS });
  const e = edit(base.policy.revision + 1);
  const auth = authorizeOwnerPolicyEdit(s, { policy: e.policy, feed: e.feed, grant: s.authorize({ action: 'owner-sign', purpose: OWNER_POLICY_CONTEXT, passphrase: PASS }) });
  await store.applyLocal(e, { adapter: a, ownerAuthorization: auth });
  s.rotateOwnerKeys({ grant: s.authorize({ action: 'rotate', purpose: 'owner-keys', passphrase: PASS }) });
  const r = store.restore({ adapter: fakeAdapter() });
  assert.equal(r.restored, true);
  assert.equal(r.slot, 'previous'); assert.equal(r.source, 'bundled-baseline');
  assert.equal(r.currentProblem, 'owner-authorization-invalid:owner-key-revoked');
  // replaying the old authorization for a new edit is refused too
  const replay = await store.applyLocal(e, { adapter: a, ownerAuthorization: auth });
  assert.equal(replay.reason, 'owner-authorization-invalid:owner-key-revoked');
  // and an expired grant cannot produce a new signature
  let clock = 1_900_000_000_000;
  const s2 = openVault({ dir: v.dir, checkpoint: v.cp, now: () => clock, pin: UNPINNED }).unlock({ passphrase: PASS });
  const g = s2.authorize({ action: 'owner-sign', purpose: OWNER_POLICY_CONTEXT, passphrase: PASS, ttlMs: 500 });
  clock += 501;
  assert.throws(() => authorizeOwnerPolicyEdit(s2, { policy: e.policy, feed: e.feed, grant: g }), /authorization-expired/);
});

test('M8: a revoked VENDOR signing key -> its bundles are refused and restore enforces the bundled baseline offline', async (t) => {
  const profileDir = path.join(tmp(t), 'profile');
  const dev = ensureDeviceKey(profileDir);
  const k1 = crypto.generateKeyPairSync('ed25519'), k2 = crypto.generateKeyPairSync('ed25519');
  const keyset = createKeyset({ test: true, label: 'TEST-ONLY vault suite', keys: { 'TEST-ONLY-k1': { publicKey: publicKeyToB64(k1.publicKey) }, 'TEST-ONLY-k2': { publicKey: publicKeyToB64(k2.publicKey) } } });
  const sign = (kind, body, priv, keyId) => signEnvelope({ kind, body, privateKey: priv, keyId });
  const feed = sign('blocklist-feed', base.feed, k1.privateKey, 'TEST-ONLY-k1');
  const bundle = sign('policy-bundle', { product: 'scripture-armor', audience: 'scripture-armor.firewall-policy/2', bundleId: 'TEST-pol-k1', deviceFingerprint: dev.fingerprint, issuedAt: 1, policy: { ...base.policy, revision: base.policy.revision + 5 } }, k1.privateKey, 'TEST-ONLY-k1');
  const mk = (fallbackBaseline) => createPolicyStore({ profileDir, keyset, mode: 'test', deviceFingerprint: dev.fingerprint, fallbackBaseline });
  const a = fakeAdapter();
  assert.equal((await mk(null).update({ bundle, feed }, { adapter: a, permissions: entitlementPermissions('active') })).applied, true);
  const rev = sign('revocation-list', { product: 'scripture-armor', epoch: 2, issuedAt: 2, minimumReceiptEpoch: 0, revokedReceipts: [], revokedDevices: [], revokedEnrollments: [], revokedPolicies: [], revokedIssuerKeys: ['TEST-ONLY-k1'] }, k2.privateKey, 'TEST-ONLY-k2');
  assert.equal(acceptRevocationList(profileDir, rev, { keyset, mode: 'test' }).accepted, true);
  const without = mk(null).restore({ adapter: fakeAdapter() });
  assert.equal(without.restored, false, 'without a fallback nothing verified is left (the gap M8 describes)');
  assert.match(without.reason, /issuer-key-revoked/);
  const b = fakeAdapter();
  const r = mk(bundledBaseline).restore({ adapter: b });
  assert.equal(r.restored, true); assert.equal(r.slot, 'bundled-baseline-fallback'); assert.equal(r.alert, 'stored-policy-not-trusted-baseline-enforced');
  assert.equal(r.revision, base.policy.revision); assert.equal(b.current, r.revisionTag);
  // a new bundle signed by the revoked key is refused even with a current entitlement
  const again = sign('policy-bundle', { product: 'scripture-armor', audience: 'scripture-armor.firewall-policy/2', bundleId: 'TEST-pol-k1b', deviceFingerprint: dev.fingerprint, issuedAt: 3, policy: { ...base.policy, revision: base.policy.revision + 9 } }, k1.privateKey, 'TEST-ONLY-k1');
  assert.equal((await mk(bundledBaseline).update({ bundle: again, feed }, { adapter: b, permissions: entitlementPermissions('active') })).reason, 'issuer-key-revoked');
});

test('payment lapse: vault unlock, release, owner edits and enforcement are unaffected; only vendor updates pause', async (t) => {
  const { v, profileDir, dev, verifier } = setup(t);
  const lapsed = entitlementPermissions('lapsed');
  assert.equal(lapsed.mayReceiveUpdates, false);
  const store = createPolicyStore({ profileDir, keyset: createKeyset({}), deviceFingerprint: dev.fingerprint, verifyOwnerAuthorization: verifier, fallbackBaseline: bundledBaseline });
  const a = fakeAdapter();
  await store.applyLocal(base, { adapter: a });
  const s = v.open().unlock({ passphrase: PASS });
  const e = edit(base.policy.revision + 1);
  const auth = authorizeOwnerPolicyEdit(s, { policy: e.policy, feed: e.feed, grant: s.authorize({ action: 'owner-sign', purpose: OWNER_POLICY_CONTEXT, passphrase: PASS }) });
  assert.equal((await store.applyLocal(e, { adapter: a, ownerAuthorization: auth })).applied, true, 'owner edit under a lapsed entitlement');
  assert.equal(store.restore({ adapter: fakeAdapter() }).restored, true, 'enforcement restored under a lapsed entitlement');
  const upd = await store.update({ bundle: {}, feed: {} }, { adapter: a, permissions: lapsed });
  assert.match(upd.reason, /updates-not-permitted:lapsed/, 'vendor updates are what pauses');
});
