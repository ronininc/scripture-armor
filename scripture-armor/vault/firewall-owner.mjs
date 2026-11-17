// Vault <-> firewall policy store: local owner policy edits are authorized by the vault's owner
// signing keys (Ed25519 + ML-DSA-65, both must verify), not by a profile file key.
//
//   authorizeOwnerPolicyEdit(session, {policy, feed, grant}) -> ownerAuthorization for
//     policyStore.applyLocal({source:'owner-edit'}); needs an UNLOCKED vault and a fresh grant
//     (action 'owner-sign', purpose OWNER_POLICY_CONTEXT).
//   createVaultOwnerVerifier(getOwnerKeys) -> the store's verifyOwnerAuthorization hook. It only
//     needs the owner PUBLIC keys from the checkpoint-pinned manifest, so it works while the vault
//     is LOCKED (boot: the firewall re-verifies stored owner edits without an unlock).
// A proof by a revoked or superseded owner key is refused; restore() then falls back (M8).
// Payment state is not consulted anywhere here (lapse never affects enforcement or local edits).
import { canonicalJson, sha256hex } from './primitives.mjs';
import { verifyOwnerSignature } from './vault.mjs';

export const OWNER_POLICY_CONTEXT = 'firewall-owner-policy-edit/v1';

export function ownerPolicyPayload({ policy, feed }) {
  return canonicalJson({ schema: 'scripture-armor.owner-policy-edit/1', policySha256: sha256hex(Buffer.from(canonicalJson(policy))), feedSha256: sha256hex(Buffer.from(canonicalJson(feed))), revision: policy.revision });
}

export function authorizeOwnerPolicyEdit(session, { policy, feed, grant }) {
  const payload = ownerPolicyPayload({ policy, feed });
  const { sig, ownerFp } = session.ownerSign({ context: OWNER_POLICY_CONTEXT, payload: Buffer.from(payload), grant });
  return { authorizedBy: 'device-owner', method: 'vault-owner-signature', proof: { ownerFp, payload, sig } };
}

export function createVaultOwnerVerifier(getOwnerKeys) {
  return function verifyOwnerAuthorization({ policy, feed, ownerAuthorization }) {
    const proof = ownerAuthorization?.proof;
    if (!proof || typeof proof.payload !== 'string' || !proof.sig) return { ok: false, reason: 'owner-proof-missing' };
    let keys;
    try { keys = getOwnerKeys(); } catch (e) { return { ok: false, reason: `vault-unavailable:${String(e.message).slice(0, 80)}` }; }
    if ((keys.revokedFps || []).includes(proof.ownerFp)) return { ok: false, reason: 'owner-key-revoked' };
    if (proof.ownerFp !== keys.fp) return { ok: false, reason: 'owner-key-unknown' };
    let expected;
    try { expected = ownerPolicyPayload({ policy, feed }); } catch { return { ok: false, reason: 'policy-not-canonical' }; }
    if (expected !== proof.payload) return { ok: false, reason: 'policy-mismatch' };
    if (!verifyOwnerSignature(keys, OWNER_POLICY_CONTEXT, Buffer.from(proof.payload), proof.sig)) return { ok: false, reason: 'bad-signature' };
    return { ok: true };
  };
}
