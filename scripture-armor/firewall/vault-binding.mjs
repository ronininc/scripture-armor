// Firewall <-> v5 vault binding: ONE vault holds the firewall's secrets and its rollback anchors.
//
//   deviceKey      : vault custody of the Ed25519 device key (device-key-custody.mjs)
//   ownerVerifier  : owner policy edits must carry a vault owner signature (Ed25519 AND ML-DSA-65)
//   policyAnchor   : the policy revision/digest/revocation-epoch high-water mark, a public record in
//                    the vault's signed, MACed, checkpointed manifest
//   writeAnchor()  : record the store's current verified policy as the new anchor (unlocked session +
//                    fresh 'record' grant). Call after every owner edit, and at unlock after unattended
//                    vendor updates (the anchor lags until then: 'anchor-behind').
//
// Everything that runs at boot (restore, status) uses only openVault() in LOCKED mode: no passphrase,
// no network, no server, no account or payment state. The vault is local files + a local checkpoint.
import { openVault, UNPINNED } from '../vault/vault.mjs';
import { createFileCheckpoint } from '../vault/checkpoint.mjs';
import { createVaultOwnerVerifier } from '../vault/firewall-owner.mjs';
import { vaultDeviceKeyCustody } from './device-key-custody.mjs';
import { createPolicyStore } from './policy-store.mjs';

export const POLICY_ANCHOR_RECORD = 'firewall.policy-anchor';

function validAnchor(a) {
  return a && a.schema === 'scripture-armor.policy-anchor/1' && Number.isSafeInteger(a.revision) && /^[0-9a-f]{64}$/.test(a.digest || '')
    && Number.isSafeInteger(a.revocationEpoch) && typeof a.source === 'string';
}

/**
 * vaultDir: absolute; checkpoint: a checkpoint object OR checkpointFile (absolute path, software tier).
 */
// pin: the expected { vaultId, ownerFp } from the pin store (vault/pin-store.mjs). The firewall layer is NOT yet
// wired to the pin store (F-4 follow-up, vault/F4-APPROVAL-OPTIONS.md): until it is, callers pass nothing and the
// owner verifier runs explicitly UNPINNED (the pre-F-4 behaviour, now visible instead of implicit).
export function createVaultFirewallBinding({ vaultDir, checkpoint = null, checkpointFile = null, pin = UNPINNED }) {
  const cp = checkpoint || createFileCheckpoint(checkpointFile);
  const getVault = () => {
    const v = openVault({ dir: vaultDir, checkpoint: cp, pin }); // throws on rollback / tamper / missing checkpoint / pin mismatch
    if (v.status().state === 'absent') throw Error('vault-absent');
    return v;
  };
  const policyAnchor = Object.freeze({
    read() {
      const a = getVault().record(POLICY_ANCHOR_RECORD);
      if (a === null) return null;
      if (!validAnchor(a)) throw Error('policy-anchor-invalid');
      return a;
    },
  });
  const deviceKey = vaultDeviceKeyCustody({ getVault });
  const ownerVerifier = createVaultOwnerVerifier(() => getVault().ownerPublicKeys());
  return Object.freeze({
    getVault, deviceKey, ownerVerifier, policyAnchor, checkpoint: cp,
    /** A policy store bound to this vault (device key, owner verifier, anchor). */
    // Never throws at boot: if the vault cannot be opened (rolled back / tampered), the fingerprint is
    // unknown, nothing stored verifies, and restore() enforces the bundled baseline with an alert.
    policyStore: (opts) => {
      let fp = opts.deviceFingerprint ?? null;
      if (fp === null) { try { fp = deviceKey.publicKey().fingerprint; } catch { fp = null; } }
      return createPolicyStore({ ...opts, deviceFingerprint: fp, deviceKey, verifyOwnerAuthorization: ownerVerifier, policyAnchor });
    },
    writeAnchor(session, store, grant) {
      const value = store.anchorCandidate();
      if (!value) throw Error('policy-anchor: no verified current policy to anchor');
      session.setRecord({ name: POLICY_ANCHOR_RECORD, value, grant });
      return value;
    },
  });
}
