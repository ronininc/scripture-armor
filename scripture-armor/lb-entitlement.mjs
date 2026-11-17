// lb-entitlement.mjs — Little Brother's entitlement gate (2026-11-17). Armor is the paid product; Little Brother is
// one of its capabilities. Every LB entry point that runs a tool or returns findings calls checkLbEntitlement() FIRST
// (lb-engine.mjs run(), lb-host.mjs runLbAssessment()/CLI and the governed-module bridge's lookups).
//
// What it verifies — using Armor's OWN offline verifier, not a new one:
//   firewall/trust.mjs verifyReceipt(): a server-signed `entitlement-receipt` envelope (firewall/signing.mjs, Ed25519
//   over canonical JSON) against the PINNED issuer key set from lb-trust-anchor.mjs, bound to THIS install's device key
//   fingerprint, with the existing freshness rules: notBefore/expiresAt with the 5-minute skew, the persisted clock
//   high-water mark (backward clock = refused), and the signed revocation list / minimum receipt epoch.
//   The receipt and device key are the ones the firewall uses, in Armor's profile directory
//   (<identityDir>/firewall: device-key/device-ed25519.pem, entitlement-receipt.json, trust-state.json + trust-anchor.json).
//
// Since the 2026-11-17 signed-entitlement pass the ONLINE check (entitlement-client.mjs verifyArmorEntitlement) accepts
// only this same signed receipt and stores it in the same profile; this gate reads it through
// entitlement-client.mjs storedArmorEntitlement(), so LB, the dashboard and the firewall's offline path agree.
//
// Inputs a caller controls: only WHICH Armor profile directory (absolute). It cannot pass a key set, a verify mode,
// a lapse policy, a device fingerprint or a "skip" flag; those come from lb-trust-anchor.mjs and the profile itself.
// The device fingerprint is derived from the profile's own device key file; a receipt for another install fails as
// 'wrong-device'. Vault-held device keys (MOVED-TO-VAULT.json) are not readable without an unlocked vault session, so
// LB refuses them by name rather than trusting a caller-supplied fingerprint (reported gap).
import { storedArmorEntitlement } from './entitlement-client.mjs';
import { readDeviceIdentity } from './firewall/trust.mjs';
import { LB_LAPSE_POLICY, LB_TRUST_ANCHOR_LABEL } from './lb-trust-anchor.mjs';

export const LB_CAPABILITY = 'scripture-armor.little-brother';
export const LB_ENTITLEMENT_SCHEMA = 'scripture-armor.lb-entitlement/1';
export const LB_LAPSE_POLICIES = Object.freeze(['refuse-new-assessments', 'allow-new-assessments']);
export { LB_LAPSE_POLICY };


const NOTICE = {
  lapsed: 'Scripture Armor membership lapsed: new Little Brother assessments are paused until renewal. Vault and firewall protection already running keep running on their last verified rules.',
  revoked: 'This device, its receipt or its enrollment was revoked: Little Brother is unavailable. Re-authenticate and re-enroll, or contact Ronin Inc support.',
  none: 'No Scripture Armor entitlement receipt on this install: sign in to Scripture Armor and verify the membership.',
  'issuer-key-not-provisioned': 'This Scripture Armor build has no production entitlement issuer key, so no entitlement can be verified: Little Brother is unavailable in this build.',
  'clock-back': 'The device clock moved backwards: the membership cannot be verified. Fix the date and time.',
  'not-yet-valid': 'The entitlement receipt is not valid yet (check the device clock).',
  invalid: 'The entitlement proof did not verify for this install.',
  'no-device-key': 'This install has no Scripture Armor device key yet: complete Scripture Armor setup first.',
  'device-key-in-vault': 'This install\'s device key is held in the vault; Little Brother cannot read its public record without an unlocked vault session yet.',
};

/** Read-only device (install) identity; lives in firewall/trust.mjs, re-exported for lb-scope.mjs. */
export { readDeviceIdentity };

/**
 * Pure decision from a verifyReceipt() result (or a device-identity failure). Exported so the lapse switch can be
 * tested on both settings; production callers never pass lapsePolicy — checkLbEntitlement uses the pinned one.
 */
export function lbAccessDecision(result, { lapsePolicy = LB_LAPSE_POLICY } = {}) {
  if (!LB_LAPSE_POLICIES.includes(lapsePolicy)) throw new Error(`unknown LB lapse policy ${lapsePolicy}`);
  const state = result?.state ?? 'invalid';
  const reason = result?.reason ?? state;
  const r = result?.receipt;
  const base = { schema: LB_ENTITLEMENT_SCHEMA, capability: LB_CAPABILITY, state, reason, lapsePolicy,
    receipt: r ? { receiptId: r.receiptId, plan: r.plan, notBefore: r.notBefore, expiresAt: r.expiresAt, revocationEpoch: r.revocationEpoch } : null,
    // A lapse/revocation refusal here never stops running vault/firewall protection; this gate only governs LB.
    protectionUnaffected: true };
  if (state === 'valid') return Object.freeze({ ...base, allowed: true, kind: 'current', notice: null });
  if (state === 'lapsed') {
    const allowed = lapsePolicy === 'allow-new-assessments';
    return Object.freeze({ ...base, allowed, kind: 'lapse', notice: allowed ? 'Scripture Armor membership lapsed: Little Brother still runs under the allow-new-assessments policy. Renew to keep improvements.' : NOTICE.lapsed });
  }
  const kind = state === 'revoked' ? 'security-revocation' : 'unverifiable';
  return Object.freeze({ ...base, allowed: false, kind, notice: NOTICE[state] ?? NOTICE.invalid });
}

/**
 * THE gate. profileDir = Armor's profile directory for this install (default for a host: <identityDir>/firewall).
 * Returns a frozen decision { allowed, state, reason, kind, notice, receipt, deviceFingerprint, trustAnchor, ... }.
 * Never throws. Writes nothing except what verifyReceipt itself maintains (the clock high-water mark).
 */
export function checkLbEntitlement({ profileDir, now = Date.now() } = {}) {
  // The SAME stored receipt, verifier and pinned anchor as the online membership check (entitlement-client.mjs).
  const v = storedArmorEntitlement({ profileDir, now: Math.floor(now) });
  return Object.freeze({ ...lbAccessDecision(v), deviceFingerprint: v.deviceFingerprint, trustAnchor: LB_TRUST_ANCHOR_LABEL, checkedAt: now });
}

/** The part of a decision that is safe to show a caller / put in an event (no key material). */
export function publicEntitlementView(d) {
  return d ? { schema: d.schema, capability: d.capability, allowed: d.allowed, state: d.state, kind: d.kind, reason: d.reason, lapsePolicy: d.lapsePolicy,
    expiresAt: d.receipt?.expiresAt ?? null, plan: d.receipt?.plan ?? null, notice: d.notice, trustAnchor: d.trustAnchor, protectionUnaffected: true } : null;
}
