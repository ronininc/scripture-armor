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
//   (<identityDir>/firewall: device-key/device-ed25519.pem, entitlement-receipt.json, trust-state.json).
//
// Why not entitlement-client.mjs: that is the ONLINE check (HTTPS to ronininc.org, account cookie). Its JSON answer is
// not signed, so a local caller could fabricate one; it cannot serve as proof at a local boundary. It remains the
// path the firewall's online lease uses; the signed receipt is what the issuer hands back for offline proof.
//
// Inputs a caller controls: only WHICH Armor profile directory (absolute). It cannot pass a key set, a verify mode,
// a lapse policy, a device fingerprint or a "skip" flag; those come from lb-trust-anchor.mjs and the profile itself.
// The device fingerprint is derived from the profile's own device key file; a receipt for another install fails as
// 'wrong-device'. Vault-held device keys (MOVED-TO-VAULT.json) are not readable without an unlocked vault session, so
// LB refuses them by name rather than trusting a caller-supplied fingerprint (reported gap).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { keyFingerprint, publicKeyToB64 } from './firewall/signing.mjs';
import { loadReceipt, verifyReceipt } from './firewall/trust.mjs';
import { LB_ISSUER_KEYSET, LB_LAPSE_POLICY, LB_TRUST_ANCHOR_LABEL, LB_VERIFY_MODE } from './lb-trust-anchor.mjs';

export const LB_CAPABILITY = 'scripture-armor.little-brother';
export const LB_ENTITLEMENT_SCHEMA = 'scripture-armor.lb-entitlement/1';
export const LB_LAPSE_POLICIES = Object.freeze(['refuse-new-assessments', 'allow-new-assessments']);
export { LB_LAPSE_POLICY };

const DEVICE_KEY = path.join('device-key', 'device-ed25519.pem');
const MOVED_MARKER = path.join('device-key', 'MOVED-TO-VAULT.json');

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

/**
 * Read-only: this profile's device key fingerprint. Never creates a key (unlike enrollment.ensureDeviceKey), so a
 * check never mints a new install identity. Same file rules as the firewall: regular file, 0600, not a link.
 */
export function readDeviceIdentity(profileDir) {
  if (!path.isAbsolute(profileDir || '')) return { ok: false, state: 'invalid', reason: 'profile-dir-must-be-absolute' };
  if (fs.existsSync(path.join(profileDir, MOVED_MARKER))) return { ok: false, state: 'device-key-in-vault', reason: 'device-key-in-vault' };
  const file = path.join(profileDir, DEVICE_KEY);
  let st; try { st = fs.lstatSync(file); } catch { return { ok: false, state: 'no-device-key', reason: 'no-device-key' }; }
  if (st.isSymbolicLink() || !st.isFile()) return { ok: false, state: 'invalid', reason: 'device-key-not-a-regular-file' };
  if ((st.mode & 0o077) !== 0) return { ok: false, state: 'invalid', reason: 'device-key-permissions-too-open' };
  try {
    const pub = crypto.createPublicKey(crypto.createPrivateKey(fs.readFileSync(file, 'utf8')));
    return { ok: true, fingerprint: keyFingerprint(pub), publicKeyB64: publicKeyToB64(pub) };
  } catch { return { ok: false, state: 'invalid', reason: 'device-key-unreadable' }; }
}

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
  try {
    const dev = readDeviceIdentity(profileDir);
    if (!dev.ok) return Object.freeze({ ...lbAccessDecision({ state: dev.state, reason: dev.reason }), deviceFingerprint: null, trustAnchor: LB_TRUST_ANCHOR_LABEL, checkedAt: now });
    let envelope = null;
    try { envelope = loadReceipt(profileDir); } catch { return Object.freeze({ ...lbAccessDecision({ state: 'invalid', reason: 'receipt-not-a-regular-file' }), deviceFingerprint: dev.fingerprint, trustAnchor: LB_TRUST_ANCHOR_LABEL, checkedAt: now }); }
    const v = verifyReceipt(envelope, { keyset: LB_ISSUER_KEYSET, mode: LB_VERIFY_MODE, deviceFingerprint: dev.fingerprint, wallNowMs: Math.floor(now), profileDir });
    return Object.freeze({ ...lbAccessDecision(v), deviceFingerprint: dev.fingerprint, trustAnchor: LB_TRUST_ANCHOR_LABEL, checkedAt: now });
  } catch (error) {
    return Object.freeze({ ...lbAccessDecision({ state: 'invalid', reason: `entitlement-check-failed: ${String(error?.message || error).slice(0, 120)}` }), deviceFingerprint: null, trustAnchor: LB_TRUST_ANCHOR_LABEL, checkedAt: now });
  }
}

/** The part of a decision that is safe to show a caller / put in an event (no key material). */
export function publicEntitlementView(d) {
  return d ? { schema: d.schema, capability: d.capability, allowed: d.allowed, state: d.state, kind: d.kind, reason: d.reason, lapsePolicy: d.lapsePolicy,
    expiresAt: d.receipt?.expiresAt ?? null, plan: d.receipt?.plan ?? null, notice: d.notice, trustAnchor: d.trustAnchor, protectionUnaffected: true } : null;
}
