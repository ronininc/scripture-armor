// Offline trust: server-signed, device-bound entitlement receipts; a signed, epoch-monotonic
// revocation list; and a persisted clock high-water mark (backward-clock detection).
//
// Distinctions the owner asked for:
//  - receipt EXPIRED            -> 'lapsed'  (nonpayment/term end): updates paused, enforcement kept
//  - receipt/device REVOKED     -> 'revoked' (security): no new enrollment/policy/updates, last
//                                  verified safe policy kept enforcing, user alerted
//  - tampered / wrong device / unknown key / malformed -> 'invalid' (never authorizes anything)
//  - clock moved backwards      -> 'clock-back' (never authorizes updates)
//  - no production issuer key   -> 'issuer-key-not-provisioned' (blocked; NO unsigned fallback)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { keyFingerprint, publicKeyToB64, verifyEnvelope } from './signing.mjs';
import { ensurePrivateDir, readPrivateJson, writePrivateJson } from './profile-store.mjs';

export const CLOCK_SKEW_MS = 5 * 60 * 1000;
const TRUST_FILE = 'trust-state.json';
const RECEIPT_FILE = 'entitlement-receipt.json';
const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const FPR = /^sha256:[0-9a-f]{64}$/;
const isInt = Number.isSafeInteger;

function loadTrust(profileDir) {
  ensurePrivateDir(profileDir);
  const t = readPrivateJson(path.join(profileDir, TRUST_FILE));
  if (!t || t.corrupt) return { highWaterWallMs: 0, revocation: null, corrupt: Boolean(t?.corrupt) };
  return t;
}
const saveTrust = (profileDir, t) => writePrivateJson(path.join(profileDir, TRUST_FILE), { highWaterWallMs: t.highWaterWallMs, revocation: t.revocation });

/**
 * Backward-clock detection. The high-water mark only moves forward. A clock more than
 * CLOCK_SKEW_MS behind the highest wall time ever observed is 'clock-back'.
 */
export function observeClock(profileDir, wallNowMs) {
  const t = loadTrust(profileDir);
  if (!isInt(wallNowMs)) return { state: 'clock-invalid' };
  if (wallNowMs + CLOCK_SKEW_MS < t.highWaterWallMs) return { state: 'clock-back', highWaterWallMs: t.highWaterWallMs };
  if (wallNowMs > t.highWaterWallMs) { t.highWaterWallMs = wallNowMs; saveTrust(profileDir, t); }
  return { state: 'ok', highWaterWallMs: t.highWaterWallMs };
}

function validRevocationBody(b) {
  const list = (v) => Array.isArray(v) && v.length <= 100000 && v.every((x) => typeof x === 'string' && x.length <= 160);
  // revokedIssuerKeys (optional, 2026-11-16 vault review M8): vendor signing keys that must no
  // longer be trusted. Bundles signed by them are refused, so restore() falls back to an older
  // bundle by an unrevoked key, or to the bundled baseline (never to attacker-authored policy).
  return b && b.product === 'scripture-armor' && isInt(b.epoch) && b.epoch >= 1 && isInt(b.issuedAt) && isInt(b.minimumReceiptEpoch)
    && list(b.revokedReceipts) && list(b.revokedDevices) && list(b.revokedEnrollments) && list(b.revokedPolicies)
    && (b.revokedIssuerKeys === undefined || list(b.revokedIssuerKeys))
    && Object.keys(b).every((k) => ['product', 'epoch', 'issuedAt', 'minimumReceiptEpoch', 'revokedReceipts', 'revokedDevices', 'revokedEnrollments', 'revokedPolicies', 'revokedIssuerKeys'].includes(k));
}

/**
 * Accept a signed revocation list. Epochs are monotonic: an older list (rollback/replay) is refused.
 * Returns {accepted, reason?, epoch}.
 */
export function acceptRevocationList(profileDir, envelope, { keyset, mode }) {
  const v = verifyEnvelope(envelope, { kind: 'revocation-list', keyset, mode });
  if (!v.ok) return { accepted: false, reason: v.reason };
  if (!validRevocationBody(v.body)) return { accepted: false, reason: 'malformed' };
  const t = loadTrust(profileDir);
  const current = t.revocation?.epoch || 0;
  if (v.body.epoch < current) return { accepted: false, reason: 'revocation-epoch-rollback', epoch: current };
  t.revocation = v.body; saveTrust(profileDir, t);
  return { accepted: true, epoch: v.body.epoch };
}

export function currentRevocation(profileDir) { return loadTrust(profileDir).revocation; }

export function isRevoked(rev, { receiptId, deviceFingerprint, enrollmentId, policyId, issuerKeyId } = {}) {
  if (!rev) return null;
  if (issuerKeyId && (rev.revokedIssuerKeys || []).includes(issuerKeyId)) return 'issuer-key-revoked';
  if (deviceFingerprint && rev.revokedDevices.includes(deviceFingerprint)) return 'device-revoked';
  if (enrollmentId && rev.revokedEnrollments.includes(enrollmentId)) return 'enrollment-revoked';
  if (receiptId && rev.revokedReceipts.includes(receiptId)) return 'receipt-revoked';
  if (policyId && rev.revokedPolicies.includes(policyId)) return 'policy-revoked';
  return null;
}

/**
 * The SKU an Armor entitlement receipt must carry in its signed `plan` claim. It is the CRM SKU catalog's
 * Scripture Armor entry (crm worker/sku-catalog.ts `sku: 'scripture-armor'`, skuStatus 'proposed' — the owner has
 * not ruled the SKU id yet). A receipt for any other SKU is 'invalid' (reason 'wrong-sku') on every path:
 * online client, firewall offline restart and Little Brother.
 */
export const ARMOR_ENTITLEMENT_SKU = 'scripture-armor';

const RECEIPT_KEYS = ['product', 'account', 'deviceFingerprint', 'plan', 'issuedAt', 'notBefore', 'expiresAt', 'receiptId', 'issuerKeyId', 'revocationEpoch'];

/**
 * Verify an entitlement receipt offline.
 * Returns { state, reason, receipt? } where state is one of:
 *  'valid' | 'lapsed' | 'revoked' | 'invalid' | 'clock-back' | 'not-yet-valid' | 'issuer-key-not-provisioned' | 'none'
 */
export function verifyReceipt(envelope, { keyset, mode = 'production', deviceFingerprint, wallNowMs, profileDir }) {
  if (!envelope) return { state: 'none', reason: 'no-receipt' };
  const v = verifyEnvelope(envelope, { kind: 'entitlement-receipt', keyset, mode });
  if (!v.ok) return { state: v.reason === 'issuer-key-not-provisioned' ? 'issuer-key-not-provisioned' : 'invalid', reason: v.reason === 'bad-signature' ? 'tampered' : v.reason };
  const r = v.body;
  if (!Object.keys(r).every((k) => RECEIPT_KEYS.includes(k)) || !RECEIPT_KEYS.every((k) => k in r)) return { state: 'invalid', reason: 'malformed' };
  if (r.product !== 'scripture-armor' || !ID.test(r.account) || !FPR.test(r.deviceFingerprint) || !ID.test(r.plan) || !ID.test(r.receiptId)
    || ![r.issuedAt, r.notBefore, r.expiresAt, r.revocationEpoch].every(isInt) || r.notBefore > r.expiresAt || r.issuedAt > r.expiresAt) return { state: 'invalid', reason: 'malformed' };
  if (r.issuerKeyId !== v.keyId) return { state: 'invalid', reason: 'issuer-key-mismatch' };
  if (r.plan !== ARMOR_ENTITLEMENT_SKU) return { state: 'invalid', reason: 'wrong-sku' };
  if (r.deviceFingerprint !== deviceFingerprint) return { state: 'invalid', reason: 'wrong-device' };
  const clock = observeClock(profileDir, wallNowMs);
  if (clock.state !== 'ok') return { state: 'clock-back', reason: clock.state, receipt: r };
  const rev = currentRevocation(profileDir);
  const revoked = isRevoked(rev, { receiptId: r.receiptId, deviceFingerprint: r.deviceFingerprint });
  if (revoked) return { state: 'revoked', reason: revoked, receipt: r };
  if (rev && r.revocationEpoch < rev.minimumReceiptEpoch) return { state: 'revoked', reason: 'receipt-epoch-superseded', receipt: r };
  const now = Math.floor(wallNowMs / 1000), skew = CLOCK_SKEW_MS / 1000;
  if (now + skew < r.notBefore) return { state: 'not-yet-valid', reason: 'not-yet-valid', receipt: r };
  if (now - skew >= r.expiresAt) return { state: 'lapsed', reason: 'receipt-expired', receipt: r };
  return { state: 'valid', reason: 'ok', receipt: r };
}

const DEVICE_KEY = path.join('device-key', 'device-ed25519.pem');
const MOVED_MARKER = path.join('device-key', 'MOVED-TO-VAULT.json');

/**
 * Read-only: this profile's device (install) key fingerprint — the install binding every entitlement receipt is
 * checked against. Never creates a key (enrollment.ensureDeviceKey does), so a check never mints a new install
 * identity. Same file rules as the firewall: regular file, 0600, not a link.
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

export function storeReceipt(profileDir, envelope) { writePrivateJson(path.join(profileDir, RECEIPT_FILE), envelope); }
export function loadReceipt(profileDir) { const r = readPrivateJson(path.join(profileDir, RECEIPT_FILE)); return r && !r.corrupt ? r : null; }
