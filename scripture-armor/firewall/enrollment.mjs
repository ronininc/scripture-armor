// Trusted-device enrollment. SEPARATE from the billing "installations" reservation.
//
// 1. A device keypair (Ed25519) is generated locally. The private key stays in the isolated
//    profile (dir 0700, file 0600) and never leaves the device.
//    PRODUCTION GAP: a file key is extractable by anything running as the user. Production
//    must use a non-exportable hardware-backed key (macOS Secure Enclave via CryptoKit
//    SecureEnclave.P256, Windows TPM via NCrypt/Platform Crypto Provider, Android Keystore
//    StrongBox, Linux TPM2). NOT implemented here.
// 2. The enrollment request is signed by the device key (proof of possession).
// 3. The issuer returns a signed enrollment certificate bound to the device key fingerprint.
// 4. The certificate is verified against the pinned issuer key set; revoked or expired
//    enrollment blocks new policy and updates (existing enforcement is NOT removed).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { keyFingerprint, publicKeyToB64, signEnvelope, verifyEnvelope } from './signing.mjs';
import { ensurePrivateDir, readPrivateJson, writePrivateJson, writePrivateText } from './profile-store.mjs';
import { currentRevocation, isRevoked, observeClock } from './trust.mjs';
import { fileDeviceKeyCustody } from './device-key-custody.mjs';

const KEY_DIR = 'device-key';
const KEY_FILE = 'device-ed25519.pem';
const CERT_FILE = 'enrollment-certificate.json';
// Written when the file key was moved into the v5 vault (explicit, owner-approved migration). While
// it exists, ensureDeviceKey() refuses to (re)generate a file key: a missing PEM must never silently
// become a NEW device identity (which would orphan the enrollment and every device-bound bundle).
export const MOVED_MARKER = 'MOVED-TO-VAULT.json';

/** Load or create the device key. Returns { fingerprint, publicKeyB64, keyStorage }. */
export function ensureDeviceKey(profileDir) {
  const dir = ensurePrivateDir(path.join(ensurePrivateDir(profileDir), KEY_DIR));
  const file = path.join(dir, KEY_FILE);
  let priv;
  if (fs.existsSync(path.join(dir, MOVED_MARKER))) throw Error('device-key-in-vault: this profile\'s device key was moved into the vault; use the vault custody (or roll the migration back)');
  if (fs.existsSync(file)) {
    const st = fs.lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile()) throw Error('device key must be a regular file');
    if ((st.mode & 0o077) !== 0) throw Error('device key permissions are too open (expected 0600)');
    priv = crypto.createPrivateKey(fs.readFileSync(file, 'utf8'));
  } else {
    const kp = crypto.generateKeyPairSync('ed25519');
    writePrivateText(file, kp.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    priv = kp.privateKey;
  }
  const pub = crypto.createPublicKey(priv);
  return Object.freeze({ fingerprint: keyFingerprint(pub), publicKeyB64: publicKeyToB64(pub), keyStorage: 'profile-file-0600 (NOT hardware-backed)' });
}

export function devicePrivateKey(profileDir) {
  return crypto.createPrivateKey(fs.readFileSync(path.join(profileDir, KEY_DIR, KEY_FILE), 'utf8'));
}

/** Sign a LOCAL record (e.g. an owner-authorized policy) with the device key. Offline, no server. */
export function signLocal(profileDir, kind, body) {
  ensureDeviceKey(profileDir);
  return signEnvelope({ kind, body, privateKey: devicePrivateKey(profileDir), keyId: 'device-local' });
}

/** Build an enrollment request signed by the device key. installationId links (not equals) billing. */
export function createEnrollmentRequest(profileDir, { installationId, nonce, wallNowMs, custody = null, signer = null }) {
  const c = custody || fileDeviceKeyCustody(profileDir);
  const key = c.publicKey();
  const body = { product: 'scripture-armor', deviceFingerprint: key.fingerprint, devicePublicKey: key.publicKeyB64,
    installationId: String(installationId || ''), nonce: String(nonce || ''), createdAt: Math.floor(wallNowMs / 1000) };
  return c.sign('enrollment-request', body, signer);
}

const CERT_KEYS = ['product', 'account', 'deviceFingerprint', 'enrollmentId', 'issuedAt', 'expiresAt', 'revocationEpoch'];

/**
 * Verify an enrollment certificate for THIS device.
 * Returns { state: 'enrolled'|'expired'|'revoked'|'invalid'|'clock-back'|'issuer-key-not-provisioned'|'none', reason, cert? }
 */
export function verifyEnrollmentCertificate(envelope, { profileDir, keyset, mode = 'production', wallNowMs, custody = null }) {
  if (!envelope) return { state: 'none', reason: 'not-enrolled' };
  const v = verifyEnvelope(envelope, { kind: 'enrollment-certificate', keyset, mode });
  if (!v.ok) return { state: v.reason === 'issuer-key-not-provisioned' ? 'issuer-key-not-provisioned' : 'invalid', reason: v.reason === 'bad-signature' ? 'tampered' : v.reason };
  const c = v.body;
  if (!CERT_KEYS.every((k) => k in c) || Object.keys(c).some((k) => !CERT_KEYS.includes(k)) || c.product !== 'scripture-armor'
    || ![c.issuedAt, c.expiresAt, c.revocationEpoch].every(Number.isSafeInteger) || typeof c.enrollmentId !== 'string') return { state: 'invalid', reason: 'malformed' };
  let key;
  try { key = (custody || fileDeviceKeyCustody(profileDir)).publicKey(); } catch (e) { return { state: 'invalid', reason: `device-key-unavailable:${String(e.message).split(':')[0]}` }; }
  if (c.deviceFingerprint !== key.fingerprint) return { state: 'invalid', reason: 'wrong-device' };
  const clock = observeClock(profileDir, wallNowMs);
  if (clock.state !== 'ok') return { state: 'clock-back', reason: clock.state, cert: c };
  const revoked = isRevoked(currentRevocation(profileDir), { deviceFingerprint: c.deviceFingerprint, enrollmentId: c.enrollmentId });
  if (revoked) return { state: 'revoked', reason: revoked, cert: c };
  if (Math.floor(wallNowMs / 1000) >= c.expiresAt) return { state: 'expired', reason: 'enrollment-expired', cert: c };
  return { state: 'enrolled', reason: 'ok', cert: c };
}

export function storeEnrollmentCertificate(profileDir, envelope) { writePrivateJson(path.join(profileDir, CERT_FILE), envelope); }
export function loadEnrollmentCertificate(profileDir) { const c = readPrivateJson(path.join(profileDir, CERT_FILE)); return c && !c.corrupt ? c : null; }

/**
 * Enrollment port for the first-install coordinator.
 * issuer: { enroll(requestEnvelope) -> certificateEnvelope }  (server; mock in tests)
 * In production there is no enrollment service and no issuer key: status is 'issuer-key-not-provisioned'.
 */
export function createEnrollmentPort({ profileDir, issuer, keyset, mode = 'production', clock, custody = null }) {
  const check = () => verifyEnrollmentCertificate(loadEnrollmentCertificate(profileDir), { profileDir, keyset, mode, wallNowMs: clock.wallNow(), custody });
  const result = (v) => v.state === 'enrolled'
    ? { enrolled: true, deviceBinding: v.cert.deviceFingerprint, evidenceRef: `enrollment:${v.cert.enrollmentId}`, method: keyset.test ? 'signed-certificate (TEST issuer)' : 'signed-certificate', expiresAt: v.cert.expiresAt }
    : { enrolled: false, reason: v.state === 'none' ? 'not-enrolled' : `enrollment-${v.state}`, detail: v.reason };
  return Object.freeze({
    async status() { return result(check()); },
    // signer: only for vault custody ({session, grant}); the owner approves the enrollment request.
    async enroll({ installationId, signer = null }) {
      const prior = check();
      // A revoked enrollment never authorizes a fresh enrollment from the same device state:
      // recovery is re-authentication + re-enrollment through the owner/support path.
      if (prior.state === 'revoked' || prior.state === 'clock-back') return result(prior);
      if (!keyset?.provisioned) return { enrolled: false, reason: 'enrollment-issuer-key-not-provisioned' };
      if (!issuer?.enroll) return { enrolled: false, reason: 'enrollment-unavailable' };
      let req;
      try { req = createEnrollmentRequest(profileDir, { installationId, nonce: crypto.randomBytes(16).toString('hex'), wallNowMs: clock.wallNow(), custody, signer }); } catch (e) { return { enrolled: false, reason: 'enrollment-device-key-locked', detail: String(e.message).slice(0, 160) }; }
      let cert;
      try { cert = await issuer.enroll(req); } catch (e) { return { enrolled: false, reason: e?.code === 'revoked' ? 'enrollment-revoked' : 'enrollment-unavailable' }; }
      const v = verifyEnrollmentCertificate(cert, { profileDir, keyset, mode, wallNowMs: clock.wallNow(), custody });
      if (v.state !== 'enrolled') return result(v);
      storeEnrollmentCertificate(profileDir, cert);
      return result(v);
    },
    deviceKey: () => (custody || fileDeviceKeyCustody(profileDir)).publicKey(),
  });
}
