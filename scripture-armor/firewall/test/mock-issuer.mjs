// =====================================================================================
//  MOCK ISSUER - NOT PRODUCTION.  TEST KEYS ARE GENERATED IN-PROCESS AND NEVER SAVED
//  AS A PRODUCTION KEY. Labelled TEST-ONLY in every key id and key-set label.
//  Stands in for the (not yet built) server-side enrollment / receipt / policy issuer so the
//  device-side verification paths can be exercised. Production code must never import this.
// =====================================================================================
import crypto from 'node:crypto';
import { createKeyset, publicKeyToB64, signEnvelope, verifyDeviceSigned, keyFingerprint, publicKeyFromB64 } from '../signing.mjs';

export const MOCK_ISSUER_LABEL = 'MOCK ISSUER - NOT PRODUCTION - TEST KEY GENERATED IN-PROCESS';

export function createMockIssuer({ now = () => Math.floor(Date.now() / 1000), account = 'test-account-1', keyId = 'TEST-ONLY-issuer-1' } = {}) {
  if (!keyId.startsWith('TEST-ONLY')) throw Error('mock issuer key ids must start with TEST-ONLY');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const sign = (kind, body) => signEnvelope({ kind, body, privateKey, keyId });
  const state = { enrollments: new Map(), revokedDevices: new Set(), revokedEnrollments: new Set(), revokedReceipts: new Set(), revokedPolicies: new Set(), epoch: 1, minimumReceiptEpoch: 0, seq: 0, policyRevision: 0 };
  const keysetJson = { keys: { [keyId]: { publicKey: publicKeyToB64(publicKey), label: MOCK_ISSUER_LABEL } }, test: true, label: MOCK_ISSUER_LABEL };

  return {
    label: MOCK_ISSUER_LABEL, keyId, state,
    /** The pinned key set a TEST device would carry. test:true -> refused in production mode. */
    keyset: () => createKeyset(keysetJson),
    keysetJson: () => structuredClone(keysetJson),
    /** Server side of trusted-device enrollment: verifies the device's proof of possession. */
    async enroll(request, { authorized = true, ttlSeconds = 30 * 86400 } = {}) {
      if (!authorized) throw Object.assign(Error('account not authorized'), { code: 'unauthorized' });
      const raw = JSON.parse(Buffer.from(request.payload, 'base64').toString('utf8'));
      const body = verifyDeviceSigned(request, raw?.body?.devicePublicKey);
      if (!body) throw Error('enrollment request signature invalid');
      if (keyFingerprint(publicKeyFromB64(body.devicePublicKey)) !== body.deviceFingerprint) throw Error('fingerprint mismatch');
      if (state.revokedDevices.has(body.deviceFingerprint)) throw Object.assign(Error('device revoked'), { code: 'revoked' });
      const enrollmentId = `TEST-enr-${++state.seq}`;
      state.enrollments.set(enrollmentId, body.deviceFingerprint);
      return sign('enrollment-certificate', { product: 'scripture-armor', account, deviceFingerprint: body.deviceFingerprint, enrollmentId, issuedAt: now(), expiresAt: now() + ttlSeconds, revocationEpoch: state.epoch });
    },
    receipt({ deviceFingerprint, plan = 'scripture-armor-monthly', notBefore = now() - 60, expiresAt = now() + 7 * 86400, receiptId = `TEST-rcpt-${++state.seq}`, revocationEpoch = state.epoch }) {
      return sign('entitlement-receipt', { product: 'scripture-armor', account, deviceFingerprint, plan, issuedAt: now(), notBefore, expiresAt, receiptId, issuerKeyId: keyId, revocationEpoch });
    },
    /** Server-side revision counter is monotonic per issuer. */
    policyBundle({ deviceFingerprint, policy, revision = null, bundleId = null }) {
      const rev = revision ?? Math.max(state.policyRevision + 1, policy.revision);
      state.policyRevision = Math.max(state.policyRevision, rev);
      return sign('policy-bundle', { product: 'scripture-armor', audience: 'scripture-armor.firewall-policy/2', bundleId: bundleId || `TEST-pol-${rev}`, deviceFingerprint, issuedAt: now(), policy: { ...policy, revision: rev } });
    },
    feed(feedJson) { return sign('blocklist-feed', feedJson); },
    revocationList({ epoch = ++state.epoch } = {}) {
      return sign('revocation-list', { product: 'scripture-armor', epoch, issuedAt: now(), minimumReceiptEpoch: state.minimumReceiptEpoch,
        revokedReceipts: [...state.revokedReceipts], revokedDevices: [...state.revokedDevices], revokedEnrollments: [...state.revokedEnrollments], revokedPolicies: [...state.revokedPolicies] });
    },
    /** For tamper tests: a different TEST key nobody pinned. */
    rogueSign(kind, body) { const k = crypto.generateKeyPairSync('ed25519').privateKey; return signEnvelope({ kind, body, privateKey: k, keyId }); },
  };
}
