// Offline receipts, revocation lists, clock guard, trusted-device enrollment.
// TEST keys only (mock issuer, NOT PRODUCTION). Isolated temp profiles. No network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tempProfile } from './fakes.mjs';
import { createMockIssuer, MOCK_ISSUER_LABEL } from './mock-issuer.mjs';
import { PRODUCTION_ISSUER_KEYSET, verifyEnvelope, canonicalJson } from '../signing.mjs';
import { verifyReceipt, acceptRevocationList, storeReceipt, loadReceipt, observeClock } from '../trust.mjs';
import { ensureDeviceKey, createEnrollmentPort, verifyEnrollmentCertificate, loadEnrollmentCertificate } from '../enrollment.mjs';

const T = 1_800_000_000; // seconds
const ms = (s) => s * 1000;
const setup = (t) => {
  const dir = tempProfile(t);
  const issuer = createMockIssuer({ now: () => T });
  const dev = ensureDeviceKey(dir);
  return { dir, issuer, dev, keyset: issuer.keyset(), opts: { keyset: issuer.keyset(), mode: 'test', deviceFingerprint: dev.fingerprint, profileDir: dir } };
};

test('mock issuer is labelled NOT PRODUCTION and its TEST key set is refused in production mode', (t) => {
  const { issuer, dev } = setup(t);
  assert.match(MOCK_ISSUER_LABEL, /NOT PRODUCTION/);
  assert.match(issuer.keyId, /^TEST-ONLY/);
  const r = issuer.receipt({ deviceFingerprint: dev.fingerprint });
  assert.equal(verifyEnvelope(r, { kind: 'entitlement-receipt', keyset: issuer.keyset(), mode: 'production' }).reason, 'test-keyset-refused-in-production');
});

test('production issuer key is not provisioned: receipts are blocked, never accepted unsigned', (t) => {
  const { dir, issuer, dev } = setup(t);
  assert.equal(PRODUCTION_ISSUER_KEYSET.provisioned, false);
  const r = verifyReceipt(issuer.receipt({ deviceFingerprint: dev.fingerprint }), { keyset: PRODUCTION_ISSUER_KEYSET, deviceFingerprint: dev.fingerprint, wallNowMs: ms(T), profileDir: dir });
  assert.equal(r.state, 'issuer-key-not-provisioned');
  const unsigned = { schema: 'scripture-armor.signed-envelope/1', kind: 'entitlement-receipt', keyId: 'x', payload: Buffer.from('{}').toString('base64'), signature: '' };
  assert.equal(verifyReceipt(unsigned, { keyset: PRODUCTION_ISSUER_KEYSET, deviceFingerprint: dev.fingerprint, wallNowMs: ms(T), profileDir: dir }).state, 'issuer-key-not-provisioned');
});

test('offline restart: valid receipt survives a restart (persisted, re-verified)', (t) => {
  const { dir, issuer, dev, opts } = setup(t);
  storeReceipt(dir, issuer.receipt({ deviceFingerprint: dev.fingerprint }));
  assert.equal(fs.statSync(path.join(dir, 'entitlement-receipt.json')).mode & 0o777, 0o600);
  // "restart": a new process only has the profile directory
  assert.equal(verifyReceipt(loadReceipt(dir), { ...opts, wallNowMs: ms(T + 3600) }).state, 'valid');
});

test('offline restart: expired receipt = lapsed (not revoked); within skew still valid', (t) => {
  const { issuer, dev, opts } = setup(t);
  const r = issuer.receipt({ deviceFingerprint: dev.fingerprint, expiresAt: T + 100 });
  assert.equal(verifyReceipt(r, { ...opts, wallNowMs: ms(T + 200) }).state, 'valid', 'within 5 min skew');
  const v = verifyReceipt(r, { ...opts, wallNowMs: ms(T + 100 + 301) });
  assert.equal(v.state, 'lapsed'); assert.equal(v.reason, 'receipt-expired');
});

test('offline restart: tampered, wrong-device, unknown-key and not-yet-valid receipts never authorize', (t) => {
  const { issuer, dev, opts } = setup(t);
  const good = issuer.receipt({ deviceFingerprint: dev.fingerprint });
  const body = JSON.parse(Buffer.from(good.payload, 'base64'));
  body.body.expiresAt += 365 * 86400;
  const tampered = { ...good, payload: Buffer.from(canonicalJson(body)).toString('base64') };
  assert.deepEqual([verifyReceipt(tampered, { ...opts, wallNowMs: ms(T) }).state, verifyReceipt(tampered, { ...opts, wallNowMs: ms(T) }).reason], ['invalid', 'tampered']);
  const other = verifyReceipt(issuer.receipt({ deviceFingerprint: 'sha256:' + '0'.repeat(64) }), { ...opts, wallNowMs: ms(T) });
  assert.deepEqual([other.state, other.reason], ['invalid', 'wrong-device']);
  const rogue = verifyReceipt(issuer.rogueSign('entitlement-receipt', body.body), { ...opts, wallNowMs: ms(T) });
  assert.equal(rogue.state, 'invalid');
  const future = verifyReceipt(issuer.receipt({ deviceFingerprint: dev.fingerprint, notBefore: T + 86400 }), { ...opts, wallNowMs: ms(T) });
  assert.equal(future.state, 'not-yet-valid');
});

test('offline restart: clock moved back beyond skew is detected and never authorizes', (t) => {
  const { dir, issuer, dev, opts } = setup(t);
  const r = issuer.receipt({ deviceFingerprint: dev.fingerprint, notBefore: T - 86400, expiresAt: T + 86400 });
  assert.equal(verifyReceipt(r, { ...opts, wallNowMs: ms(T + 3600) }).state, 'valid');
  assert.equal(verifyReceipt(r, { ...opts, wallNowMs: ms(T + 3600 - 120) }).state, 'valid', 'small backward step within skew');
  assert.equal(verifyReceipt(r, { ...opts, wallNowMs: ms(T - 3600) }).state, 'clock-back');
  assert.equal(observeClock(dir, ms(T - 3600)).state, 'clock-back', 'high-water mark persisted');
});

test('revocation list: revoked receipt / device are "revoked" (distinct from lapsed); epoch rollback refused', (t) => {
  const { dir, issuer, dev, opts } = setup(t);
  const r = issuer.receipt({ deviceFingerprint: dev.fingerprint, receiptId: 'TEST-rcpt-x' });
  issuer.state.revokedReceipts.add('TEST-rcpt-x');
  const list2 = issuer.revocationList();
  assert.equal(acceptRevocationList(dir, list2, { keyset: issuer.keyset(), mode: 'test' }).accepted, true);
  assert.deepEqual([verifyReceipt(r, { ...opts, wallNowMs: ms(T) }).state, verifyReceipt(r, { ...opts, wallNowMs: ms(T) }).reason], ['revoked', 'receipt-revoked']);
  issuer.state.revokedDevices.add(dev.fingerprint);
  assert.equal(acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' }).accepted, true);
  assert.equal(verifyReceipt(issuer.receipt({ deviceFingerprint: dev.fingerprint }), { ...opts, wallNowMs: ms(T) }).reason, 'device-revoked');
  // replaying the older list (which did not revoke the device) is refused
  const replay = acceptRevocationList(dir, list2, { keyset: issuer.keyset(), mode: 'test' });
  assert.deepEqual([replay.accepted, replay.reason], [false, 'revocation-epoch-rollback']);
  // forged list
  assert.equal(acceptRevocationList(dir, issuer.rogueSign('revocation-list', {}), { keyset: issuer.keyset(), mode: 'test' }).accepted, false);
});

test('enrollment: device key 0600 in profile; signed request; certificate bound to this device; distinct from billing', async (t) => {
  const { dir, issuer } = setup(t);
  const port = createEnrollmentPort({ profileDir: dir, issuer, keyset: issuer.keyset(), mode: 'test', clock: { wallNow: () => ms(T) } });
  assert.equal((await port.status()).enrolled, false);
  const e = await port.enroll({ installationId: 'a'.repeat(64) });
  assert.equal(e.enrolled, true);
  assert.equal(e.deviceBinding, ensureDeviceKey(dir).fingerprint);
  assert.match(e.method, /TEST issuer/);
  assert.equal(fs.statSync(path.join(dir, 'device-key', 'device-ed25519.pem')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(dir, 'device-key')).mode & 0o777, 0o700);
  // the certificate does not verify on another device profile
  const dir2 = tempProfile(t);
  assert.equal(verifyEnrollmentCertificate(loadEnrollmentCertificate(dir), { profileDir: dir2, keyset: issuer.keyset(), mode: 'test', wallNowMs: ms(T) }).reason, 'wrong-device');
  // the request was signed by the device key (server verified proof of possession)
  assert.equal(issuer.state.enrollments.size, 1);
});

test('enrollment: production has no issuer key -> blocked, nothing sent', async (t) => {
  const dir = tempProfile(t); let called = 0;
  const port = createEnrollmentPort({ profileDir: dir, issuer: { enroll: async () => { called += 1; } }, keyset: PRODUCTION_ISSUER_KEYSET, clock: { wallNow: () => ms(T) } });
  const r = await port.enroll({ installationId: 'x' });
  assert.deepEqual([r.enrolled, r.reason, called], [false, 'enrollment-issuer-key-not-provisioned', 0]);
});

test('enrollment: revoked device cannot re-enroll; expired enrollment is reported', async (t) => {
  const { dir, issuer } = setup(t);
  let now = T;
  const port = createEnrollmentPort({ profileDir: dir, issuer, keyset: issuer.keyset(), mode: 'test', clock: { wallNow: () => ms(now) } });
  await port.enroll({ installationId: 'x' });
  issuer.state.revokedDevices.add(ensureDeviceKey(dir).fingerprint);
  acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' });
  const s = await port.status();
  assert.deepEqual([s.enrolled, s.reason], [false, 'enrollment-revoked']);
  const again = await port.enroll({ installationId: 'x' });
  assert.deepEqual([again.enrolled, again.reason], [false, 'enrollment-revoked']);
  assert.equal(issuer.state.enrollments.size, 1, 'no new enrollment issued');
  const dir2 = tempProfile(t);
  const port2 = createEnrollmentPort({ profileDir: dir2, issuer, keyset: issuer.keyset(), mode: 'test', clock: { wallNow: () => ms(now) } });
  await port2.enroll({ installationId: 'y' });
  now = T + 31 * 86400;
  assert.equal((await port2.status()).reason, 'enrollment-expired');
});
