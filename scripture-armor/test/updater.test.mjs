import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { signEnvelope, createKeyset, publicKeyToB64, PRODUCTION_ISSUER_KEYSET } from '../firewall/signing.mjs';
import { planUpdate, applyUpdate, verifyArtifactBytes, sha256, compareVersions, parseVersion, RELEASE_MANIFEST_SCHEMA, RELEASE_MANIFEST_KIND } from '../updater.mjs';

// A NOT-PRODUCTION test issuer, exactly as test/mock-issuer does it.
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const KEYID = 'test-release-key';
const TEST_KEYSET = createKeyset({ keys: { [KEYID]: { publicKey: publicKeyToB64(publicKey), label: 'NOT-PRODUCTION' } }, test: true, label: 'test' });
const ART = Buffer.from('PRETEND-DMG-BYTES-for-1.2.5-'.repeat(64));
const MAC = { key: 'releases/1.2.5/Scripture-Armor-1.2.5.dmg', sha256: sha256(ART), size: ART.length };

function manifest({ version = '1.2.5', product = 'standalone', mac = MAC } = {}) {
  return signEnvelope({ kind: RELEASE_MANIFEST_KIND, keyId: KEYID, privateKey, body: { schema: RELEASE_MANIFEST_SCHEMA, product, version, mac } });
}
const base = { keyset: TEST_KEYSET, mode: 'test', product: 'standalone' };

test('version helpers', () => {
  assert.deepEqual(parseVersion('1.2.5'), [1, 2, 5]);
  assert.equal(parseVersion('1.2.x'), null);
  assert.equal(compareVersions('1.2.5', '1.2.4'), 1);
  assert.equal(compareVersions('1.2.4', '1.2.5'), -1);
  assert.equal(compareVersions('1.2.5', '1.2.5'), 0);
});

test('APPLIES: newer version, good signature, entitled', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: 'membership-active' });
  assert.equal(p.apply, true);
  assert.equal(p.version, '1.2.5');
  assert.equal(p.mac.sha256, MAC.sha256);
});

test('NEGATIVE 1 signature: tampered envelope refused', () => {
  const env = manifest();
  const bad = { ...env, signature: Buffer.from(crypto.randomBytes(64)).toString('base64') };
  const p = planUpdate({ ...base, manifestEnvelope: bad, currentVersion: '1.2.4', entitlementState: 'owner' });
  assert.equal(p.apply, false);
  assert.match(p.reason, /^signature:bad-signature/);
});
test('NEGATIVE 1 signature: unknown issuer key refused', () => {
  const other = crypto.generateKeyPairSync('ed25519');
  const env = signEnvelope({ kind: RELEASE_MANIFEST_KIND, keyId: KEYID, privateKey: other.privateKey, body: { schema: RELEASE_MANIFEST_SCHEMA, product: 'standalone', version: '1.2.5', mac: MAC } });
  const p = planUpdate({ ...base, manifestEnvelope: env, currentVersion: '1.2.4', entitlementState: 'owner' });
  assert.equal(p.apply, false);
  assert.match(p.reason, /^signature:bad-signature/);
});
test('NEGATIVE 1 signature: PRODUCTION keyset is not provisioned -> fail closed', () => {
  const p = planUpdate({ manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: 'owner', keyset: PRODUCTION_ISSUER_KEYSET, mode: 'production', product: 'standalone' });
  assert.equal(p.apply, false);
  assert.match(p.reason, /^signature:issuer-key-not-provisioned/);
});
test('NEGATIVE 1 signature: a TEST keyset is refused in production mode', () => {
  const p = planUpdate({ ...base, mode: 'production', manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: 'owner' });
  assert.equal(p.apply, false);
  assert.match(p.reason, /^signature:test-keyset-refused-in-production/);
});

test('NEGATIVE 2 not-newer: same version refused (no re-apply)', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest({ version: '1.2.4' }), currentVersion: '1.2.4', entitlementState: 'owner' });
  assert.equal(p.apply, false); assert.equal(p.reason, 'not-newer');
});
test('NEGATIVE 2 not-newer: older version refused (no downgrade)', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest({ version: '1.2.3' }), currentVersion: '1.2.4', entitlementState: 'owner' });
  assert.equal(p.apply, false); assert.equal(p.reason, 'not-newer');
});

test('NEGATIVE 3 entitlement: lapsed state refused + routed', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: 'lapsed' });
  assert.equal(p.apply, false); assert.equal(p.reason, 'entitlement-locked');
  assert.match(p.route, /^https:\/\//);
});
test('NEGATIVE 3 entitlement: unknown state refused', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: undefined });
  assert.equal(p.apply, false); assert.equal(p.reason, 'entitlement-locked');
});
test('entitlement: trial-active and owner both allow', () => {
  for (const st of ['trial-active', 'owner', 'membership-active']) {
    assert.equal(planUpdate({ ...base, manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: st }).apply, true);
  }
});

test('GUARD bytes: wrong sha256 refused', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: 'owner' });
  assert.throws(() => verifyArtifactBytes(p, Buffer.from('not the dmg')), /sha256|size/);
});

test('applyUpdate: stages then flips the pointer LAST (atomic)', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: 'owner' });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'upd-'));
  const stagingRoot = path.join(root, 'staging'); const pointerPath = path.join(root, 'current.json');
  const r = applyUpdate({ plan: p, artifactBytes: ART, stagingRoot, pointerPath });
  assert.equal(r.applied, true); assert.equal(r.version, '1.2.5');
  assert.ok(fs.existsSync(r.artifactPath));
  const ptr = JSON.parse(fs.readFileSync(pointerPath, 'utf8'));
  assert.equal(ptr.version, '1.2.5'); assert.equal(ptr.sha256, MAC.sha256);
  assert.equal(sha256(fs.readFileSync(r.artifactPath)), MAC.sha256);
  fs.rmSync(root, { recursive: true, force: true });
});
test('applyUpdate: bad bytes throw BEFORE the pointer is written (pointer untouched)', () => {
  const p = planUpdate({ ...base, manifestEnvelope: manifest(), currentVersion: '1.2.4', entitlementState: 'owner' });
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'upd-'));
  const stagingRoot = path.join(root, 'staging'); const pointerPath = path.join(root, 'current.json');
  assert.throws(() => applyUpdate({ plan: p, artifactBytes: Buffer.from('tampered'), stagingRoot, pointerPath }), /sha256|size/);
  assert.equal(fs.existsSync(pointerPath), false); // pointer never moved
  fs.rmSync(root, { recursive: true, force: true });
});
