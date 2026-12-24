import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { hasActivation, loadActivation, recordActivation } from '../activation-record.mjs';

function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-paid-marker-'));
  const { publicKey: signPub, privateKey: signPriv } = crypto.generateKeyPairSync('ed25519');
  return { dir, identity: { signFp: 'sign-a', sealFp: 'seal-a', signPub, signPriv }, access: { verifiedAt: 1_800_000_000, term: { endsAt: 1_800_003_600 } } };
}

test('preexisting identity without a marker is not activated', () => {
  const f = fixture();
  assert.equal(hasActivation(f.dir, f.identity), false);
});

test('marker is identity-bound, signed, durable, and contains no member credential', () => {
  const f = fixture();
  recordActivation(f.dir, f.identity, f.access, '2026-11-04T00:00:00.000Z');
  const loaded = loadActivation(f.dir, f.identity);
  assert.equal(loaded.product, 'scripture-armor');
  assert.equal(hasActivation(f.dir, f.identity), true);
  assert.equal(fs.statSync(path.join(f.dir, 'paid-activation.json')).mode & 0o777, 0o600);
  assert.doesNotMatch(JSON.stringify(loaded), /email|code|seat_key|RSA-/i);
  assert.equal(hasActivation(f.dir, { ...f.identity, signFp: 'sign-other' }), false);
});

test('tampered marker is refused without touching vault data', () => {
  const f = fixture();
  recordActivation(f.dir, f.identity, f.access);
  const file = path.join(f.dir, 'paid-activation.json');
  const record = JSON.parse(fs.readFileSync(file, 'utf8'));
  record.entitlementTermEnd += 1;
  fs.writeFileSync(file, JSON.stringify(record), { mode: 0o600 });
  assert.equal(loadActivation(f.dir, f.identity), null);
});
