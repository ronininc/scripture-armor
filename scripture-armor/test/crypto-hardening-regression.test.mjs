import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { macEqualHex, generateIdentityRecord, identityFromRecord, createIdentity, loadIdentity,
  sealPlaintext, unsealFileKey, parseScriptureFile, armorDecode, openSealedFile, verifyFrameSignature } from '../armor.mjs';

const record = generateIdentityRecord('isolated-regression-fixture');
const identity = identityFromRecord(record);
const zero = b => b.every(v => v === 0);

test('MAC comparison accepts only canonical 32-byte SHA256 hex and compares decoded values', () => {
  const a = 'ab'.repeat(32);
  assert.equal(macEqualHex(a, a), true);
  for (const b of ['00' + a.slice(2), a.slice(0, 62) + '00', '', a.slice(2), a+'00', a+'zz', a.toUpperCase(), 'g'.repeat(64), null, 1, Buffer.from(a)]) {
    assert.equal(macEqualHex(a, b), false);
    assert.equal(macEqualHex(b, a), false);
  }
});
test('protected identity rejects changed or malformed HMAC', () => {
  for (const integrity of ['00'.repeat(32), record.integrity+'zz', null]) {
    assert.throws(() => identityFromRecord({...record, integrity}), /protected identity/);
  }
});
test('disk identity verifies then refuses tampering in isolated temporary store', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-hardening-'));
  try {
    createIdentity(dir, 'isolated-disk-fixture');
    assert.equal(loadIdentity(dir).label, 'isolated-disk-fixture');
    const file = path.join(dir, 'identity.json');
    const doc = JSON.parse(fs.readFileSync(file));
    doc.label = 'tampered'; fs.writeFileSync(file, JSON.stringify(doc));
    assert.throws(() => loadIdentity(dir), /store-integrity/);
  } finally { fs.rmSync(dir, {recursive:true, force:true}); }
});
test('v4 seal/open round-trip keeps signatures and clears derived wrap buffers', () => {
  const createCipher = crypto.createCipheriv, createDecipher = crypto.createDecipheriv;
  const sealKeys = [], openKeys = [];
  try {
    crypto.createCipheriv = function(alg, key, ...rest) { sealKeys.push(key); return createCipher.call(this, alg, key, ...rest); };
    crypto.createDecipheriv = function(alg, key, ...rest) { openKeys.push(key); return createDecipher.call(this, alg, key, ...rest); };
    const plain = Buffer.from('every line remains intact\nsecond line');
    const sealed = sealPlaintext(plain, identity, identity);
    assert.equal(sealKeys.length, 2); assert.equal(zero(sealKeys[1]), true);
    const {frame, body} = parseScriptureFile(sealed.text);
    assert.equal(verifyFrameSignature(frame, body), true);
    const key = unsealFileKey(identity, frame);
    assert.equal(zero(openKeys[0]), true);
    assert.deepEqual(openSealedFile(key, frame, armorDecode(body, Buffer.from(frame.armor_seed, 'base64'))), plain);
    key.fill(0);
  } finally { crypto.createCipheriv = createCipher; crypto.createDecipheriv = createDecipher; }
});
test('seal and unseal clear wrap buffer even when cipher construction throws', () => {
  const sealed = sealPlaintext(Buffer.from('fixture'), identity, identity);
  const createCipher = crypto.createCipheriv, createDecipher = crypto.createDecipheriv;
  let wrapSeal, wrapOpen, calls = 0;
  try {
    crypto.createCipheriv = function(alg, key, ...rest) { if (++calls === 2) { wrapSeal = key; throw Error('injected cipher failure'); } return createCipher.call(this, alg, key, ...rest); };
    assert.throws(() => sealPlaintext(Buffer.from('fixture'), identity, identity), /injected/);
    assert.equal(zero(wrapSeal), true);
    crypto.createDecipheriv = function(alg, key) { wrapOpen = key; throw Error('injected decipher failure'); };
    assert.throws(() => unsealFileKey(identity, sealed.frame), /injected/);
    assert.equal(zero(wrapOpen), true);
  } finally { crypto.createCipheriv = createCipher; crypto.createDecipheriv = createDecipher; }
});
