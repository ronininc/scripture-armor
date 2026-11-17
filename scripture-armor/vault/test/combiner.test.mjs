// se-hybrid-v1 combiner (Node reference) with SOFTWARE test keys, plus the cross-implementation
// known-answer check against the Swift/Secure Enclave run recorded in vault/evidence/.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { wrapSeHybrid, unwrapSeHybrid, seHybridKek, seHybridTranscript, softwareHybridKeys } from '../combiner.mjs';
import { vkCommitment } from '../vault.mjs';
import { openCommitted } from '../primitives.mjs';

const EVIDENCE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'evidence');
const vaultId = '0123456789abcdef0123456789abcdef';
const pinOf = (w) => ({ pkMlkemSha256: w.pkMlkemSha256, pkP256Sha256: w.pkP256Sha256 });

test('se-hybrid-v1: round trip; every transcript field and both shared secrets change the KEK', () => {
  const k = softwareHybridKeys();
  const vk = crypto.randomBytes(32);
  const w = wrapSeHybrid({ vaultId, epoch: 3, vk, pkMlkem: k.pkMlkem, pkP256: k.pkP256 });
  assert.deepEqual(unwrapSeHybrid(w, { ...k, pinned: pinOf(w), vaultId, epoch: 3 }), vk);
  const base = { ssMlkem: crypto.randomBytes(32), ssEcdh: crypto.randomBytes(32), vaultId, role: 'wrap-1', epoch: 1,
    ctMlkem: crypto.randomBytes(1088), ephPub: Buffer.concat([Buffer.from([4]), crypto.randomBytes(64)]), pkMlkem: crypto.randomBytes(1184), pkP256: Buffer.concat([Buffer.from([4]), crypto.randomBytes(64)]) };
  const kek0 = seHybridKek(base).kek;
  const variants = {
    ssMlkem: { ssMlkem: crypto.randomBytes(32) }, ssEcdh: { ssEcdh: crypto.randomBytes(32) }, vaultId: { vaultId: 'f'.repeat(32) }, role: { role: 'wrap-2' }, epoch: { epoch: 2 },
    ctMlkem: { ctMlkem: Buffer.from(base.ctMlkem).fill(1, 0, 1) }, ephPub: { ephPub: Buffer.concat([Buffer.from([4]), crypto.randomBytes(64)]) },
    pkMlkem: { pkMlkem: Buffer.from(base.pkMlkem).fill(7, 5, 6) }, pkP256: { pkP256: Buffer.concat([Buffer.from([4]), crypto.randomBytes(64)]) },
  };
  for (const [name, v] of Object.entries(variants)) assert.notDeepEqual(seHybridKek({ ...base, ...v }).kek, kek0, name);
  assert.ok(seHybridTranscript(base).length > 1024, 'the transcript exceeds Node\'s 1024-byte HKDF info cap, hence info = SHA-256(T)');
});

test('se-hybrid-v1: refuses compressed points, wrong lengths, downgrade, key substitution, binding changes and tamper', () => {
  const k = softwareHybridKeys();
  const vk = crypto.randomBytes(32);
  const w = wrapSeHybrid({ vaultId, epoch: 1, vk, pkMlkem: k.pkMlkem, pkP256: k.pkP256 });
  const opts = { ...k, pinned: pinOf(w), vaultId, epoch: 1 };
  const ec = crypto.createECDH('prime256v1'); ec.generateKeys();
  assert.throws(() => wrapSeHybrid({ vaultId, epoch: 1, vk, pkMlkem: k.pkMlkem, pkP256: ec.getPublicKey(null, 'compressed') }), /SEC1 uncompressed|65 bytes/);
  assert.throws(() => wrapSeHybrid({ vaultId, epoch: 1, vk, pkMlkem: k.pkMlkem.subarray(1), pkP256: k.pkP256 }), /1184 bytes/);
  assert.throws(() => unwrapSeHybrid({ ...w, alg: 'se-p256-v1', kem: undefined }, opts), /wrap-downgrade-refused/);
  assert.throws(() => unwrapSeHybrid({ ...w, kem: 'none' }, opts), /wrap-downgrade-refused/);
  assert.throws(() => unwrapSeHybrid(w, { ...opts, epoch: 2 }), /wrap-binding/);
  // H2: attacker keys substituted on disk -> pinned hashes do not match the key handles
  const evil = softwareHybridKeys();
  assert.throws(() => unwrapSeHybrid(w, { ...opts, pkMlkem: evil.pkMlkem }), /wrap-key-substitution/);
  const evilWrap = wrapSeHybrid({ vaultId, epoch: 1, vk, pkMlkem: evil.pkMlkem, pkP256: evil.pkP256 });
  assert.throws(() => unwrapSeHybrid(evilWrap, opts), /wrap-key-substitution/);
  // H2: attacker wraps its own VK' to OUR public keys -> unwrap "works" but the VK commitment check refuses it
  const vkEvil = crypto.randomBytes(32);
  const sub = wrapSeHybrid({ vaultId, epoch: 1, vk: vkEvil, pkMlkem: k.pkMlkem, pkP256: k.pkP256 });
  const got = unwrapSeHybrid(sub, opts);
  assert.notEqual(vkCommitment(got, vaultId, 1), vkCommitment(vk, vaultId, 1), 'the vault refuses VK\' by its pinned commitment');
  for (const field of ['ctMlkem', 'ephPub']) {
    const b = Buffer.from(w[field], 'base64'); b[10] ^= 1;
    assert.throws(() => unwrapSeHybrid({ ...w, [field]: b.toString('base64') }, opts), /aead-open-failed|SEC1|INVALID_PUBLIC_KEY|not valid/, field);
  }
  const box = { ...w.box, ct: Buffer.from(w.box.ct, 'base64').map((x, i) => (i === 0 ? x ^ 1 : x)).toString('base64') };
  assert.throws(() => unwrapSeHybrid({ ...w, box }, opts), /aead-open-failed/);
  // wrong SE keys (e.g. after an OS reinstall) cannot open it
  const other = softwareHybridKeys();
  assert.throws(() => unwrapSeHybrid(w, { ...opts, decapsulate: other.decapsulate, ecdh: other.ecdh }), /aead-open-failed/);
});

const KAT = path.join(EVIDENCE, 'se-kat-vector.json');
test('cross-implementation KAT: the Swift/Secure Enclave run derives the same KEK and opens the same box as the Node reference', { skip: !fs.existsSync(KAT) && 'no Swift evidence recorded yet' }, () => {
  const v = JSON.parse(fs.readFileSync(KAT, 'utf8'));
  const b = (x) => Buffer.from(x, 'base64');
  const { kek, transcriptSha256 } = seHybridKek({ ssMlkem: b(v.ssMlkem), ssEcdh: b(v.ssEcdh), vaultId: v.vaultId, role: v.role, epoch: v.epoch, ctMlkem: b(v.wrap.ctMlkem), ephPub: b(v.wrap.ephPub), pkMlkem: b(v.pkMlkem), pkP256: b(v.pkP256) });
  assert.equal(transcriptSha256, v.transcriptSha256);
  assert.equal(kek.toString('base64'), v.kek);
  const vk = openCommitted({ key: kek, aad: Buffer.from(v.transcriptSha256, 'hex'), box: v.wrap.box });
  assert.equal(vk.toString('base64'), v.vk);
  assert.equal(vkCommitment(vk, v.vaultId, v.epoch), v.vkCommit);
  assert.equal(v.label, 'TEST-ONLY: throwaway Secure Enclave keys created in-test, deleted after the run');
});

const NODE_WRAP_RESULT = path.join(EVIDENCE, 'se-node-interop-result.json');
test('Node->Secure Enclave interop: a wrap made by Node to SE public keys was opened by the SE helper', { skip: !fs.existsSync(NODE_WRAP_RESULT) && 'no Swift evidence recorded yet' }, () => {
  const r = JSON.parse(fs.readFileSync(NODE_WRAP_RESULT, 'utf8'));
  assert.equal(r.ok, true); assert.equal(r.vkSha256Matches, true);
});

const MLDSA = path.join(EVIDENCE, 'se-mldsa65-probe.json');
test('Secure Enclave ML-DSA-65 signature (recorded) verifies with Node/OpenSSL ML-DSA-65', { skip: !fs.existsSync(MLDSA) && 'no Swift evidence recorded yet' }, () => {
  const p = JSON.parse(fs.readFileSync(MLDSA, 'utf8'));
  const pub = crypto.createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.from(p.publicKey, 'base64').toString('base64url') }, format: 'jwk' });
  assert.equal(crypto.verify(null, Buffer.from(p.message, 'base64'), pub, Buffer.from(p.signature, 'base64')), true);
  const bad = Buffer.from(p.message, 'base64'); bad[0] ^= 1;
  assert.equal(crypto.verify(null, bad, pub, Buffer.from(p.signature, 'base64')), false);
});
