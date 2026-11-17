#!/usr/bin/env node
// Security review 2026-11-17: node:crypto <-> CryptoKit interop driver.
//   usage: node test/security/cryptokit-interop.mjs <ck-interop-binary> <workdir>
// Synthetic, in-memory keys only (no identity store, no Keychain, no Secure Enclave).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { generateIdentityRecord, identityFromRecord, sealPlaintext, parseScriptureFile, armorDecode, unsealFileKey, openSealedFile } from '../../armor.mjs';

const [bin, work] = process.argv.slice(2);
if (!bin || !work) { console.error('usage: cryptokit-interop.mjs <bin> <workdir>'); process.exit(2); }
fs.mkdirSync(work, { recursive: true, mode: 0o700 });
const b = (x) => Buffer.from(x).toString('base64');
const u = (s) => Buffer.from(s, 'base64');
let pass = 0, fail = 0;
const check = (n, ok, d = '') => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  [node] ${n}${d ? ` — ${d}` : ''}`); };

const cases = { x25519: [], ed25519: [], chacha: [], hkdf: [], mlkem: [], mldsa: [], armorV4: [] };
for (let i = 0; i < 5; i++) {
  const a = crypto.generateKeyPairSync('x25519'), bb = crypto.generateKeyPairSync('x25519');
  cases.x25519.push({ aPriv: b(a.privateKey.export({ format: 'raw-private' })), bPub: b(bb.publicKey.export({ format: 'raw-public' })), shared: b(crypto.diffieHellman({ privateKey: a.privateKey, publicKey: bb.publicKey })) });
  const e = crypto.generateKeyPairSync('ed25519'); const msg = crypto.randomBytes(40 + i);
  cases.ed25519.push({ pub: b(e.publicKey.export({ format: 'raw-public' })), msg: b(msg), sig: b(crypto.sign(null, msg, e.privateKey)) });
  const key = crypto.randomBytes(32), nonce = crypto.randomBytes(12), aad = crypto.randomBytes(i * 3), pt = crypto.randomBytes(1 + i * 50);
  const c = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 }); c.setAAD(aad, { plaintextLength: pt.length });
  const ct = Buffer.concat([c.update(pt), c.final()]);
  cases.chacha.push({ key: b(key), nonce: b(nonce), aad: b(aad), pt: b(pt), ct: b(ct), tag: b(c.getAuthTag()) });
  const ikm = crypto.randomBytes(32), salt = crypto.randomBytes(i * 8), info = crypto.randomBytes(32);
  cases.hkdf.push({ ikm: b(ikm), salt: b(salt), info: b(info), len: 32 + i * 16, okm: b(crypto.hkdfSync('sha256', ikm, salt, info, 32 + i * 16)) });
}
const kemKeys = [];
for (let i = 0; i < 5; i++) {
  const kp = crypto.generateKeyPairSync('ml-kem-768'); kemKeys.push(kp);
  const { ciphertext, sharedKey } = crypto.encapsulate(kp.publicKey);
  cases.mlkem.push({ ref: String(i), ek: b(kp.publicKey.export({ format: 'raw-public' })), seed: b(kp.privateKey.export({ format: 'raw-seed' })), nodeCt: b(ciphertext), nodeK: b(sharedKey) });
  const d = crypto.generateKeyPairSync('ml-dsa-65'); const msg = Buffer.from(`node-mldsa-${i}`);
  cases.mldsa.push({ pub: b(d.publicKey.export({ format: 'raw-public' })), msg: b(msg), sig: b(crypto.sign(null, msg, d.privateKey)) });
}
// Real Armor v4 packages (sealPlaintext, the production seal path), synthetic in-memory identities.
for (let i = 0; i < 3; i++) {
  const sender = identityFromRecord(generateIdentityRecord(`sender-${i}`));
  const rcpt = identityFromRecord(generateIdentityRecord(`rcpt-${i}`));
  const plaintext = Buffer.from(`SYNTHETIC-TEST-SECRET-ck-${i}-${crypto.randomBytes(8).toString('hex')}`);
  const { text } = sealPlaintext(plaintext, sender, { seal_pub: rcpt.seal_pub, sign_pub: rcpt.sign_pub, kem_pub: rcpt.kem_pub, mldsa_pub: rcpt.mldsa_pub });
  const { frame, body } = parseScriptureFile(text);
  const payload = armorDecode(body, u(frame.armor_seed));
  check(`armor v4 package #${i} opens in node (baseline)`, openSealedFile(unsealFileKey(rcpt, frame), frame, payload).equals(plaintext));
  cases.armorV4.push({ sealPriv: b(Buffer.from(rcpt.seal_priv, 'base64url')), kemPub: b(rcpt.kemPub.export({ format: 'raw-public' })), kemSeed: b(rcpt.kemPriv.export({ format: 'raw-seed' })),
    ephPub: b(Buffer.from(frame.eph_pub, 'base64url')), kemCt: frame.kem_ct, keyNonce: frame.key_nonce, keyCt: frame.key_ct, fileNonce: frame.file_nonce, payload: b(payload), plaintext: b(plaintext) });
}
const inFile = path.join(work, 'node-cases.json'), outFile = path.join(work, 'swift-out.json');
fs.writeFileSync(inFile, JSON.stringify(cases), { mode: 0o600 });
let swiftOk = true;
try { process.stdout.write(execFileSync(bin, [inFile, outFile], { encoding: 'utf8' })); } catch (e) { swiftOk = false; process.stdout.write(String(e.stdout || '')); console.log(`swift exit ${e.status}`); }
const out = JSON.parse(fs.readFileSync(outFile, 'utf8'));
// Round 2: node checks CryptoKit outputs
for (const c of out.mlkem) {
  const K = crypto.decapsulate(kemKeys[Number(c.ref)].privateKey, u(c.ct));
  check(`ml-kem-768 CryptoKit-encap decapsulates in node #${c.ref}`, K.equals(u(c.K)));
}
for (const [i, c] of out.ckKem.entries()) {
  const pub = crypto.createPublicKey({ key: u(c.ek), format: 'raw-public', asymmetricKeyType: 'ml-kem-768' });
  const priv = crypto.createPrivateKey({ key: u(c.seed), format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' });
  check(`ml-kem-768 CryptoKit seed imports in node and yields the same ek #${i}`, crypto.createPublicKey(priv).export({ format: 'raw-public' }).equals(u(c.ek)));
  const { ciphertext, sharedKey } = crypto.encapsulate(pub);
  check(`ml-kem-768 node-encap to CryptoKit key round-trips #${i}`, crypto.decapsulate(priv, ciphertext).equals(sharedKey));
}
for (const [i, c] of out.mldsa.entries()) {
  const pub = crypto.createPublicKey({ key: u(c.pub), format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' });
  check(`ml-dsa-65 CryptoKit-sig verifies in node #${i}`, crypto.verify(null, u(c.msg), pub, u(c.sig)));
  const priv = crypto.createPrivateKey({ key: u(c.seed), format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' });
  check(`ml-dsa-65 CryptoKit seed -> same pk in node #${i}`, crypto.createPublicKey(priv).export({ format: 'raw-public' }).equals(u(c.pub)));
}
console.log(`NODE-SIDE pass=${pass} fail=${fail}; CRYPTOKIT-SIDE pass=${out.summary.pass} fail=${out.summary.fail}; swift exit ok=${swiftOk}`);
fs.rmSync(inFile); // synthetic key material; removed after the run
process.exit(fail || !swiftOk ? 1 : 0);
