// Armor-boundary test: build Scripture Armor identities whose PQ keys are
// derived from OFFICIAL ACVP vector seeds (ML-KEM keyGen tc26/tc27 seed
// d||z; ML-DSA keyGen tc26/tc27 seed), in armor.mjs's own storage format
// (base64 DER SPKI/PKCS8), then run armor's production functions end to end:
// loadIdentity -> sealPlaintext -> verifyFrameSignature (ML-DSA-65) ->
// unsealFileKey (hybrid X25519 + ML-KEM-768 decaps) -> openSealedFile.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  loadIdentity, sealPlaintext, parseScriptureFile, verifyFrameSignature,
  unsealFileKey, openSealedFile, armorDecode, publicBlock, parsePublicBlock,
} from '../../scripture-armor-v2/armor.mjs';

const hex = (s) => Buffer.from(s, 'hex');
const V = (n) => JSON.parse(fs.readFileSync(new URL(`../vectors/${n}.internalProjection.json`, import.meta.url), 'utf8'));
function derLen(n) { return n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]); }
function templates(type, rawPubLen, seedLen) {
  const kp = crypto.generateKeyPairSync(type);
  const spki = kp.publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = kp.privateKey.export({ format: 'der', type: 'pkcs8' });
  return { spkiHead: spki.subarray(0, spki.length - rawPubLen), pkcs8SeedPre: pkcs8.subarray(0, pkcs8.length - seedLen) };
}
const KT = templates('ml-kem-768', 1184, 64);
const DT = templates('ml-dsa-65', 1952, 32);

function identityFromVectors(kemTc, dsaTc, label) {
  const kemPrivDer = Buffer.concat([KT.pkcs8SeedPre, Buffer.concat([hex(kemTc.d), hex(kemTc.z)])]);
  const kemPubDer = Buffer.concat([KT.spkiHead, hex(kemTc.ek)]);
  // sanity: the spliced private key must regenerate the vector public key
  const regen = crypto.createPublicKey(crypto.createPrivateKey({ key: kemPrivDer, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' });
  if (!regen.equals(kemPubDer)) throw new Error('KEM splice mismatch');
  const dsaPrivDer = Buffer.concat([DT.pkcs8SeedPre, hex(dsaTc.seed)]);
  const dsaPubDer = Buffer.concat([DT.spkiHead, hex(dsaTc.pk)]);
  const seal = crypto.generateKeyPairSync('x25519');
  const sign = crypto.generateKeyPairSync('ed25519');
  const jwk = (k) => k.export({ format: 'jwk' });
  return {
    v: 2, label, created: new Date().toISOString(),
    seal_pub: jwk(seal.publicKey).x, seal_priv: jwk(seal.privateKey).d,
    sign_pub: jwk(sign.publicKey).x, sign_priv: jwk(sign.privateKey).d,
    kem_pub: kemPubDer.toString('base64'), kem_priv: kemPrivDer.toString('base64'),
    mldsa_pub: dsaPubDer.toString('base64'), mldsa_priv: dsaPrivDer.toString('base64'),
  };
}

const kemKg = V('ML-KEM-keyGen-FIPS203').testGroups.find(g => g.parameterSet === 'ML-KEM-768').tests;
const dsaKg = V('ML-DSA-keyGen-FIPS204').testGroups.find(g => g.parameterSet === 'ML-DSA-65').tests;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-nist-boundary-'));
const dirA = path.join(tmp, 'A'), dirB = path.join(tmp, 'B');
fs.mkdirSync(dirA); fs.mkdirSync(dirB);
fs.writeFileSync(path.join(dirA, 'identity.json'), JSON.stringify(identityFromVectors(kemKg[0], dsaKg[0], 'ACVP-A'), null, 2), { mode: 0o600 });
fs.writeFileSync(path.join(dirB, 'identity.json'), JSON.stringify(identityFromVectors(kemKg[1], dsaKg[1], 'ACVP-B'), null, 2), { mode: 0o600 });

const A = loadIdentity(dirA);
const B = loadIdentity(dirB);
const out = {};
out.loadIdentity_accepts_ACVP_derived_keys = !!(A.kemPub && A.mldsaPub && B.kemPub && B.mldsaPub);
out.kemFp_A = A.kemFp; out.mldsaFp_A = A.mldsaFp;
const peerB = parsePublicBlock(publicBlock(B));
const plain = Buffer.from('armor boundary test over ACVP-derived PQ keys\n', 'utf8');
const { frame, text } = sealPlaintext(plain, A, peerB);
out.frame_v = frame.v; out.kem_alg = frame.kem_alg;
const parsed = parseScriptureFile(text);
out.dual_signature_verifies = verifyFrameSignature(parsed.frame, parsed.body);
const fk = unsealFileKey(B, parsed.frame);
out.plaintext_roundtrip = openSealedFile(fk, parsed.frame, armorDecode(parsed.body, Buffer.from(parsed.frame.armor_seed, 'base64'))).equals(plain);
console.log(JSON.stringify(out, null, 2));
if (!out.loadIdentity_accepts_ACVP_derived_keys || !out.dual_signature_verifies || !out.plaintext_roundtrip) process.exit(1);
console.log('ARMOR BOUNDARY TEST PASSED');
