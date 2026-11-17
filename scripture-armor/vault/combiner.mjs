// se-hybrid-v1: the macOS Wrap-1 hybrid KEM combiner (review B.1 / M2 / H2), Node reference.
//
// The production unwrap runs in the native helper (mac/vault/SEHybridWrap.swift) against Secure
// Enclave keys; this file is the byte-for-byte reference used for (a) known-answer cross-checks
// against the Swift implementation and (b) wrap creation/verification logic tests with SOFTWARE
// test keys. It never touches the Secure Enclave.
//
//   T   = transcript("scripture-armor/vault/wrap/se-hybrid/v1",
//                    vaultId, role, u64(formatVersion=1), u64(epoch),
//                    "ML-KEM-768", "P-256",
//                    ct_mlkem (1088 B), eph_pub (65 B, SEC1 uncompressed),
//                    pk_mlkem (1184 B, FIPS 203 encoding), pk_p256 (65 B, SEC1 uncompressed))
//   ikm = ss_mlkem (32 B) || ss_ecdh (32 B, raw x-coordinate)
//   KEK = HKDF-SHA256(ikm, salt = "scripture-armor/vault/kem-combiner/v1", info = SHA-256(T), 32)
//   box = committing AEAD (primitives.mjs) of VK under KEK, AAD = SHA-256(T)
//
// Confidentiality claim (CONDITIONAL, review B.1): an adversary holding the wrap file but unable
// to make the Secure Enclave decapsulate learns nothing about KEK if ML-KEM-768 is IND-CCA secure
// OR P-256 ECDH (gap-DH) is hard, assuming HKDF-SHA256 behaves as a dual-PRF / random oracle over
// the concatenated secrets (the assumption of draft-ietf-tls-hybrid-design and similar combiners).
// The post-quantum part of that statement comes from ML-KEM-768 ONLY. It covers Wrap-1
// confidentiality against offline/harvest-now adversaries; it says nothing about VK after unwrap,
// about anyone who can drive the SE (our process, or same-user code holding the key blobs when the
// keys carry no access control), or about other wraps. Human cryptographer review is PENDING.
import crypto from 'node:crypto';
import { transcript, u64, sha256, sha256hex, sealCommitted, openCommitted } from './primitives.mjs';

export const SE_HYBRID_ALG = 'se-hybrid-v1';
export const SIZES = Object.freeze({ ctMlkem: 1088, pkMlkem: 1184, p256: 65, ss: 32 });
const LABEL = 'scripture-armor/vault/wrap/se-hybrid/v1';
const SALT = Buffer.from('scripture-armor/vault/kem-combiner/v1', 'utf8');

function checkLen(name, b, n) { if (!Buffer.isBuffer(b) || b.length !== n) throw Error(`se-hybrid-format: ${name} must be ${n} bytes`); }
function checkPoint(name, b) { checkLen(name, b, SIZES.p256); if (b[0] !== 0x04) throw Error(`se-hybrid-format: ${name} must be SEC1 uncompressed (0x04)`); }

export function seHybridTranscript({ vaultId, role = 'wrap-1', epoch, ctMlkem, ephPub, pkMlkem, pkP256 }) {
  if (!/^[0-9a-f]{32}$/.test(vaultId || '')) throw Error('se-hybrid-format: vaultId');
  checkLen('ct_mlkem', ctMlkem, SIZES.ctMlkem); checkPoint('eph_pub', ephPub); checkLen('pk_mlkem', pkMlkem, SIZES.pkMlkem); checkPoint('pk_p256', pkP256);
  return transcript(LABEL, vaultId, role, u64(1), u64(epoch), 'ML-KEM-768', 'P-256', ctMlkem, ephPub, pkMlkem, pkP256);
}

export function seHybridKek({ ssMlkem, ssEcdh, ...t }) {
  checkLen('ss_mlkem', ssMlkem, SIZES.ss); checkLen('ss_ecdh', ssEcdh, SIZES.ss);
  const T = seHybridTranscript(t);
  return { kek: kekFromT(ssMlkem, ssEcdh, T), aad: sha256(T), transcriptSha256: sha256hex(T) };
}
// KEK = HKDF(ikm, salt, info = SHA-256(T)) — the info is the transcript hash itself (not re-wrapped).
function kekFromT(ssMlkem, ssEcdh, T) {
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([ssMlkem, ssEcdh]), SALT, sha256(T), 32));
}

const mlkemPub = (raw) => crypto.createPublicKey({ key: { kty: 'AKP', alg: 'ML-KEM-768', pub: raw.toString('base64url') }, format: 'jwk' });

/**
 * Create an se-hybrid-v1 wrap of `vk` to RAW public keys (encapsulation side; no SE needed).
 * H2: production rewrap must take pkMlkem/pkP256 from the SE key handles, never from disk; the
 * returned pk hashes are what the signed manifest pins.
 */
export function wrapSeHybrid({ vaultId, epoch, vk, pkMlkem, pkP256, role = 'wrap-1' }) {
  checkLen('pk_mlkem', pkMlkem, SIZES.pkMlkem); checkPoint('pk_p256', pkP256);
  const { sharedKey: ssMlkem, ciphertext: ctMlkem } = crypto.encapsulate(mlkemPub(pkMlkem));
  const eph = crypto.createECDH('prime256v1'); eph.generateKeys();
  const ephPub = eph.getPublicKey(null, 'uncompressed');
  const ssEcdh = eph.computeSecret(pkP256);
  const { kek, aad } = seHybridKek({ ssMlkem, ssEcdh, vaultId, role, epoch, ctMlkem, ephPub, pkMlkem, pkP256 });
  const box = sealCommitted({ key: kek, aad, plaintext: vk });
  kek.fill(0); ssMlkem.fill(0); ssEcdh.fill(0);
  return { format: 'scripture-armor.vault-wrap/1', alg: SE_HYBRID_ALG, role, vaultId, epoch, kem: 'ML-KEM-768', curve: 'P-256',
    ctMlkem: ctMlkem.toString('base64'), ephPub: ephPub.toString('base64'),
    pkMlkemSha256: sha256hex(pkMlkem), pkP256Sha256: sha256hex(pkP256), box };
}

/**
 * Unwrap. decapsulate(ct) and ecdh(ephPub) are callbacks (SE in the native helper; software keys in
 * tests). pkMlkem/pkP256 must come from the key handles. Refuses: other algs (downgrade), pk hash
 * mismatch vs the wrap AND vs the pinned manifest values (substitution), any transcript change.
 */
export function unwrapSeHybrid(wrap, { decapsulate, ecdh, pkMlkem, pkP256, pinned, vaultId, epoch }) {
  if (!wrap || wrap.format !== 'scripture-armor.vault-wrap/1') throw Error('wrap-format');
  if (wrap.alg !== SE_HYBRID_ALG || wrap.kem !== 'ML-KEM-768' || wrap.curve !== 'P-256') throw Error('wrap-downgrade-refused: only se-hybrid-v1 (ML-KEM-768 + P-256) is accepted for this vault');
  if (wrap.vaultId !== vaultId || wrap.epoch !== epoch) throw Error('wrap-binding: vault id / epoch mismatch');
  if (!pinned || sha256hex(pkMlkem) !== pinned.pkMlkemSha256 || sha256hex(pkP256) !== pinned.pkP256Sha256) throw Error('wrap-key-substitution: SE public keys do not match the pinned manifest values');
  if (wrap.pkMlkemSha256 !== pinned.pkMlkemSha256 || wrap.pkP256Sha256 !== pinned.pkP256Sha256) throw Error('wrap-key-substitution: wrap names different keys than the manifest');
  const ctMlkem = Buffer.from(wrap.ctMlkem, 'base64'), ephPub = Buffer.from(wrap.ephPub, 'base64');
  const ssMlkem = Buffer.from(decapsulate(ctMlkem)), ssEcdh = Buffer.from(ecdh(ephPub));
  const { kek, aad } = seHybridKek({ ssMlkem, ssEcdh, vaultId, role: wrap.role, epoch, ctMlkem, ephPub, pkMlkem, pkP256 });
  try { return openCommitted({ key: kek, aad, box: wrap.box }); } finally { kek.fill(0); ssMlkem.fill(0); ssEcdh.fill(0); }
}

/** SOFTWARE test keypair standing in for the two SE keys (tests only; NOT a Secure Enclave key). */
export function softwareHybridKeys() {
  const kem = crypto.generateKeyPairSync('ml-kem-768');
  const ec = crypto.createECDH('prime256v1'); ec.generateKeys();
  const pkMlkem = Buffer.from(kem.publicKey.export({ format: 'jwk' }).pub, 'base64url');
  return { pkMlkem, pkP256: ec.getPublicKey(null, 'uncompressed'), decapsulate: (ct) => crypto.decapsulate(kem.privateKey, ct), ecdh: (p) => ec.computeSecret(p) };
}
