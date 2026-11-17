// Scripture Armor vault (v5) — primitive building blocks.
//
// Everything here is built ONLY from Node 26 / OpenSSL 3.6 built-ins:
//   SHA-256, HMAC-SHA256, HKDF-SHA256, AES-256-GCM, ChaCha20-Poly1305, Argon2id,
//   Ed25519, ML-DSA-65 (FIPS 204), ML-KEM-768 (FIPS 203), P-256 ECDH.
// No custom cipher, no custom hash. The constructions below (transcript encoding, combiner,
// committing AEAD wrapper) are compositions of those primitives and are UNREVIEWED by a human
// cryptographer (see vault/VAULT-REPORT.md "blockers").
//
// Post-quantum honesty: nothing in this file is "post-quantum" by itself. HKDF, HMAC, Argon2id and
// AES-GCM are symmetric; their quantum margin is Grover-limited (~128-bit for 256-bit keys). The
// only PQ public-key components are ML-KEM-768 (combiner.mjs) and ML-DSA-65 (owner signatures).
import crypto from 'node:crypto';
import { canonicalJson } from '../firewall/signing.mjs';

export { canonicalJson };

// ---------------------------------------------------------------------------------------------
// Transcript encoding T(label, ...fields): unambiguous, typed, length-prefixed.
//   label  : 0x02 | u32be(len) | utf8
//   string : 0x02 | u32be(len) | utf8
//   bytes  : 0x01 | u32be(len) | raw
//   u64    : 0x03 | u32be(8)   | u64be
// Mirrored byte-for-byte in mac/vault/SEHybridWrap.swift (cross-checked by a known-answer test).
// Node's hkdfSync rejects info > 1024 bytes (review M2), so every KDF takes info = SHA-256(T).
// ---------------------------------------------------------------------------------------------
export class U64 { constructor(n) { if (!Number.isSafeInteger(n) || n < 0) throw Error('u64 field must be a non-negative safe integer'); this.n = n; } }
export const u64 = (n) => new U64(n);

export function transcript(label, ...fields) {
  const parts = [];
  const push = (type, buf) => { const h = Buffer.alloc(5); h[0] = type; h.writeUInt32BE(buf.length, 1); parts.push(h, buf); };
  if (typeof label !== 'string' || !label) throw Error('transcript label required');
  push(0x02, Buffer.from(label, 'utf8'));
  for (const f of fields) {
    if (typeof f === 'string') push(0x02, Buffer.from(f, 'utf8'));
    else if (Buffer.isBuffer(f) || f instanceof Uint8Array) push(0x01, Buffer.from(f));
    else if (f instanceof U64) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(f.n)); push(0x03, b); }
    else throw Error(`unsupported transcript field: ${typeof f}`);
  }
  return Buffer.concat(parts);
}
export const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
export const sha256hex = (b) => sha256(b).toString('hex');
export const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();

/** HKDF-SHA256 with info = SHA-256(transcript) (always 32 bytes, under Node's 1024-byte cap). */
export function hkdf(ikm, { salt = Buffer.alloc(0), label, fields = [], length = 32 }) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, sha256(transcript(label, ...fields)), length));
}

export const ctEqual = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.length === b.length && crypto.timingSafeEqual(a, b);

// ---------------------------------------------------------------------------------------------
// Committing AEAD (CTX-style wrapper, review M3).
//   (encKey, comKey) = HKDF(key, label "aead-split/v1", 64 bytes)
//   ct, tag = AES-256-GCM(encKey, nonce = 96 random bits, aad) — or ChaCha20-Poly1305
//   com     = HMAC-SHA256(comKey, T("aead-commit/v1", alg, nonce, SHA-256(aad), tag))
// open() checks com (constant time) BEFORE decrypting. A different key, nonce, AAD or tag gives a
// different com except with negligible probability, so a ciphertext opens under at most one key
// (key commitment), which plain GCM does not provide. Nonces are ALWAYS random (never derived):
// a crash-and-retry that reuses a key with different plaintext stays safe (review B.3).
// ---------------------------------------------------------------------------------------------
export const AEAD_ALGS = Object.freeze({ 'aes-256-gcm': 'aes-256-gcm', 'chacha20-poly1305': 'chacha20-poly1305' });
const splitKeys = (key, alg) => {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw Error('AEAD key must be 32 bytes');
  const k = hkdf(key, { label: 'scripture-armor/vault/aead-split/v1', fields: [alg], length: 64 });
  return { encKey: k.subarray(0, 32), comKey: k.subarray(32) };
};
const commitTag = (comKey, alg, nonce, aad, tag) => hmac(comKey, transcript('scripture-armor/vault/aead-commit/v1', alg, nonce, sha256(aad), tag));

export function sealCommitted({ key, aad, plaintext, alg = 'aes-256-gcm' }) {
  if (!AEAD_ALGS[alg]) throw Error('unsupported AEAD');
  const { encKey, comKey } = splitKeys(key, alg);
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv(alg, encKey, nonce, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: plaintext.length });
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  const tag = c.getAuthTag();
  return { alg, nonce: nonce.toString('base64'), ct: ct.toString('base64'), tag: tag.toString('base64'), com: commitTag(comKey, alg, nonce, aad, tag).toString('base64') };
}

/** Returns plaintext Buffer or throws Error('aead-open-failed'). Never reveals which check failed. */
export function openCommitted({ key, aad, box }) {
  try {
    if (!box || !AEAD_ALGS[box.alg]) throw Error();
    const { encKey, comKey } = splitKeys(key, box.alg);
    const nonce = Buffer.from(box.nonce, 'base64'), tag = Buffer.from(box.tag, 'base64'), ct = Buffer.from(box.ct, 'base64');
    if (nonce.length !== 12 || tag.length !== 16) throw Error();
    if (!ctEqual(commitTag(comKey, box.alg, nonce, aad, tag), Buffer.from(box.com, 'base64'))) throw Error();
    const d = crypto.createDecipheriv(box.alg, encKey, nonce, { authTagLength: 16 });
    d.setAAD(aad, { plaintextLength: ct.length });
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]);
  } catch { throw Error('aead-open-failed'); }
}

// ---------------------------------------------------------------------------------------------
// Argon2id (RFC 9106) via crypto.argon2Sync. Parameters are STORED in the wrap header, bound into
// the AEAD AAD, and the wrap file digest is pinned in the signed, checkpointed manifest (L1).
// ---------------------------------------------------------------------------------------------
export const KDF_PROFILES = Object.freeze({
  // RFC 9106 "second recommended option" memory class, tuned down to 256 MiB / t=3 for laptops.
  interactive: Object.freeze({ memoryKiB: 262144, passes: 3, parallelism: 1, profile: 'interactive' }),
  // TEST ONLY: fast parameters for unit tests. A vault created with them is flagged in status and
  // in the manifest (kdfProfile:'test'); it must never hold real secrets.
  test: Object.freeze({ memoryKiB: 8192, passes: 1, parallelism: 1, profile: 'test' }),
});
const MIN = { memoryKiB: 8192, passes: 1, parallelism: 1 };

export function validateKdfParams(p) {
  if (!p || !Number.isSafeInteger(p.memoryKiB) || !Number.isSafeInteger(p.passes) || !Number.isSafeInteger(p.parallelism)
    || p.memoryKiB < MIN.memoryKiB || p.passes < MIN.passes || p.parallelism < MIN.parallelism
    || p.memoryKiB > 4194304 || p.passes > 64 || p.parallelism > 16 || !['interactive', 'test'].includes(p.profile)) throw Error('kdf-params-invalid');
  return p;
}

export function argon2id(secret, salt, p) {
  validateKdfParams(p);
  return Buffer.from(crypto.argon2Sync('argon2id', { message: secret, nonce: salt, parallelism: p.parallelism, tagLength: 32, memory: p.memoryKiB, passes: p.passes }));
}

/** Best-effort wipe. Node cannot guarantee no copies exist (GC, strings, swap): review M10. */
export function wipe(buf) { try { if (Buffer.isBuffer(buf)) buf.fill(0); } catch {} }
