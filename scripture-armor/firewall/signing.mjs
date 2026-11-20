// Signed envelopes for the firewall control plane: entitlement receipts, enrollment
// certificates, policy bundles, blocklist feeds and revocation lists.
//
// Ed25519 over canonical JSON (sorted keys, no whitespace, integers/strings/bools/null/arrays/
// objects only). Verification uses a PINNED issuer key set. There is NO unsigned fallback:
// if no production key is provisioned, every verification fails with
// 'issuer-key-not-provisioned'.
//
// No private key for production exists anywhere in this tree. Tests generate TEST keys
// in-process (see test/mock-issuer.mjs, labelled NOT-PRODUCTION).
import crypto from 'node:crypto';

export const ENVELOPE_SCHEMA = 'scripture-armor.signed-envelope/1';
export const KINDS = Object.freeze(['entitlement-receipt', 'enrollment-certificate', 'policy-bundle', 'blocklist-feed', 'revocation-list']);
const KEY_ID = /^[A-Za-z0-9._:-]{1,64}$/;

/** Canonical JSON: deterministic, rejects non-JSON values (undefined, functions, NaN, non-integers). */
export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw Error('canonical JSON allows safe integers only');
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    return `{${Object.keys(value).sort().map((k) => {
      if (value[k] === undefined) throw Error(`canonical JSON: undefined at ${k}`);
      return `${JSON.stringify(k)}:${canonicalJson(value[k])}`;
    }).join(',')}}`;
  }
  throw Error('canonical JSON: unsupported value');
}

const asPublic = (key) => (key instanceof crypto.KeyObject && key.type === 'public' ? key : crypto.createPublicKey(key));

/** sha256 over the SPKI DER of an Ed25519 public key, as "sha256:<hex>". */
export function keyFingerprint(publicKey) {
  const key = asPublic(publicKey);
  if (key.asymmetricKeyType !== 'ed25519') throw Error('ed25519 public key required');
  return `sha256:${crypto.createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex')}`;
}

export const publicKeyToB64 = (key) => asPublic(key).export({ type: 'spki', format: 'der' }).toString('base64');
export const publicKeyFromB64 = (b64) => crypto.createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' });

/** Sign {kind, body}. Used by the mock issuer in tests and by the device (enrollment requests). */
export function signEnvelope({ kind, body, privateKey, keyId }) {
  if (!KINDS.includes(kind) && kind !== 'enrollment-request' && kind !== 'local-policy' && kind !== 'release-manifest') throw Error('unknown envelope kind');
  if (!KEY_ID.test(keyId || '')) throw Error('invalid key id');
  if (privateKey?.asymmetricKeyType !== 'ed25519' || privateKey.type !== 'private') throw Error('ed25519 private key required');
  const payload = canonicalJson({ schema: ENVELOPE_SCHEMA, kind, body });
  return Object.freeze({ schema: ENVELOPE_SCHEMA, kind, keyId, payload: Buffer.from(payload).toString('base64'),
    signature: crypto.sign(null, Buffer.from(payload), privateKey).toString('base64') });
}

/**
 * A pinned issuer key set. `provisioned:false` means production has no key: everything fails closed.
 * keys: { [keyId]: { publicKey: <spki der base64>, label } }
 * test:true marks a TEST key set; it is refused whenever mode is 'production'.
 */
export function createKeyset({ keys = {}, test = false, label = '' } = {}) {
  const entries = {};
  for (const [id, k] of Object.entries(keys)) {
    if (!KEY_ID.test(id)) throw Error('invalid key id');
    const pub = publicKeyFromB64(k.publicKey);
    if (pub.asymmetricKeyType !== 'ed25519') throw Error('issuer keys must be ed25519');
    entries[id] = Object.freeze({ publicKey: pub, label: String(k.label || '') });
  }
  return Object.freeze({ provisioned: Object.keys(entries).length > 0, test: Boolean(test), label, keys: Object.freeze(entries) });
}

/**
 * The production issuer key set. No production key has been provisioned (owner/release decision),
 * so it is EMPTY and every verification reports 'issuer-key-not-provisioned'. Never replace this
 * with a generated key: the real public key must come from the issuer's HSM/KMS via a release pass.
 */
export const PRODUCTION_ISSUER_KEYSET = createKeyset({ keys: {}, test: false, label: 'production (NOT PROVISIONED)' });

/** Returns {ok:true, body, keyId} or {ok:false, reason}. Never throws on hostile input. */
export function verifyEnvelope(envelope, { kind, keyset, mode = 'production' }) {
  if (!keyset?.provisioned) return { ok: false, reason: 'issuer-key-not-provisioned' };
  if (mode === 'production' && keyset.test) return { ok: false, reason: 'test-keyset-refused-in-production' };
  try {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return { ok: false, reason: 'malformed' };
    if (Object.keys(envelope).some((k) => !['schema', 'kind', 'keyId', 'payload', 'signature'].includes(k))) return { ok: false, reason: 'malformed' };
    if (envelope.schema !== ENVELOPE_SCHEMA || envelope.kind !== kind) return { ok: false, reason: 'wrong-kind' };
    const key = keyset.keys[envelope.keyId];
    if (!key) return { ok: false, reason: 'unknown-issuer-key' };
    if (typeof envelope.payload !== 'string' || typeof envelope.signature !== 'string' || envelope.payload.length > 2_000_000) return { ok: false, reason: 'malformed' };
    const payload = Buffer.from(envelope.payload, 'base64');
    const sig = Buffer.from(envelope.signature, 'base64');
    if (sig.length !== 64 || !crypto.verify(null, payload, key.publicKey, sig)) return { ok: false, reason: 'bad-signature' };
    const decoded = JSON.parse(payload.toString('utf8'));
    // The signed bytes must be canonical: rejects re-encodings with duplicate keys or extra whitespace.
    if (canonicalJson(decoded) !== payload.toString('utf8')) return { ok: false, reason: 'non-canonical' };
    if (decoded.schema !== ENVELOPE_SCHEMA || decoded.kind !== kind || !decoded.body || typeof decoded.body !== 'object') return { ok: false, reason: 'wrong-kind' };
    return { ok: true, body: decoded.body, keyId: envelope.keyId };
  } catch {
    return { ok: false, reason: 'malformed' };
  }
}

/** Verify a device-signed envelope (enrollment request; locally authorized policy). */
export function verifyDeviceSigned(envelope, publicKeyB64, kind = 'enrollment-request') {
  try {
    const payload = Buffer.from(envelope.payload, 'base64');
    if (!crypto.verify(null, payload, publicKeyFromB64(publicKeyB64), Buffer.from(envelope.signature, 'base64'))) return null;
    const decoded = JSON.parse(payload.toString('utf8'));
    if (canonicalJson(decoded) !== payload.toString('utf8') || decoded.kind !== kind || envelope.kind !== kind) return null;
    return decoded.body;
  } catch { return null; }
}
