// PQC transport wrap — Flagship Part 3 (built 2026-11-23).
//
// The wrap itself is NOT a new protocol. It is the vault's shipped v4
// seal (armor.mjs sealPlaintext) carried over HTTP: the exact package
// Armor already seals files with — hybrid X25519 + ML-KEM-768 key
// establishment (HKDF info 'scripture-wrap/file-key/v2'), ChaCha20-
// Poly1305 AEAD, and a frame DUAL-signed Ed25519 + ML-DSA-65 — with
// the glyph-armored body replaced by the raw payload bytes so the
// envelope is JSON. Unwrap reconstructs the glyph body from the
// payload and runs the shipped verifyFrameSignature / unsealFileKey /
// openSealedFile path unchanged: a stripped ML-DSA signature, a
// missing KEM block, or a tampered byte fails closed, loudly, exactly
// as it does for a sealed file. No classical-only fallback exists
// anywhere in this module — a peer whose pinned public block carries
// no ML-KEM-768 key cannot be wrapped to at all (sealPlaintext
// refuses), and a peer with no ML-DSA-65 key is refused here because
// its responses could not be held to the dual-signature standard.
//
// Trust anchor: the peer is a Scripture Armor public identity block
// (armor.mjs publicBlock format), pinned in a file the way this tree
// pins its other trust anchors. Requests are sealed to the pinned
// peer; responses are accepted only when the frame's sender keys are
// byte-identical to the pinned block's sign keys AND the frame names
// this identity as its recipient — a self-asserted key gains nothing.
//
// Where it applies (desktop): the dashboard's one egress seam — the
// fetchImpl that feeds the account/entitlement session and the
// guarded CRM-intake send, both to https://www.ronininc.org. Only
// that origin is wrapped; every other destination passes through
// untouched. Only body-carrying requests are sealed (the account
// session's GET carries no payload); a wrap-marked response is
// unwrapped whatever the method, so a body-less request still gets a
// protected answer once the peer wraps its responses.
//
// Enablement of the HTTP egress seam: SCRIPTURE_ARMOR_PQC_WRAP=1 plus
// the pinned peer block at SCRIPTURE_ARMOR_PQC_WRAP_PEER (default:
// pqc-wrap-peer.json in the identity dir, containing {"block": "<public
// block>"} or the bare block text). That seam stays OFF unless the flag
// is set, because the live ronininc.org endpoints cannot unwrap yet and
// a wrapped request they cannot read would break the customer walk.
// With the flag on, a missing identity, an unreadable or invalid peer
// block, or a PQ-less runtime refuses at startup with the reason named:
// wrapped egress never degrades silently into plaintext. Every response
// on that seam is required to be wrapped (requireWrappedResponses
// defaults true) and to echo the request id sealed inside the payload.
//
// The isolation box and the arsenal do not consult this flag. The box
// always seals v4 envelopes and refuses anything else. Arsenal runs
// require a PQC-capable runtime and refuse to start without one.
// On-disk v1–v3 packages still open through armor.mjs unsealFileKey,
// which is the explicit legacy-read path; this module never calls it
// that way. A transport frame here must be v4, with kem_ct, sig_pq,
// and kem_alg ML-KEM-768. There is no classical fallback.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  pqAvailable,
  loadIdentity,
  parsePublicBlock,
  sealPlaintext,
  parseScriptureFile,
  verifyFrameSignature,
  unsealFileKey,
  openSealedFile,
  armorEncode,
  armorDecode,
  fingerprintOfRaw,
} from './armor.mjs';

export const PQC_WRAP_SCHEMA = 'scripture-armor.pqc-wrap/1';
export const PQC_WRAP_CONTENT_TYPE = 'application/vnd.scripture-armor.pqc-wrap+json';
export const PQC_WRAP_HEADER = 'x-armor-pqc-wrap';
// GET and HEAD cannot carry a body. The sealed exchange for those methods
// travels in this header instead, so fetch is not asked to build an invalid request.
export const PQC_WRAP_REQUEST_HEADER = 'x-armor-pqc-wrap-request';
export const PQC_WRAP_PEER_ORIGIN = 'https://www.ronininc.org';
export const PQC_WRAP_FLAG_ENV = 'SCRIPTURE_ARMOR_PQC_WRAP';
export const PQC_WRAP_PEER_ENV = 'SCRIPTURE_ARMOR_PQC_WRAP_PEER';
export const PQC_WRAP_PEER_FILENAME = 'pqc-wrap-peer.json';

const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => Buffer.from(String(s), 'base64');
const rawFromX = (x) => Buffer.from(String(x), 'base64url');

// The wrap core: one local identity (loadIdentity / identityFromRecord
// result) + one pinned peer public block (parsePublicBlock result).
export function createPqcWrapCore({ me, peer } = {}) {
  if (!me || !me.sealPriv || !me.kemPriv || !me.mldsaPriv || !me.signPriv) {
    throw new Error('pqc-wrap: a full local identity is required (the wrap signs and seals as this identity)');
  }
  if (!me.sealFp || !me.kemFp) {
    throw new Error('pqc-wrap: the local identity carries no fingerprints — not a loadIdentity result');
  }
  if (!peer || typeof peer !== 'object' || !peer.seal_pub || !peer.sign_pub) {
    throw new Error('pqc-wrap: a pinned peer public block is required');
  }
  if (!peer.kem_pub) {
    throw new Error('pqc-wrap: the pinned peer has no ML-KEM-768 key — v4 never wraps classical-only');
  }
  if (!peer.mldsa_pub) {
    throw new Error('pqc-wrap: the pinned peer has no ML-DSA-65 key — its responses could not be held to the dual-signature standard');
  }
  if (!pqAvailable()) {
    throw new Error('pqc-wrap: ML-KEM unavailable in this runtime (Node >= 24 required) — refusing to wrap');
  }
  const peerKemFp = fingerprintOfRaw(unb64(peer.kem_pub));
  const peerSealFp = fingerprintOfRaw(rawFromX(peer.seal_pub));

  // Seal one payload to the pinned peer. Returns the wire envelope:
  // the v4 frame verbatim + the raw AEAD payload (base64). The glyph
  // body is a display skin for files; on the wire the payload bytes
  // travel directly and the signature still covers them, because
  // unwrap rebuilds the identical glyph body before verifying.
  function wrapPayload(plaintext) {
    const pt = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
    const { frame, text } = sealPlaintext(pt, me, peer);
    const { body } = parseScriptureFile(text);
    const payload = armorDecode(body, unb64(frame.armor_seed));
    return { schema: PQC_WRAP_SCHEMA, frame, payload: b64(payload) };
  }

  // Open one envelope addressed to this identity from the pinned
  // peer. Every check fails closed with its reason named.
  function unwrapPayload(envelope) {
    if (!envelope || envelope.schema !== PQC_WRAP_SCHEMA || !envelope.frame || typeof envelope.payload !== 'string') {
      throw new Error('pqc-wrap: not a pqc-wrap envelope — refused');
    }
    const frame = envelope.frame;
    if (frame.v !== 4 || !frame.kem_ct || !frame.sig_pq || frame.kem_alg !== 'ML-KEM-768') {
      throw new Error('pqc-wrap: refusing a frame that is not v4 ML-KEM-768 with kem_ct and sig_pq — no classical fallback');
    }
    if (frame.sender_sign_pub !== peer.sign_pub || frame.sender_mldsa_pub !== peer.mldsa_pub) {
      throw new Error('pqc-wrap: the sender does not match the pinned peer — refused');
    }
    if (frame.recipient_kem_fp !== me.kemFp || frame.recipient_seal_fp !== me.sealFp) {
      throw new Error('pqc-wrap: this envelope was not sealed to this identity — refused');
    }
    const payload = unb64(envelope.payload);
    const body = armorEncode(payload, unb64(frame.armor_seed));
    if (!verifyFrameSignature(frame, body)) {
      throw new Error('pqc-wrap: envelope signature verification failed (Ed25519 + ML-DSA-65 dual signature) — refused');
    }
    const fileKey = unsealFileKey(me, frame, { requireV4: true });
    return openSealedFile(fileKey, frame, payload);
  }

  return { wrapPayload, unwrapPayload, peerKemFp, peerSealFp };
}

// Load the wrap configuration the dashboard wires at startup. Flag
// off → { enabled: false } without touching the filesystem, so the
// shipped default path is byte-for-byte the current behavior. Flag
// on → identity + pinned peer are loaded and validated HERE, and any
// defect throws with its reason: an explicitly enabled wrap that
// cannot run refuses to start rather than sending plaintext.
export function loadPqcWrapConfig({ identityDir, env = process.env } = {}) {
  if (String(env[PQC_WRAP_FLAG_ENV] || '') !== '1') return { enabled: false };
  if (!identityDir) {
    throw new Error('pqc-wrap: enabled but no identity directory was given — refusing to run wrapped egress unconfigured');
  }
  const peerPath = env[PQC_WRAP_PEER_ENV] || path.join(identityDir, PQC_WRAP_PEER_FILENAME);
  let raw;
  try {
    raw = fs.readFileSync(peerPath, 'utf8');
  } catch {
    throw new Error(`pqc-wrap: enabled but the pinned peer block cannot be read at ${peerPath} — refusing to run wrapped egress unconfigured`);
  }
  let blockText = raw.trim();
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.block === 'string') blockText = parsed.block.trim();
  } catch { /* not JSON — the file is the bare block text */ }
  const peer = parsePublicBlock(blockText);
  const me = loadIdentity(identityDir);
  const core = createPqcWrapCore({ me, peer });
  return { enabled: true, core, peerKemFp: core.peerKemFp, peerPath };
}

// The fetch seam: wraps requests to the one Ronin-controlled origin
// and unwraps wrap-marked responses from it. Any other origin, and
// any unmarked response, passes through untouched. A wrap failure —
// sealing, or a marked response that does not verify — throws: the
// caller's own fail-closed error handling reports it, and no
// plaintext ever leaves in its place.
export const PQC_FRESHNESS_MS = 5 * 60 * 1000;

// Seal a request or response body with a nonce and a timestamp INSIDE
// the signed plaintext. Replaying the envelope replays the same id;
// stripping the id breaks the signature. `id` is echoed by the response.
export function sealExchange(core, body, { id = crypto.randomUUID(), ts = Date.now() } = {}) {
  const inner = Buffer.from(JSON.stringify({
    v: 1,
    id,
    ts,
    body: Buffer.from(body || '').toString('base64'),
  }));
  return { id, ts, envelope: core.wrapPayload(inner) };
}

export function openExchange(core, envelope, { expectId, now = Date.now(), freshnessMs = PQC_FRESHNESS_MS } = {}) {
  const raw = core.unwrapPayload(envelope);
  let msg;
  try { msg = JSON.parse(raw.toString('utf8')); } catch {
    throw new Error('pqc-wrap: sealed payload is not an exchange — refused');
  }
  if (!msg || msg.v !== 1 || typeof msg.id !== 'string' || !msg.id || typeof msg.ts !== 'number' || !Number.isFinite(msg.ts)) {
    throw new Error('pqc-wrap: sealed payload is missing its nonce or timestamp — refused');
  }
  if (Math.abs(now - msg.ts) > freshnessMs) throw new Error('pqc-wrap: stale or future timestamp — refused');
  if (expectId !== undefined && msg.id !== expectId) throw new Error('pqc-wrap: response id does not match the request — refused');
  return { id: msg.id, ts: msg.ts, body: Buffer.from(String(msg.body || ''), 'base64') };
}

// requireWrappedResponses: refuse ANY unmarked response from the peer.
// Default true. Independently of it, a response to a SEALED request must
// itself be sealed — a peer that took a wrapped body and answered in
// plaintext is refused, never trusted (Sentinel must-fix 2026-12-09).
export function createPqcWrappedFetch({ core, fetchImpl = globalThis.fetch, peerOrigin = PQC_WRAP_PEER_ORIGIN, requireWrappedResponses = true } = {}) {
  if (!core || typeof core.wrapPayload !== 'function' || typeof core.unwrapPayload !== 'function') {
    throw new Error('pqc-wrap: createPqcWrappedFetch requires a wrap core');
  }
  if (typeof fetchImpl !== 'function') throw new Error('pqc-wrap: a fetch implementation is required');
  const origin = new URL(peerOrigin).origin;
  return async function pqcWrappedFetch(url, init = {}) {
    let target;
    try { target = new URL(String(url)); } catch { return fetchImpl(url, init); }
    if (target.origin !== origin) return fetchImpl(url, init);
    if (init.body !== undefined && init.body !== null && typeof init.body !== 'string' && !Buffer.isBuffer(init.body)) {
      throw new Error('pqc-wrap: refusing to send an unwrappable body type to the wrapped peer — fail closed');
    }
    const plaintext = init.body == null ? Buffer.alloc(0) : Buffer.isBuffer(init.body) ? init.body : Buffer.from(init.body, 'utf8');
    const method = String(init.method || (plaintext.length ? 'POST' : 'GET')).toUpperCase();
    const bodyless = method === 'GET' || method === 'HEAD';
    if (bodyless && plaintext.length) {
      throw new Error('pqc-wrap: refusing to attach a body to ' + method + ' — fail closed');
    }
    const sealed = sealExchange(core, plaintext);
    const headers = new Headers(init.headers || {});
    headers.set(PQC_WRAP_HEADER, PQC_WRAP_SCHEMA);
    const envelopeJson = JSON.stringify(sealed.envelope);
    let requestInit;
    if (bodyless) {
      headers.set(PQC_WRAP_REQUEST_HEADER, envelopeJson);
      const { body: _ignored, ...rest } = init;
      requestInit = { ...rest, method, headers };
    } else {
      headers.set('content-type', PQC_WRAP_CONTENT_TYPE);
      requestInit = { ...init, method, headers, body: envelopeJson };
    }
    const response = await fetchImpl(url, requestInit);
    const marked = (response.headers.get(PQC_WRAP_HEADER) || '').includes(PQC_WRAP_SCHEMA)
      || (response.headers.get('content-type') || '').includes(PQC_WRAP_CONTENT_TYPE);
    if (!marked) {
      throw new Error('pqc-wrap: the peer answered a wrapped exchange with an unmarked, unverified response — refused');
    }
    const text = await response.text();
    let envelope;
    try { envelope = JSON.parse(text); } catch {
      throw new Error('pqc-wrap: the peer marked its response as wrapped but the body is not a wrap envelope — refused');
    }
    const opened = openExchange(core, envelope, { expectId: sealed.id });
    const plaintextOut = opened.body;
    const responseHeaders = new Headers(response.headers);
    responseHeaders.delete(PQC_WRAP_HEADER);
    responseHeaders.delete('content-length');
    responseHeaders.set('content-type', 'application/json');
    return new Response(plaintextOut.toString('utf8'), {
      status: response.status,
      statusText: response.statusText,
      headers: responseHeaders,
    });
  };
}
