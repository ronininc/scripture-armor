// PQC transport unwrap — SERVER side (Flagship Part 3 counterpart,
// built 2026-11-23). pqc-wrap.mjs is the client half: it seals the
// app's egress to the pinned server block and opens the server's
// marked responses. This module is the other half of the same
// envelope, for the ronininc.org endpoints the client wraps to
// (account / entitlement / CRM intake). It invents no protocol and
// no crypto: a server is a wrap core (pqc-wrap.mjs
// createPqcWrapCore) whose local identity is the SERVER's and whose
// pinned peers are the CLIENTS it accepts envelopes from. Opening a
// request runs the shipped path unchanged — the frame's sender keys
// must be byte-identical to a pinned client block, the frame must
// name this server identity as recipient, the Ed25519 + ML-DSA-65
// dual signature must verify, and the file key is unsealed with
// ML-KEM-768 + X25519 exactly as for a sealed file. An unpinned
// sender, a stripped signature, a missing KEM block, or a tampered
// byte fails closed with its reason named. There is no classical-
// only fallback anywhere: a client block with no ML-KEM-768 or no
// ML-DSA-65 key is refused at construction, by the core itself.
//
// Trust shape mirrors the client's: the server pins CLIENT public
// blocks the way the client pins the server's. A self-asserted key
// gains nothing — the sender is matched against the pin before any
// cryptographic open is attempted, and the core re-checks the match
// itself.
//
// Placement: this module is deliberately NOT in build-standalone's
// SOURCE_COMPONENTS. It runs server-side, beside the endpoints; the
// desktop payload has no use for it and must never carry a server
// identity. It ships in this tree as the server counterpart's
// source, deployed with the ronininc.org server code. Until that
// deployment exists, the client wrap stays flag-OFF (the shipped
// default): a wrapped request the live endpoints cannot read would
// break the customer walk, and this module never pretends
// otherwise.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadIdentity, parsePublicBlock } from './armor.mjs';
import {
  createPqcWrapCore,
  openExchange,
  sealExchange,
  PQC_FRESHNESS_MS,
  PQC_WRAP_SCHEMA,
  PQC_WRAP_CONTENT_TYPE,
  PQC_WRAP_HEADER,
  PQC_WRAP_REQUEST_HEADER,
} from './pqc-wrap.mjs';

export const PQC_REPLAY_MAX = 4096;

// Replay store. Methods are synchronous: finish the I/O before returning.
//   prune(now) -> void
//   has(key) -> boolean
//   size() -> number of unexpired entries
//   put(key, expiresAt) -> void
// The key is clientSealFp + "\\0" + request id. A full cache refuses the
// new id. It does not evict an unexpired one.
// One process-local file does not coordinate multiple server processes.
// More than one instance must share a store (Redis, KV, or anything with
// this shape). Without that, a second instance can accept a replay.
export function createMemoryReplayStore() {
  const seen = new Map();
  return {
    prune(now) { for (const [key, exp] of seen) if (exp <= now) seen.delete(key); },
    has(key) { return seen.has(key); },
    size() { return seen.size; },
    put(key, expiresAt) { seen.set(key, expiresAt); },
  };
}

export function createFileReplayStore(file) {
  const load = () => {
    let raw;
    try {
      raw = fs.readFileSync(file, 'utf8');
    } catch (e) {
      if (e && e.code === 'ENOENT') return {};
      throw new Error('pqc-server: replay store cannot be read — refused');
    }
    let parsed;
    try { parsed = JSON.parse(raw); } catch {
      throw new Error('pqc-server: replay store cannot be parsed — refused');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('pqc-server: replay store cannot be parsed — refused');
    }
    return parsed;
  };
  const save = (obj) => {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj), { mode: 0o600 });
    fs.renameSync(tmp, file);
    try { fs.chmodSync(file, 0o600); } catch { /* best effort */ }
  };
  return {
    prune(now) {
      const obj = load();
      let changed = false;
      for (const key of Object.keys(obj)) if (!(obj[key] > now)) { delete obj[key]; changed = true; }
      if (changed) save(obj);
    },
    has(key) { return Object.prototype.hasOwnProperty.call(load(), key); },
    size() { return Object.keys(load()).length; },
    put(key, expiresAt) { const obj = load(); obj[key] = expiresAt; save(obj); },
  };
}

export function defaultReplayStorePath() {
  return path.join(os.tmpdir(), 'scripture-armor-pqc-replay.json');
}

export function createReplayCache({ max = PQC_REPLAY_MAX, freshnessMs = PQC_FRESHNESS_MS, store = createMemoryReplayStore() } = {}) {
  return {
    check(clientFp, id, ts, now = Date.now()) {
      if (!clientFp) throw new Error('pqc-server: replay cache requires the client key fingerprint — refused');
      store.prune(now);
      if (Math.abs(now - ts) > freshnessMs) throw new Error('pqc-server: stale timestamp — refused');
      const key = `${clientFp}\0${id}`;
      if (store.has(key)) throw new Error('pqc-server: replayed request — refused');
      if (store.size() >= max) throw new Error('pqc-server: replay cache is full — refused');
      store.put(key, now + freshnessMs);
    },
  };
}

export const PQC_SERVER_CLIENTS_ENV = 'SCRIPTURE_ARMOR_PQC_SERVER_CLIENTS';
export const PQC_SERVER_CLIENTS_FILENAME = 'pqc-wrap-clients.json';

// Build the server: one full server identity (loadIdentity /
// identityFromRecord result) + the pinned client public blocks
// (parsePublicBlock results) it accepts envelopes from. One wrap
// core is built per pinned client, so every cryptographic check is
// the client's own shipped core check, with the roles swapped.
export function createPqcServer({ me, clients, store, storePath } = {}) {
  if (!Array.isArray(clients) || clients.length === 0) {
    throw new Error('pqc-server: at least one pinned client block is required — a server that can open nothing must not run inert');
  }
  const bySender = new Map();
  const bySealFp = new Map();
  for (const peer of clients) {
    const core = createPqcWrapCore({ me, peer });
    if (bySender.has(peer.sign_pub)) {
      throw new Error('pqc-server: two pinned client blocks share one signing key — refused');
    }
    bySender.set(peer.sign_pub, { core, peer });
    bySealFp.set(core.peerSealFp, { core, peer });
  }

  // Open one request envelope from a pinned client. Returns the
  // plaintext bytes and the pinned client it came from (by
  // fingerprint — never by a name the frame asserts).
  const replay = createReplayCache({ store: store || createFileReplayStore(storePath || defaultReplayStorePath()) });
  function unwrapRequest(envelope, now = Date.now()) {
    if (!envelope || envelope.schema !== PQC_WRAP_SCHEMA || !envelope.frame) {
      throw new Error('pqc-server: not a pqc-wrap envelope — refused');
    }
    if (envelope.frame.v !== 4 || !envelope.frame.kem_ct || !envelope.frame.sig_pq || envelope.frame.kem_alg !== 'ML-KEM-768') {
      throw new Error('pqc-server: refusing a frame that is not v4 ML-KEM-768 with kem_ct and sig_pq — no classical fallback');
    }
    const entry = bySender.get(envelope.frame.sender_sign_pub);
    if (!entry) {
      throw new Error('pqc-server: the sender is not a pinned client — refused');
    }
    const opened = openExchange(entry.core, envelope, { now });
    replay.check(entry.core.peerSealFp, opened.id, opened.ts, now);
    return { plaintext: opened.body, requestId: opened.id, clientSealFp: entry.core.peerSealFp, clientKemFp: entry.core.peerKemFp };
  }

  // Seal one response payload to a pinned client, named by the
  // seal fingerprint unwrapRequest reported (or any pinned client's
  // fingerprint). The client opens it with its own core, which
  // holds this server to the same dual-signature standard.
  function wrapResponse(plaintext, clientSealFp, requestId) {
    const entry = bySealFp.get(clientSealFp);
    if (!entry) {
      throw new Error('pqc-server: no pinned client with that seal fingerprint — refused');
    }
    if (typeof requestId !== 'string' || !requestId) {
      throw new Error('pqc-server: a response must echo the request id — refused');
    }
    return sealExchange(entry.core, plaintext, { id: requestId }).envelope;
  }

  return {
    unwrapRequest,
    wrapResponse,
    clients: [...bySealFp.values()].map(({ core }) => ({ sealFp: core.peerSealFp, kemFp: core.peerKemFp })),
  };
}

// Load the server configuration the endpoints wire at startup: the
// server identity from its identity directory + the pinned client
// blocks from SCRIPTURE_ARMOR_PQC_SERVER_CLIENTS (default:
// pqc-wrap-clients.json in the identity dir, shaped
// {"clients": ["<public block>", ...]} — entries may also be
// {"block": "..."} objects, or the file may be a bare JSON array of
// blocks). Any defect — missing identity, unreadable clients file,
// an invalid block, zero clients — throws with its reason: a
// server that cannot unwrap must refuse to start, never accept
// plaintext in the wrap's place.
export function loadPqcServerConfig({ identityDir, env = process.env } = {}) {
  if (!identityDir) {
    throw new Error('pqc-server: no identity directory was given — refusing to run the unwrap unconfigured');
  }
  const clientsPath = env[PQC_SERVER_CLIENTS_ENV] || path.join(identityDir, PQC_SERVER_CLIENTS_FILENAME);
  let raw;
  try {
    raw = fs.readFileSync(clientsPath, 'utf8');
  } catch {
    throw new Error(`pqc-server: the pinned client blocks cannot be read at ${clientsPath} — refusing to run the unwrap unconfigured`);
  }
  let list;
  try {
    const parsed = JSON.parse(raw);
    list = Array.isArray(parsed) ? parsed : parsed?.clients;
  } catch {
    throw new Error(`pqc-server: the pinned client blocks at ${clientsPath} are not valid JSON — refusing to run the unwrap unconfigured`);
  }
  if (!Array.isArray(list) || list.length === 0) {
    throw new Error(`pqc-server: the pinned client blocks at ${clientsPath} name no clients — refusing to run the unwrap unconfigured`);
  }
  const clients = list.map((entry) => parsePublicBlock(typeof entry === 'string' ? entry : entry?.block));
  const me = loadIdentity(identityDir);
  const storePath = env.SCRIPTURE_ARMOR_PQC_REPLAY_STORE || path.join(identityDir, 'pqc-replay.json');
  const server = createPqcServer({ me, clients, storePath });
  return { server, clientsPath, clientCount: clients.length };
}

// HTTP-shaped helpers, mirroring the marking the client seam uses:
// a wrapped request carries the wrap content type (or the wrap
// header); a wrapped response is marked the same way so the
// client's seam unwraps it.
function headerGet(headers) {
  return typeof headers?.get === 'function' ? (n) => headers.get(n) : (n) => headers?.[n] ?? headers?.[n.toLowerCase()];
}

export function isWrappedRequest(headers) {
  const get = headerGet(headers);
  return String(get('content-type') || '').includes(PQC_WRAP_CONTENT_TYPE)
    || String(get(PQC_WRAP_HEADER) || '').includes(PQC_WRAP_SCHEMA)
    || Boolean(get(PQC_WRAP_REQUEST_HEADER));
}

// Body-carrying methods send the envelope as the body. GET and HEAD send
// the same envelope in PQC_WRAP_REQUEST_HEADER so the method stays body-less.
export function wrappedEnvelopeText(headers, bodyText) {
  const fromHeader = headerGet(headers)(PQC_WRAP_REQUEST_HEADER);
  return fromHeader || bodyText;
}

export function unwrapRequestBody(server, bodyText, headers = null) {
  let envelope;
  try { envelope = JSON.parse(String(wrappedEnvelopeText(headers, bodyText))); } catch {
    throw new Error('pqc-server: the request is marked wrapped but its body is not a wrap envelope — refused');
  }
  return server.unwrapRequest(envelope);
}

export function wrapResponseBody(server, plaintext, clientSealFp, requestId) {
  const envelope = server.wrapResponse(plaintext, clientSealFp, requestId);
  return {
    body: JSON.stringify(envelope),
    headers: { 'content-type': PQC_WRAP_CONTENT_TYPE, [PQC_WRAP_HEADER]: PQC_WRAP_SCHEMA },
  };
}
