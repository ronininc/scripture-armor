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

export function createReplayCache({ max = PQC_REPLAY_MAX, freshnessMs = PQC_FRESHNESS_MS } = {}) {
  const seen = new Map();
  return {
    size: () => seen.size,
    check(id, ts, now = Date.now()) {
      for (const [key, exp] of seen) if (exp <= now) seen.delete(key);
      if (Math.abs(now - ts) > freshnessMs) throw new Error('pqc-server: stale timestamp — refused');
      if (seen.has(id)) throw new Error('pqc-server: replayed request — refused');
      while (seen.size >= max) seen.delete(seen.keys().next().value);
      seen.set(id, now + freshnessMs);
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
export function createPqcServer({ me, clients } = {}) {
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
  const replay = createReplayCache();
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
    replay.check(opened.id, opened.ts, now);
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
  const server = createPqcServer({ me, clients });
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
