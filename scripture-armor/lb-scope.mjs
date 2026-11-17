// lb-scope.mjs — Little Brother assessment scope records (2026-11-17). An assessment may touch ONLY targets named in an
// approved scope record. The record replaces the old caller-built `scripture-armor.lb-authorization/1` object (which
// any caller could write) with a record SIGNED by this install's device key at approval time:
//
//   envelope { schema:'scripture-armor.signed-envelope/1', kind:'lb-scope', keyId:'device-local', payload, signature }
//   body     { schema:'scripture-armor.lb-scope/1', product:'scripture-armor', scopeId, deviceFingerprint,
//              targets:[origin…], addresses:[ip…], allowNonLoopback, purpose, approvedBy, approvedAt, expiresAt }
//              (approvedAt/expiresAt are integer Unix seconds)
//
// Rules (all fail closed, checked before any process starts and again mid-run):
//   * signature must verify against THIS profile's device key; deviceFingerprint must be this install's;
//   * approvedAt <= now (+5 min skew) < expiresAt;
//   * a target URL's origin must equal one of `targets` exactly (scheme + host + port; no wildcards, no paths);
//   * loopback (127/8, ::1, localhost) is allowed; any other address needs allowNonLoopback:true AND the address
//     listed in `addresses`; a hostname is resolved and EVERY resolved address must pass (DNS answers are then pinned
//     for the request where the tool supports it);
//   * redirect targets and every host a tool reports are re-checked against the same record mid-run;
//   * nothing else widens scope: a "business verification" (or any other evidence of ownership) is recorded as
//     context only and never adds a target — the signed record is the sole source of targets.
//
// Approval: approveScope() is Armor's own act (the dashboard or `lb-host.mjs approve-scope`, which demands an
// interactive TTY confirmation). Residual: the device key is a 0600 file, so a same-user process able to read it could
// sign a record itself — the same production gap the firewall documents (enrollment.mjs: needs a hardware-backed key).
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { canonicalJson, ENVELOPE_SCHEMA, verifyDeviceSigned } from './firewall/signing.mjs';
import { readPrivateJson, writePrivateJson } from './firewall/profile-store.mjs';
import { readDeviceIdentity } from './lb-entitlement.mjs';

export const LB_SCOPE_SCHEMA = 'scripture-armor.lb-scope/1';
export const LB_SCOPE_KIND = 'lb-scope';
const SKEW_S = 300;
const ID = /^[A-Za-z0-9._:-]{1,64}$/;
const BODY_KEYS = ['schema', 'product', 'scopeId', 'deviceFingerprint', 'targets', 'addresses', 'allowNonLoopback', 'purpose', 'approvedBy', 'approvedAt', 'expiresAt'];

export function isLoopbackAddress(addr) {
  const a = String(addr).replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIPv4(a)) return a.startsWith('127.');
  if (net.isIPv6(a)) return a === '::1' || /^::ffff:127\./.test(a);
  return false;
}

function normaliseOrigin(t) {
  let u; try { u = new URL(t); } catch { throw new Error(`scope target is not a URL: ${t}`); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error(`scope target must be http(s): ${t}`);
  if (u.username || u.password) throw new Error(`scope target must not carry credentials: ${t}`);
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash) throw new Error(`scope target must be a bare origin (scheme://host[:port]): ${t}`);
  if (u.hostname.includes('*')) throw new Error('scope targets cannot be wildcards');
  return u.origin;
}

/** Validate a scope body's shape. Returns a list of problems (empty = valid shape). */
export function validateScopeBody(b) {
  const bad = [];
  if (!b || typeof b !== 'object') return ['scope record missing'];
  if (Object.keys(b).some((k) => !BODY_KEYS.includes(k)) || BODY_KEYS.some((k) => !(k in b))) bad.push('scope record has missing or unknown fields');
  if (b.schema !== LB_SCOPE_SCHEMA || b.product !== 'scripture-armor') bad.push(`scope record schema is not ${LB_SCOPE_SCHEMA}`);
  if (!ID.test(b.scopeId ?? '')) bad.push('scopeId invalid');
  if (!Array.isArray(b.targets) || !b.targets.length || b.targets.length > 64) bad.push('targets must list 1-64 origins');
  else for (const t of b.targets) { try { if (normaliseOrigin(t) !== t) bad.push(`target not normalised: ${t}`); } catch (e) { bad.push(e.message); } }
  if (!Array.isArray(b.addresses) || b.addresses.some((a) => !net.isIP(String(a)))) bad.push('addresses must be a list of IP literals');
  if (typeof b.allowNonLoopback !== 'boolean') bad.push('allowNonLoopback must be boolean');
  if (typeof b.purpose !== 'string' || !b.purpose.trim() || b.purpose.length > 500) bad.push('scope must state its purpose');
  if (typeof b.approvedBy !== 'string' || !b.approvedBy.trim() || b.approvedBy.length > 200) bad.push('scope must name who approved it');
  if (!Number.isSafeInteger(b.approvedAt) || !Number.isSafeInteger(b.expiresAt) || b.expiresAt <= b.approvedAt) bad.push('approvedAt/expiresAt invalid (expiry is required)');
  return bad;
}

/**
 * Armor's approval act: build + device-sign a scope record. Requires the install's existing device key (never creates
 * one). Returns the envelope. Store it with storeScope() (or let lb-host.approveLbScope do both).
 */
export function approveScope({ profileDir, targets, addresses = [], allowNonLoopback = false, purpose, approvedBy, expiresAt, now = Date.now(), scopeId = `lbs-${crypto.randomBytes(8).toString('hex')}` }) {
  const dev = readDeviceIdentity(profileDir);
  if (!dev.ok) throw new Error(`cannot approve a Little Brother scope: ${dev.reason}`);
  const nowS = Math.floor(now / 1000);
  const body = { schema: LB_SCOPE_SCHEMA, product: 'scripture-armor', scopeId, deviceFingerprint: dev.fingerprint,
    targets: [...new Set((targets ?? []).map(normaliseOrigin))], addresses: [...addresses].map(String), allowNonLoopback: allowNonLoopback === true,
    purpose: String(purpose ?? ''), approvedBy: String(approvedBy ?? ''), approvedAt: nowS, expiresAt: Number.isSafeInteger(expiresAt) ? expiresAt : NaN };
  const problems = validateScopeBody(body);
  if (problems.length) throw new Error(`scope refused: ${problems.join('; ')}`);
  if (body.expiresAt <= nowS) throw new Error('scope refused: expiresAt must be in the future');
  const payload = canonicalJson({ schema: ENVELOPE_SCHEMA, kind: LB_SCOPE_KIND, body });
  const priv = crypto.createPrivateKey(fs.readFileSync(path.join(profileDir, 'device-key', 'device-ed25519.pem'), 'utf8'));
  return Object.freeze({ schema: ENVELOPE_SCHEMA, kind: LB_SCOPE_KIND, keyId: 'device-local', payload: Buffer.from(payload).toString('base64'),
    signature: crypto.sign(null, Buffer.from(payload), priv).toString('base64') });
}

/** Verify a scope envelope for THIS install at `now`. Returns { ok:true, scope } or { ok:false, reason }. Never throws. */
export function verifyScope(envelope, { profileDir, now = Date.now() } = {}) {
  try {
    const dev = readDeviceIdentity(profileDir);
    if (!dev.ok) return { ok: false, reason: `no device identity to verify the scope against (${dev.reason})` };
    if (!envelope || typeof envelope !== 'object' || envelope.schema !== ENVELOPE_SCHEMA || envelope.kind !== LB_SCOPE_KIND
      || Object.keys(envelope).some((k) => !['schema', 'kind', 'keyId', 'payload', 'signature'].includes(k))) return { ok: false, reason: 'no signed scope record (an approved lb-scope envelope is required)' };
    const body = verifyDeviceSigned(envelope, dev.publicKeyB64, LB_SCOPE_KIND);
    if (!body) return { ok: false, reason: 'scope record signature does not verify for this install' };
    const problems = validateScopeBody(body);
    if (problems.length) return { ok: false, reason: `scope record invalid: ${problems.join('; ')}` };
    if (body.deviceFingerprint !== dev.fingerprint) return { ok: false, reason: 'scope record was approved on another install' };
    const nowS = Math.floor(now / 1000);
    if (body.approvedAt > nowS + SKEW_S) return { ok: false, reason: 'scope record is dated in the future' };
    if (nowS >= body.expiresAt) return { ok: false, reason: `scope record ${body.scopeId} expired` };
    return { ok: true, scope: Object.freeze({ ...body, targets: Object.freeze([...body.targets]), addresses: Object.freeze([...body.addresses]) }) };
  } catch { return { ok: false, reason: 'scope record malformed' }; }
}

/** Synchronous origin + literal-address rule (no DNS). Returns { ok, origin?, reason? }. */
export function checkTargetInScope(scope, target, now = Date.now()) {
  if (!scope || scope.schema !== LB_SCOPE_SCHEMA) return { ok: false, reason: 'no verified scope record' };
  if (Math.floor(now / 1000) >= scope.expiresAt) return { ok: false, reason: `scope record ${scope.scopeId} expired` };
  let u; try { u = new URL(target); } catch { return { ok: false, reason: `not a URL target: ${target}` }; }
  if (!['http:', 'https:'].includes(u.protocol)) return { ok: false, reason: `${u.protocol} targets are not allowed` };
  if (!scope.targets.includes(u.origin)) return { ok: false, reason: `${u.origin} is outside the approved scope (${scope.targets.join(', ')})` };
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) && !addressAllowed(scope, host)) return { ok: false, reason: `${u.origin} is not loopback and the approved scope does not list ${host} (allowNonLoopback ${scope.allowNonLoopback})` };
  return { ok: true, origin: u.origin, host, literal: Boolean(net.isIP(host)) };
}

function addressAllowed(scope, addr) {
  if (isLoopbackAddress(addr)) return true;
  return scope.allowNonLoopback === true && scope.addresses.includes(addr);
}

/**
 * Full pre-flight for one target: the sync rule, then DNS for hostnames (every answer must be allowed). Returns
 * { ok, origin, host, port, address } where address is the pinned answer to use for the request.
 * `lookup` is node's dns.promises.lookup signature ({all:true}); injectable so tests never touch real DNS.
 */
export async function resolveTargetInScope(scope, target, { now = Date.now(), lookup = dns.promises.lookup } = {}) {
  const c = checkTargetInScope(scope, target, now);
  if (!c.ok) return c;
  const u = new URL(target); const port = Number(u.port || (u.protocol === 'https:' ? 443 : 80));
  if (c.literal) return { ...c, port, address: c.host };
  let answers; try { answers = await lookup(c.host, { all: true, verbatim: true }); } catch (e) { return { ok: false, reason: `${c.host} did not resolve (${e.code ?? e.message})` }; }
  if (!Array.isArray(answers) || !answers.length) return { ok: false, reason: `${c.host} did not resolve` };
  const bad = answers.map((a) => a.address).filter((a) => !addressAllowed(scope, a));
  if (bad.length) return { ok: false, reason: `${c.host} resolves to ${bad.join(', ')}, outside the approved scope` };
  return { ...c, port, address: answers[0].address };
}

// Scope store: Armor keeps approved records in the profile (0700 dir, 0600 files, no links), keyed by scopeId, so a
// CLI caller names a scope by id and never hands Armor the record to trust.
export const scopeStoreDir = (profileDir) => path.join(profileDir, 'lb-scopes');
export function storeScope(profileDir, envelope) {
  const v = verifyScope(envelope, { profileDir });
  if (!v.ok) throw new Error(`scope not stored: ${v.reason}`);
  writePrivateJson(path.join(scopeStoreDir(profileDir), `${v.scope.scopeId}.json`), envelope);
  return v.scope.scopeId;
}
export function loadScope(profileDir, scopeId) {
  if (!ID.test(scopeId ?? '')) return null;
  try { const r = readPrivateJson(path.join(scopeStoreDir(profileDir), `${scopeId}.json`)); return r && !r.corrupt ? r : null; } catch { return null; }
}
