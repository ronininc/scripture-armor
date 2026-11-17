// Trusted hash baselines: <identityDir>/incidents/baseline.json (0600).
//
// The document is integrity-tagged with an HMAC keyed (HKDF) from this
// identity's seal key — the same construction as Armor's store integrity tags
// (armor.mjs storeIntegrityKey) and the vaultd log chain, under its own label.
// An entry changes ONLY through an authenticated, authorised update:
//   * owner-approval: a record naming the exact name/old/new hash, who approved
//     it and why, signed with this identity's Ed25519 signing key, fresh (10 min)
//     and single-use (nonce); the CLI/dashboard create it only after the owner
//     has seen the change and typed an explicit confirmation;
//   * signed-release: an envelope accepted by a caller-supplied release
//     verifier (none is configured by default, so this path is closed until one is).
// A mismatch found by check() is NEVER adopted: it is reported as an incident
// and the trusted value stays. A tampered baseline file trusts nothing.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadIdentity, macEqualHex } from '../armor.mjs';
import { privateDir, writePrivateFile, incidentsDir } from './store.mjs';

export const BASELINE_SCHEMA = 'scripture-armor.incident-baseline/1';
export const APPROVAL_SCHEMA = 'scripture-armor.baseline-approval/1';
const APPROVAL_TTL_MS = 10 * 60_000;
const NAME = /^[A-Za-z0-9._/@:+-]{1,256}$/;
const HEX = /^[a-f0-9]{64}$/;

function baselineKey(id) {
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(id.seal_priv, 'base64url'),
    Buffer.from('scripture-armor/incident-baseline'), Buffer.from('scripture-armor/incident-baseline/v1'), 32));
}
const canonical = (doc) => { const c = { ...doc }; delete c.integrity; return JSON.stringify(c); };
const tagOf = (key, doc) => crypto.createHmac('sha256', key).update(canonical(doc), 'utf8').digest('hex');
const approvalBytes = (a) => Buffer.from(JSON.stringify({ schema: APPROVAL_SCHEMA, name: a.name, old_sha256: a.old_sha256 ?? null, new_sha256: a.new_sha256, by: a.by, reason: a.reason, at: a.at, nonce: a.nonce }), 'utf8');

export function hashFile(file) {
  const h = crypto.createHash('sha256'), fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0)), buf = Buffer.alloc(65536);
  try { let n; while ((n = fs.readSync(fd, buf, 0, buf.length, null))) h.update(buf.subarray(0, n)); return h.digest('hex'); } finally { fs.closeSync(fd); }
}

/** Create an owner approval. Callers must have shown the change and received an explicit confirmation first. */
export function signOwnerApproval(identity, { name, old_sha256 = null, new_sha256, by, reason, now = () => new Date() }) {
  if (!identity?.signPriv) throw new Error('owner approval needs the loaded owner identity');
  if (!NAME.test(name || '') || !HEX.test(new_sha256 || '') || (old_sha256 !== null && !HEX.test(old_sha256))) throw new Error('approval: invalid name or hash');
  if (!by || !reason) throw new Error('approval: approver and reason are required');
  const a = { schema: APPROVAL_SCHEMA, method: 'owner-approval', name, old_sha256, new_sha256, by: String(by).slice(0, 120), reason: String(reason).slice(0, 300), at: now().toISOString(), nonce: crypto.randomBytes(12).toString('hex') };
  a.signature = crypto.sign(null, approvalBytes(a), identity.signPriv).toString('base64');
  return a;
}

export function openBaselineStore(identityDir, { identity = null, verifyRelease = null, now = () => new Date(), onIncident = () => {} } = {}) {
  const id = identity || loadIdentity(identityDir);
  if (!id) throw new Error('baseline store needs an Armor identity (none found)');
  const key = baselineKey(id);
  const dir = privateDir(incidentsDir(identityDir));
  const file = path.join(dir, 'baseline.json');

  function load() {
    let doc;
    try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); }
    catch (e) { if (e.code === 'ENOENT') return { trusted: true, doc: { schema: BASELINE_SCHEMA, entries: {}, nonces: [], history: [] } }; return { trusted: false, reason: 'unreadable' }; }
    if (doc?.schema !== BASELINE_SCHEMA || !macEqualHex(String(doc.integrity || ''), tagOf(key, doc))) return { trusted: false, reason: 'integrity tag mismatch' };
    return { trusted: true, doc };
  }
  function untrustedIncident(reason) {
    onIncident({
      kind: 'integrity-mismatch', component: 'trusted hash baseline store',
      summary: `The trusted baseline file failed its integrity check (${reason}); no baseline entry is trusted.`,
      observed: [`baseline.json: ${reason}.`],
      suspected: { assessment: 'The baseline was edited outside an authorised update.', confidence: 'medium', false_positive: null, basis: 'HMAC keyed from this identity' },
      action: { taken: 'blocked', detail: 'baseline not trusted; no mismatch can be resolved against it until it is restored or re-approved' },
      evidence: [{ type: 'path', value: 'incidents/baseline.json' }], unresolved: ['Who modified baseline.json.'],
      source: { adapter: 'baseline', ref: 'load' }, dedup: 'baseline-untrusted',
    });
  }

  /** Compare a current hash to the trusted value. Never changes the baseline. */
  function check(name, sha256, { component = name, actionTaken = 'unknown', actionDetail = 'detection only' } = {}) {
    const l = load();
    if (!l.trusted) { untrustedIncident(l.reason); return { state: 'baseline-untrusted' }; }
    const e = l.doc.entries[name];
    if (!e) return { state: 'untracked' };
    if (e.sha256 === sha256) return { state: 'match' };
    onIncident({
      kind: 'integrity-mismatch', component,
      summary: `Hash of ${name} differs from its trusted baseline; the change has no recorded authorisation.`,
      observed: [`Trusted sha256 ${e.sha256.slice(0, 16)}… (approved ${e.approved.at} via ${e.approved.method}).`, `Observed sha256 ${String(sha256).slice(0, 16)}….`],
      suspected: { assessment: 'Unauthorised modification.', confidence: 'medium', false_positive: null, basis: 'no owner approval or signed release covers the observed hash; an unrecorded legitimate update produces the same signal' },
      action: { taken: actionTaken, detail: actionDetail },
      evidence: [{ type: 'path', value: name }, { type: 'sha256', value: e.sha256, label: 'trusted' }, { type: 'sha256', value: sha256, label: 'observed' }],
      unresolved: ['Who changed the file, and whether the change was a legitimate update that was never approved.'],
      source: { adapter: 'baseline', ref: name }, dedup: `baseline:${name}:${sha256}`,
    });
    return { state: 'mismatch', trusted: e.sha256, observed: sha256 };
  }

  function reject(name, sha256, reason) {
    onIncident({
      kind: 'baseline-change-rejected', component: 'trusted hash baseline store',
      summary: `A baseline update for ${name} was refused: ${reason}.`,
      observed: [`Requested new sha256 ${String(sha256).slice(0, 16)}….`, `Refusal: ${reason}.`],
      suspected: { assessment: 'An attempt to make an unapproved hash trusted.', confidence: 'low', false_positive: null, basis: 'missing/invalid authorisation; a stale or mistyped approval causes the same' },
      action: { taken: 'blocked', detail: 'baseline unchanged' },
      evidence: [{ type: 'path', value: name }, { type: 'sha256', value: sha256 }],
      unresolved: [], source: { adapter: 'baseline', ref: 'update' }, dedup: `baseline-reject:${name}:${sha256}`,
    });
    return { ok: false, reason };
  }

  /** The ONLY way a baseline entry changes. */
  function update(name, new_sha256, authorization) {
    if (!NAME.test(name || '') || !HEX.test(new_sha256 || '')) return reject(String(name).slice(0, 80), new_sha256, 'invalid name or hash');
    const l = load();
    if (!l.trusted) { untrustedIncident(l.reason); return reject(name, new_sha256, 'baseline store not trusted'); }
    const doc = l.doc, old = doc.entries[name]?.sha256 ?? null;
    let approved;
    if (authorization?.method === 'owner-approval') {
      const a = authorization;
      let sigOk = false;
      try { sigOk = crypto.verify(null, approvalBytes(a), id.signPub || crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: id.sign_pub }, format: 'jwk' }), Buffer.from(String(a.signature || ''), 'base64')); } catch { sigOk = false; }
      if (!sigOk) return reject(name, new_sha256, 'owner approval signature does not verify');
      if (a.name !== name || a.new_sha256 !== new_sha256) return reject(name, new_sha256, 'approval covers a different file or hash');
      if ((a.old_sha256 ?? null) !== old) return reject(name, new_sha256, 'approval was made against a different trusted value');
      const age = now().getTime() - Date.parse(a.at);
      if (!(age >= -60_000 && age <= APPROVAL_TTL_MS)) return reject(name, new_sha256, 'approval expired');
      if (doc.nonces.includes(a.nonce)) return reject(name, new_sha256, 'approval already used');
      approved = { method: 'owner-approval', at: a.at, by: a.by, reason: a.reason, nonce: a.nonce };
      doc.nonces = [...doc.nonces, a.nonce].slice(-500);
    } else if (authorization?.method === 'signed-release') {
      if (typeof verifyRelease !== 'function') return reject(name, new_sha256, 'no release verifier is configured');
      let r; try { r = verifyRelease(authorization.envelope); } catch { r = null; }
      if (!r?.ok || r.files?.[name] !== new_sha256) return reject(name, new_sha256, 'signed release does not verify or does not list this hash');
      approved = { method: 'signed-release', at: now().toISOString(), release: String(r.releaseId || 'unknown').slice(0, 80) };
    } else {
      return reject(name, new_sha256, 'no authorisation (owner approval or signed release) supplied');
    }
    doc.entries[name] = { sha256: new_sha256, approved };
    doc.history = [...doc.history, { name, old_sha256: old, new_sha256, ...approved }].slice(-200);
    doc.integrity = tagOf(key, doc);
    writePrivateFile(file, JSON.stringify(doc, null, 2));
    return { ok: true, name, old_sha256: old, new_sha256, approved };
  }

  return Object.freeze({ file, check, update, entries: () => { const l = load(); return l.trusted ? { ...l.doc.entries } : null; } });
}
