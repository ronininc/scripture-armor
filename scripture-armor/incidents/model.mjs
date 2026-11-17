// Incident model (scripture-armor.incident/1).
//
// An incident is a RECORD OF WHAT ARMOR OBSERVED, built from telemetry Armor
// already writes (vaultd testimony log, shield ledger, protection feed,
// firewall status, LB audit chain, ...). It never invents detection: every
// incident names the source record it came from, keeps OBSERVED FACTS apart
// from what is merely SUSPECTED, and states the ACTION ACTUALLY TAKEN using a
// closed vocabulary. "removed-and-verified" is only accepted together with a
// verification record; anything else is downgraded to "unknown".
import crypto from 'node:crypto';
import fs from 'node:fs';

export const INCIDENT_SCHEMA = 'scripture-armor.incident/1';
export const ACTIONS = Object.freeze(['blocked', 'quarantined', 'removed-and-verified', 'allowed', 'unknown']);
export const CONFIDENCE = Object.freeze(['none', 'low', 'medium', 'high']);
export const KINDS = Object.freeze([
  'integrity-mismatch',       // a hash / MAC / signature / chain did not match what was trusted
  'vault-denial',             // vaultd refused a presentation (never-issued, replay, revoked, ...)
  'airlock-denial',           // the airlock refused or dropped a crossing
  'airlock-fault',            // an airlock session ended abnormally (operational, not an attack claim)
  'firewall-decision',        // firewall policy restore/rollback/revocation decisions
  'scope-refusal',            // LB scope proxy / LB engine refused a target or tool
  'sandbox-violation',        // an activation cell / review sandbox emitted refused output
  'sandbox-cleanup-unverified',
  'scanner-finding',          // a scan / static review reported warn or critical findings
  'baseline-change-rejected', // an unauthorized trusted-baseline update was refused
  'telemetry-degraded',       // the incident store itself could not record (disk full, ...)
  'events-suppressed',        // log-flood handling: N events were not recorded individually
]);
const EVIDENCE_TYPES = new Set(['sha256', 'id', 'canary', 'path', 'rule', 'seq', 'session', 'reason', 'count', 'fingerprint']);

export const ARMOR_VERSION = (() => {
  try { return JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version || null; } catch { return null; }
})();

const clip = (v, n) => (v == null ? null : String(v).slice(0, n));
function isoOr(v, fallback) { const t = Date.parse(v); return Number.isFinite(t) ? new Date(t).toISOString() : fallback; }

export function sha256Hex(data) { return crypto.createHash('sha256').update(String(data), 'utf8').digest('hex'); }

// Evidence is REFERENCES only (ids, hashes, paths, rule names) — never payloads.
// Values that do not fit their type's shape are dropped, not "fixed".
export function sanitizeEvidence(list) {
  const out = [];
  for (const e of Array.isArray(list) ? list : []) {
    if (!e || !EVIDENCE_TYPES.has(e.type) || e.value == null) continue;
    let v = String(e.value);
    if (e.type === 'sha256') { v = v.toLowerCase().replace(/^sha256:/, ''); if (!/^[a-f0-9]{64}$/.test(v)) continue; }
    else if (e.type === 'fingerprint') { if (!/^[A-Za-z0-9:+/=_-]{8,128}$/.test(v)) continue; }
    else if (e.type === 'seq' || e.type === 'count') { if (!/^\d{1,15}$/.test(v)) continue; }
    else if (e.type === 'path') { if (v.length > 512 || /[\0\r\n]/.test(v)) continue; }
    else if (!/^[A-Za-z0-9._:@/+=-]{1,200}$/.test(v)) continue;
    const item = { type: e.type, value: v };
    if (e.label) item.label = clip(e.label, 60);
    if (!out.some((x) => x.type === item.type && x.value === item.value)) out.push(item);
    if (out.length >= 24) break;
  }
  return out;
}

/**
 * Normalise an adapter's candidate into a validated incident. Throws only on
 * programmer error (unknown kind); a bad action label is downgraded, never
 * trusted.
 */
export function normalizeIncident(c, { now = new Date().toISOString() } = {}) {
  if (!KINDS.includes(c.kind)) throw new Error(`incident: unknown kind ${c.kind}`);
  const unresolved = (c.unresolved || []).map((s) => clip(s, 300)).filter(Boolean);
  let taken = ACTIONS.includes(c.action?.taken) ? c.action.taken : 'unknown';
  let verification = null;
  if (taken === 'removed-and-verified') {
    const v = c.action?.verification;
    if (v && v.absent === true && typeof v.method === 'string' && Number.isFinite(Date.parse(v.checked_at))) {
      verification = { method: clip(v.method, 80), absent: true, checked_at: isoOr(v.checked_at, now), ...(v.sha256 ? { sha256: String(v.sha256).slice(0, 64) } : {}) };
    } else {
      taken = 'unknown';
      unresolved.push('A removal was reported but not verified; the action is recorded as unknown.');
    }
  }
  const confidence = CONFIDENCE.includes(c.suspected?.confidence) ? c.suspected.confidence : 'none';
  const fp = c.suspected?.false_positive;
  const first = isoOr(c.observed_at, now);
  return {
    schema: INCIDENT_SCHEMA,
    id: c.id || `inc_${crypto.randomBytes(9).toString('base64url')}`,
    kind: c.kind,
    component: clip(c.component || 'unknown', 120),
    summary: clip(c.summary || '', 400),
    first_seen: first,
    last_seen: first,
    recorded_at: now,
    count: 1,
    observed: (c.observed || []).map((s) => clip(s, 400)).filter(Boolean).slice(0, 12),
    suspected: {
      assessment: c.suspected?.assessment ? clip(c.suspected.assessment, 400) : null,
      confidence,
      // true = known/likely benign (labelled false positive); false = confirmed; null = not determined.
      false_positive: fp === true ? true : fp === false ? false : null,
      basis: c.suspected?.basis ? clip(c.suspected.basis, 300) : null,
    },
    action: { taken, detail: clip(c.action?.detail || '', 300), ...(verification ? { verification } : {}) },
    evidence: sanitizeEvidence(c.evidence),
    versions: { armor: ARMOR_VERSION, ...(c.versions || {}) },
    source: { adapter: clip(c.source?.adapter || 'unknown', 60), ref: clip(c.source?.ref || '', 200) },
    unresolved: unresolved.slice(0, 10),
    dedup_key: sha256Hex([c.kind, c.component, c.dedup || c.summary].join('\0')),
  };
}

/** A removal claim may only be made through this check: the path must be gone now. */
export function verifyRemoval(filePath, { now = () => new Date() } = {}) {
  let absent = false;
  try { fs.lstatSync(filePath); } catch (e) { absent = e.code === 'ENOENT'; }
  return absent ? { method: 'post-removal-lstat', absent: true, checked_at: now().toISOString() } : null;
}
