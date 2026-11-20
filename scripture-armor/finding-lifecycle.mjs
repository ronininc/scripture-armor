// Scripture Armor — finding lifecycle (engagement-layer order 2, 2026-11-19).
//
// A finding is a TRACKED object with a state, driven by the plug-retest loop:
//   open -> plugged -> retested -> verified-closed
// or risk-accepted (the client signs acceptance with a reason + expiry; an
// expired acceptance auto-reopens the finding). State history is part of the
// record. Findings speak the three outcomes (PROVEN / SHIELDED / SURFACE); only
// PROVEN/SHIELDED are findings — a SURFACE never becomes a tracked finding.
//
// Every record ships both drill-down layers (plain English + technical).

import { OUTCOME, isFinding } from './active-proof.mjs';

export const FINDING_STATE = Object.freeze({
  OPEN: 'open', PLUGGED: 'plugged', RETESTED: 'retested',
  VERIFIED_CLOSED: 'verified-closed', RISK_ACCEPTED: 'risk-accepted',
});
export const FINDING_SCHEMA = 'scripture-armor.finding/1';

// Generalized areas a non-technical user recognizes (Findings-box amendment).
export const AREA = Object.freeze({ WEB: 'website surface', ACCOUNTS: 'login & accounts', NETWORK: 'network', DATA: 'data & files', DEVICE: 'device' });
export function areaOf(f) {
  const s = (String(f.cat || '') + ' ' + String(f.id || '') + ' ' + String(f.class || '')).toLowerCase();
  if (/idor|jwt|auth|session|login|account|credential/.test(s)) return AREA.ACCOUNTS;
  if (/tls|ssl|cors|port|dns|network|ssh/.test(s)) return AREA.NETWORK;
  if (/lfi|rfi|file|upload|traversal|secret|data|disclosure|backup/.test(s)) return AREA.DATA;
  if (/device|host|endpoint|binary|malware/.test(s)) return AREA.DEVICE;
  return AREA.WEB; // headers/injection/xss/sqli/rce/redirect/ssrf/misconfig/exposure
}

function now() { return Math.floor(Date.now() / 1000); }
function hist(from, to, at, note, by) { return { from, to, at, note: note || null, by: by || 'system' }; }

/**
 * Create a tracked finding from an active-proof outcome. Refuses a SURFACE —
 * a surface is not a finding and is never tracked here. A PROVEN starts OPEN
 * (needs a plug); a SHIELDED (the control already held) starts VERIFIED_CLOSED
 * as a withstood test.
 */
export function createFinding(input = {}) {
  const outcome = input.outcome;
  if (!isFinding(outcome)) throw new Error('finding refused: only PROVEN or SHIELDED is a tracked finding (got ' + outcome + ')');
  const at = input.createdAt != null ? Number(input.createdAt) : now();
  const state = outcome === OUTCOME.SHIELDED ? FINDING_STATE.VERIFIED_CLOSED : FINDING_STATE.OPEN;
  const f = {
    schema: FINDING_SCHEMA,
    id: input.id || ('find-' + at.toString(36) + '-' + Math.random().toString(36).slice(2, 8)),
    engagementId: input.engagementId || null,
    outcome, severity: input.severity || 'info', cat: input.cat || 'exposure', class: input.class || input.cat || 'exposure',
    title: input.title || input.id || 'finding',
    receipt: input.receipt || null, control: input.control || null, chainLog: Array.isArray(input.chainLog) ? input.chainLog.slice() : [],
    fix: input.fix || null,
    state, riskAcceptance: null,
    stateHistory: [hist(null, state, at, outcome === OUTCOME.SHIELDED ? 'opened as a withstood test (SHIELDED)' : 'opened from a PROVEN extraction', input.by)],
    createdAt: at, updatedAt: at,
  };
  f.area = areaOf(f);
  return f;
}

function transition(f, to, note, by, at = now()) {
  f.stateHistory.push(hist(f.state, to, at, note, by));
  f.state = to; f.updatedAt = at;
  return f;
}

/** open -> plugged. Records the plug (what was purged / sealed). */
export function applyPlug(f, plugReceipt = {}, { by = 'auto-shield', at = now() } = {}) {
  if (f.state !== FINDING_STATE.OPEN) throw new Error('plug refused: finding is not open (state ' + f.state + ')');
  f.plug = { purged: plugReceipt.purged || [], sealed: plugReceipt.sealed || [], at: plugReceipt.at || at };
  return transition(f, FINDING_STATE.PLUGGED, 'plug applied (purged ' + (f.plug.purged.length) + ', sealed ' + (f.plug.sealed.length) + ')', by, at);
}

/**
 * plugged -> retested -> {verified-closed | open}. Driven by the retest outcome:
 *   SHIELDED -> verified-closed (the plug held; control named).
 *   PROVEN   -> back to OPEN (plug FAILED — the retest still extracted; never a fix).
 *   SURFACE  -> back to OPEN (retest inconclusive; the plug is unproven).
 */
export function recordRetest(f, retestResult = {}, { by = 'system', at = now() } = {}) {
  if (f.state !== FINDING_STATE.PLUGGED) throw new Error('retest refused: finding is not plugged (state ' + f.state + ')');
  transition(f, FINDING_STATE.RETESTED, 'retest executed -> ' + retestResult.outcome, by, at);
  if (retestResult.outcome === OUTCOME.SHIELDED) {
    f.verifiedControl = retestResult.control || null;
    return transition(f, FINDING_STATE.VERIFIED_CLOSED, 'retest SHIELDED; plug held (' + (retestResult.control || 'control') + ')', by, at);
  }
  const why = retestResult.outcome === OUTCOME.PROVEN ? 'plug FAILED — retest still extracted the artifact (not a fix)' : 'retest inconclusive (SURFACE) — plug unproven';
  f.plugFailed = true;
  return transition(f, FINDING_STATE.OPEN, why, by, at);
}

/** open -> risk-accepted. Requires reason + signatory + expiry (unix seconds). */
export function acceptRisk(f, { reason, signatory, expiry, by, at = now() } = {}) {
  if (f.state !== FINDING_STATE.OPEN) throw new Error('risk-accept refused: finding is not open (state ' + f.state + ')');
  if (!reason || !signatory || !Number.isFinite(Number(expiry)) || Number(expiry) <= at) throw new Error('risk-accept refused: reason, signatory and a future expiry are required');
  f.riskAcceptance = { reason: String(reason), signatory: String(signatory), acceptedAt: at, expiry: Number(expiry) };
  return transition(f, FINDING_STATE.RISK_ACCEPTED, 'risk accepted by ' + signatory + ' until ' + new Date(Number(expiry) * 1000).toISOString(), by || signatory, at);
}

/** Auto-reopen an expired risk acceptance. Returns true if it reopened. */
export function refreshExpiry(f, at = now()) {
  if (f.state === FINDING_STATE.RISK_ACCEPTED && f.riskAcceptance && at > f.riskAcceptance.expiry) {
    transition(f, FINDING_STATE.OPEN, 'risk acceptance expired — auto-reopened', 'system', at);
    f.riskAcceptance = { ...f.riskAcceptance, expired: true };
    return true;
  }
  return false;
}

export function isOpen(f) { return f.state === FINDING_STATE.OPEN; }
export function isClosed(f) { return f.state === FINDING_STATE.VERIFIED_CLOSED; }

/** Two-layer record (plain English + technical) per the records spec. */
export function findingRecord(f) {
  const plainState = {
    [FINDING_STATE.OPEN]: f.plugFailed ? 'Open again — the attempted fix did not hold.' : 'Open — found and not yet fixed.',
    [FINDING_STATE.PLUGGED]: 'A fix was applied; waiting to be re-tested.',
    [FINDING_STATE.RETESTED]: 'Re-tested; resolving.',
    [FINDING_STATE.VERIFIED_CLOSED]: 'Closed — the fix was re-tested and held.',
    [FINDING_STATE.RISK_ACCEPTED]: f.riskAcceptance ? ('Accepted as a known risk until ' + new Date(f.riskAcceptance.expiry * 1000).toISOString().slice(0, 10) + '.') : 'Accepted as a known risk.',
  }[f.state] || f.state;
  return {
    plain: [
      '[' + f.area + '] ' + f.title + ' — ' + f.outcome + ', ' + f.severity + '.',
      plainState,
      f.outcome === OUTCOME.PROVEN && f.receipt ? 'What we got: ' + f.receipt : '',
      f.outcome === OUTCOME.SHIELDED && f.control ? 'Stopped by: ' + f.control : '',
    ].filter(Boolean).join(' '),
    technical: {
      schema: f.schema, id: f.id, engagementId: f.engagementId, outcome: f.outcome, severity: f.severity,
      area: f.area, class: f.class, cat: f.cat, state: f.state, receipt: f.receipt, control: f.control,
      fix: f.fix, chainLog: f.chainLog, plug: f.plug || null, verifiedControl: f.verifiedControl || null,
      riskAcceptance: f.riskAcceptance, stateHistory: f.stateHistory, createdAt: f.createdAt, updatedAt: f.updatedAt,
    },
  };
}
