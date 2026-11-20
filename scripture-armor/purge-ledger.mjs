// Scripture Armor — PURGE unit 3: the ledger + CLEARED standard.
//
// Per broker × per identifier: submitted / confirmed / refused / re-listed, with
// timestamps. Every artifact is SHA-256-hashed into an evidence bundle using the
// engagement layer's bundle machinery. Scheduled re-checks (default 60-day
// cycle); a re-listing reopens the entry and restarts the ladder.
//
// ACTIVE-PROOF STANDARD: a broker counts CLEARED only on the broker's OWN
// confirmation, or a verified absence at re-check — NEVER on submission alone.
// (Submission is the attempt; CLEARED is the proof — the same discipline the
// roster's PROVEN carries.)

import { buildEvidenceBundle } from './evidence-bundle.mjs';

export const PURGE_LEDGER_SCHEMA = 'scripture-armor.purge-ledger/1';
export const DEFAULT_RECHECK_DAYS = 60;
export const STATUS = Object.freeze({
  LISTED: 'listed', SUBMITTED: 'submitted', CONFIRMED: 'confirmed',
  REFUSED: 'refused', VERIFIED_ABSENT: 'cleared-verified', RELISTED: 're-listed', NO_RESPONSE: 'no-response',
});
const CLEARED = new Set([STATUS.CONFIRMED, STATUS.VERIFIED_ABSENT]);
const DAY = 86400;
const key = (b, i) => b + '::' + i;

/** A broker×identifier entry counts as cleared ONLY on confirmation or verified absence. */
export function isCleared(entry) { return Boolean(entry) && CLEARED.has(entry.status); }
/** A re-check is due when now passes the entry's nextCheckAt. */
export function reCheckDue(entry, now = Math.floor(Date.now() / 1000)) { return Boolean(entry) && entry.nextCheckAt != null && now >= entry.nextCheckAt; }

export function createPurgeLedger({ reCheckDays = DEFAULT_RECHECK_DAYS } = {}) {
  const entries = new Map();
  const get = (b, i) => entries.get(key(b, i)) || null;
  function touch(e, at) { e.updatedAt = at; e.nextCheckAt = at + reCheckDays * DAY; }
  function pushArtifact(e, art, at) { if (art && art.name) e.artifacts.push({ name: art.name, kind: art.kind || 'capture', content: typeof art.content === 'string' ? art.content : JSON.stringify(art.content ?? {}), at }); }
  function transition(e, to, { at, detail, artifact } = {}) {
    e.history.push({ from: e.status, to, at, detail: detail || null });
    e.status = to; touch(e, at); pushArtifact(e, artifact, at);
    return e;
  }
  return Object.freeze({
    schema: PURGE_LEDGER_SCHEMA,
    /** Open an entry for a broker×identifier (the broker lists the record). */
    open({ brokerId, identifierId, customerId, deadlineDays, at = Math.floor(Date.now() / 1000) } = {}) {
      if (!brokerId || !identifierId) throw new Error('ledger refused: brokerId and identifierId are required');
      if (entries.has(key(brokerId, identifierId))) return get(brokerId, identifierId);
      const e = { schema: PURGE_LEDGER_SCHEMA, brokerId, identifierId, customerId: customerId || null, status: STATUS.LISTED, deadlineDays: Number(deadlineDays) || 30, deadlineAt: null, submittedAt: null, reListCount: 0, history: [{ from: null, to: STATUS.LISTED, at, detail: 'broker lists the record' }], artifacts: [], createdAt: at, updatedAt: at, nextCheckAt: at + reCheckDays * DAY };
      entries.set(key(brokerId, identifierId), e); return e;
    },
    /** R1: opt-out/deletion submitted (not cleared — proof is still owed). */
    submit(brokerId, identifierId, { at = Math.floor(Date.now() / 1000), artifact, detail } = {}) {
      const e = get(brokerId, identifierId); if (!e) throw new Error('ledger refused: no entry; open it first');
      e.submittedAt = at; e.deadlineAt = at + e.deadlineDays * DAY;
      return transition(e, STATUS.SUBMITTED, { at, detail, artifact });
    },
    /** The broker confirms removal -> CLEARED (proof). */
    confirm(brokerId, identifierId, { at = Math.floor(Date.now() / 1000), artifact, detail } = {}) { return transition(get(brokerId, identifierId), STATUS.CONFIRMED, { at, detail, artifact }); },
    /** The broker refuses -> a finding for the escalation ladder. */
    refuse(brokerId, identifierId, { at = Math.floor(Date.now() / 1000), artifact, detail } = {}) { return transition(get(brokerId, identifierId), STATUS.REFUSED, { at, detail, artifact }); },
    /** A re-check found the record absent -> CLEARED (verified). */
    verifyAbsent(brokerId, identifierId, { at = Math.floor(Date.now() / 1000), artifact, detail } = {}) { return transition(get(brokerId, identifierId), STATUS.VERIFIED_ABSENT, { at, detail, artifact }); },
    /** The deadline blew with no response -> a finding for the ladder. */
    noResponse(brokerId, identifierId, { at = Math.floor(Date.now() / 1000), artifact, detail } = {}) { return transition(get(brokerId, identifierId), STATUS.NO_RESPONSE, { at, detail, artifact }); },
    /** A previously-cleared record re-appears -> reopen + restart the ladder. */
    reList(brokerId, identifierId, { at = Math.floor(Date.now() / 1000), artifact, detail } = {}) {
      const e = get(brokerId, identifierId); if (!e) throw new Error('ledger refused: no entry');
      e.reListCount += 1;
      return transition(e, STATUS.RELISTED, { at, detail: detail || 're-listed after clearing; ladder restarts', artifact });
    },
    entry(brokerId, identifierId) { const e = get(brokerId, identifierId); return e ? JSON.parse(JSON.stringify(e)) : null; },
    all() { return [...entries.values()].map((e) => JSON.parse(JSON.stringify(e))); },
    dueReChecks(now = Math.floor(Date.now() / 1000)) { return [...entries.values()].filter((e) => reCheckDue(e, now)).map((e) => ({ brokerId: e.brokerId, identifierId: e.identifierId, status: e.status })); },
    /** Live counts for the dashboard Purge box. cleared = confirmed + verified-absent. */
    counts() {
      const c = { total: entries.size, cleared: 0, pending: 0, refused: 0, reListed: 0, byStatus: {} };
      for (const e of entries.values()) {
        c.byStatus[e.status] = (c.byStatus[e.status] || 0) + 1;
        if (isCleared(e)) c.cleared++;
        else if (e.status === STATUS.REFUSED || e.status === STATUS.NO_RESPONSE) c.refused++;
        else c.pending++;
        if (e.status === STATUS.RELISTED || e.reListCount > 0) c.reListed++;
      }
      return c;
    },
    /** Seal every artifact of one entry into an evidence bundle (verifiable without the app). */
    sealEvidence(brokerId, identifierId, { engagementId = null } = {}) {
      const e = get(brokerId, identifierId); if (!e) throw new Error('ledger refused: no entry');
      const artifacts = e.artifacts.map((a, n) => ({ name: (n + 1).toString().padStart(2, '0') + '-' + a.name, kind: a.kind, content: a.content, at: a.at }));
      artifacts.push({ name: 'ledger-entry.json', kind: 'report-ref', content: JSON.stringify({ brokerId, identifierId, status: e.status, history: e.history, reListCount: e.reListCount, cleared: isCleared(e) }, null, 2) });
      return buildEvidenceBundle({ engagementId, findingId: key(brokerId, identifierId), artifacts });
    },
    /** Two-layer record for one entry. */
    record(brokerId, identifierId) {
      const e = get(brokerId, identifierId); if (!e) return null;
      const plainStatus = { [STATUS.LISTED]: 'The broker is listing this record.', [STATUS.SUBMITTED]: 'An opt-out was sent; waiting on the broker.', [STATUS.CONFIRMED]: 'CLEARED — the broker confirmed removal.', [STATUS.REFUSED]: 'The broker refused — escalating.', [STATUS.VERIFIED_ABSENT]: 'CLEARED — verified gone at re-check.', [STATUS.RELISTED]: 'Re-appeared after clearing — reopened.', [STATUS.NO_RESPONSE]: 'Deadline passed with no response — escalating.' }[e.status];
      return { plain: 'Broker ' + brokerId + ': ' + plainStatus + (e.reListCount ? ' (re-listed ' + e.reListCount + '×)' : ''), technical: { schema: e.schema, brokerId, identifierId, status: e.status, cleared: isCleared(e), reListCount: e.reListCount, deadlineAt: e.deadlineAt, nextCheckAt: e.nextCheckAt, history: e.history, artifactCount: e.artifacts.length } };
    },
  });
}
