// Scripture Armor — PURGE unit 4: the escalation ladder.
//
// Each rung fires ONLY on ledger proof — a confirmed refusal, or a deadline
// blown with no response. Never on a hunch.
//   R1 opt-out / deletion request
//   R2 confirmation chase
//   R3 cease-and-desist email (from the customer's registered address, receipted)
//   R4 statutory notice of intent (state-matched) + regulator complaint packet
//      (FTC / state AG / CPPA) PREPARED with the evidence bundle — FILED ONLY on
//      the customer's tap
//   R5 filing-ready packet (full chronology + sealed evidence) — STOP. The module
//      never files suit, never signs anything for the customer, never represents
//      itself as a law firm.
//
// PROVENANCE (first-class): minor-origin records carry the voidable-assent /
// COPPA argument into R3+ documents. Official-source records (agency postings,
// mugshots, court aggregators) sequence SOURCE-FIRST: record-sealing eligibility
// -> agency de-post demand -> commercial-copy sweep, each step receipted.

import { isCleared, STATUS } from './purge-ledger.mjs';

export const PURGE_LADDER_SCHEMA = 'scripture-armor.purge-ladder/1';
export const RUNGS = Object.freeze(['R1', 'R2', 'R3', 'R4', 'R5']);
export const OFFICIAL_RUNGS = Object.freeze(['OS1', 'OS2', 'OS3']);

function provenanceArg(prov = {}) {
  if (prov.minorOrigin) return 'minor-origin: collection began while the customer was a minor — assent is voidable' + (prov.under13 ? ', and COPPA parental-consent was never obtained (under-13 collection)' : '') + '. This argument rides in the escalation document.';
  return null;
}

/** Pure decision: the next rung for one ledger entry, gated by ledger proof. */
export function ladderDecision(entry, { firedRungs = [], now = Math.floor(Date.now() / 1000), provenance = {} } = {}) {
  if (!entry) return { rung: null, done: false, note: 'no ledger entry' };
  if (isCleared(entry)) return { rung: null, done: true, note: 'CLEARED — ladder complete' };
  const has = (r) => firedRungs.includes(r);
  const arg = provenanceArg(provenance);

  // Official-source records run a different, source-first ladder.
  if (provenance.officialSource) {
    if (!has('OS1')) return { rung: 'OS1', action: 'record-sealing eligibility status', requiresTap: false, provenanceArg: arg, official: true };
    if (!has('OS2')) return { rung: 'OS2', action: 'agency de-post demand', requiresTap: true, provenanceArg: arg, official: true };
    return { rung: 'OS3', action: 'commercial-copy sweep (the brokers that re-published the agency source)', requiresTap: false, provenanceArg: arg, official: true };
  }

  const st = entry.status;
  const deadlineBlown = entry.deadlineAt && now > entry.deadlineAt && st === STATUS.SUBMITTED;
  if (st === STATUS.LISTED || st === STATUS.RELISTED) return { rung: 'R1', action: 'opt-out / deletion request', requiresTap: false };
  if (st === STATUS.SUBMITTED) {
    if (deadlineBlown) return { rung: 'R3', action: 'cease-and-desist (deadline blew with no response)', gatedBy: 'deadline-blown', requiresTap: false, provenanceArg: arg };
    return { rung: 'R2', action: 'confirmation chase', requiresTap: false };
  }
  if (st === STATUS.REFUSED || st === STATUS.NO_RESPONSE) {
    if (!has('R3')) return { rung: 'R3', action: 'cease-and-desist (from the customer registered address, receipted)', gatedBy: st, requiresTap: false, provenanceArg: arg };
    if (!has('R4')) return { rung: 'R4', action: 'statutory notice of intent + regulator complaint packet PREPARED (evidence bundle attached)', gatedBy: st, requiresTap: true, filedOnTap: true, provenanceArg: arg };
    return { rung: 'R5', action: 'filing-ready packet (full chronology + sealed evidence)', gatedBy: st, requiresTap: true, stop: true, note: 'STOP — never files suit, never signs, never a law firm', provenanceArg: arg };
  }
  return { rung: null, done: false };
}

export function createPurgeLadder(ledger) {
  if (!ledger || ledger.schema !== 'scripture-armor.purge-ledger/1') throw new Error('ladder refused: a purge ledger is required');
  const fired = new Map(); // key -> [{rung, at, detail}]
  const key = (b, i) => b + '::' + i;
  const firedList = (b, i) => (fired.get(key(b, i)) || []).map((r) => r.rung);
  return Object.freeze({
    schema: PURGE_LADDER_SCHEMA,
    /** The next rung for a broker×identifier, gated by the ledger's current proof. */
    next(brokerId, identifierId, { now = Math.floor(Date.now() / 1000), provenance = {} } = {}) {
      return ladderDecision(ledger.entry(brokerId, identifierId), { firedRungs: firedList(brokerId, identifierId), now, provenance });
    },
    /** Record that a rung actually fired (the document was generated/sent/prepared). */
    fire(brokerId, identifierId, rung, { at = Math.floor(Date.now() / 1000), detail = null } = {}) {
      if (![...RUNGS, ...OFFICIAL_RUNGS].includes(rung)) throw new Error('ladder refused: unknown rung ' + rung);
      const k = key(brokerId, identifierId);
      if (!fired.has(k)) fired.set(k, []);
      fired.get(k).push({ rung, at, detail });
      return { rung, at };
    },
    firedRungs(brokerId, identifierId) { return (fired.get(key(brokerId, identifierId)) || []).map((r) => ({ ...r })); },
    /** Two-layer record of the ladder position. */
    record(brokerId, identifierId, opts = {}) {
      const d = this.next(brokerId, identifierId, opts);
      const fr = this.firedRungs(brokerId, identifierId);
      return {
        plain: d.done ? 'This broker is cleared — no escalation needed.' : 'Next step for ' + brokerId + ': ' + (d.rung || '—') + ' — ' + (d.action || 'none') + (d.requiresTap ? ' (needs your tap)' : '') + (d.stop ? ' — then STOP (Armor never files suit).' : '') + (d.provenanceArg ? ' [' + d.provenanceArg + ']' : ''),
        technical: { schema: PURGE_LADDER_SCHEMA, brokerId, identifierId, next: d, firedRungs: fr },
      };
    },
  });
}
