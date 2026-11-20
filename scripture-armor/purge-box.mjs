// Scripture Armor — PURGE unit 7: the Dashboard Purge box.
//
// Same pattern as the Findings box: a standing box the customer watches. Brokers
// cleared / pending / refused / re-listed, live counts kept as the ledger moves.
// Every ledger line is a two-layer record (plain-English first; technical under
// the arrow) per the records drill-down spec. Works OFFLINE from stored records:
// it reads the ledger (+ optional ladder for the next step) and renders — no
// network, no broker contact. This is the model the dashboard renders; the DOM
// box mirrors the Findings box and consumes exactly this shape.
//
// Copy honesty: the box never shows "removed" as a promise. A broker is CLEARED
// only on the ledger's proof (confirmation or verified absence); everything else
// reads pending / refused / re-listed.

import { isCleared, STATUS } from './purge-ledger.mjs';

export const PURGE_BOX_SCHEMA = 'scripture-armor.purge-box/1';
const BUCKET = Object.freeze({ CLEARED: 'cleared', PENDING: 'pending', REFUSED: 'refused', RELISTED: 're-listed' });

function bucketOf(e) {
  if (isCleared(e)) return BUCKET.CLEARED;
  if (e.status === STATUS.RELISTED || e.reListCount > 0) return BUCKET.RELISTED;
  if (e.status === STATUS.REFUSED || e.status === STATUS.NO_RESPONSE) return BUCKET.REFUSED;
  return BUCKET.PENDING;
}

export function createPurgeBox({ ledger, ladder = null } = {}) {
  if (!ledger || ledger.schema !== 'scripture-armor.purge-ledger/1') throw new Error('purge box refused: a purge ledger is required');
  function lineOf(e) {
    const bucket = bucketOf(e);
    const base = ledger.record(e.brokerId, e.identifierId);
    const next = ladder ? ladder.record(e.brokerId, e.identifierId).technical.next : null;
    const critical = bucket === BUCKET.REFUSED || bucket === BUCKET.RELISTED; // needs attention
    return {
      brokerId: e.brokerId, identifierId: e.identifierId, bucket, critical,
      record: { // two-layer, plain first
        plain: base.plain + (next && next.rung ? ' Next: ' + next.rung + (next.requiresTap ? ' (needs your tap)' : '') + '.' : ''),
        technical: { ...base.technical, bucket, next },
      },
    };
  }
  // Mutually-exclusive bucket counts, consistent with grouped() (a re-listed
  // entry is re-listed, NOT also pending — unlike the ledger's overlapping tally).
  function computeCounts() {
    const c = { total: 0, cleared: 0, pending: 0, refused: 0, reListed: 0 };
    for (const e of ledger.all()) { c.total++; c[bucketOf(e) === 're-listed' ? 'reListed' : bucketOf(e)]++; }
    return c;
  }
  return Object.freeze({
    schema: PURGE_BOX_SCHEMA,
    /** Live counts for the box header (mutually exclusive). */
    counts() { return computeCounts(); },
    /** Every ledger line as a two-layer record, in ledger order. */
    lines() { return ledger.all().map(lineOf); },
    /** Grouped by the four buckets the box shows. */
    grouped() {
      const g = { cleared: [], pending: [], refused: [], 're-listed': [] };
      for (const e of ledger.all()) g[bucketOf(e)].push(lineOf(e));
      return g;
    },
    /** Lines needing attention (refused / re-listed), flagged prominent in the box. */
    attention() { return ledger.all().map(lineOf).filter((l) => l.critical); },
    /** At run-end: the box's list IS the run's purge record — same list, same order. */
    toRunRecord({ customerId = null, at = Math.floor(Date.now() / 1000) } = {}) {
      return { schema: PURGE_BOX_SCHEMA, customerId, at, counts: this.counts(), lines: this.lines().map((l) => l.record) };
    },
    /** Two-layer record of the whole box. */
    record() {
      const c = computeCounts();
      return {
        plain: 'Purge: ' + c.cleared + ' cleared, ' + c.pending + ' pending, ' + c.refused + ' refused, ' + c.reListed + ' re-listed (of ' + c.total + ' broker entries). "Cleared" means the broker confirmed removal or it was verified gone — never just "we asked." Public records and no-door sources are out of reach.',
        technical: { schema: PURGE_BOX_SCHEMA, counts: c, buckets: Object.values(BUCKET) },
      };
    },
  });
}
