// Scripture Armor — scheduled retests (engagement-layer order 6, 2026-11-19).
//
// An engagement can carry a retest cadence. On schedule, the roster re-runs
// against the engagement's targets (TWIN by default) and diffs against the last
// run:
//   new               — a finding that was not there before.
//   regression        — a SHIELDED / verified-closed finding that now EXTRACTS
//                        again. This is the headline; drift ships headline-first.
//   closed-still-closed — stayed shielded/closed.
//   resolved          — was extracting, now shielded/closed or gone.
//   unchanged         — same state.
// Drift ships as a report in the same chain format (two-layer, three outcomes).

import { OUTCOME, isFinding } from './active-proof.mjs';

export const RETEST_SCHEMA = 'scripture-armor.scheduled-retest/1';

// ---- cadence (tracked alongside the frozen engagement record) --------------
export function makeCadence({ everySeconds, anchorAt = Math.floor(Date.now() / 1000), lastRunAt = null } = {}) {
  if (!Number.isFinite(Number(everySeconds)) || Number(everySeconds) <= 0) throw new Error('cadence refused: everySeconds must be a positive number');
  const every = Number(everySeconds);
  return { schema: RETEST_SCHEMA, everySeconds: every, anchorAt: Number(anchorAt), lastRunAt: lastRunAt == null ? null : Number(lastRunAt),
    nextAt: lastRunAt == null ? Number(anchorAt) : Number(lastRunAt) + every };
}
export function isDue(cadence, now = Math.floor(Date.now() / 1000)) { return Boolean(cadence) && now >= cadence.nextAt; }
export function advanceCadence(cadence, ranAt = Math.floor(Date.now() / 1000)) {
  return { ...cadence, lastRunAt: Number(ranAt), nextAt: Number(ranAt) + cadence.everySeconds };
}

// ---- diff -------------------------------------------------------------------
// Stable identity across runs: a caller key, else class :: title.
function keyOf(f) { return f.key || ((f.class || f.cat || 'exposure') + '::' + (f.title || f.id || '')); }
function extracts(f) { return f.outcome === OUTCOME.PROVEN && f.state !== 'verified-closed'; }
function closed(f) { return f.outcome === OUTCOME.SHIELDED || f.state === 'verified-closed'; }

/**
 * Diff a previous run's findings against the current run's. Only finding-grade
 * entries (PROVEN/SHIELDED) participate; SURFACE is not a finding and is ignored
 * for drift. Returns the classified lists + a headline flag when a regression is
 * present.
 */
export function diffRuns(prevFindings = [], currFindings = []) {
  const prev = new Map(prevFindings.filter((f) => isFinding(f.outcome)).map((f) => [keyOf(f), f]));
  const curr = new Map(currFindings.filter((f) => isFinding(f.outcome)).map((f) => [keyOf(f), f]));
  const out = { new: [], regressions: [], stillClosed: [], resolved: [], unchanged: [] };
  for (const [k, c] of curr) {
    const p = prev.get(k);
    if (!p) { out.new.push(c); continue; }
    if (closed(p) && extracts(c)) out.regressions.push({ key: k, was: p.outcome, now: c.outcome, finding: c });
    else if (extracts(p) && closed(c)) out.resolved.push(c);
    else if (closed(p) && closed(c)) out.stillClosed.push(c);
    else out.unchanged.push(c);
  }
  for (const [k, p] of prev) { if (!curr.has(k) && extracts(p)) out.resolved.push({ ...p, note: 'no longer reproduces' }); }
  out.headline = out.regressions.length > 0;
  return out;
}

/**
 * Run a scheduled retest. `runner(engagement)` re-runs the roster (twin by
 * default) and returns the current findings. Produces the drift report; does NOT
 * itself mutate the cadence (caller advances it on a real run).
 */
export async function runScheduledRetest({ engagement, runner, prevFindings = [], now = Math.floor(Date.now() / 1000) } = {}) {
  if (typeof runner !== 'function') throw new Error('retest refused: a runner is required');
  const currFindings = (await runner(engagement)) || [];
  const diff = diffRuns(prevFindings, currFindings);
  return driftReport(engagement, diff, { now, currFindings });
}

/** The drift report — same chain format: two-layer record, headline-first on a regression. */
export function driftReport(engagement, diff, { now = Math.floor(Date.now() / 1000), currFindings = [] } = {}) {
  const headline = diff.headline
    ? 'REGRESSION (headline) — ' + diff.regressions.length + ' finding(s) that were shielded/closed now EXTRACT again: '
      + diff.regressions.map((r) => keyOf(r.finding)).join(', ')
    : (diff.new.length ? diff.new.length + ' new finding(s); no regressions.' : 'No drift — nothing new, nothing regressed.');
  return {
    schema: RETEST_SCHEMA,
    engagementId: engagement?.id || null, at: now, headline,
    counts: { new: diff.new.length, regressions: diff.regressions.length, stillClosed: diff.stillClosed.length, resolved: diff.resolved.length, unchanged: diff.unchanged.length },
    record: {
      plain: headline + ' Stable: ' + diff.stillClosed.length + ' still closed, ' + diff.resolved.length + ' resolved.',
      technical: { schema: RETEST_SCHEMA, engagementId: engagement?.id || null, at: now, diff, currentFindingCount: currFindings.length },
    },
  };
}
