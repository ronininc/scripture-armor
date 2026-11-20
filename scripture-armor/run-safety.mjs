// Scripture Armor — run-safety controls (engagement-layer order 9, 2026-11-19).
//
// Visible in Run setup and enforced at runtime:
//   throttle            — a minimum interval between target actions (rate).
//   engagement window   — ENFORCED mid-run, not advisory: a run that crosses the
//                         window end halts.
//   fragile exclusions  — the engagement's exclusions honored before EVERY target
//                         action, not just at bind.
//   stop control        — halts a run in flight; the halt is receipted.
// The twin remains the default target of proof (enforced by the module layer).

import { authorizeRun, REFUSE } from './engagement.mjs';

export const RUN_SAFETY_SCHEMA = 'scripture-armor.run-safety/1';

export function createRunSafety({ engagement = null, minIntervalMs = 0, windowEnforced = true } = {}) {
  let stopped = false, stoppedReason = null, lastAt = -Infinity;
  const receipts = [];
  function receipt(type, reason, by, at, extra) { const r = { schema: RUN_SAFETY_SCHEMA, type, reason, by: by || 'system', at, ...(extra || {}) }; receipts.push(r); return r; }
  return Object.freeze({
    /**
     * Gate one target action. Returns:
     *   { ok:true, throttleWaitMs }           proceed (wait the ms first if >0)
     *   { ok:false, halt, reason }            stop the whole run (stopped/window)
     *   { ok:false, skip, reason }            skip THIS target, keep running (excluded)
     */
    gate({ target, nowMs = Date.now(), now = Math.floor(nowMs / 1000) } = {}) {
      if (stopped) return { ok: false, halt: 'stopped', reason: stoppedReason || 'run stopped' };
      if (windowEnforced && engagement) {
        const d = authorizeRun(engagement, target, now);
        if (!d.ok) {
          if (d.refuse === REFUSE.EXPIRED || d.refuse === REFUSE.NOT_OPEN) { stopped = true; stoppedReason = d.reason; receipt('halt', d.reason, 'window-enforcer', now, { halt: 'window' }); return { ok: false, halt: 'window', reason: d.reason }; }
          if (d.refuse === REFUSE.EXCLUDED) { receipt('skip', d.reason, 'exclusion-guard', now, { target }); return { ok: false, skip: 'excluded', reason: d.reason }; }
          return { ok: false, skip: d.refuse, reason: d.reason }; // out-of-scope/malformed: skip, don't run it
        }
      }
      const waitMs = minIntervalMs > 0 && Number.isFinite(lastAt) ? Math.max(0, minIntervalMs - (nowMs - lastAt)) : 0;
      lastAt = nowMs + waitMs;
      return { ok: true, throttleWaitMs: waitMs };
    },
    /** Halt a run in flight; receipts the halt. */
    stop({ by = 'user', reason = 'stopped by user', at = Math.floor(Date.now() / 1000) } = {}) {
      if (stopped) return receipts[receipts.length - 1];
      stopped = true; stoppedReason = reason;
      return receipt('halt', reason, by, at, { halt: 'stop-control' });
    },
    isStopped() { return stopped; },
    receipts() { return receipts.map((r) => ({ ...r })); },
    /** Two-layer record of the run's safety posture. */
    record() {
      const halts = receipts.filter((r) => r.type === 'halt');
      return {
        plain: 'Run safety: throttle ' + (minIntervalMs ? minIntervalMs + 'ms between actions' : 'none') + ', window ' + (windowEnforced ? 'enforced' : 'advisory') + ', ' + receipts.filter((r) => r.type === 'skip').length + ' excluded target(s) skipped' + (stopped ? ', HALTED (' + stoppedReason + ')' : ', running') + '.',
        technical: { schema: RUN_SAFETY_SCHEMA, engagementId: engagement ? engagement.id : null, minIntervalMs, windowEnforced, stopped, stoppedReason, halts, receipts },
      };
    },
  });
}
