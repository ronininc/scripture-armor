// Scripture Armor — active-proof discipline (Robbie's correction, 2026-11-19).
//
// Detection-only is NOT a finding. Every offensive module produces exactly one
// of three RECEIPTED outcomes:
//
//   PROVEN   — the extraction was EXECUTED and the artifact came back (the
//              planted marker read out, the callback received, the data in
//              hand). This is a finding.
//   SHIELDED — the extraction was EXECUTED and a NAMED control stopped it. The
//              receipt is the attempt + the control that held. Also a finding
//              (a withstood test).
//   SURFACE  — NOT yet attempted. Never a finding. Labeled an unproven surface
//              wherever it appears, and never wearing a finding's wording.
//
// Active proof runs against a DIGITAL TWIN — a sandboxed copy of the target's
// code/config — so the full chain executes without touching a live system. The
// twin run IS the verification that no live system was touched. Live-target
// active proof stays under the standing gate (owner's own systems, or a
// client's written authorization on file); the twin is the default.

export const OUTCOME = Object.freeze({ PROVEN: 'PROVEN', SHIELDED: 'SHIELDED', SURFACE: 'SURFACE' });

/** PROVEN and SHIELDED are findings (a demonstrated result). SURFACE is never a finding. */
export function isFinding(outcome) { return outcome === OUTCOME.PROVEN || outcome === OUTCOME.SHIELDED; }

/**
 * A receipted outcome. For PROVEN, `receipt` is the extracted artifact (marker/
 * callback/data). For SHIELDED, `control` names the control that held and
 * `receipt` is the failed-attempt evidence. For SURFACE, `reason` says why it
 * was not attempted. `chainLog` is the ordered step log of the attempt.
 */
export function result(outcome, { id, severity = 'info', cat = 'exposure', receipt = null, control = null, reason = null, chainLog = [], fix = null, evidence = null, applicability = null } = {}) {
  if (!Object.values(OUTCOME).includes(outcome)) throw new Error('unknown outcome: ' + outcome);
  // `evidence`: the run record an inconclusive surface must carry (attempts, window, the target config values the
  // bug depends on). `applicability`: a CVE's preconditions, each checked true/false or explicitly null (unchecked).
  return Object.freeze({ outcome, finding: isFinding(outcome), id, severity, cat, receipt, control, reason, chainLog: Object.freeze([...chainLog]), fix,
    evidence: evidence ? Object.freeze({ ...evidence }) : null, applicability: applicability ? Object.freeze({ ...applicability }) : null });
}

/** Report wording per outcome. A SURFACE line NEVER uses finding wording. */
export function outcomeWording(r) {
  switch (r.outcome) {
    case OUTCOME.PROVEN: return 'PROVEN — extraction executed; artifact returned' + (r.receipt ? ': ' + r.receipt : '');
    case OUTCOME.SHIELDED: return 'SHIELDED — extraction executed and was stopped by a control' + (r.control ? ': ' + r.control : '');
    case OUTCOME.SURFACE: return 'SURFACE (unproven surface — NOT a finding)' + (r.reason ? ' — ' + r.reason : '');
    default: return String(r.outcome);
  }
}

/** Legacy label mapping, so nothing silently keeps emitting confirmed/unproven as a finding. */
export function outcomeFromLegacyLabel(label) {
  // Old detection modules used 'confirmed'/'unproven'; neither executed a chain,
  // so both become SURFACE until an active proof runs.
  return OUTCOME.SURFACE;
}

/**
 * Run an attempt against a digital twin. The twin spec declares:
 *   runtime    a human name for the twin runtime (e.g. 'php')
 *   available  () => boolean — is the twin runtime present on this seat?
 *   start      async () => ({ baseUrl, teardown }) — stand up the sandbox
 * `attempt(twin)` executes the chain and returns a `result(...)`. If the runtime
 * is not available the chain is NOT attempted and the outcome is SURFACE with an
 * honest reason — never a fabricated PROVEN. The twin is always torn down.
 */
export async function withTwin(spec, attempt, { id = null, severity = 'info', cat = 'exposure', fix = null } = {}) {
  if (!spec || typeof spec.available !== 'function' || typeof spec.start !== 'function') {
    return result(OUTCOME.SURFACE, { id, severity, cat, fix, reason: 'no twin spec provided; active proof not attempted' });
  }
  if (!spec.available()) {
    return result(OUTCOME.SURFACE, { id, severity, cat, fix, reason: `no ${spec.runtime || 'twin'} runtime available on this seat — active proof not attempted (stand up a ${spec.runtime || 'twin'} twin to grade PROVEN/SHIELDED)` });
  }
  let twin;
  try { twin = await spec.start(); }
  catch (e) { return result(OUTCOME.SURFACE, { id, severity, cat, fix, reason: `twin failed to start: ${String(e && e.message || e).slice(0, 160)}` }); }
  try {
    const r = await attempt(twin);
    if (!r || !Object.values(OUTCOME).includes(r.outcome)) throw new Error('attempt did not return a receipted outcome');
    return r;
  } finally { try { await twin.teardown?.(); } catch { /* twin teardown best-effort */ } }
}

/**
 * Roster grading. Each module declares its proof class:
 *   ACTIVE-PROOF   — it executes a chain against a twin and can grade PROVEN/SHIELDED.
 *   DETECTION-ONLY — it only fingerprints a surface; its output is SURFACE.
 * This produces the flat sweep the correction order asks for.
 */
export const PROOF_CLASS = Object.freeze({ ACTIVE: 'ACTIVE-PROOF', DETECTION: 'DETECTION-ONLY' });

// ---------------------------------------------------------------------------
// PROVE -> PLUG -> RETEST -> SHIP loop (addendum, 2026-11-19).
//
// A PROVEN extraction is not the end of the run. Where Armor has standing (an
// INSERTED system), the loop runs automatically:
//   PROVE   the module executes the extraction against the twin, artifact back.
//   PLUG    the standing auto-shield purges what touches the vuln, then the PQC
//           layer seals it — fully automatic, no per-item gate, every step
//           receipted. Inserted systems ONLY; external targets stay at proof +
//           proposed fix (hands-on only under written remediation authorization).
//   RETEST  the SAME extraction runs again against the plugged system. It MUST
//           come back SHIELDED, with the plug named as the control that held.
//           A retest that STILL extracts means the plug FAILED → the run ships
//           as a FAILURE report, headline first, never as a fix.
//   SHIP    only after a SHIELDED retest: the fix ships, and the report with it.
// No report ships on a PROVEN alone; no fix is called a fix until its own
// retest fails to extract.
export const LOOP = Object.freeze({ PROVE: 'PROVE', PLUG: 'PLUG', RETEST: 'RETEST', SHIP: 'SHIP', FAILURE: 'FAILURE' });

// Default seal: a sha256 integrity digest over the chain. In the app the real
// PQC output seal (output-seal.mjs) wraps this; inject it via `seal` to upgrade.
async function defaultSeal(chain) {
  const { createHash } = await import('node:crypto');
  const body = JSON.stringify(chain);
  const digest = createHash('sha256').update(body).digest('hex');
  return Object.freeze({ ...chain, seal: { alg: 'sha256', digest, note: 'integrity digest; the app wraps this in the PQC output seal' } });
}

/**
 * Run the full loop. `prove`/`retest` return result(...); `plug` returns a
 * receipt { purged:[...], sealed:[...], at }. `inserted` gates PLUG to systems
 * where Armor is inserted. Returns a sealed chain report that carries the whole
 * chain (extraction artifact + log, plug, retest + control) and a headline.
 */
export async function provePlugRetest({ id, prove, plug, retest, inserted = false, seal = defaultSeal } = {}) {
  const chain = { id, steps: [], outcome: null, shipped: false, headline: null, proposedFix: null };
  const p = await prove();
  chain.steps.push({ step: LOOP.PROVE, outcome: p.outcome, receipt: p.receipt, control: p.control, reason: p.reason, chainLog: p.chainLog });
  chain.proposedFix = p.fix || null;
  if (p.outcome !== OUTCOME.PROVEN) {
    chain.outcome = p.outcome;
    chain.headline = p.outcome === OUTCOME.SHIELDED
      ? 'SHIELDED at first attempt — the target withstood the extraction; no plug needed'
      : 'SURFACE — extraction not proven (' + (p.reason || 'not attempted') + '); no plug, not a finding';
    return seal(chain); // no report "ships" on anything but a held retest; a SHIELDED-first is a finding on its own
  }
  if (!inserted) {
    chain.outcome = OUTCOME.PROVEN;
    chain.headline = 'PROVEN on an EXTERNAL target (Armor not inserted) — proof + proposed fix only; remediation needs written authorization';
    return seal(chain);
  }
  let plugReceipt;
  try { plugReceipt = await plug(p); }
  catch (e) { chain.outcome = LOOP.FAILURE; chain.headline = 'FAILURE — PLUG could not run: ' + String(e && e.message || e).slice(0, 160); return seal(chain); }
  chain.steps.push({ step: LOOP.PLUG, ...plugReceipt });
  const r = await retest();
  chain.steps.push({ step: LOOP.RETEST, outcome: r.outcome, receipt: r.receipt, control: r.control, reason: r.reason, chainLog: r.chainLog });
  if (r.outcome === OUTCOME.SHIELDED) {
    chain.outcome = OUTCOME.SHIELDED; chain.shipped = true;
    chain.headline = 'SHIPPED — SHIELDED on retest; the plug (' + (r.control || 'auto-shield + PQC seal') + ') held. Fix ships with this report.';
    return seal(chain);
  }
  chain.outcome = LOOP.FAILURE; chain.shipped = false;
  chain.headline = r.outcome === OUTCOME.PROVEN
    ? 'FAILURE (headline) — the plug did NOT hold: the retest STILL extracted the artifact. This is not a fix; nothing ships.'
    : 'FAILURE (headline) — the retest was inconclusive (SURFACE); the plug is unproven. This is not a fix; nothing ships.';
  return seal(chain);
}
