// Scripture Armor — UPDATES NEVER BRICK (owner rule, 2026-11-20).
//
// The updater engine (updater.mjs) verifies the signed release feed, verifies the
// downloaded artifact's bytes against the signed manifest, and stages it. THIS module
// adds the four guarantees that keep an update from bricking a running install — the
// pointer only ever names a build that has proven it can start, and the previously
// working build stays installed until the new one has started clean:
//
//   1. VERIFY BEFORE APPLY — the staged build runs its OWN startup verification
//      (verifyBundledNode: BUNDLE.json vs the bytes on disk, the 1.2.4-class check)
//      BEFORE the pointer flips. A build that would fail its own startup is refused
//      at staging, with the reason — it never becomes the running build.
//   2. KEEP THE LAST WORKING BUILD — the flip records the previously-running build as
//      the rollback target and leaves it installed; the new build is firstStartPending
//      until it proves a clean start.
//   3. FIRST-START ROLLBACK — on first launch the new build self-checks (static re-verify
//      + a liveness probe the launcher supplies). If it fails to start or fails
//      verification, the pointer flips BACK to the previous build automatically, the old
//      build runs, and the failure is reported in plain language. No dead install.
//   4. STATE IS UNTOUCHABLE — the lifecycle only ever reads/writes the pointer, the
//      failure report, and build directories. It refuses any build path that overlaps a
//      protected-state path (vault, seals, identity/keys, entitlements). It never reads,
//      moves, or re-keys owner state. (Keys are made once; an update never invalidates
//      what already works.)

import fs from 'node:fs';
import path from 'node:path';
import { verifyBundledNode, readBundleManifest } from './node-runtime.mjs';

export const UPDATE_POINTER_SCHEMA = 'scripture-armor.update-pointer/2';
export const UPDATE_FAILURE_SCHEMA = 'scripture-armor.update-failure/1';

export function readPointer(pointerPath) {
  try { return JSON.parse(fs.readFileSync(pointerPath, 'utf8')); } catch { return null; }
}
function writeAtomic(file, obj) {
  const tmp = `${file}.tmp.${process.pid}.${Math.random().toString(36).slice(2)}`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, file); // the only step that changes what is current — atomic
}

/** The build's real startup verification (static): BUNDLE.json vs the bytes on disk. */
export function verifyStagedBuild(bundleRoot) {
  try { verifyBundledNode(bundleRoot); return { ok: true, version: readBundleManifest(bundleRoot)?.version ?? null }; }
  catch (e) { return { ok: false, reason: String(e?.message || e).slice(0, 200) }; }
}

/** Req 4: refuse any build path that overlaps a protected-state path. */
export function assertDisjointFromState(buildPath, statePaths = []) {
  if (!buildPath) return;
  const b = path.resolve(buildPath);
  for (const s of statePaths) {
    if (!s) continue;
    const sp = path.resolve(s);
    if (b === sp || b.startsWith(sp + path.sep) || sp.startsWith(b + path.sep)) {
      throw new Error('update refuses to touch protected state (vault/seals/keys/entitlements): ' + sp);
    }
  }
}

/**
 * Req 1 + 2. Verify the staged build's OWN startup verification, THEN flip the pointer,
 * keeping the previously-running build as the rollback target. Refuses (pointer never
 * moves) if the staged build would fail its own startup, returning the reason.
 */
export function commitStagedBuild({ pointerPath, bundleRoot, statePaths = [], at = Math.floor(Date.now() / 1000) } = {}) {
  if (!pointerPath || !bundleRoot) throw new Error('pointerPath and bundleRoot are required');
  assertDisjointFromState(bundleRoot, statePaths);
  const v = verifyStagedBuild(bundleRoot);
  if (!v.ok) return { committed: false, verifiedBeforeApply: true, reason: v.reason }; // REFUSED at staging; pointer untouched
  const prev = readPointer(pointerPath); // the build running right now = the rollback target
  if (prev?.bundleRoot) assertDisjointFromState(prev.bundleRoot, statePaths);
  const pointer = {
    schema: UPDATE_POINTER_SCHEMA, version: v.version, bundleRoot: path.resolve(bundleRoot),
    firstStartPending: true,
    previous: prev?.bundleRoot ? { version: prev.version ?? null, bundleRoot: prev.bundleRoot } : null,
    stagedAt: at,
  };
  writeAtomic(pointerPath, pointer);
  return { committed: true, version: v.version, firstStartPending: true, rollbackTarget: pointer.previous };
}

/**
 * Req 3. On first launch the new build self-checks: a static re-verify plus a liveness
 * probe the launcher supplies (spawn the build, confirm it comes up). On any failure the
 * pointer flips BACK to the previous build, the old build runs, and the failure is
 * reported. On a clean start the pending flag clears and the update is committed.
 *
 * startupProbe(bundleRoot) -> { ok:boolean, reason?:string } | throws. Omitted -> static only.
 */
export async function confirmFirstStart({ pointerPath, startupProbe = null, reportPath = null, statePaths = [], at = Math.floor(Date.now() / 1000) } = {}) {
  const cur = readPointer(pointerPath);
  if (!cur) return { ok: false, reason: 'no current build pointer' };
  if (!cur.firstStartPending) return { ok: true, alreadyCommitted: true, version: cur.version };
  assertDisjointFromState(cur.bundleRoot, statePaths);

  let fail = null;
  const sv = verifyStagedBuild(cur.bundleRoot);
  if (!sv.ok) fail = 'the new build failed its startup verification (' + sv.reason + ')';
  if (!fail && startupProbe) {
    try { const r = await startupProbe(cur.bundleRoot); if (r && r.ok === false) fail = 'the new build did not start (' + (r.reason || 'no clean start reported') + ')'; }
    catch (e) { fail = 'the new build crashed on first start (' + String(e?.message || e).slice(0, 160) + ')'; }
  }

  if (!fail) { // clean start — commit the update
    writeAtomic(pointerPath, { ...cur, firstStartPending: false, confirmedAt: at });
    return { ok: true, committed: true, version: cur.version };
  }

  // FIRST-START ROLLBACK
  const prev = cur.previous;
  if (!prev?.bundleRoot) { // no earlier build to return to (e.g. first ever install): report, do not pretend it works
    if (reportPath) writeAtomic(reportPath, { schema: UPDATE_FAILURE_SCHEMA, failedVersion: cur.version ?? null, reason: fail, rolledBack: false, note: 'no previous build to roll back to', at });
    return { ok: false, rolledBack: false, reason: fail, failedVersion: cur.version ?? null };
  }
  assertDisjointFromState(prev.bundleRoot, statePaths);
  writeAtomic(pointerPath, {
    schema: UPDATE_POINTER_SCHEMA, version: prev.version ?? null, bundleRoot: prev.bundleRoot,
    firstStartPending: false, previous: null, rolledBackFrom: cur.version ?? null, rolledBackAt: at,
  });
  if (reportPath) writeAtomic(reportPath, { schema: UPDATE_FAILURE_SCHEMA, failedVersion: cur.version ?? null, runningVersion: prev.version ?? null, reason: fail, rolledBack: true, at });
  return { ok: false, rolledBack: true, reason: fail, failedVersion: cur.version ?? null, runningVersion: prev.version ?? null };
}

/** The plain-language failure report the app surfaces after a rolled-back update, if any. */
export function readFailureReport(reportPath) { return readPointer(reportPath); }
