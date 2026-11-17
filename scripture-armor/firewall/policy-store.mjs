// Signed policy bundles -> verified, version-monotonic, atomic local store with last-known-good
// (LKG) rollback, and the boot/restore path.
//
//  - A bundle is accepted only if: issuer signature verifies against the pinned key set, it is
//    bound to THIS device's key fingerprint, its policy validates strictly, its revision is
//    strictly greater than the current one, its feed is signed and not older, it is not on the
//    signed revocation list, and the caller's entitlement permits updates.
//  - Apply is delegated to the native adapter (atomic per transaction). If apply throws or the
//    post-apply health check fails, the adapter is put back on the previous verified policy and
//    the store is left unchanged.
//  - On boot the stored LKG is RE-VERIFIED (disk tamper detection) before it is applied.
//  - Billing or security state never removes enforcement: restore() always applies the newest
//    verified, non-revoked policy it has.
//  - LOCAL-FIRST (owner ruling): the bundled baseline and owner-authorized local edits are
//    applied OFFLINE with no server, receipt, enrollment or entitlement. They are stored signed by
//    the local device key so on-disk tampering is still detected at boot. Vendor-signed bundles
//    remain the only path for vendor updates, and those are gated by the entitlement.
import path from 'node:path';
import { verifyEnvelope, verifyDeviceSigned } from './signing.mjs';
import { ensureDeviceKey, signLocal } from './enrollment.mjs';
import { effectivePolicy } from './policy-v2.mjs';
import { readPrivateJson, writePrivateJson, ensurePrivateDir } from './profile-store.mjs';
import { currentRevocation, isRevoked } from './trust.mjs';

const BUNDLE_KEYS = ['product', 'audience', 'bundleId', 'deviceFingerprint', 'issuedAt', 'policy'];

export function verifyBundle({ bundle, feed }, { keyset, mode, deviceFingerprint, profileDir }) {
  const b = verifyEnvelope(bundle, { kind: 'policy-bundle', keyset, mode });
  if (!b.ok) return { ok: false, reason: b.reason === 'bad-signature' ? 'policy-tampered' : `policy-${b.reason}` };
  const body = b.body;
  if (!BUNDLE_KEYS.every((k) => k in body) || Object.keys(body).some((k) => !BUNDLE_KEYS.includes(k))
    || body.product !== 'scripture-armor' || body.audience !== 'scripture-armor.firewall-policy/2' || typeof body.bundleId !== 'string') return { ok: false, reason: 'policy-malformed' };
  if (body.deviceFingerprint !== deviceFingerprint) return { ok: false, reason: 'policy-wrong-device' };
  const f = verifyEnvelope(feed, { kind: 'blocklist-feed', keyset, mode });
  if (!f.ok) return { ok: false, reason: f.reason === 'bad-signature' ? 'feed-tampered' : `feed-${f.reason}` };
  if (profileDir && isRevoked(currentRevocation(profileDir), { policyId: body.bundleId })) return { ok: false, reason: 'policy-revoked', bundleId: body.bundleId };
  let eff;
  try { eff = effectivePolicy(body.policy, f.body); } catch (e) { return { ok: false, reason: 'policy-invalid', detail: e.message }; }
  return { ok: true, eff, bundleId: body.bundleId, revision: eff.policy.revision, feedRevision: eff.feed.revision };
}

const LOCAL_SOURCES = ['bundled-baseline', 'owner-edit'];

/** Verify a locally stored, device-key-signed policy (bundled baseline or owner edit). */
export function verifyLocalEntry(envelope, { profileDir }) {
  const key = ensureDeviceKey(profileDir);
  const body = envelope?.kind === 'local-policy' ? verifyDeviceSigned(envelope, key.publicKeyB64, 'local-policy') : null;
  if (!body) return { ok: false, reason: 'local-policy-tampered' };
  if (!LOCAL_SOURCES.includes(body.source) || body.deviceFingerprint !== key.fingerprint) return { ok: false, reason: 'local-policy-malformed' };
  let eff;
  try { eff = effectivePolicy(body.policy, body.feed); } catch (e) { return { ok: false, reason: 'policy-invalid', detail: e.message }; }
  return { ok: true, eff, bundleId: `local:${body.source}:${eff.policy.revision}`, revision: eff.policy.revision, feedRevision: eff.feed.revision, source: body.source, authorizedBy: body.authorizedBy };
}

export function createPolicyStore({ profileDir, keyset, mode = 'production', deviceFingerprint }) {
  const dir = () => ensurePrivateDir(path.join(ensurePrivateDir(profileDir), 'policy'));
  const file = (n) => path.join(dir(), `${n}.json`);
  const read = (n) => { const v = readPrivateJson(file(n)); return v && !v.corrupt ? v : null; };
  const check = (stored) => !stored ? { ok: false, reason: 'absent' }
    : stored.local ? verifyLocalEntry(stored.local, { profileDir })
      : { ...verifyBundle(stored, { keyset, mode, deviceFingerprint, profileDir }), source: 'vendor-signed' };

  /** Newest verified, non-revoked stored policy. */
  function lastKnownGood() {
    const cur = check(read('current'));
    if (cur.ok) return { ...cur, slot: 'current' };
    const prev = check(read('previous'));
    if (prev.ok) return { ...prev, slot: 'previous', currentProblem: cur.reason };
    return { ok: false, reason: cur.reason === 'absent' ? 'no-policy' : `no-verified-policy:${cur.reason}`, currentProblem: cur.reason };
  }

  /**
   * Install a new signed bundle. permissions = entitlementPermissions(...) style object.
   * healthCheck(eff) -> boolean|Promise<boolean> (e.g. DNS + adapter.verify()).
   */
  async function update(candidate, { adapter, permissions, healthCheck = async () => true }) {
    if (!permissions?.mayReceiveUpdates) return { applied: false, reason: `updates-not-permitted:${permissions?.reason || 'entitlement'}` };
    const v = verifyBundle(candidate, { keyset, mode, deviceFingerprint, profileDir });
    if (!v.ok) return { applied: false, reason: v.reason, detail: v.detail };
    const lkg = lastKnownGood();
    if (lkg.ok && v.revision <= lkg.revision) return { applied: false, reason: 'stale-revision', current: lkg.revision };
    if (lkg.ok && v.feedRevision < lkg.feedRevision) return { applied: false, reason: 'stale-feed', current: lkg.feedRevision };
    try {
      adapter.apply(v.eff, { previous: lkg.ok ? lkg.eff : null });
    } catch (e) {
      // Adapter guarantees the old ruleset is intact (atomic per family + rollback of the other).
      return { applied: false, reason: 'apply-failed', detail: String(e.message).slice(0, 300), keptRevision: lkg.ok ? lkg.revision : null };
    }
    let healthy = false;
    try { healthy = Boolean(await healthCheck(v.eff)); } catch { healthy = false; }
    if (!healthy) {
      if (lkg.ok) adapter.apply(lkg.eff, { previous: null });
      else adapter.remove?.();
      return { applied: false, reason: 'health-check-failed-rolled-back', keptRevision: lkg.ok ? lkg.revision : null };
    }
    if (lkg.ok && lkg.slot === 'current') writePrivateJson(file('previous'), read('current'));
    writePrivateJson(file('current'), { bundle: candidate.bundle, feed: candidate.feed });
    return { applied: true, revision: v.revision, revisionTag: v.eff.revisionTag, bundleId: v.bundleId };
  }

  /**
   * Apply the bundled baseline or an owner-authorized local edit. OFFLINE: no entitlement,
   * receipt, enrollment or server. ownerAuthorization is required for 'owner-edit' (the caller
   * must have confirmed the device owner locally, e.g. OS admin prompt); revision must increase.
   */
  async function applyLocal({ policy, feed, source }, { adapter, ownerAuthorization = null, healthCheck = async () => true }) {
    if (!LOCAL_SOURCES.includes(source)) return { applied: false, reason: 'unknown-local-source' };
    if (source === 'owner-edit' && !(ownerAuthorization?.authorizedBy === 'device-owner' && typeof ownerAuthorization.method === 'string')) return { applied: false, reason: 'owner-authorization-required' };
    let eff;
    try { eff = effectivePolicy(policy, feed); } catch (e) { return { applied: false, reason: 'policy-invalid', detail: e.message }; }
    const lkg = lastKnownGood();
    if (lkg.ok && eff.policy.revision <= lkg.revision) return { applied: false, reason: 'stale-revision', current: lkg.revision };
    try { adapter.apply(eff, { previous: lkg.ok ? lkg.eff : null }); } catch (e) { return { applied: false, reason: 'apply-failed', detail: String(e.message).slice(0, 300), keptRevision: lkg.ok ? lkg.revision : null }; }
    let healthy = false;
    try { healthy = Boolean(await healthCheck(eff)); } catch { healthy = false; }
    if (!healthy) { if (lkg.ok) adapter.apply(lkg.eff, { previous: null }); else adapter.remove?.(); return { applied: false, reason: 'health-check-failed-rolled-back', keptRevision: lkg.ok ? lkg.revision : null }; }
    const key = ensureDeviceKey(profileDir);
    const local = signLocal(profileDir, 'local-policy', { source, deviceFingerprint: key.fingerprint, policy, feed,
      authorizedBy: source === 'owner-edit' ? `${ownerAuthorization.authorizedBy}:${ownerAuthorization.method}` : 'bundled-with-product' });
    if (lkg.ok && lkg.slot === 'current') writePrivateJson(file('previous'), read('current'));
    writePrivateJson(file('current'), { local });
    return { applied: true, revision: eff.policy.revision, revisionTag: eff.revisionTag, source };
  }

  /**
   * Boot / restart / "reboot" path: re-verify the stored LKG and apply it. Independent of the
   * entitlement: lapse and revocation never remove the last verified safe policy.
   */
  function restore({ adapter }) {
    const pending = adapter.pendingJournal?.();
    const lkg = lastKnownGood();
    if (!lkg.ok) return { restored: false, reason: lkg.reason, interruptedApply: pending || null };
    adapter.apply(lkg.eff, { previous: null });
    const health = adapter.verify(lkg.eff);
    return { restored: true, slot: lkg.slot, source: lkg.source, revision: lkg.revision, revisionTag: lkg.eff.revisionTag, bundleId: lkg.bundleId,
      currentProblem: lkg.currentProblem || null, interruptedApply: pending || null, health };
  }

  return Object.freeze({ update, applyLocal, restore, lastKnownGood, read });
}
