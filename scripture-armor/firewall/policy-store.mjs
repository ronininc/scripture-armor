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
//  - VAULT INTEGRATION (2026-11-17, optional, both default off = unchanged behaviour):
//    deviceKey   : a device-key custody (device-key-custody.mjs). With the vault custody the
//                  private key is a vault entry; local policies are signed only with an unlocked
//                  session + fresh grant (signer), and boot verification uses the PUBLIC key
//                  pinned in the vault manifest (works while the vault is locked).
//    policyAnchor: { read() -> {revision, digest, revocationEpoch} | null }: a revision/digest
//                  high-water mark held as a public record in the vault's signed, checkpointed
//                  manifest. restore() reports 'policy-rollback-detected' when the stored policy
//                  is OLDER than the anchor (or differs at the same revision); update/applyLocal
//                  refuse candidates older than the anchor. Detection strength = the vault
//                  checkpoint's strength (software tier: restoring vault files AND the checkpoint
//                  file together with the policy files is NOT detected). Never fails open: the
//                  newest verified policy available keeps enforcing and the alert is raised.
import path from 'node:path';
import crypto from 'node:crypto';
import { verifyEnvelope, verifyDeviceSigned, canonicalJson } from './signing.mjs';
import { fileDeviceKeyCustody } from './device-key-custody.mjs';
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
  if (profileDir && (isRevoked(currentRevocation(profileDir), { issuerKeyId: b.keyId }) || isRevoked(currentRevocation(profileDir), { issuerKeyId: f.keyId }))) return { ok: false, reason: 'issuer-key-revoked', bundleId: body.bundleId };
  let eff;
  try { eff = effectivePolicy(body.policy, f.body); } catch (e) { return { ok: false, reason: 'policy-invalid', detail: e.message }; }
  return { ok: true, eff, bundleId: body.bundleId, revision: eff.policy.revision, feedRevision: eff.feed.revision };
}

const LOCAL_SOURCES = ['bundled-baseline', 'owner-edit'];

/**
 * Verify a locally stored, device-key-signed policy (bundled baseline or owner edit).
 * verifyOwnerAuthorization (optional, vault integration): when given, an owner-edit must carry an
 * ownerProof that the verifier accepts NOW (e.g. a vault owner hybrid signature by a key that is
 * still current and not revoked). Without it, behaviour is unchanged.
 */
export function verifyLocalEntry(envelope, { profileDir, verifyOwnerAuthorization = null, custody = null }) {
  let key;
  try { key = (custody || fileDeviceKeyCustody(profileDir)).publicKey(); } catch (e) { return { ok: false, reason: `device-key-unavailable:${String(e.message).split(':')[0]}` }; }
  const body = envelope?.kind === 'local-policy' ? verifyDeviceSigned(envelope, key.publicKeyB64, 'local-policy') : null;
  if (!body) return { ok: false, reason: 'local-policy-tampered' };
  if (!LOCAL_SOURCES.includes(body.source) || body.deviceFingerprint !== key.fingerprint) return { ok: false, reason: 'local-policy-malformed' };
  if (verifyOwnerAuthorization && body.source === 'owner-edit') {
    const v = body.ownerProof ? verifyOwnerAuthorization({ policy: body.policy, feed: body.feed, ownerAuthorization: { proof: body.ownerProof } }) : { ok: false, reason: 'owner-proof-missing' };
    if (!v?.ok) return { ok: false, reason: `owner-authorization-invalid:${v?.reason || 'unknown'}` };
  }
  let eff;
  try { eff = effectivePolicy(body.policy, body.feed); } catch (e) { return { ok: false, reason: 'policy-invalid', detail: e.message }; }
  return { ok: true, eff, bundleId: `local:${body.source}:${eff.policy.revision}`, revision: eff.policy.revision, feedRevision: eff.feed.revision, source: body.source, authorizedBy: body.authorizedBy };
}

/** Digest of a stored policy slot ({bundle, feed} or {local}) for the vault anchor. */
export function storedPolicyDigest(stored) {
  return crypto.createHash('sha256').update(canonicalJson(JSON.parse(JSON.stringify(stored)))).digest('hex');
}

export function createPolicyStore({ profileDir, keyset, mode = 'production', deviceFingerprint, verifyOwnerAuthorization = null, fallbackBaseline = null, deviceKey = null, policyAnchor = null }) {
  const custody = deviceKey || fileDeviceKeyCustody(profileDir);
  const dir = () => ensurePrivateDir(path.join(ensurePrivateDir(profileDir), 'policy'));
  const file = (n) => path.join(dir(), `${n}.json`);
  const read = (n) => { const v = readPrivateJson(file(n)); return v && !v.corrupt ? v : null; };
  const check = (stored) => {
    if (!stored) return { ok: false, reason: 'absent' };
    const r = stored.local ? verifyLocalEntry(stored.local, { profileDir, verifyOwnerAuthorization, custody })
      : { ...verifyBundle(stored, { keyset, mode, deviceFingerprint, profileDir }), source: 'vendor-signed' };
    return r.ok ? { ...r, digest: storedPolicyDigest(stored) } : r;
  };
  const revocationEpoch = () => currentRevocation(profileDir)?.epoch || 0;
  /** null when no anchor is configured; otherwise {state, ...}. Never throws. */
  function readAnchor() {
    if (!policyAnchor) return null;
    try { const a = policyAnchor.read(); return a ? { state: 'present', anchor: a } : { state: 'none' }; } catch (e) { return { state: 'unavailable', reason: String(e.message).slice(0, 160) }; }
  }
  function judgeAgainstAnchor(lkg) {
    const a = readAnchor();
    if (!a) return null;
    if (a.state !== 'present') return { state: a.state === 'none' ? 'no-anchor' : 'anchor-unavailable', reason: a.reason || null };
    const { anchor } = a;
    const problems = [];
    if (!lkg.ok) problems.push('no-verified-policy');
    else if (lkg.revision < anchor.revision) problems.push(`policy-rollback-detected:stored-r${lkg.revision}<anchored-r${anchor.revision}`);
    else if (lkg.revision === anchor.revision && lkg.digest !== anchor.digest) problems.push('policy-rollback-detected:same-revision-different-content');
    if (revocationEpoch() < (anchor.revocationEpoch || 0)) problems.push(`revocation-rollback-detected:stored-epoch-${revocationEpoch()}<anchored-${anchor.revocationEpoch}`);
    if (problems.length) return { state: 'rollback-detected', problems, anchor };
    return { state: lkg.revision > anchor.revision ? 'anchor-behind' : 'ok', anchor };
  }
  /** Refuse a candidate that is older than the anchored high-water mark. */
  function anchorRefuses(revision, digest) {
    const a = readAnchor();
    if (!a || a.state !== 'present') return null;
    if (revision < a.anchor.revision) return { applied: false, reason: 'stale-revision-anchored', anchored: a.anchor.revision };
    if (revision === a.anchor.revision && digest !== a.anchor.digest) return { applied: false, reason: 'stale-revision-anchored', anchored: a.anchor.revision };
    return null;
  }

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
    const refused = anchorRefuses(v.revision, storedPolicyDigest({ bundle: candidate.bundle, feed: candidate.feed }));
    if (refused) return refused;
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
  async function applyLocal({ policy, feed, source }, { adapter, ownerAuthorization = null, healthCheck = async () => true, signer = null }) {
    if (!LOCAL_SOURCES.includes(source)) return { applied: false, reason: 'unknown-local-source' };
    if (source === 'owner-edit' && !(ownerAuthorization?.authorizedBy === 'device-owner' && typeof ownerAuthorization.method === 'string')) return { applied: false, reason: 'owner-authorization-required' };
    if (source === 'owner-edit' && verifyOwnerAuthorization) {
      const v = verifyOwnerAuthorization({ policy, feed, ownerAuthorization });
      if (!v?.ok) return { applied: false, reason: `owner-authorization-invalid:${v?.reason || 'unknown'}` };
    }
    let eff;
    try { eff = effectivePolicy(policy, feed); } catch (e) { return { applied: false, reason: 'policy-invalid', detail: e.message }; }
    const lkg = lastKnownGood();
    if (lkg.ok && eff.policy.revision <= lkg.revision) return { applied: false, reason: 'stale-revision', current: lkg.revision };
    // Sign BEFORE touching the adapter: with the vault custody signing can fail (locked, no grant),
    // and a failure must leave enforcement and the store exactly as they were.
    let local;
    try {
      const key = custody.publicKey();
      local = custody.sign('local-policy', { source, deviceFingerprint: key.fingerprint, policy, feed,
        authorizedBy: source === 'owner-edit' ? `${ownerAuthorization.authorizedBy}:${ownerAuthorization.method}` : 'bundled-with-product',
        ...(source === 'owner-edit' && ownerAuthorization.proof ? { ownerProof: ownerAuthorization.proof } : {}) }, signer);
    } catch (e) { return { applied: false, reason: 'device-key-sign-failed', detail: String(e.message).slice(0, 200), keptRevision: lkg.ok ? lkg.revision : null }; }
    const refused = anchorRefuses(eff.policy.revision, storedPolicyDigest({ local }));
    if (refused) return refused;
    try { adapter.apply(eff, { previous: lkg.ok ? lkg.eff : null }); } catch (e) { return { applied: false, reason: 'apply-failed', detail: String(e.message).slice(0, 300), keptRevision: lkg.ok ? lkg.revision : null }; }
    let healthy = false;
    try { healthy = Boolean(await healthCheck(eff)); } catch { healthy = false; }
    if (!healthy) { if (lkg.ok) adapter.apply(lkg.eff, { previous: null }); else adapter.remove?.(); return { applied: false, reason: 'health-check-failed-rolled-back', keptRevision: lkg.ok ? lkg.revision : null }; }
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
    const anchor = judgeAgainstAnchor(lkg);
    const anchorFields = anchor ? { anchor: { state: anchor.state, problems: anchor.problems || [], anchoredRevision: anchor.anchor?.revision ?? null, reason: anchor.reason || null },
      ...(anchor.state === 'rollback-detected' && lkg.ok ? { alert: 'policy-rollback-detected' } : {}) } : {};
    if (!lkg.ok && fallbackBaseline) {
      // M8: nothing stored verifies (e.g. every stored bundle was signed by a now-revoked vendor key,
      // or an owner edit's key was revoked). Enforce the bundled baseline OFFLINE rather than either
      // nothing or attacker-authorable policy. The stored files are left in place as evidence.
      const base = fallbackBaseline();
      const eff = effectivePolicy(base.policy, base.feed);
      adapter.apply(eff, { previous: null });
      return { restored: true, slot: 'bundled-baseline-fallback', source: 'bundled-baseline', revision: eff.policy.revision, revisionTag: eff.revisionTag,
        bundleId: `fallback:bundled-baseline:${eff.policy.revision}`, currentProblem: lkg.currentProblem || lkg.reason, alert: 'stored-policy-not-trusted-baseline-enforced',
        interruptedApply: pending || null, health: adapter.verify(eff), ...anchorFields, alert: 'stored-policy-not-trusted-baseline-enforced' };
    }
    if (!lkg.ok) return { restored: false, reason: lkg.reason, interruptedApply: pending || null, ...anchorFields };
    // Rollback detected: still enforce the newest VERIFIED policy we hold (never fail open) and alert.
    adapter.apply(lkg.eff, { previous: null });
    const health = adapter.verify(lkg.eff);
    return { restored: true, slot: lkg.slot, source: lkg.source, revision: lkg.revision, revisionTag: lkg.eff.revisionTag, bundleId: lkg.bundleId,
      currentProblem: lkg.currentProblem || null, interruptedApply: pending || null, health, ...anchorFields };
  }

  /** The anchor value for the current verified policy (to be written into the vault by the owner). */
  function anchorCandidate() {
    const lkg = lastKnownGood();
    if (!lkg.ok || lkg.slot !== 'current') return null;
    return { schema: 'scripture-armor.policy-anchor/1', revision: lkg.revision, digest: lkg.digest, source: lkg.source, revocationEpoch: revocationEpoch() };
  }

  return Object.freeze({ update, applyLocal, restore, lastKnownGood, read, anchorCandidate, anchorStatus: () => judgeAgainstAnchor(lastKnownGood()) });
}
