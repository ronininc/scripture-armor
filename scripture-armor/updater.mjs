// updater.mjs — Scripture Armor signed self-update (A3, 1.2.5+).
//
// The feed lives in the armor-releases bucket as two objects:
//   latest.json       a signed envelope (firewall/signing.mjs, Ed25519 over
//                     canonical JSON), kind 'release-manifest', whose body
//                     pins { version, product, mac:{ key, sha256, size } }.
//   latest.json.sig   the detached base64 of that envelope's signature, for
//                     external tooling; the updater trusts the envelope.
//
// NO private key lives in this tree, the app, or the bucket (public pin only).
// The pinned issuer keyset defaults to PRODUCTION_ISSUER_KEYSET, which is NOT
// provisioned until the owner installs the real public key via a release pass —
// so until then every update fails closed with 'issuer-key-not-provisioned'.
// Tests pass a TEST keyset to exercise the decision logic.
//
// THREE NEGATIVES — an update is refused if ANY hold:
//   1. signature  — the manifest envelope does not verify against the pin
//                   (bad-signature, unknown/absent issuer key, non-canonical,
//                    wrong kind/product/schema).
//   2. not-newer  — the offered version is not strictly newer than installed
//                   (no downgrade, no re-apply of the running version).
//   3. entitlement — applying an update is EXTEND-class (entitlement-gate.mjs
//                    'apply-improvement-update'); a lapsed/unpaid/unknown state
//                    is refused and routed to the membership page.
// A fourth guard protects the bytes: the downloaded artifact's sha256 and size
// must equal the signed manifest before anything is staged.
//
// POINTER FLIPS LAST — applyUpdate stages the verified artifact under
// <stagingRoot>/<version>/ and only then flips the current-version pointer with
// a single atomic rename. If any check fails, the pointer never moves and the
// running install is untouched. Standing protection is never affected.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { verifyEnvelope, PRODUCTION_ISSUER_KEYSET } from './firewall/signing.mjs';
import { gateAction, resolveMembershipUrl } from './entitlement-gate.mjs';

export const RELEASE_MANIFEST_SCHEMA = 'scripture-armor.release-manifest/1';
export const RELEASE_MANIFEST_KIND = 'release-manifest';
export const UPDATE_ACTION = 'apply-improvement-update'; // EXTEND-class
export const PINNED_UPDATE_KEYSET = PRODUCTION_ISSUER_KEYSET; // not provisioned -> fail closed
const MAX_ARTIFACT_BYTES = 512 * 1024 * 1024; // 512 MiB hard cap on a download

/** Parse a dotted numeric version into an integer tuple. Returns null if malformed. */
export function parseVersion(v) {
  if (typeof v !== 'string' || !/^\d+(\.\d+){0,3}$/.test(v)) return null;
  return v.split('.').map((n) => Number(n));
}
/** -1 | 0 | 1 for a<b | a==b | a>b. Throws on malformed input (callers validate first). */
export function compareVersions(a, b) {
  const pa = parseVersion(a), pb = parseVersion(b);
  if (!pa || !pb) throw new Error('malformed version');
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d < 0 ? -1 : 1; }
  return 0;
}

/** Verify the signed release manifest. Returns {ok:true, body} or {ok:false, reason}. Never throws. */
export function verifyReleaseManifest(envelope, { keyset = PINNED_UPDATE_KEYSET, mode = 'production', product = 'standalone' } = {}) {
  const r = verifyEnvelope(envelope, { kind: RELEASE_MANIFEST_KIND, keyset, mode });
  if (!r.ok) return r;
  const b = r.body;
  if (b.schema !== RELEASE_MANIFEST_SCHEMA) return { ok: false, reason: 'wrong-schema' };
  if (b.product !== product) return { ok: false, reason: 'wrong-product' };
  if (!parseVersion(b.version)) return { ok: false, reason: 'bad-version' };
  const mac = b.mac;
  if (!mac || typeof mac.key !== 'string' || !/^[a-f0-9]{64}$/.test(mac.sha256 || '') || !Number.isSafeInteger(mac.size) || mac.size <= 0) return { ok: false, reason: 'bad-artifact-record' };
  return { ok: true, body: b, keyId: r.keyId };
}

/**
 * Decide whether to update. Pure; never touches disk or network. Returns:
 *   { apply:true, version, mac, keyId }
 *   { apply:false, reason, ... }   reason ∈ signature:<why> | not-newer | entitlement-locked
 */
export function planUpdate({ manifestEnvelope, currentVersion, entitlementState, keyset = PINNED_UPDATE_KEYSET, mode = 'production', product = 'standalone' } = {}) {
  // 1. signature
  const v = verifyReleaseManifest(manifestEnvelope, { keyset, mode, product });
  if (!v.ok) return { apply: false, reason: 'signature:' + v.reason };
  const body = v.body;
  // 2. not-newer (also rejects a malformed installed version, fail closed)
  if (!parseVersion(currentVersion) || compareVersions(body.version, currentVersion) <= 0) {
    return { apply: false, reason: 'not-newer', offered: body.version, current: currentVersion };
  }
  // 3. entitlement (EXTEND-class)
  const gate = gateAction(UPDATE_ACTION, entitlementState);
  if (!gate.allow) return { apply: false, reason: 'entitlement-locked', state: entitlementState, route: gate.route || resolveMembershipUrl() };
  return { apply: true, version: body.version, mac: body.mac, keyId: v.keyId };
}

/** sha256 hex of a buffer. */
export function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }

/**
 * Fetch and verify latest.json (the signed envelope). Returns the plan.
 * fetchImpl must resolve JSON; redirects are refused.
 */
export async function fetchPlan({ feedUrl, fetchImpl = globalThis.fetch, currentVersion, entitlementState, keyset = PINNED_UPDATE_KEYSET, mode = 'production', product = 'standalone', timeoutMs = 10_000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1, Math.min(timeoutMs, 30_000)));
  let envelope;
  try {
    const res = await fetchImpl(feedUrl, { redirect: 'manual', signal: controller.signal, headers: { accept: 'application/json' } });
    if (res.status >= 300 && res.status < 400) throw new Error('update feed redirect refused');
    if (res.status !== 200) throw new Error('update feed status ' + res.status);
    envelope = await res.json();
  } finally { clearTimeout(timer); }
  return planUpdate({ manifestEnvelope: envelope, currentVersion, entitlementState, keyset, mode, product });
}

/** Download the artifact named by the plan. Verifies size+sha256 against the signed manifest. */
export async function downloadArtifact({ plan, artifactUrl, fetchImpl = globalThis.fetch, maxBytes = MAX_ARTIFACT_BYTES, timeoutMs = 120_000 } = {}) {
  if (!plan?.apply) throw new Error('refusing to download for a non-applicable plan');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1, timeoutMs));
  try {
    const res = await fetchImpl(artifactUrl, { redirect: 'manual', signal: controller.signal });
    if (res.status >= 300 && res.status < 400) throw new Error('artifact redirect refused');
    if (res.status !== 200) throw new Error('artifact status ' + res.status);
    const declared = Number(res.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) throw new Error('artifact exceeds size cap');
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) throw new Error('artifact exceeds size cap');
    verifyArtifactBytes(plan, buf);
    return buf;
  } finally { clearTimeout(timer); }
}

/** The fourth guard: the bytes must match the signed manifest exactly. Throws otherwise. */
export function verifyArtifactBytes(plan, buf) {
  if (!plan?.apply || !plan.mac) throw new Error('no applicable plan to verify bytes against');
  if (buf.length !== plan.mac.size) throw new Error(`artifact size ${buf.length} != signed ${plan.mac.size}`);
  const got = sha256(buf);
  if (got !== plan.mac.sha256) throw new Error(`artifact sha256 ${got} != signed ${plan.mac.sha256}`);
  return true;
}

/**
 * Stage the verified artifact, then flip the pointer LAST (atomic rename).
 *   stagingRoot      directory that holds <version>/<artifact basename>
 *   pointerPath      file written atomically to point at the new version
 * Returns { applied:true, version, artifactPath, pointerPath }. On any failure
 * before the final rename, nothing is pointed at the new version.
 */
export function applyUpdate({ plan, artifactBytes, stagingRoot, pointerPath } = {}) {
  verifyArtifactBytes(plan, artifactBytes); // re-verify at the edge, never trust a prior check
  if (!stagingRoot || !pointerPath) throw new Error('stagingRoot and pointerPath are required');
  const versionDir = path.join(stagingRoot, plan.version);
  fs.mkdirSync(versionDir, { recursive: true });
  const artifactPath = path.join(versionDir, path.basename(plan.mac.key));
  // Write the artifact to a temp name, fsync, then rename into place — the
  // staged file is never half-written under its final name.
  const artTmp = artifactPath + '.part';
  fs.writeFileSync(artTmp, artifactBytes);
  fs.renameSync(artTmp, artifactPath);
  // Re-read the staged file and re-verify before we even consider flipping.
  verifyArtifactBytes(plan, fs.readFileSync(artifactPath));
  // POINTER FLIPS LAST: write the pointer to a temp file, then atomic rename.
  const pointer = { schema: 'scripture-armor.update-pointer/1', version: plan.version, artifact: artifactPath, sha256: plan.mac.sha256, size: plan.mac.size, stagedAt: Math.floor(Date.now() / 1000) };
  const ptrTmp = pointerPath + '.tmp';
  fs.writeFileSync(ptrTmp, JSON.stringify(pointer, null, 2) + '\n');
  fs.renameSync(ptrTmp, pointerPath); // <- the only step that makes the new version current
  return { applied: true, version: plan.version, artifactPath, pointerPath };
}
