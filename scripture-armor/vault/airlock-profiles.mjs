// Airlock dock profiles authorized at the vault's authenticated boundary.
//
// What the airlock actually is (airlock.mjs, vaultd.mjs CLOSURE 3): a per-session child process that
// frames a peer's traffic and enforces the crossing gates of a DOCK PROFILE (inbound content classes,
// size/session/message limits, violation budget, scan gate, plaintext_code for OUT). It holds no keys;
// vaultd seals what crosses. The profile is the airlock's whole policy, and until now it came from
// the owner-editable, unauthenticated policy.json (airlock.profiles), approved per dock by the
// same-uid-readable owner_token (review C2).
//
// With a v5 vault present, a dock profile is honoured only if it carries an owner authorization: a
// hybrid owner signature (Ed25519 AND ML-DSA-65, both must verify) over the profile's canonical
// digest and name, made with an unlocked vault and a fresh 'owner-sign' grant (passphrase re-entry).
// Verification needs only the owner PUBLIC keys from the checkpoint-pinned manifest, so docks open
// while the vault is LOCKED, offline. A profile signed by a revoked (rotated-out) owner key is refused.
//
// Honest limits: this authenticates the airlock's POLICY, not the peer or the bytes. On its own it
// verified against WHATEVER vault was on disk (review F-4: a same-user vault swap passed it); vaultd
// now also checks the vault against the owner-signed identity binding and requires an owner-signature
// approval per dock (vault/owner-approval.mjs), so the owner token alone no longer opens a vault-bound
// dock (C2). Same-user code with the vault unlocked can obtain signatures (C1), and a same-user process
// willing to kill and restart vaultd can still re-pin it (see vault/F4-APPROVAL-OPTIONS.md). The
// child's own re-check (verifyHandoff) guards the daemon->child config handoff in a 0700 temp dir; it
// is not an independent trust anchor.
import { canonicalJson, sha256hex } from './primitives.mjs';
import { verifyOwnerSignature, ownerKeysFp } from './vault.mjs';

export const DOCK_PROFILE_CONTEXT = 'airlock-dock-profile/v1';
const NAME = /^[A-Za-z0-9._-]{1,64}$/;

export function dockProfileDigest(profile) { return sha256hex(Buffer.from(canonicalJson(profile))); }
export function dockProfilePayload({ name, profile }) {
  return canonicalJson({ schema: 'scripture-armor.dock-profile-authorization/1', name, profileSha256: dockProfileDigest(profile) });
}

/** Owner signs one named profile. Needs an UNLOCKED session and grant(action 'owner-sign', purpose DOCK_PROFILE_CONTEXT). */
export function authorizeDockProfile(session, { name, profile, grant }) {
  if (!NAME.test(name || '')) throw Error('dock-profile-invalid: name');
  const payload = dockProfilePayload({ name, profile });
  const { sig, ownerFp } = session.ownerSign({ context: DOCK_PROFILE_CONTEXT, payload: Buffer.from(payload), grant });
  return { ownerFp, payload, sig };
}

/** Verify against the CURRENT owner keys ({ed25519, mldsa65, fp, revokedFps}). Never throws. */
export function verifyDockProfile({ name, profile, authorization }, keys) {
  if (!authorization || typeof authorization.payload !== 'string' || !authorization.sig) return { ok: false, reason: 'dock-profile-unsigned' };
  if ((keys.revokedFps || []).includes(authorization.ownerFp)) return { ok: false, reason: 'owner-key-revoked' };
  if (authorization.ownerFp !== keys.fp) return { ok: false, reason: 'owner-key-unknown' };
  let expected;
  try { expected = dockProfilePayload({ name, profile }); } catch { return { ok: false, reason: 'dock-profile-not-canonical' }; }
  if (expected !== authorization.payload) return { ok: false, reason: 'dock-profile-mismatch' };
  if (!verifyOwnerSignature(keys, DOCK_PROFILE_CONTEXT, Buffer.from(authorization.payload), authorization.sig)) return { ok: false, reason: 'bad-signature' };
  return { ok: true };
}

/**
 * vaultd's gate for dock-open. getOwnerKeys: null when this identity has NO vault (legacy mode, the
 * profile is used as before and labelled unsigned); otherwise a function returning the pinned owner
 * public keys (throws if the vault is rolled back / tampered -> the dock is refused, fail closed).
 */
export function dockProfileGate({ policy, name, getOwnerKeys }) {
  const profile = policy?.airlock?.profiles?.[name];
  if (!profile) return { ok: false, reason: 'unknown-profile' };
  if (!getOwnerKeys) return { ok: true, mode: 'legacy-unsigned', profile, authorization: null, ownerKeys: null };
  let keys;
  try { keys = getOwnerKeys(); } catch (e) { return { ok: false, reason: `vault-unavailable:${String(e.message).slice(0, 120)}` }; }
  const authorization = policy?.airlock?.profile_authorizations?.[name] || null;
  const v = verifyDockProfile({ name, profile, authorization }, keys);
  if (!v.ok) return { ok: false, reason: v.reason };
  return { ok: true, mode: 'vault-owner-signed', profile, authorization, ownerKeys: { ed25519: keys.ed25519, mldsa65: keys.mldsa65, fp: keys.fp } };
}

/**
 * The airlock child's re-check of its session config: the profile it is about to enforce is the one
 * the owner signed, and the handed-over public keys hash to the named owner fingerprint.
 */
export function verifyHandoff({ profileName, profile, authorization, ownerKeys, requireSigned = false }) {
  if (!authorization) return requireSigned ? { ok: false, reason: 'handoff-dock-profile-unsigned' } : { ok: true, mode: 'legacy-unsigned' };
  if (!ownerKeys || ownerKeysFp(ownerKeys) !== ownerKeys.fp || ownerKeys.fp !== authorization.ownerFp) return { ok: false, reason: 'handoff-owner-keys-mismatch' };
  const v = verifyDockProfile({ name: profileName, profile, authorization }, { ...ownerKeys, revokedFps: [] });
  return v.ok ? { ok: true, mode: 'vault-owner-signed' } : { ok: false, reason: `handoff-${v.reason}` };
}
