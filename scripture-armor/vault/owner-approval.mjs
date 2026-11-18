// Vault identity binding + owner approval for vaultd dock-open (security review F-4 / C2, 2026-11-17).
//
// THE PROBLEM (F-4 + C2): vaultd verified dock profiles against the owner keys of WHATEVER vault +
// checkpoint pair was on disk, and approved a dock on possession of the per-serve owner token, a 0600
// file any same-user process can read. A same-user process could therefore swap in its own vault,
// sign a permissive profile with its own owner keys and approve the dock with the token, the real
// vault LOCKED and its passphrase never needed.
//
// WHAT THIS MODULE ADDS (software tier, testable without a user at the keyboard or code signing):
//  1. A VAULT IDENTITY BINDING. The owner binds this Armor identity to one vault ONCE, with the vault
//     passphrase: an owner signature (Ed25519 AND ML-DSA-65) over {identity signFp, vaultId, owner
//     public keys, approval provider, daemon nonce}. vaultd stores it in <identity>/vault-binding.json
//     under an HMAC tag keyed from the identity, and PINS it in memory at serve start. Every dock-open
//     and every dock approval checks the on-disk vault against the pin; a different vault id or owner
//     key (a swap), or a vanished vault, refuses the dock, logs an incident, records it in the binding
//     file and keeps docks refused (sticky) until the owner re-confirms with the passphrase. A live
//     daemon never re-pins to a different vault over its socket: replacing the bound vault needs the
//     daemon stopped (vaultd.mjs vault-bind --offline --replace <old vault id>).
//  2. OWNER APPROVAL BY OWNER SIGNATURE. When the identity has a bound vault, a dock approval needs,
//     in addition to the owner token, a fresh owner signature by the PINNED owner keys over the exact
//     request (request id, daemon challenge, profile name + digest, vault id). Producing it needs the
//     real vault and its passphrase (user knowledge); the passphrase never reaches the daemon. The
//     token alone, or a signature from any other vault, is refused.
//  3. PLUGGABLE STRONGER PROVIDERS, FAIL CLOSED. The binding names the approval provider. Only
//     'owner-signature' is implemented. 'macos-user-presence' (LocalAuthentication / SE key with
//     .userPresence in a code-signed helper) and 'peer-codesign' (LOCAL_PEERPID + code requirement)
//     need a signed helper and a user at the keyboard; selecting them refuses every dock approval
//     until they are built. There is no token-only provider for a bound vault (no downgrade).
//
// HONEST LIMITS (macOS same-user boundary): everything here is user-owned files and a user-owned Node
// process. A same-user attacker that is willing to KILL vaultd can rewrite vault-binding.json (the
// HMAC key derives from identity.json, which it can read), restart vaultd and then approve docks with
// its own vault; it can also simply edit vaultd.mjs / node (review C1). It can capture the passphrase
// by wrapping the CLI it types into (user-writable code/PATH), and it can read a running vaultd's
// memory only where the OS lets it debug a non-hardened process. What it can no longer do is the
// SILENT, LIVE swap the review reproduced: with vaultd running, a token + its own vault gets nothing,
// and the swap is recorded. Real protection needs a pin outside same-user write reach (Keychain item
// with an ACL / data-protection keychain access group, or an SE key with .userPresence in a signed
// helper) — owner decisions listed in vault/F4-APPROVAL-OPTIONS.md.
// UPDATE (D1(b), vault/root-pin.mjs): with an admin-installed ROOT-OWNED pin, vaultd enforces the root pin instead
// of trusting this same-user file (the binding must agree with it), which closes the restart-and-forge and the
// delete-and-restart paths on a root-owned install. Without a root pin the limit above still holds.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { canonicalJson, hkdf } from './primitives.mjs';
import { verifyOwnerSignature, ownerKeysFp } from './vault.mjs';
import { atomicWrite } from './checkpoint.mjs';
import { dockProfileDigest } from './airlock-profiles.mjs';

export const BINDING_CONTEXT = 'vaultd-vault-binding/v1';
export const DOCK_APPROVAL_CONTEXT = 'airlock-dock-approval/v1';
const BINDING_SCHEMA = 'scripture-armor.vaultd-vault-binding/1';
const BINDING_FILE_SCHEMA = 'scripture-armor.vaultd-vault-binding-file/1';
const APPROVAL_SCHEMA = 'scripture-armor.dock-approval/1';
const BIND_FRESH_MS = 5 * 60_000;
const HEX = (n) => new RegExp(`^[0-9a-f]{${n}}$`);

/**
 * Approval providers. verify() never throws. Only 'owner-signature' is implemented; the OS-backed ones
 * are declared so a binding can select them, and they refuse (fail closed) until they are built.
 */
export const APPROVAL_PROVIDERS = Object.freeze({
  'owner-signature': Object.freeze({
    available: true,
    describe: 'owner signature (Ed25519 + ML-DSA-65) by the pinned vault owner keys over the exact request; needs the vault passphrase (user knowledge); software tier',
  }),
  'macos-user-presence': Object.freeze({
    available: false,
    describe: 'LocalAuthentication / Secure Enclave key with .userPresence in a code-signed helper — NOT BUILT (needs signing identity + a user at the keyboard to test)',
  }),
  'peer-codesign': Object.freeze({
    available: false,
    describe: 'owner socket peer check (LOCAL_PEERPID + code-signing requirement of the approving process) — NOT BUILT (needs signed approver binaries)',
  }),
});

export function bindingPath(identityDir) { return path.join(identityDir, 'vault-binding.json'); }

/** HMAC key for the binding file, derived from the identity's seal private key (base64url). */
export function bindingTagKey(sealPrivB64url) {
  return hkdf(Buffer.from(String(sealPrivB64url), 'base64url'), { salt: Buffer.from('scripture-armor/vault-binding'), label: 'scripture-armor/vault-binding/tag/v1' });
}

function validKeys(k) { return k && typeof k.ed25519 === 'string' && typeof k.mldsa65 === 'string'; }

function validBody(b) {
  return b && b.schema === BINDING_SCHEMA && HEX(32).test(b.vaultId || '') && HEX(64).test(b.ownerFp || '')
    && validKeys(b.ownerKeys) && typeof b.identitySignFp === 'string' && b.identitySignFp.length > 0
    && Object.hasOwn(APPROVAL_PROVIDERS, b.approval) && Number.isSafeInteger(b.boundAtMs)
    && typeof b.nonce === 'string' && HEX(32).test(b.nonce);
}

/**
 * Owner side (CLI, vault UNLOCKED): sign a binding of this identity to this vault.
 * grant: session.authorize({ action: 'owner-sign', purpose: BINDING_CONTEXT, passphrase }).
 */
export function signBinding(session, { identitySignFp, nonce, approval = 'owner-signature', grant, now = Date.now }) {
  const st = session.status();
  const keys = session.ownerPublicKeys();
  const body = {
    schema: BINDING_SCHEMA, identitySignFp, vaultId: st.vaultId, ownerFp: keys.fp,
    ownerKeys: { ed25519: keys.ed25519, mldsa65: keys.mldsa65 }, approval, boundAtMs: now(), nonce,
  };
  if (!validBody(body)) throw Error('binding-invalid: body');
  const { sig } = session.ownerSign({ context: BINDING_CONTEXT, payload: Buffer.from(canonicalJson(body)), grant });
  return { body, sig };
}

/** Self-consistency of a signed binding (owner keys hash to ownerFp, signature by those keys). */
export function verifyBindingSignature(binding) {
  if (!binding || !validBody(binding.body) || !binding.sig) return { ok: false, reason: 'binding-malformed' };
  const { body, sig } = binding;
  if (ownerKeysFp(body.ownerKeys) !== body.ownerFp) return { ok: false, reason: 'binding-owner-fp-mismatch' };
  let ok = false;
  try { ok = verifyOwnerSignature(body.ownerKeys, BINDING_CONTEXT, Buffer.from(canonicalJson(body)), sig); } catch { ok = false; }
  return ok ? { ok: true } : { ok: false, reason: 'binding-bad-signature' };
}

/**
 * Daemon side: is this signed binding a valid proposal for THIS identity and the vault currently on
 * disk (current = { vaultId, ownerFp }), fresh against the daemon-issued nonce?
 */
export function verifyBindingProposal(binding, { identitySignFp, current, nonce, now = Date.now }) {
  const s = verifyBindingSignature(binding);
  if (!s.ok) return s;
  const { body } = binding;
  if (body.identitySignFp !== identitySignFp) return { ok: false, reason: 'binding-wrong-identity' };
  if (!nonce || body.nonce !== nonce) return { ok: false, reason: 'binding-stale-nonce' };
  if (Math.abs(now() - body.boundAtMs) > BIND_FRESH_MS) return { ok: false, reason: 'binding-stale' };
  if (!current || body.vaultId !== current.vaultId || body.ownerFp !== current.ownerFp) return { ok: false, reason: 'binding-not-the-vault-on-disk' };
  return { ok: true };
}

function fileTag(key, rec) {
  return crypto.createHmac('sha256', key).update(canonicalJson({ schema: rec.schema, binding: rec.binding, incidents: rec.incidents })).digest('hex');
}

/** Write the binding file (atomic, 0600). incidents: [{kind, at, detail, resolvedAt|null}]. */
export function writeBindingFile(file, { binding, incidents = [] }, key) {
  const rec = { schema: BINDING_FILE_SCHEMA, binding, incidents };
  rec.tag = fileTag(key, rec);
  atomicWrite(file, `${JSON.stringify(rec, null, 2)}\n`);
  return rec;
}

/** -> { state:'absent' } | { state:'invalid', reason } | { state:'ok', binding, incidents }. Never throws. */
export function readBindingFile(file, key, { identitySignFp } = {}) {
  let raw;
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile()) return { state: 'invalid', reason: 'not-a-regular-file' };
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) { return e.code === 'ENOENT' ? { state: 'absent' } : { state: 'invalid', reason: `unreadable:${e.code}` }; }
  let rec;
  try { rec = JSON.parse(raw); } catch { return { state: 'invalid', reason: 'unparseable' }; }
  if (!rec || rec.schema !== BINDING_FILE_SCHEMA || !Array.isArray(rec.incidents) || typeof rec.tag !== 'string') return { state: 'invalid', reason: 'malformed' };
  let tagOk = false;
  try { const want = Buffer.from(fileTag(key, rec), 'hex'); const got = Buffer.from(rec.tag, 'hex'); tagOk = got.length === want.length && crypto.timingSafeEqual(got, want); } catch {}
  if (!tagOk) return { state: 'invalid', reason: 'tag-mismatch (vault-binding.json altered outside vaultd)' };
  const s = verifyBindingSignature(rec.binding);
  if (!s.ok) return { state: 'invalid', reason: s.reason };
  if (identitySignFp && rec.binding.body.identitySignFp !== identitySignFp) return { state: 'invalid', reason: 'binding-wrong-identity' };
  return { state: 'ok', binding: rec.binding, incidents: rec.incidents };
}

/** Compare the vault on disk (or its absence: current = null) with the pin. */
export function checkVaultAgainstPin(pin, current) {
  if (!current) return { ok: false, reason: 'vault-missing', detail: `bound vault ${pin.vaultId} is absent or unreadable` };
  if (current.vaultId !== pin.vaultId) return { ok: false, reason: 'vault-identity-mismatch', detail: `vault id ${current.vaultId} is not the bound vault ${pin.vaultId}` };
  if (current.ownerFp !== pin.ownerFp) return { ok: false, reason: 'vault-identity-mismatch', detail: `owner key ${current.ownerFp.slice(0, 16)}… is not the bound owner key ${pin.ownerFp.slice(0, 16)}…` };
  return { ok: true };
}

/** The exact bytes the owner signs to approve ONE pending dock request. */
export function dockApprovalPayload({ requestId, challenge, profileName, profile, vaultId, ownerFp }) {
  return canonicalJson({ schema: APPROVAL_SCHEMA, requestId, challenge, profileName, profileSha256: dockProfileDigest(profile), vaultId, ownerFp });
}

/**
 * Owner side (CLI, vault UNLOCKED): approve one pending dock request as listed by the owner channel
 * ({ id, approval_challenge, profile, profile_body }). grant purpose: DOCK_APPROVAL_CONTEXT.
 */
export function signDockApproval(session, { requestId, challenge, profileName, profile, grant }) {
  const st = session.status();
  const payload = dockApprovalPayload({ requestId, challenge, profileName, profile, vaultId: st.vaultId, ownerFp: st.ownerFp });
  const { sig, ownerFp } = session.ownerSign({ context: DOCK_APPROVAL_CONTEXT, payload: Buffer.from(payload), grant });
  return { provider: 'owner-signature', ownerFp, payload, sig };
}

/** Daemon side. pin = binding body. request = { id, challenge, profileName, profile }. Never throws. */
export function verifyDockApproval(approval, { pin, request }) {
  const provider = APPROVAL_PROVIDERS[pin?.approval];
  if (!provider) return { ok: false, reason: 'approval-provider-unknown' };
  if (!provider.available) return { ok: false, reason: `approval-provider-unavailable:${pin.approval}` };
  if (!approval || typeof approval !== 'object') return { ok: false, reason: 'owner-approval-required' };
  if (approval.provider !== pin.approval) return { ok: false, reason: 'approval-provider-mismatch' };
  if (approval.ownerFp !== pin.ownerFp) return { ok: false, reason: 'approval-not-by-bound-owner' };
  let expected;
  try { expected = dockApprovalPayload({ requestId: request.id, challenge: request.challenge, profileName: request.profileName, profile: request.profile, vaultId: pin.vaultId, ownerFp: pin.ownerFp }); } catch { return { ok: false, reason: 'approval-payload-invalid' }; }
  if (approval.payload !== expected) return { ok: false, reason: 'approval-payload-mismatch' };
  let ok = false;
  try { ok = verifyOwnerSignature(pin.ownerKeys, DOCK_APPROVAL_CONTEXT, Buffer.from(approval.payload), approval.sig); } catch { ok = false; }
  return ok ? { ok: true } : { ok: false, reason: 'approval-bad-signature' };
}

// ------------------------------------------------------------------------------- OWNER ACTS (C2, 2026-11-17)
// The OroSolu demo (s5) reproduced C2: a same-user process read the owner token and approved its OWN unwrap. Every
// owner act that releases or changes something — an unwrap / activation / recovery APPROVAL, revoke, revoke-grant,
// clear-anomaly — now needs, besides the token, a passphrase-backed owner signature by the PINNED vault keys over
// the exact request and a single-use daemon nonce (owner-act-challenge). The token alone, the token plus the
// attacker's own vault, or a replayed signature are refused. Dock approvals keep their own per-request challenge
// (signDockApproval above). Honest limit: an attacker that captures the passphrase, or patches user-writable code
// (C1), defeats this; the root-owned install + root pin (vault/root-pin.mjs) closes the code-patching path only.
export const OWNER_ACT_CONTEXT = 'vaultd-owner-act/v1';
export const SIGNED_OWNER_ACTS = Object.freeze(['approve', 'revoke', 'revoke-grant', 'clear-anomaly']);
const OWNER_ACT_SCHEMA = 'scripture-armor.owner-act/1';
const OWNER_ACT_STRIP = new Set(['cmd', 'owner_token', 'owner_act', 'owner_approval']);

/** The request fields that define the act (everything but the command and the authenticators), JSON-normalised. */
export function ownerActParams(req) {
  const o = {};
  for (const k of Object.keys(req || {}).sort()) if (!OWNER_ACT_STRIP.has(k) && req[k] !== undefined) o[k] = req[k];
  return JSON.parse(JSON.stringify(o));
}
export function ownerActPayload({ act, params, nonce, identitySignFp, vaultId, ownerFp }) {
  return canonicalJson({ schema: OWNER_ACT_SCHEMA, act, params, nonce, identitySignFp, vaultId, ownerFp });
}
/** Owner side (CLI, vault UNLOCKED). grant purpose: OWNER_ACT_CONTEXT. */
export function signOwnerAct(session, { act, params, nonce, identitySignFp, grant }) {
  const st = session.status();
  const payload = ownerActPayload({ act, params: ownerActParams(params), nonce, identitySignFp, vaultId: st.vaultId, ownerFp: st.ownerFp });
  const { sig, ownerFp } = session.ownerSign({ context: OWNER_ACT_CONTEXT, payload: Buffer.from(payload), grant });
  return { provider: 'owner-signature', nonce, ownerFp, payload, sig };
}
/** Daemon side. pin = effective pin body. Never throws. The caller consumes the nonce BEFORE calling (replay). */
export function verifyOwnerAct(ownerAct, { pin, act, params, nonce, identitySignFp }) {
  const provider = APPROVAL_PROVIDERS[pin?.approval];
  if (!provider) return { ok: false, reason: 'approval-provider-unknown' };
  if (!provider.available) return { ok: false, reason: `approval-provider-unavailable:${pin.approval}` };
  if (!ownerAct || typeof ownerAct !== 'object') return { ok: false, reason: 'owner-approval-required' };
  if (ownerAct.provider !== pin.approval) return { ok: false, reason: 'approval-provider-mismatch' };
  if (ownerAct.ownerFp !== pin.ownerFp) return { ok: false, reason: 'approval-not-by-bound-owner' };
  let expected;
  try { expected = ownerActPayload({ act, params: ownerActParams(params), nonce, identitySignFp, vaultId: pin.vaultId, ownerFp: pin.ownerFp }); } catch { return { ok: false, reason: 'approval-payload-invalid' }; }
  if (ownerAct.payload !== expected) return { ok: false, reason: 'approval-payload-mismatch' };
  let ok = false;
  try { ok = verifyOwnerSignature(pin.ownerKeys, OWNER_ACT_CONTEXT, Buffer.from(ownerAct.payload), ownerAct.sig); } catch { ok = false; }
  return ok ? { ok: true } : { ok: false, reason: 'approval-bad-signature' };
}
