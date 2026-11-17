// The vault identity PIN store (security review F-4 / C2, 2026-11-17).
//
// The pin {identity signFp, vaultId, owner keys + fp, recovery keys + fp, approval provider, epoch} is the
// authority vaultd and the owner CLI check the vault on disk against. It lives OUTSIDE same-user write reach:
// in the macOS Keychain, in an item only the native helper vault/keychain-pin/sa-vault-pin-helper may read,
// change or delete, and the helper itself refuses every change that is not approved by the CURRENTLY pinned
// keys (owner signature, recovery-words signature, or an owner-key rotation statement signed inside the
// vault). This module builds the exact bytes the helper verifies and talks to it (spawn, JSON on
// stdin/stdout). It never falls back: an unavailable store is { ok:false } and callers fail closed.
//
// Backends:
//   keychain-data-protection  (DEFAULT, production target) the data-protection keychain with a
//        keychain-access-groups entitlement. Needs a Developer ID signed helper + provisioning profile; an
//        ad-hoc signed helper gets errSecMissingEntitlement (-34018) and the store is UNAVAILABLE.
//   keychain-file:<path>      TEST: the same helper against a throwaway legacy keychain FILE (item ACL = the
//        helper's code identity). SCRIPTURE_ARMOR_TEST_PIN_STORE=1 required; refused in a packaged build.
//   test-file:<dir>           TEST: a JSON file per identity, the helper's checks re-implemented in Node. Same-
//        user writable, so it protects nothing; it exists for unit tests. Same gate as keychain-file.
// Selection: SCRIPTURE_ARMOR_PIN_STORE (unset = production default). Honest limit (review C1): in a SOURCE
// install the environment and this file are same-user writable, so a same-user attacker that restarts vaultd
// can also point it elsewhere; the packaged build refuses the test backends in code.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { transcript, u64 } from './primitives.mjs';
import { ownerKeysFp, recoveryKeysFp, verifyOwnerSignature, OWNER_ROTATION_CONTEXT, ownerRotationPayload } from './vault.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PIN_SCHEMA = 'scripture-armor.vault-pin/1';
export const PIN_CONTEXTS = Object.freeze({ init: 'keychain-pin-init/v1', owner: 'keychain-pin-repin/v1', recovery: 'keychain-pin-recovery/v1', rotation: OWNER_ROTATION_CONTEXT });
export const PIN_PROVIDERS = Object.freeze(['owner-signature', 'macos-user-presence', 'peer-codesign']);
export const HELPER_NAME = 'sa-vault-pin-helper';
export const DEFAULT_HELPER = path.join(HERE, 'keychain-pin', HELPER_NAME);
/** Production access group. NOT PROVISIONED: the owner must supply TEAMID + a provisioning profile. */
export const PRODUCTION_ACCESS_GROUP = null;

const HEX = (n) => new RegExp(`^[0-9a-f]{${n}}$`);
const b64 = (s) => Buffer.from(String(s), 'base64');

/** A pin from a vault's public state. vault = openVault(...) handle (LOCKED is enough). */
export function pinFromVault({ identitySignFp, vault, provider = 'owner-signature', epoch = 1 }) {
  const st = vault.status();
  const k = vault.ownerPublicKeys();
  const r = vault.recoveryPublicKeys?.() || null;
  return {
    schema: PIN_SCHEMA, identitySignFp, vaultId: st.vaultId, ownerFp: k.fp, ownerKeys: { ed25519: k.ed25519, mldsa65: k.mldsa65 },
    recoveryFp: r ? r.fp : '', recoveryKeys: r ? { ed25519: r.ed25519, mldsa65: r.mldsa65 } : null, provider, epoch,
  };
}

/** Self-consistency, exactly as the helper checks it. -> null | reason */
export function pinProblem(p) {
  if (!p || p.schema !== PIN_SCHEMA) return 'schema';
  if (typeof p.identitySignFp !== 'string' || !p.identitySignFp || p.identitySignFp.length > 256) return 'identity';
  if (!HEX(32).test(p.vaultId || '') || !HEX(64).test(p.ownerFp || '')) return 'ids';
  if (!p.ownerKeys || ownerKeysFp(p.ownerKeys) !== p.ownerFp) return 'owner-keys';
  if (!PIN_PROVIDERS.includes(p.provider)) return 'provider';
  if (!Number.isSafeInteger(p.epoch) || p.epoch < 1) return 'epoch';
  if (p.recoveryFp) { if (!HEX(64).test(p.recoveryFp) || !p.recoveryKeys || recoveryKeysFp(p.recoveryKeys) !== p.recoveryFp) return 'recovery-keys'; }
  else if (p.recoveryKeys) return 'recovery-keys';
  return null;
}

/** = helper Pin.digest */
export function pinDigest(p) {
  return crypto.createHash('sha256').update(transcript('scripture-armor/vault-pin/v1',
    p.identitySignFp, p.vaultId, p.ownerFp, b64(p.ownerKeys.ed25519), b64(p.ownerKeys.mldsa65),
    p.recoveryFp || '', p.recoveryKeys ? b64(p.recoveryKeys.ed25519) : Buffer.alloc(0), p.recoveryKeys ? b64(p.recoveryKeys.mldsa65) : Buffer.alloc(0),
    p.provider, u64(p.epoch))).digest();
}
export const initPayload = (pin, nonceHex) => transcript('scripture-armor/vault-pin/init/v1', pinDigest(pin), Buffer.from(nonceHex, 'hex'));
/** cmd 'repin' | 'remove'; kind 'owner' | 'recovery'; curDigestHex from the helper (get/challenge). */
export function repinPayload({ cmd = 'repin', kind, curDigestHex, newPin = null, nonceHex }) {
  return transcript('scripture-armor/vault-pin/repin/v1', cmd, kind, Buffer.from(curDigestHex, 'hex'), newPin ? pinDigest(newPin) : Buffer.alloc(32), Buffer.from(nonceHex, 'hex'));
}

// ------------------------------------------------------------------------------------- backend selection
export function packagedBuild(root = path.join(HERE, '..')) {
  return /\.app\/Contents\//.test(root + '/') || fs.existsSync(path.join(root, 'BUNDLE.json'));
}
// OWNER HOLD (2026-11-17, see proofs/.../KEYCHAIN-PROMPT-INCIDENT-2026-11-17.md): every Keychain-backed store is
// SUSPENDED. A test run of the attacker client made securityd show a SecurityAgent prompt despite
// SecKeychainSetUserInteractionAllowed(false), and the data-protection path reached the owner's real per-user
// keychain service (refused -34018). Until the owner lifts the hold, the helper is never spawned: both
// keychain-data-protection and keychain-file resolve to 'unavailable' (fail closed), and there is NO env switch to
// re-enable them; lifting the hold is a reviewed code change to this constant. test-file is unaffected.
export const KEYCHAIN_OPERATIONS_SUSPENDED = true;
const SUSPENDED = { kind: 'unavailable', reason: 'keychain-operations-suspended: owner hold after the 2026-11-17 prompt incident; the pin helper is not spawned' };

/** -> { kind, describe, ...ops } | { kind:'unavailable', reason }. Never throws. */
export function selectPinStore({ env = process.env, root } = {}) {
  const spec = env.SCRIPTURE_ARMOR_PIN_STORE || 'keychain-data-protection';
  if (KEYCHAIN_OPERATIONS_SUSPENDED && (spec === 'keychain-data-protection' || spec.startsWith('keychain-file:'))) return SUSPENDED;
  if (spec === 'keychain-data-protection') {
    const args = ['--backend', 'data-protection', ...(PRODUCTION_ACCESS_GROUP ? ['--access-group', PRODUCTION_ACCESS_GROUP] : [])];
    return helperStore({ helper: DEFAULT_HELPER, args, env: {}, describe: 'keychain-data-protection' });
  }
  const testOk = env.SCRIPTURE_ARMOR_TEST_PIN_STORE === '1';
  if (packagedBuild(root)) return { kind: 'unavailable', reason: `test-pin-store-refused: ${spec.split(':')[0]} is a test backend and is refused in a packaged build` };
  if (!testOk) return { kind: 'unavailable', reason: `test-pin-store-refused: ${spec.split(':')[0]} needs SCRIPTURE_ARMOR_TEST_PIN_STORE=1 (tests only)` };
  if (spec.startsWith('keychain-file:')) {
    const kc = spec.slice('keychain-file:'.length);
    if (!path.isAbsolute(kc)) return { kind: 'unavailable', reason: 'keychain-file: absolute path required' };
    const helper = env.SCRIPTURE_ARMOR_PIN_HELPER || DEFAULT_HELPER;
    return helperStore({ helper, args: ['--backend', 'keychain-file', '--keychain', kc], env: { SA_PIN_KEYCHAIN_PASSWORD: env.SCRIPTURE_ARMOR_PIN_KEYCHAIN_PASSWORD || '' }, describe: `keychain-file:${kc}` });
  }
  if (spec.startsWith('test-file:')) {
    const dir = spec.slice('test-file:'.length);
    if (!path.isAbsolute(dir)) return { kind: 'unavailable', reason: 'test-file: absolute path required' };
    return testFileStore(dir);
  }
  return { kind: 'unavailable', reason: `unknown pin store: ${spec}` };
}

function helperStore({ helper, args, env, describe }) {
  const call = (req) => new Promise((resolve) => {
    if (KEYCHAIN_OPERATIONS_SUSPENDED) { resolve({ ok: false, error: 'keychain-operations-suspended' }); return; } // second lock: never spawn
    if (!fs.existsSync(helper)) { resolve({ ok: false, error: 'pin-helper-missing', detail: `${helper} is not built (node vault/keychain-pin/build-helper.mjs)` }); return; }
    const child = execFile(helper, args, { env: { PATH: '/usr/bin:/bin', ...env }, timeout: 20000, maxBuffer: 1 << 20 }, (err, stdout) => {
      let j = null; try { j = JSON.parse(String(stdout).trim().split('\n').at(-1)); } catch {}
      if (j && typeof j.ok === 'boolean') resolve(j);
      else resolve({ ok: false, error: 'pin-helper-failed', detail: String(err?.message || 'no output').slice(0, 200) });
    });
    child.stdin.end(JSON.stringify(req));
  });
  return {
    kind: 'helper', describe,
    probe: () => call({ cmd: 'probe' }),
    createKeychain: () => call({ cmd: 'create-keychain' }),
    get: (identity) => call({ cmd: 'get', identity }),
    challenge: (identity) => call({ cmd: 'challenge', identity }),
    init: (identity, { pin, nonce, sig }) => call({ cmd: 'init', identity, pin, nonce, sig }),
    repin: (identity, { pin, kind, nonce, sig }) => call({ cmd: 'repin', identity, pin, kind, nonce, sig }),
    remove: (identity, { kind, nonce, sig }) => call({ cmd: 'remove', identity, kind, nonce, sig }),
    rotate: (identity, rotation) => call({ cmd: 'rotate', identity, rotation }),
  };
}

// TEST-ONLY: same checks as the helper, state in a same-user JSON file (protects nothing).
function testFileStore(dir) {
  const file = (identity) => path.join(dir, `pin-${crypto.createHash('sha256').update(identity).digest('hex').slice(0, 32)}.json`);
  const load = (identity) => { try { return JSON.parse(fs.readFileSync(file(identity), 'utf8')); } catch { return {}; } };
  const save = (identity, st) => { fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); fs.writeFileSync(file(identity), JSON.stringify(st), { mode: 0o600 }); };
  const refuse = (error, detail) => ({ ok: false, error, ...(detail ? { detail } : {}) });
  const consume = (identity, st, given) => {
    const n = st.nonce; delete st.nonce; save(identity, st);
    if (!n) return refuse('nonce-missing');
    if (given !== n.nonce) return refuse('nonce-mismatch');
    if (Date.now() > n.expiresAtMs) return refuse('nonce-expired');
    return null;
  };
  const get = async (identity) => { const st = load(identity); return st.pin ? { ok: true, state: 'present', pin: st.pin, digest: pinDigest(st.pin).toString('hex'), store: { backend: 'test-file' } } : { ok: true, state: 'absent', store: { backend: 'test-file' } }; };
  return {
    kind: 'test-file', describe: `test-file:${dir}`,
    probe: async () => ({ ok: true, store: { backend: 'test-file' } }),
    createKeychain: async () => ({ ok: true }),
    get,
    challenge: async (identity) => { const st = load(identity); st.nonce = { nonce: crypto.randomBytes(16).toString('hex'), expiresAtMs: Date.now() + 300_000 }; save(identity, st); return { ok: true, nonce: st.nonce.nonce, state: st.pin ? 'present' : 'absent', digest: st.pin ? pinDigest(st.pin).toString('hex') : null, epoch: st.pin?.epoch ?? null }; },
    init: async (identity, { pin, nonce, sig }) => {
      const st = load(identity);
      if (st.pin) return refuse('pin-exists');
      const bad = consume(identity, st, nonce); if (bad) return bad;
      if (pinProblem(pin) || pin.identitySignFp !== identity || pin.epoch !== 1) return refuse('pin-invalid');
      if (!verifyOwnerSignature(pin.ownerKeys, PIN_CONTEXTS.init, initPayload(pin, nonce), sig)) return refuse('approval-bad-signature');
      st.pin = pin; save(identity, st); return { ok: true, pinned: 'new', digest: pinDigest(pin).toString('hex'), epoch: 1 };
    },
    repin: async (identity, { pin, kind, nonce, sig }) => applyChange(identity, 'repin', { pin, kind, nonce, sig }),
    remove: async (identity, { kind, nonce, sig }) => applyChange(identity, 'remove', { kind, nonce, sig }),
    rotate: async (identity, r) => {
      const st = load(identity); const cur = st.pin;
      if (!cur) return refuse('pin-absent');
      if (!r || r.vaultId !== cur.vaultId || r.fromFp !== cur.ownerFp) return refuse('rotation-not-from-pinned-keys');
      if (ownerKeysFp(r.toKeys) !== r.toFp) return refuse('rotation-invalid');
      if (!verifyOwnerSignature(cur.ownerKeys, OWNER_ROTATION_CONTEXT, ownerRotationPayload(r), r.sig)) return refuse('approval-bad-signature');
      st.pin = { ...cur, ownerFp: r.toFp, ownerKeys: { ed25519: r.toKeys.ed25519, mldsa65: r.toKeys.mldsa65 }, epoch: cur.epoch + 1 }; save(identity, st);
      return { ok: true, pinned: 'rotated', digest: pinDigest(st.pin).toString('hex'), epoch: st.pin.epoch };
    },
  };
  function applyChange(identity, cmd, { pin, kind, nonce, sig }) {
    const st = load(identity); const cur = st.pin;
    if (!cur) return refuse('pin-absent');
    const bad = consume(identity, st, nonce); if (bad) return bad;
    if (kind !== 'owner' && kind !== 'recovery') return refuse('approval-kind-invalid');
    if (cmd === 'repin') { if (pinProblem(pin) || pin.identitySignFp !== identity) return refuse('pin-invalid'); if (pin.epoch !== cur.epoch + 1) return refuse('pin-epoch-invalid'); }
    const payload = repinPayload({ cmd, kind, curDigestHex: pinDigest(cur).toString('hex'), newPin: cmd === 'repin' ? pin : null, nonceHex: nonce });
    const keys = kind === 'owner' ? cur.ownerKeys : cur.recoveryKeys;
    if (!keys) return refuse('recovery-not-pinned');
    if (!verifyOwnerSignature(keys, PIN_CONTEXTS[kind], payload, sig)) return refuse('approval-bad-signature');
    if (cmd === 'remove') { delete st.pin; save(identity, st); return { ok: true, removed: true, approval: kind }; }
    st.pin = pin; save(identity, st); return { ok: true, pinned: 'replaced', approval: kind, digest: pinDigest(pin).toString('hex'), epoch: pin.epoch };
  }
}

// ------------------------------------------------------------------------------------- owner-side flows
/** Sign the init self-approval with an UNLOCKED session opened UNPINNED (first use). */
export function signPinInit(session, { pin, nonce, grant }) {
  return session.ownerSign({ context: PIN_CONTEXTS.init, payload: initPayload(pin, nonce), grant }).sig;
}
/** Owner approval of a repin/remove with the CURRENTLY pinned vault (session opened with the current pin). */
export function signPinChange(session, { cmd = 'repin', curDigestHex, newPin, nonce, grant }) {
  return session.ownerSign({ context: PIN_CONTEXTS.owner, payload: repinPayload({ cmd, kind: 'owner', curDigestHex, newPin, nonceHex: nonce }), grant }).sig;
}
export function pinSummary(p) { return p ? { vault_id: p.vaultId, owner_fp: p.ownerFp, recovery_fp: p.recoveryFp || null, provider: p.provider, epoch: p.epoch, digest: pinDigest(p).toString('hex') } : null; }
