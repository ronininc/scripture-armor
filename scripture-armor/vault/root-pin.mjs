// ROOT-OWNED vault pin (security review F-4 / C2, decision D1(b); 2026-11-17).
//
// THE PROBLEM: the vault binding <identity>/vault-binding.json is a same-user file. A same-user attacker that
// kills vaultd can re-sign it with its own vault (the HMAC key derives from identity.json), or delete vault +
// binding, then restart vaultd. Nothing the user can write can stop that.
//
// WHAT THIS MODULE ADDS: a pin the user CANNOT write. An admin-run install step writes
//   <pin root>/<identity signFp>/vault-pin.json
// into a root-owned directory that no non-root user can write:
//   macOS  /Library/Application Support/ScriptureArmor/pins/<identity signFp>/vault-pin.json
//   Linux  /etc/scripture-armor/pins/<identity signFp>/vault-pin.json
// The pin {identity signFp, identity dir, vault dir, vault id, owner public keys + fp, approval provider,
// epoch} is SIGNED by the pinned vault's owner keys (Ed25519 + ML-DSA-65): the owner signs a REQUEST with the
// vault passphrase as the normal user (vaultd.mjs vault-pin-request), and the admin step (sudo node vaultd.mjs
// vault-pin-install --identity-dir <dir> --expect <code>) only READS the user's files, checks the request
// against the vault on disk and writes the pin. The passphrase never goes through sudo.
//
// ENFORCEMENT: once <pin root>/<identity signFp>/ exists, the identity is PINNED. vaultd (vaultd.mjs) and the
// vault library (openVault) then REFUSE when the pin is missing, invalid (bad signature, wrong identity, not
// root-owned, writable by a non-root user) or does not match the vault on disk. There is no fallback to
// token-only docks (D5: docks require a bound vault anyway). Re-pinning / recovery needs the admin step again.
//
// HONEST LIMITS (read before relying on it):
//  C1  A pin is only as strong as the code that reads it. It helps ONLY when vaultd.mjs, vault/*.mjs and node
//      are themselves root-owned and not user-writable (a root-owned install). In a user-writable install
//      (source checkout, Homebrew prefix owned by the user) a same-user attacker edits the code and the pin
//      is ignored. installProtection() measures this and vaultd reports it.
//  C1' Even with a root-owned install, a same-user attacker can COPY the code to a directory it owns, patch
//      the copy and run it against the owner's identity directory: a pin cannot stop code it does not run.
//      What the root pin guarantees is that the ROOT-INSTALLED vaultd never accepts another vault. Telling a
//      requester which daemon it is talking to needs peer verification (D3) — not built.
//  C2' A same-user attacker still reads identity.json and the owner token; it cannot produce an owner
//      signature by the pinned keys without the vault passphrase.
//  The pin-root override (SCRIPTURE_ARMOR_PIN_ROOT) exists for tests. It is IGNORED when this install is
//  root-protected (the attacker controls the environment of a vaultd it restarts); in an unprotected install
//  the attacker controls the code anyway (C1).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from './primitives.mjs';
import { verifyOwnerSignature, ownerKeysFp } from './vault.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CODE_ROOT = path.resolve(HERE, '..');
export const ROOT_PIN_SCHEMA = 'scripture-armor.vault-root-pin/1';
export const ROOT_PIN_FILE_SCHEMA = 'scripture-armor.vault-root-pin-file/1';
export const ROOT_PIN_REQUEST_SCHEMA = 'scripture-armor.vault-root-pin-request/1';
export const ROOT_PIN_CONTEXT = 'vault-root-pin/v1';
export const ROOT_PIN_FILE = 'vault-pin.json';
export const ROOT_PIN_REQUEST_FILE = 'vault-pin-request.json';
/** Must equal Object.keys(APPROVAL_PROVIDERS) in owner-approval.mjs (asserted by the F-4 test). */
export const ROOT_PIN_APPROVALS = Object.freeze(['owner-signature', 'macos-user-presence', 'peer-codesign']);
const REQUEST_FRESH_MS = 24 * 3600_000;
const MAX_FILE = 64 * 1024;
const HEX = (n) => new RegExp(`^[0-9a-f]{${n}}$`);

export function systemPinRoot(platform = process.platform) {
  if (platform === 'darwin') return '/Library/Application Support/ScriptureArmor/pins';
  if (platform === 'linux') return '/etc/scripture-armor/pins';
  return null;
}

const isRootUser = () => typeof process.getuid === 'function' && process.getuid() === 0;
const rootSafe = (st) => st.uid === 0 && (st.mode & 0o022) === 0;
function describeStat(p, st) { return `${p} (uid ${st.uid}, mode ${(st.mode & 0o7777).toString(8)})`; }

/** Every ancestor of an existing path (realpath'd) must be root-owned and not group/other-writable. */
function chainProblems(p) {
  const out = [];
  let cur;
  try { cur = fs.realpathSync(p); } catch (e) { return [`${p}: ${e.code}`]; }
  for (;;) {
    let st; try { st = fs.lstatSync(cur); } catch (e) { out.push(`${cur}: ${e.code}`); break; }
    if (!rootSafe(st)) out.push(describeStat(cur, st));
    const up = path.dirname(cur); if (up === cur) break; cur = up;
  }
  return out;
}

let protectionCache = null;
/**
 * Is THIS install (the code tree that holds vaultd.mjs and vault/, and the node binary running it) out of
 * non-root write reach? -> { protected, problems[], checked }. Cached per process (code ownership is an install
 * property). Every file/dir under the code root and every ancestor of it and of node must be root-owned and not
 * group/other-writable.
 */
export function installProtection({ codeRoot = CODE_ROOT, execPath = process.execPath, refresh = false } = {}) {
  if (protectionCache && !refresh && codeRoot === CODE_ROOT && execPath === process.execPath) return protectionCache;
  const problems = [...chainProblems(codeRoot), ...chainProblems(execPath)];
  let checked = 0;
  const walk = (d) => {
    let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { problems.push(`${d}: ${e.code}`); return; }
    for (const ent of ents) {
      const p = path.join(d, ent.name); checked++;
      let st; try { st = fs.lstatSync(p); } catch { continue; }
      if (!rootSafe(st)) problems.push(describeStat(p, st));
      if (st.isDirectory()) walk(p);
      if (problems.length > 50) return;
    }
  };
  try { walk(fs.realpathSync(codeRoot)); } catch (e) { problems.push(`${codeRoot}: ${e.code}`); }
  const r = Object.freeze({ protected: problems.length === 0, problems: Object.freeze(problems.slice(0, 10)), problemCount: problems.length, checked, codeRoot, execPath });
  if (codeRoot === CODE_ROOT && execPath === process.execPath) protectionCache = r;
  return r;
}

/**
 * Where pins live for this process. -> { root, trust: 'root-owned'|'insecure-test', override, overrideIgnored, note }
 *  SCRIPTURE_ARMOR_PIN_ROOT=<abs dir>                 test override; IGNORED in a root-protected install (non-root)
 *  SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST=1           with the override, in an UNPROTECTED install only: accept a
 *                                                     user-owned pin root (logic tests; protects nothing)
 */
export function resolvePinRoot({ env = process.env } = {}) {
  const sys = systemPinRoot();
  const override = env.SCRIPTURE_ARMOR_PIN_ROOT;
  if (!override) return { root: sys, trust: 'root-owned', override: false };
  if (!path.isAbsolute(override)) return { root: sys, trust: 'root-owned', override: false, overrideIgnored: true, note: 'SCRIPTURE_ARMOR_PIN_ROOT ignored: not absolute' };
  const prot = installProtection();
  if (prot.protected && !isRootUser()) return { root: sys, trust: 'root-owned', override: false, overrideIgnored: true, note: 'SCRIPTURE_ARMOR_PIN_ROOT ignored: this install is root-protected and the caller is not root' };
  const insecure = env.SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST === '1' && !prot.protected;
  return { root: path.resolve(override), trust: insecure ? 'insecure-test' : 'root-owned', override: true };
}

function validBody(b) {
  return b && b.schema === ROOT_PIN_SCHEMA && HEX(64).test(b.identitySignFp || '') && HEX(32).test(b.vaultId || '')
    && HEX(64).test(b.ownerFp || '') && b.ownerKeys && typeof b.ownerKeys.ed25519 === 'string' && typeof b.ownerKeys.mldsa65 === 'string'
    && ROOT_PIN_APPROVALS.includes(b.approval) && Number.isSafeInteger(b.epoch) && b.epoch >= 1
    && typeof b.identityDir === 'string' && path.isAbsolute(b.identityDir) && typeof b.vaultDir === 'string' && path.isAbsolute(b.vaultDir)
    && Number.isSafeInteger(b.signedAtMs) && HEX(32).test(b.nonce || '');
}

/** Signature + self-consistency of a signed pin body {body, sig}. -> { ok, reason? } */
export function verifySignedPin(rec) {
  if (!rec || !validBody(rec.body) || !rec.sig) return { ok: false, reason: 'root-pin-malformed' };
  if (ownerKeysFp(rec.body.ownerKeys) !== rec.body.ownerFp) return { ok: false, reason: 'root-pin-owner-fp-mismatch' };
  if (!verifyOwnerSignature(rec.body.ownerKeys, ROOT_PIN_CONTEXT, Buffer.from(canonicalJson(rec.body)), rec.sig)) return { ok: false, reason: 'root-pin-bad-signature' };
  return { ok: true };
}

/** Short confirmation code of a pin body (the admin passes it back as --expect). */
export function pinCode(body) {
  const h = crypto.createHash('sha256').update(canonicalJson(body)).digest('hex').slice(0, 16);
  return h.match(/.{4}/g).join('-');
}

function readSmallRegular(file) {
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.isSymbolicLink()) { const e = Error('not-a-regular-file'); e.code = 'ENOTREG'; throw e; }
  if (st.size > MAX_FILE) { const e = Error('too-large'); e.code = 'EFBIG'; throw e; }
  return { st, text: fs.readFileSync(file, 'utf8') };
}

/**
 * The pin for one identity. Never throws.
 * -> { state:'unpinned' } | { state:'ok', pin, epoch } | { state:'invalid', reason }   (+ root, trust, file)
 * identityDir: when given, the pin must name it, and a pin naming THIS dir for ANOTHER identity is invalid
 * (an attacker that replaces identity.json does not get an unpinned identity in the owner's directory).
 */
const canon = (p) => { try { return fs.realpathSync(p); } catch { return path.resolve(p); } };
export function readRootPin({ identitySignFp, identityDir = null, env = process.env } = {}) {
  if (identityDir) identityDir = canon(identityDir);
  const loc = resolvePinRoot({ env });
  const base = { root: loc.root, trust: loc.trust, overrideIgnored: !!loc.overrideIgnored };
  if (!loc.root) return { ...base, state: 'unpinned', note: `no system pin root on ${process.platform}` };
  if (!HEX(64).test(identitySignFp || '')) return { ...base, state: 'invalid', reason: 'identity-fingerprint-invalid' };
  const idDir = path.join(loc.root, identitySignFp);
  const file = path.join(idDir, ROOT_PIN_FILE);
  let dst;
  try { dst = fs.lstatSync(idDir); } catch (e) {
    if (e.code !== 'ENOENT' && e.code !== 'ENOTDIR') return { ...base, state: 'invalid', reason: `pin-dir-unreadable:${e.code}` };
    if (identityDir) {
      const other = scanPins(loc).find((p) => typeof p.body?.identityDir === 'string' && canon(p.body.identityDir) === identityDir && p.fp !== identitySignFp);
      if (other) return { ...base, state: 'invalid', reason: `root-pin-names-another-identity: ${identityDir} is pinned to identity ${other.fp.slice(0, 16)}… (identity.json replaced?)` };
    }
    return { ...base, state: 'unpinned' };
  }
  if (!dst.isDirectory() || dst.isSymbolicLink()) return { ...base, file, state: 'invalid', reason: 'pin-dir-not-a-directory' };
  if (loc.trust === 'root-owned') {
    const probs = [...chainProblems(loc.root), ...(rootSafe(dst) ? [] : [describeStat(idDir, dst)])];
    if (probs.length) return { ...base, file, state: 'invalid', reason: `root-pin-not-root-owned: ${probs[0]}` };
  }
  let text, st;
  try { ({ text, st } = readSmallRegular(file)); } catch (e) {
    return { ...base, file, state: 'invalid', reason: e.code === 'ENOENT' ? `root-pin-missing: the identity is marked pinned (${idDir} exists) but ${ROOT_PIN_FILE} is absent` : `root-pin-unreadable:${e.code}` };
  }
  if (loc.trust === 'root-owned' && !rootSafe(st)) return { ...base, file, state: 'invalid', reason: `root-pin-not-root-owned: ${describeStat(file, st)}` };
  let rec; try { rec = JSON.parse(text); } catch { return { ...base, file, state: 'invalid', reason: 'root-pin-unparseable' }; }
  if (!rec || rec.schema !== ROOT_PIN_FILE_SCHEMA) return { ...base, file, state: 'invalid', reason: 'root-pin-malformed' };
  const v = verifySignedPin(rec);
  if (!v.ok) return { ...base, file, state: 'invalid', reason: v.reason };
  if (rec.body.identitySignFp !== identitySignFp) return { ...base, file, state: 'invalid', reason: 'root-pin-wrong-identity' };
  if (identityDir && canon(rec.body.identityDir) !== identityDir) return { ...base, file, state: 'invalid', reason: `root-pin-identity-dir-mismatch: pinned ${rec.body.identityDir}, serving ${identityDir}` };
  return { ...base, file, state: 'ok', pin: rec.body, sig: rec.sig, epoch: rec.body.epoch, code: pinCode(rec.body) };
}

function scanPins(loc) {
  let names; try { names = fs.readdirSync(loc.root); } catch { return []; }
  const out = [];
  for (const fp of names) {
    if (!HEX(64).test(fp)) continue;
    try { const { text } = readSmallRegular(path.join(loc.root, fp, ROOT_PIN_FILE)); out.push({ fp, body: JSON.parse(text).body }); } catch { /* unreadable entries are judged by readRootPin */ }
  }
  return out;
}

function sameDir(a, b) {
  if (a === b) return true;
  try { return path.join(fs.realpathSync(path.dirname(a)), path.basename(a)) === path.join(fs.realpathSync(path.dirname(b)), path.basename(b)); } catch { return false; }
}

/**
 * LIBRARY-LEVEL lookup used by openVault(): is this vault directory pinned? Never throws.
 * -> { state:'unpinned' } | { state:'ok', pin } | { state:'invalid', reason }
 */
export function rootPinForVaultDir(dir, { env = process.env } = {}) {
  const loc = resolvePinRoot({ env });
  if (!loc.root) return { state: 'unpinned' };
  const want = path.resolve(dir);
  const hit = scanPins(loc).find((p) => typeof p.body?.vaultDir === 'string' && sameDir(p.body.vaultDir, want));
  if (!hit) return { state: 'unpinned' };
  const r = readRootPin({ identitySignFp: hit.fp, env });
  if (r.state !== 'ok') return { state: 'invalid', reason: r.reason || r.state };
  try { if (fs.lstatSync(want).isSymbolicLink()) return { state: 'invalid', reason: `pinned vault dir ${want} is a symlink` }; } catch { /* absent: the caller reports vault-missing */ }
  return { state: 'ok', pin: r.pin };
}

// ------------------------------------------------------------------------------------- owner side
/**
 * Owner (normal user, vault UNLOCKED): sign a pin request for the vault in this session.
 * grant: session.authorize({ action:'owner-sign', purpose: ROOT_PIN_CONTEXT, passphrase }).
 */
export function signRootPinRequest(session, { identitySignFp, identityDir, vaultDir, approval = 'owner-signature', epoch, grant, now = Date.now }) {
  const st = session.status();
  const keys = session.ownerPublicKeys();
  const body = {
    schema: ROOT_PIN_SCHEMA, identitySignFp, identityDir, vaultDir, vaultId: st.vaultId, ownerFp: keys.fp,
    ownerKeys: { ed25519: keys.ed25519, mldsa65: keys.mldsa65 }, approval, epoch, signedAtMs: now(), nonce: crypto.randomBytes(16).toString('hex'),
  };
  if (!validBody(body)) throw Error('root-pin-request-invalid: body');
  const { sig } = session.ownerSign({ context: ROOT_PIN_CONTEXT, payload: Buffer.from(canonicalJson(body)), grant });
  return { schema: ROOT_PIN_REQUEST_SCHEMA, body, sig, code: pinCode(body) };
}

// ------------------------------------------------------------------------------------- admin side
/**
 * Admin step: validate a signed request against the vault ON DISK and write the root-owned pin.
 *   request  parsed <identity>/vault-pin-request.json
 *   current  { vaultId, ownerFp } of the vault on disk (opened LOCKED, read-only)
 *   expect   the code the owner was shown by vault-pin-request (binds this step to that request)
 *   replace  required old vault id when a pin for another vault exists (re-pin / recovery)
 * -> { ok:true, file, epoch, code, replaced } ; throws Error('vault-pin-install refused: …') otherwise.
 */
export function installRootPin({ request, identitySignFp, identityDir, current, expect, replace = null, env = process.env, now = Date.now }) {
  const refuse = (why) => { throw Error(`vault-pin-install refused: ${why}`); };
  const loc = resolvePinRoot({ env });
  if (!loc.root) refuse(`no system pin root on ${process.platform}`);
  if (!isRootUser() && loc.trust !== 'insecure-test') refuse(`must run as root (the pin directory ${loc.root} is root-owned): sudo ${process.execPath} ${path.join(CODE_ROOT, 'vaultd.mjs')} vault-pin-install --identity-dir ${identityDir} --expect <code>`);
  if (!request || request.schema !== ROOT_PIN_REQUEST_SCHEMA) refuse('no valid pin request (the owner runs vaultd.mjs vault-pin-request first)');
  const v = verifySignedPin(request);
  if (!v.ok) refuse(v.reason);
  const b = request.body;
  if (!expect || pinCode(b) !== String(expect)) refuse(`--expect ${expect ?? '(missing)'} does not match the request code ${pinCode(b)} (the owner's vault-pin-request printed the code to use)`);
  if (b.identitySignFp !== identitySignFp) refuse('request is for another identity');
  if (b.identityDir !== identityDir) refuse(`request names identity dir ${b.identityDir}, not ${identityDir}`);
  if (b.vaultDir !== path.join(identityDir, 'vault')) refuse('request names an unexpected vault dir');
  if (Math.abs(now() - b.signedAtMs) > REQUEST_FRESH_MS) refuse('request is stale (older than 24 h): the owner signs a new one');
  if (!current || current.vaultId !== b.vaultId || current.ownerFp !== b.ownerFp) refuse(`the vault on disk (${current ? `${current.vaultId}/${current.ownerFp.slice(0, 16)}…` : 'absent'}) is not the vault in the request (${b.vaultId}/${b.ownerFp.slice(0, 16)}…)`);
  const existing = readRootPin({ identitySignFp, env });
  let replaced = null;
  if (existing.state === 'ok') {
    if (b.epoch !== existing.pin.epoch + 1) refuse(`request epoch ${b.epoch} must be ${existing.pin.epoch + 1} (the owner signs a new request)`);
    const same = existing.pin.vaultId === b.vaultId && existing.pin.ownerFp === b.ownerFp;
    if (!same && replace !== existing.pin.vaultId) refuse(`this identity is pinned to vault ${existing.pin.vaultId} (owner ${existing.pin.ownerFp.slice(0, 16)}…); to replace it pass --replace ${existing.pin.vaultId}`);
    if (!same) replaced = existing.pin.vaultId;
  } else if (existing.state === 'invalid') {
    if (replace !== 'invalid') refuse(`the existing pin is invalid (${existing.reason}); to overwrite it pass --replace invalid`);
    if (b.epoch < 1) refuse('bad epoch');
    replaced = 'invalid';
  } else if (b.epoch !== 1) refuse(`request epoch ${b.epoch} must be 1 for a first pin`);
  const idDir = path.join(loc.root, identitySignFp);
  fs.mkdirSync(idDir, { recursive: true, mode: 0o755 });
  // mkdir -p honours the umask; make every dir we may have created root-safe explicitly
  for (const d of [loc.root, idDir]) { try { fs.chmodSync(d, 0o755); } catch {} }
  const file = path.join(idDir, ROOT_PIN_FILE);
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const fd = fs.openSync(tmp, 'wx', 0o644);
  try { fs.writeSync(fd, `${JSON.stringify({ schema: ROOT_PIN_FILE_SCHEMA, body: b, sig: request.sig }, null, 2)}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.chmodSync(tmp, 0o644);
  fs.renameSync(tmp, file);
  const check = readRootPin({ identitySignFp, identityDir, env });
  if (check.state !== 'ok') refuse(`written pin does not verify: ${check.reason}`);
  return { ok: true, file, epoch: b.epoch, code: pinCode(b), vault_id: b.vaultId, owner_fp: b.ownerFp, approval: b.approval, replaced, trust: loc.trust };
}

/** Summary for status output. */
export function rootPinSummary(r) {
  return { state: r.state, reason: r.reason ?? null, root: r.root ?? null, trust: r.trust ?? null, override_ignored: !!r.overrideIgnored,
    vault_id: r.pin?.vaultId ?? null, owner_fp: r.pin?.ownerFp ?? null, approval: r.pin?.approval ?? null, epoch: r.pin?.epoch ?? null, code: r.code ?? null };
}

/**
 * What the OPTIONAL host-installed pin tier does for this process, in plain words (owner status, vault-pin-status,
 * vaultd start). The tier is never on by default and never required (portable / session mode runs without it).
 * -> { tier, enforced, closes[], open[] }
 */
export function pinTierSummary(r, prot = installProtection(), env = process.env) {
  const session = !!env.ARMOR_RUNTIME_DIR;
  const always = ['token-only owner acts and docks (refused: owner signature by the bound vault keys required)', 'live vault swap under a running vaultd (refused)'];
  if (r?.state === 'ok' && prot.protected) {
    return { tier: 'host-pinned (root-owned install + admin-installed root pin)', enforced: true,
      closes: [...always, 'forge vault-binding.json + restart vaultd', 'delete vault + binding + restart (downgrade / attacker first-bind)', 'vault substitution across restart', 're-pin without the admin'],
      open: ['a user-owned COPY of the code run against the identity dir (needs peer verification, D3)', 'passphrase capture', 'process-memory reads where the OS allows'] };
  }
  if (r?.state === 'ok') {
    return { tier: 'root pin present, but this code/runtime is USER-WRITABLE (C1)', enforced: false,
      closes: [...always, 'forge + restart / delete + restart against THIS code as long as it is not patched'],
      open: ['patching or replacing vaultd / vault / node (user-writable)', 'a user-owned copy of the code', 'passphrase capture'] };
  }
  if (r?.state === 'invalid') return { tier: 'root pin INVALID: docks and owner acts refused', enforced: true, closes: ['everything (fail closed) until the admin re-installs the pin'], open: [] };
  return { tier: session ? 'portable session (no host install; host pin tier not available)' : 'unpinned user install (host pin tier not installed)', enforced: false,
    closes: always,
    open: ['forge vault-binding.json + restart vaultd (attacker pins its own vault)', 'delete vault + binding, then first-bind the attacker\'s vault', 'patching user-writable code (C1)', 'passphrase capture'] };
}
