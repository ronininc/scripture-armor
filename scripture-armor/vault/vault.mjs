// Scripture Armor local vault, format v5 — Node core (SOFTWARE TIER implementation + the
// tier-independent format, manifest, rollback and release logic).
//
// STATUS: implemented and unit-tested; UNREVIEWED by a human cryptographer; NOT production.
// Tiers (vault/KEY-CUSTODY-DESIGN-v2.md §3):
//   software  : Wrap-1 = Argon2id(passphrase). Implemented here. Offline-guessable (review L6).
//   macos-se  : Wrap-1 = se-hybrid-v1 in a signed native helper. Format + combiner reference in
//               combiner.mjs, Swift in mac/vault/. Node<->helper IPC is DESIGN ONLY (H1).
//   linux-tpm : Wrap-1 = TPM2 sealed object + NV counter. DESIGN ONLY; detection in checkpoint.mjs.
//
// What this module guarantees (when its assumptions hold — see VAULT-REPORT.md):
//   - only secrets passed explicitly to addEntry() are stored (no discovery, no import, no paths);
//   - every entry, wrap and the release-log head is pinned by digest in a manifest that is signed
//     by the owner keys (Ed25519 AND ML-DSA-65 must both verify), MACed under a VK-derived key, and
//     named by the rollback checkpoint (generation + digest + owner-key fingerprint);
//   - a missing checkpoint with vault files present is a hard error, never "fresh" (H4);
//   - each release needs a fresh, single-use, short-lived local authorization (passphrase re-entry
//     on this tier) bound to entry + purpose + requester, and is recorded in a chained log whose
//     head is anchored in the next manifest (L2);
//   - recovery never consults a receipt/entitlement or the network, and cannot re-anchor a device
//     checkpoint to an older generation (M7, H6).
// What it does NOT guarantee: anything against same-user malware while unlocked, or against code
// that can modify this module / node (review C1); secrecy of a secret after release() returns it.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  canonicalJson, transcript, u64, sha256hex, hmac, hkdf, ctEqual, sealCommitted, openCommitted,
  argon2id, validateKdfParams, KDF_PROFILES, wipe,
} from './primitives.mjs';
import { newRecoverySecret, wordsToEntropy, WORDLIST_ID } from './recovery-words.mjs';
import { atomicWrite } from './checkpoint.mjs';

export const FORMAT = Object.freeze({ manifest: 'scripture-armor.vault-manifest/1', entry: 'scripture-armor.vault-entry/5', wrap: 'scripture-armor.vault-wrap/1' });
const ENTRY_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const PURPOSE = /^[a-z0-9][a-z0-9._:-]{0,63}$/;
const RECORD_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const RECORD_MAX_BYTES = 16384;
const OWNER_ENTRY = '_owner-signing';
const ARGON_ALG = 'argon2id-v1';
const GRANT_TTL_MAX_MS = 120_000;
const SUBDIRS = ['manifests', 'entries', 'wraps', 'log'];

class VaultError extends Error { constructor(code, detail = '') { super(detail ? `${code}: ${detail}` : code); this.code = code; } }
const fail = (code, detail) => { throw new VaultError(code, detail); };

// ------------------------------------------------------------------------------------- helpers
const vidBytes = (vaultId) => Buffer.from(vaultId, 'hex');
function readJson(file) {
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.isSymbolicLink()) fail('vault-tamper', `${path.basename(file)} is not a regular file`);
  const bytes = fs.readFileSync(file);
  try { return { bytes, json: JSON.parse(bytes.toString('utf8')) }; } catch { fail('vault-tamper', `${path.basename(file)} unparseable`); }
}
const listDir = (d) => { try { return fs.readdirSync(d).filter((f) => !f.endsWith('.tmp')); } catch (e) { if (e.code === 'ENOENT') return []; throw e; } };

export function validatePassphrase(p) {
  if (typeof p !== 'string') fail('passphrase-invalid', 'string required');
  const n = p.normalize('NFKC');
  if ([...n].length < 12) fail('passphrase-too-weak', 'at least 12 characters (software tier: the passphrase wrap is open to offline guessing)');
  if (new Set(n).size < 5) fail('passphrase-too-weak', 'too repetitive');
  return Buffer.from(n, 'utf8');
}

// ------------------------------------------------------------------------------- key derivation
const vkCommit = (vk, vaultId, epoch) => hmac(vk, transcript('scripture-armor/vault/vk-commit/v1', vaultId, u64(epoch))).toString('hex');
const macKey = (vk, vaultId) => hkdf(vk, { salt: vidBytes(vaultId), label: 'scripture-armor/vault/manifest-mac/v1', fields: [vaultId] });
// Release-log MAC key: 32 random bytes stored INSIDE the encrypted internal owner entry, so it
// survives VK rotation (the chain never needs re-MACing). Locked verification uses the unkeyed
// hash chain + the signed anchor in the manifest; the MAC is checked when unlocked (review L2).
const logKeyOf = (ownerSecrets) => Buffer.from(ownerSecrets.logKey, 'base64');
const entryKey = (vk, vaultId, id, version, kind) => hkdf(vk, { salt: vidBytes(vaultId), label: 'scripture-armor/vault/entry-key/v5', fields: [vaultId, id, u64(version), kind] });
const entryAad = (e) => crypto.createHash('sha256').update(transcript('scripture-armor/vault/entry/v5', e.vaultId, e.id, u64(e.version), e.kind, canonicalJson(e.purposes), e.label)).digest();

// ---------------------------------------------------------------------------- owner signatures
// Hybrid: Ed25519 AND ML-DSA-65 over M = T("owner-sig/v1", context, payload). Both must verify.
// PQ statement: forging needs breaking ML-DSA-65 AND Ed25519 (assuming both implementations are
// correct); ML-DSA-65 supplies the post-quantum part.
function ownerKeysFp(pub) { return sha256hex(transcript('scripture-armor/vault/owner-keys/v1', Buffer.from(pub.ed25519, 'base64'), Buffer.from(pub.mldsa65, 'base64'))); }
const sigMsg = (context, payload) => transcript('scripture-armor/vault/owner-sig/v1', context, Buffer.from(payload));
function newOwnerKeys() {
  const ed = crypto.generateKeyPairSync('ed25519'), ml = crypto.generateKeyPairSync('ml-dsa-65');
  const pub = { ed25519: ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), mldsa65: ml.publicKey.export({ type: 'spki', format: 'der' }).toString('base64') };
  const priv = { ed25519: ed.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'), mldsa65: ml.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') };
  return { pub, priv, fp: ownerKeysFp(pub) };
}
function ownerSign(priv, context, payload) {
  const m = sigMsg(context, payload);
  const k = (b64) => crypto.createPrivateKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'pkcs8' });
  return { ed25519: crypto.sign(null, m, k(priv.ed25519)).toString('base64'), mldsa65: crypto.sign(null, m, k(priv.mldsa65)).toString('base64') };
}
export function verifyOwnerSignature(pub, context, payload, sig) {
  try {
    const m = sigMsg(context, payload);
    const k = (b64, type) => { const key = crypto.createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' }); if (key.asymmetricKeyType !== type) throw Error(); return key; };
    return crypto.verify(null, m, k(pub.ed25519, 'ed25519'), Buffer.from(sig.ed25519, 'base64'))
      && crypto.verify(null, m, k(pub.mldsa65, 'ml-dsa-65'), Buffer.from(sig.mldsa65, 'base64'));
  } catch { return false; }
}
export { ownerKeysFp };

// ---------------------------------------------------------------------------------- argon wraps
function argonWrapAad(w) { return crypto.createHash('sha256').update(transcript('scripture-armor/vault/wrap/argon2id/v1', w.vaultId, w.role, u64(w.epoch), canonicalJson(w.kdf), Buffer.from(w.salt, 'base64'))).digest(); }
function argonKek(secret, w) {
  const raw = argon2id(secret, Buffer.from(w.salt, 'base64'), w.kdf);
  try { return hkdf(raw, { salt: vidBytes(w.vaultId), label: 'scripture-armor/vault/wrap-kek/argon2id/v1', fields: [w.vaultId, w.role, u64(w.epoch), canonicalJson(w.kdf)] }); } finally { wipe(raw); }
}
function makeArgonWrap({ vaultId, epoch, role, secret, vk, kdf }) {
  const w = { format: FORMAT.wrap, alg: ARGON_ALG, role, vaultId, epoch, kdf: { ...validateKdfParams(kdf) }, salt: crypto.randomBytes(16).toString('base64'), secretKind: role === 'wrap-2' ? `recovery-words:${WORDLIST_ID}` : 'passphrase' };
  const kek = argonKek(secret, w);
  try { w.box = sealCommitted({ key: kek, aad: argonWrapAad(w), plaintext: vk }); } finally { wipe(kek); }
  return w;
}
function openArgonWrap(w, secret, { vaultId, epoch, role }) {
  if (w.format !== FORMAT.wrap || w.alg !== ARGON_ALG) fail('wrap-downgrade-refused', `wrap ${role} has alg ${w.alg}`);
  if (w.vaultId !== vaultId || w.epoch !== epoch || w.role !== role) fail('wrap-binding', 'vault id / epoch / role mismatch');
  validateKdfParams(w.kdf);
  const kek = argonKek(secret, w);
  try { return openCommitted({ key: kek, aad: argonWrapAad(w), box: w.box }); } catch { fail('unlock-failed', role === 'wrap-2' ? 'wrong recovery words' : 'wrong passphrase'); } finally { wipe(kek); }
}

// ------------------------------------------------------------------------------------ the store
function layout(dir) {
  if (!path.isAbsolute(dir || '')) fail('vault-dir', 'absolute directory required');
  return { dir, sub: (s, f = '') => path.join(dir, s, f) };
}
// ------------------------------------------------------------------ inter-process commit lock
// Security review 2026-11-17 (F-6): without this, two processes committing to the same vault at the
// same time deleted each other's manifest/entries (commitManifest rm + gc) and overwrote the release
// log, leaving a vault that neither opens nor recovers from the words. Every read-modify-commit now
// runs under an O_EXCL lock file in the vault dir and re-checks the checkpoint BEFORE writing.
// Re-entrant within a process. A lock whose owner pid is gone is broken (best effort: two waiters that
// both observe the same dead owner at the same instant is a residual, documented race).
const COMMIT_LOCK = '.commit.lock';
const heldLocks = new Map();
const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
function acquireCommitLock(L, timeoutMs = 15000) {
  const depth = heldLocks.get(L.dir) || 0;
  if (depth > 0) { heldLocks.set(L.dir, depth + 1); return; }
  fs.mkdirSync(L.dir, { recursive: true, mode: 0o700 });
  const f = path.join(L.dir, COMMIT_LOCK);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const fd = fs.openSync(f, 'wx', 0o600);
      try { fs.writeSync(fd, `${process.pid}\n`); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      heldLocks.set(L.dir, 1);
      return;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      let pid = NaN;
      try { pid = Number(fs.readFileSync(f, 'utf8').trim()); } catch {}
      let alive = true;
      if (Number.isSafeInteger(pid) && pid > 0) { try { process.kill(pid, 0); } catch (k) { alive = k.code === 'EPERM'; } }
      else { // owner died between create and pid write (crash): stale once it is clearly not being written
        try { alive = Date.now() - fs.statSync(f).mtimeMs < 2000; } catch { alive = false; }
      }
      if (!alive) { try { fs.rmSync(f); } catch {} continue; }
      if (Date.now() > deadline) fail('vault-busy', 'another process is committing to this vault; retry');
      sleepSync(20);
    }
  }
}
function releaseCommitLock(L) {
  const depth = heldLocks.get(L.dir) || 0;
  if (depth > 1) { heldLocks.set(L.dir, depth - 1); return; }
  heldLocks.delete(L.dir);
  try { fs.rmSync(path.join(L.dir, COMMIT_LOCK), { force: true }); } catch {}
}

function hasArtifacts(L) { return SUBDIRS.some((s) => listDir(L.sub(s)).length > 0); }
function writeContent(L, sub, name, obj) {
  const bytes = Buffer.from(`${JSON.stringify(obj)}\n`);
  const file = L.sub(sub, name);
  if (!fs.existsSync(file)) atomicWrite(file, bytes, { exclusive: true });
  return { name, sha256: sha256hex(bytes) };
}

function manifestBytes(body, sig, mac) { return Buffer.from(`${JSON.stringify({ body, sig, mac })}\n`); }
const bodyBytes = (body) => Buffer.from(canonicalJson(body), 'utf8');

function readLog(L) {
  const f = L.sub('log', 'release.jsonl');
  if (!fs.existsSync(f)) return [];
  return fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { fail('log-tamper', 'unparseable log line'); } });
}
function logLink(rec) { const { mac, ...r } = rec; return sha256hex(Buffer.from(canonicalJson(r))); }
function verifyLogChain(records, anchor, lk = null) {
  let prev = '0'.repeat(64);
  records.forEach((r, i) => {
    if (r.seq !== i + 1 || r.prev !== prev) fail('log-tamper', `release log broken at record ${i + 1}`);
    const link = logLink(r);
    if (lk && !ctEqual(hmac(lk, Buffer.from(link, 'hex')), Buffer.from(r.mac || '', 'hex'))) fail('log-tamper', `release log MAC invalid at record ${i + 1}`);
    prev = link;
  });
  if (records.length < anchor.count) fail('log-tamper', `release log truncated (${records.length} < anchored ${anchor.count})`);
  // records beyond the anchor = appended but not yet committed (crash) — tolerated, reported.
  const head = anchor.count === 0 ? '0'.repeat(64) : logLink(records[anchor.count - 1]);
  if (head !== anchor.head) fail('log-tamper', 'release log head does not match the anchored head');
  return { extra: records.length - anchor.count };
}

/** Read-only verification of the on-disk vault against the checkpoint (works while LOCKED). */
function loadVerified(L, checkpoint) {
  const cp = checkpoint.read(); // throws on unreadable/corrupt: never treated as fresh
  const artifacts = hasArtifacts(L);
  if (!cp && !artifacts) return { state: 'absent' };
  if (!cp) fail('checkpoint-missing', 'vault files exist but the checkpoint is missing or was reset; refusing to treat this as a fresh vault (use recovery to re-anchor)');
  const manifests = listDir(L.sub('manifests')).map((f) => Number(f.replace(/\.json$/, ''))).filter(Number.isSafeInteger);
  if (manifests.length === 0) fail('vault-files-missing', `checkpoint names generation ${cp.generation} but no vault files are present`);
  const maxGen = Math.max(...manifests);
  if (!manifests.includes(cp.generation)) {
    if (maxGen < cp.generation) fail('rollback-detected', `checkpoint is at generation ${cp.generation}; newest vault files on disk are generation ${maxGen} (older files restored?)`);
    fail('vault-tamper', `manifest for checkpoint generation ${cp.generation} is missing`);
  }
  const { bytes, json } = readJson(L.sub('manifests', `${cp.generation}.json`));
  const warnings = [];
  if (maxGen > cp.generation) warnings.push(`uncommitted-generation-ignored:${maxGen}`);
  if (checkpoint.kind === 'digest' && sha256hex(bytes) !== cp.digest) fail('rollback-or-tamper', 'manifest bytes do not match the checkpoint digest');
  const { body, sig, mac } = json || {};
  if (!body || body.format !== FORMAT.manifest || body.generation !== cp.generation) fail('vault-tamper', 'manifest malformed');
  if (!verifyOwnerSignature(body.ownerKeys, 'manifest', bodyBytes(body), sig || {})) fail('vault-tamper', 'manifest owner signature invalid (Ed25519 + ML-DSA-65 both required)');
  if (ownerKeysFp(body.ownerKeys) !== body.ownerFp) fail('vault-tamper', 'owner key fingerprint mismatch');
  if (checkpoint.kind === 'digest' && (cp.vaultId !== body.vaultId || cp.ownerFp !== body.ownerFp || cp.epoch !== body.epoch)) fail('vault-tamper', 'manifest does not match the checkpoint (vault id / owner key / epoch)');
  if (checkpoint.kind === 'monotonic') {
    if (maxGen < cp.generation) fail('rollback-detected', 'counter ahead of files');
    warnings.push('monotonic-counter: owner-key pin not held by the counter (design: second NV index)');
  }
  // every referenced file must exist with the pinned digest (mix-and-match / tamper)
  const refs = [...Object.values(body.wraps).map((w) => ['wraps', w]), ...Object.values(body.entries).map((e) => ['entries', e]), ['entries', body.ownerEntry]];
  for (const [sub, r] of refs) {
    const f = L.sub(sub, r.name);
    if (!fs.existsSync(f)) fail('vault-tamper', `referenced ${sub}/${r.name} is missing`);
    if (sha256hex(fs.readFileSync(f)) !== r.sha256) fail('vault-tamper', `${sub}/${r.name} does not match its pinned digest`);
  }
  const referenced = new Set(refs.map(([s, r]) => `${s}/${r.name}`));
  const stray = ['wraps', 'entries'].flatMap((s) => listDir(L.sub(s)).map((f) => `${s}/${f}`)).filter((p) => !referenced.has(p));
  if (stray.length) warnings.push(`unreferenced-files-ignored:${stray.length}`);
  const log = verifyLogChain(readLog(L), body.log);
  if (log.extra) warnings.push(`unanchored-log-records:${log.extra}`);
  return { state: 'locked', body, mac, digest: sha256hex(bytes), warnings, checkpointKind: checkpoint.describe().kind };
}

function gc(L, body) {
  const keep = new Set([...Object.values(body.wraps).map((w) => `wraps/${w.name}`), ...Object.values(body.entries).map((e) => `entries/${e.name}`), `entries/${body.ownerEntry.name}`]);
  for (const s of ['wraps', 'entries']) for (const f of listDir(L.sub(s))) if (!keep.has(`${s}/${f}`)) { try { fs.rmSync(L.sub(s, f), { force: true }); } catch {} }
  for (const f of listDir(L.sub('manifests'))) if (f !== `${body.generation}.json`) { try { fs.rmSync(L.sub('manifests', f), { force: true }); } catch {} }
}

// ---------------------------------------------------------------------------- create / open
/**
 * Create a SOFTWARE-tier vault. Returns { vaultId, recoveryWords } — the words are shown ONCE.
 * Refuses if any vault file exists or the checkpoint holds a record (no silent re-init, H4).
 */
export function createVault({ dir, checkpoint, passphrase, kdf = KDF_PROFILES.interactive, tier = 'software', now = Date.now }) {
  if (tier !== 'software') fail('tier-unavailable', `${tier} is not implemented in Node (macos-se needs the signed native helper; linux-tpm needs TPM2 support): see VAULT-REPORT.md`);
  const L = layout(dir);
  const pass = validatePassphrase(passphrase);
  acquireCommitLock(L);
  try { return createVaultLocked({ L, checkpoint, pass, kdf, tier, now }); } finally { releaseCommitLock(L); wipe(pass); }
}
function createVaultLocked({ L, checkpoint, pass, kdf, tier, now }) {
  if (hasArtifacts(L) || checkpoint.read()) fail('vault-exists', 'vault files or a checkpoint already exist here; refusing to overwrite');
  for (const s of SUBDIRS) fs.mkdirSync(L.sub(s), { recursive: true, mode: 0o700 });
  const vaultId = crypto.randomBytes(16).toString('hex');
  const vk = crypto.randomBytes(32);
  const rec = newRecoverySecret();
  const owner = newOwnerKeys();
  owner.priv.logKey = crypto.randomBytes(32).toString('base64');
  const epoch = 1, generation = 1;
  try {
    const w1 = writeContent(L, 'wraps', `wrap-1-${crypto.randomBytes(8).toString('hex')}.json`, makeArgonWrap({ vaultId, epoch, role: 'wrap-1', secret: pass, vk, kdf }));
    const w2 = writeContent(L, 'wraps', `wrap-2-${crypto.randomBytes(8).toString('hex')}.json`, makeArgonWrap({ vaultId, epoch, role: 'wrap-2', secret: rec.entropy, vk, kdf }));
    const ownerEntry = { ...writeEntryFile(L, vk, { vaultId, id: OWNER_ENTRY, version: generation, kind: 'internal', purposes: [], label: 'owner signing keys' }, Buffer.from(JSON.stringify(owner.priv))), version: generation };
    const body = {
      format: FORMAT.manifest, vaultId, tier, kdfProfile: kdf.profile, wrap1Alg: ARGON_ALG, epoch, generation, createdAtMs: now(), prevDigest: null,
      ownerKeys: owner.pub, ownerFp: owner.fp, revokedOwnerFps: [], vkCommit: vkCommit(vk, vaultId, epoch),
      wraps: { 'wrap-1': { alg: ARGON_ALG, ...w1 }, 'wrap-2': { alg: ARGON_ALG, ...w2 } },
      ownerEntry, entries: {}, policy: null, records: {}, log: { count: 0, head: '0'.repeat(64) }, reanchor: null,
    };
    commitManifest(L, checkpoint, body, owner.priv, vk, 0);
    return { vaultId, recoveryWords: rec.words, tier, kdfProfile: kdf.profile };
  } finally { wipe(vk); wipe(rec.entropy); wipe(pass); }
}

function writeEntryFile(L, vk, meta, plaintext) {
  const e = { format: FORMAT.entry, ...meta };
  const key = entryKey(vk, e.vaultId, e.id, e.version, e.kind);
  try { e.box = sealCommitted({ key, aad: entryAad(e), plaintext }); } finally { wipe(key); }
  return writeContent(L, 'entries', `${e.id}-v${e.version}-${crypto.randomBytes(4).toString('hex')}.json`, e);
}
function readEntryFile(L, vk, vaultId, ref, expect) {
  const { json: e } = readJson(L.sub('entries', ref.name));
  if (e.format !== FORMAT.entry || e.vaultId !== vaultId || e.id !== expect.id || e.version !== expect.version || e.kind !== expect.kind) fail('vault-tamper', `entry ${expect.id} binding mismatch`);
  const key = entryKey(vk, vaultId, e.id, e.version, e.kind);
  try { return openCommitted({ key, aad: entryAad(e), box: e.box }); } catch { fail('vault-tamper', `entry ${expect.id} failed authentication`); } finally { wipe(key); }
}

function commitManifest(L, checkpoint, body, ownerPriv, vk, expectedGen) {
  acquireCommitLock(L);
  try { return commitManifestLocked(L, checkpoint, body, ownerPriv, vk, expectedGen); } finally { releaseCommitLock(L); }
}
function commitManifestLocked(L, checkpoint, body, ownerPriv, vk, expectedGen) {
  // F-6: compare BEFORE touching any file: a same-generation manifest on disk may be another
  // process's COMMITTED manifest, which the rm below must never delete.
  const cur = checkpoint.read();
  if ((cur ? cur.generation : 0) !== expectedGen) fail('checkpoint-stale', `expected generation ${expectedGen}, checkpoint is at ${cur ? cur.generation : 0} (another process committed first)`);
  const sig = ownerSign(ownerPriv, 'manifest', bodyBytes(body));
  const mk = macKey(vk, body.vaultId);
  const mac = hmac(mk, bodyBytes(body)).toString('hex'); wipe(mk);
  const bytes = manifestBytes(body, sig, mac);
  const file = L.sub('manifests', `${body.generation}.json`);
  if (fs.existsSync(file)) fs.rmSync(file); // an uncommitted leftover of the same generation
  atomicWrite(file, bytes, { exclusive: true });
  // COMMIT POINT: the checkpoint CAS. Nothing may act on this generation before it returns.
  checkpoint.commit({ expected: expectedGen, next: { vaultId: body.vaultId, generation: body.generation, digest: sha256hex(bytes), ownerFp: body.ownerFp, epoch: body.epoch } });
  gc(L, body);
  return sha256hex(bytes);
}

/** Open (LOCKED). Throws on any rollback / tamper / missing-checkpoint condition. */
export function openVault({ dir, checkpoint, now = Date.now }) {
  const L = layout(dir);
  const v = loadVerified(L, checkpoint);
  if (v.state === 'absent') return Object.freeze({ status: () => ({ state: 'absent' }) });
  const status = () => ({
    state: 'locked', vaultId: v.body.vaultId, tier: v.body.tier, generation: v.body.generation, epoch: v.body.epoch,
    kdfProfile: v.body.kdfProfile, testParameters: v.body.kdfProfile === 'test', checkpoint: checkpoint.describe(),
    ownerFp: v.body.ownerFp, entries: Object.keys(v.body.entries).length, releases: v.body.log.count, warnings: v.warnings, reanchor: v.body.reanchor,
  });
  return Object.freeze({
    status,
    /** Owner public keys from the verified, checkpoint-pinned manifest (usable while locked). */
    ownerPublicKeys: () => ({ ...v.body.ownerKeys, fp: v.body.ownerFp, revokedFps: [...v.body.revokedOwnerFps] }),
    /** A PUBLIC record from the verified, checkpoint-pinned manifest (usable while locked), or null. */
    record: (name) => readRecord(v.body, name),
    unlock(auth) { return unlockSession(L, checkpoint, v, auth, now); },
  });
}

function unlockSession(L, checkpoint, v, auth, now) {
  const { body } = v;
  let vk;
  if (auth?.passphrase !== undefined) {
    const pass = validatePassphrase(auth.passphrase);
    try { vk = openArgonWrap(readJson(L.sub('wraps', body.wraps['wrap-1'].name)).json, pass, { vaultId: body.vaultId, epoch: body.epoch, role: 'wrap-1' }); } finally { wipe(pass); }
  } else if (auth?.recoveryWords !== undefined) {
    const ent = wordsToEntropy(auth.recoveryWords);
    try { vk = openArgonWrap(readJson(L.sub('wraps', body.wraps['wrap-2'].name)).json, ent, { vaultId: body.vaultId, epoch: body.epoch, role: 'wrap-2' }); } finally { wipe(ent); }
  } else fail('unlock-failed', 'passphrase or recoveryWords required');
  return makeSession(L, checkpoint, v, vk, now, auth?.passphrase !== undefined ? 'passphrase' : 'recovery-words');
}

function makeSession(L, checkpoint, v, vkIn, now, unlockedWith) {
  let vk = vkIn;
  let body = v.body;
  let digest = v.digest;
  // VK commitment (H2/M3): an attacker-substituted wrap of VK' fails here even if it "opens".
  if (vkCommit(vk, body.vaultId, body.epoch) !== body.vkCommit) { wipe(vk); fail('vk-commitment-mismatch', 'the unwrapped key is not this vault\'s key (substituted wrap?)'); }
  const mk = macKey(vk, body.vaultId);
  const macOk = ctEqual(hmac(mk, bodyBytes(body)), Buffer.from(v.mac || '', 'hex')); wipe(mk);
  if (!macOk) { wipe(vk); fail('vault-tamper', 'manifest MAC invalid'); }
  let ownerPriv = JSON.parse(readEntryFile(L, vk, body.vaultId, body.ownerEntry, { id: OWNER_ENTRY, version: body.ownerEntry.version, kind: 'internal' }).toString('utf8'));
  if (ownerKeysFp(publicFromPrivate(ownerPriv)) !== body.ownerFp) { wipe(vk); fail('vault-tamper', 'owner private keys do not match the manifest'); }
  const lk = logKeyOf(ownerPriv);
  try { verifyLogChain(readLog(L), body.log, lk); } catch (e) { wipe(vk); throw e; }
  const grants = new Map();
  let locked = false;
  const live = () => { if (locked) fail('locked', 'session is locked'); };

  // F-6: nextBody() takes the commit lock (released by commit(), or here on failure) and refuses
  // to build on a generation another process has already moved past.
  function nextBody(mut) {
    acquireCommitLock(L);
    try {
      const cur = checkpoint.read();
      if (!cur || cur.generation !== body.generation || (checkpoint.kind === 'digest' && cur.digest !== digest)) fail('vault-stale', 'the vault changed in another process since this session was opened; lock, re-open and retry');
      const b = structuredClone(body);
      b.generation += 1; b.prevDigest = digest; b.createdAtMs = now();
      mut(b);
      return b;
    } catch (e) { releaseCommitLock(L); throw e; }
  }
  function commit(b) {
    try {
      digest = commitManifest(L, checkpoint, b, ownerPriv, vk, body.generation);
      body = b;
    } finally { releaseCommitLock(L); }
  }
  function appendLog(rec) {
    const records = readLog(L);
    const anchored = records.slice(0, body.log.count); // drop unanchored tail (crash leftovers)
    const r = { seq: anchored.length + 1, atMs: now(), prev: body.log.count === 0 ? '0'.repeat(64) : body.log.head, ...rec };
    const link = logLink(r);
    r.mac = hmac(lk, Buffer.from(link, 'hex')).toString('hex');
    atomicWrite(L.sub('log', 'release.jsonl'), [...anchored, r].map((x) => JSON.stringify(x)).join('\n') + '\n');
    return { count: r.seq, head: link };
  }
  function verifyFresh(authn) {
    // Fresh local authorization (software tier: re-derive Wrap-1/Wrap-2 KEK and compare VK).
    let got;
    if (authn?.passphrase !== undefined) {
      const pass = validatePassphrase(authn.passphrase);
      try { got = openArgonWrap(readJson(L.sub('wraps', body.wraps['wrap-1'].name)).json, pass, { vaultId: body.vaultId, epoch: body.epoch, role: 'wrap-1' }); } finally { wipe(pass); }
    } else if (authn?.recoveryWords !== undefined) {
      const ent = wordsToEntropy(authn.recoveryWords);
      try { got = openArgonWrap(readJson(L.sub('wraps', body.wraps['wrap-2'].name)).json, ent, { vaultId: body.vaultId, epoch: body.epoch, role: 'wrap-2' }); } finally { wipe(ent); }
    } else fail('authorization-required', 'fresh passphrase (or recovery words) required');
    const ok = ctEqual(got, vk); wipe(got);
    if (!ok) fail('authorization-failed');
  }
  function consume(grantId, want) {
    const g = grants.get(grantId);
    grants.delete(grantId); // single use, also on failure
    if (!g) fail('authorization-required', 'no such grant (missing, already used, or from another session)');
    if (now() > g.expiresAtMs) fail('authorization-expired', 'grant expired; authorize again');
    for (const k of ['action', 'entryId', 'purpose', 'requester']) if (g[k] !== want[k]) fail('authorization-mismatch', `grant was issued for a different ${k}`);
  }

  const session = {
    unlockedWith,
    status: () => ({ state: locked ? 'locked' : 'unlocked', vaultId: body.vaultId, generation: body.generation, epoch: body.epoch, ownerFp: body.ownerFp, entries: Object.keys(body.entries).length, releases: body.log.count }),
    list() { live(); return Object.entries(body.entries).map(([id, e]) => ({ id, label: e.label, purposes: [...e.purposes], version: e.version })); },
    ownerPublicKeys: () => ({ ...body.ownerKeys, fp: body.ownerFp, revokedFps: [...body.revokedOwnerFps] }),
    record: (name) => readRecord(body, name),
    /**
     * Set (or clear, value:null) a PUBLIC record in the signed, MACed, checkpointed manifest. For
     * non-secret bindings that must survive restart and be checked while LOCKED (a firewall device
     * PUBLIC key, a policy revision anchor, migration markers). Never put secrets here: records are
     * plaintext metadata. Needs a fresh 'record' grant whose purpose is the record name.
     */
    setRecord({ name, value, grant }) {
      live();
      if (!RECORD_NAME.test(name || '')) fail('record-invalid', 'name must match ' + RECORD_NAME);
      let bytes = null;
      if (value !== null) {
        try { bytes = Buffer.from(canonicalJson(value)); } catch { fail('record-invalid', 'value must be canonical JSON (safe integers, strings, bools, null, arrays, plain objects)'); }
        if (bytes.length > RECORD_MAX_BYTES) fail('record-invalid', `value larger than ${RECORD_MAX_BYTES} bytes`);
      }
      consume(grant, { action: 'record', entryId: null, purpose: name, requester: null });
      const b = nextBody((nb) => {
        const recs = { ...(nb.records || {}) };
        if (value === null) delete recs[name]; else recs[name] = JSON.parse(bytes.toString('utf8'));
        nb.records = recs;
        nb.log = appendLog({ event: value === null ? 'record-cleared' : 'record-set', entryId: null, purpose: name, requester: null });
      });
      commit(b);
      return { name, generation: b.generation };
    },
    /** Fresh local authorization -> single-use grant bound to action/entry/purpose/requester. */
    authorize({ action, entryId = null, purpose = null, requester = null, ttlMs = 30_000, ...authn }) {
      live();
      if (!['release', 'add', 'delete', 'owner-sign', 'rotate', 'record'].includes(action)) fail('authorization-invalid', 'unknown action');
      if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > GRANT_TTL_MAX_MS) fail('authorization-invalid', 'ttl');
      verifyFresh(authn);
      const id = crypto.randomBytes(16).toString('hex');
      grants.set(id, { action, entryId, purpose, requester, expiresAtMs: now() + ttlMs });
      return id;
    },
    /** Store a secret the user EXPLICITLY handed over. Bytes only — no paths, no discovery. */
    addEntry({ id, label = '', secret, purposes, grant }) {
      live();
      if (!ENTRY_ID.test(id || '')) fail('entry-invalid', 'id must match ' + ENTRY_ID);
      if (!Buffer.isBuffer(secret) || secret.length === 0 || secret.length > 1 << 20) fail('entry-invalid', 'secret must be a non-empty Buffer the user supplied (max 1 MiB); paths are not accepted');
      if (!Array.isArray(purposes) || purposes.length === 0 || !purposes.every((p) => PURPOSE.test(p))) fail('entry-invalid', 'at least one purpose required');
      if (typeof label !== 'string' || label.length > 200) fail('entry-invalid', 'label');
      consume(grant, { action: 'add', entryId: id, purpose: null, requester: null });
      const b = nextBody((nb) => {
        const meta = { vaultId: nb.vaultId, id, version: nb.generation, kind: 'user', purposes: [...purposes].sort(), label };
        nb.entries[id] = { ...writeEntryFile(L, vk, meta, secret), version: nb.generation, purposes: meta.purposes, label };
        nb.log = appendLog({ event: 'add', entryId: id, purpose: null, requester: null });
      });
      commit(b);
      return { id, version: b.generation };
    },
    deleteEntry({ id, grant }) {
      live();
      if (!body.entries[id]) fail('entry-not-found');
      consume(grant, { action: 'delete', entryId: id, purpose: null, requester: null });
      commit(nextBody((nb) => { delete nb.entries[id]; nb.log = appendLog({ event: 'delete', entryId: id, purpose: null, requester: null }); }));
    },
    /** Release a secret for ONE purpose to ONE named requester. After return, we cannot control it. */
    release({ id, purpose, requester, grant }) {
      live();
      const e = body.entries[id];
      if (!e) fail('entry-not-found');
      if (typeof requester !== 'string' || !requester) fail('release-invalid', 'requester required');
      consume(grant, { action: 'release', entryId: id, purpose, requester });
      if (!e.purposes.includes(purpose)) fail('purpose-not-allowed', `entry ${id} is not authorized for purpose ${purpose}`);
      const secret = readEntryFile(L, vk, body.vaultId, e, { id, version: e.version, kind: 'user' });
      // log + anchor BEFORE handing the secret out (a crash after this point leaves a logged release)
      commit(nextBody((nb) => { nb.log = appendLog({ event: 'release', entryId: id, purpose, requester }); }));
      return secret;
    },
    /** Hybrid owner signature (Ed25519 + ML-DSA-65), e.g. for local firewall policy edits. */
    ownerSign({ context, payload, grant }) {
      live();
      consume(grant, { action: 'owner-sign', entryId: null, purpose: context, requester: null });
      commit(nextBody((nb) => { nb.log = appendLog({ event: 'owner-sign', entryId: null, purpose: context, requester: null }); }));
      return { sig: ownerSign(ownerPriv, context, payload), ownerFp: body.ownerFp, ownerKeys: { ...body.ownerKeys } };
    },
    /** Revoke the current owner keys (suspected compromise) and issue new ones. */
    rotateOwnerKeys({ grant }) {
      live();
      consume(grant, { action: 'rotate', entryId: null, purpose: 'owner-keys', requester: null });
      const fresh = newOwnerKeys();
      fresh.priv.logKey = ownerPriv.logKey;
      const b = nextBody((nb) => {
        nb.revokedOwnerFps = [...nb.revokedOwnerFps, nb.ownerFp];
        nb.ownerKeys = fresh.pub; nb.ownerFp = fresh.fp;
        nb.ownerEntry = { ...writeEntryFile(L, vk, { vaultId: nb.vaultId, id: OWNER_ENTRY, version: nb.generation, kind: 'internal', purposes: [], label: 'owner signing keys' }, Buffer.from(JSON.stringify(fresh.priv))), version: nb.generation };
        nb.log = appendLog({ event: 'owner-keys-rotated', entryId: null, purpose: null, requester: null });
      });
      const oldPriv = ownerPriv; ownerPriv = fresh.priv; // manifest signed with the NEW keys
      try { commit(b); } catch (err) { ownerPriv = oldPriv; throw err; }
      return { ownerFp: fresh.fp };
    },
    /**
     * VK rotation: new VK, every entry re-encrypted, both wraps rewrapped, new epoch. Needs the
     * passphrase and either the current recovery words or newRecovery:true (new words returned).
     * Old ciphertexts in backups/snapshots stay readable with the OLD VK (documented limit).
     */
    rotateVaultKey({ grant, passphrase, recoveryWords = null, newRecovery = false }) {
      live();
      consume(grant, { action: 'rotate', entryId: null, purpose: 'vault-key', requester: null });
      const pass = validatePassphrase(passphrase);
      let recEnt, words = null;
      if (newRecovery) { const r = newRecoverySecret(); recEnt = r.entropy; words = r.words; } else recEnt = wordsToEntropy(recoveryWords);
      const vk2 = crypto.randomBytes(32);
      const oldVk = vk;
      try {
        const kdf = readJson(L.sub('wraps', body.wraps['wrap-1'].name)).json.kdf;
        const b = nextBody((nb) => {
          nb.epoch += 1;
          nb.vkCommit = vkCommit(vk2, nb.vaultId, nb.epoch);
          nb.wraps = {
            'wrap-1': { alg: ARGON_ALG, ...writeContent(L, 'wraps', `wrap-1-${crypto.randomBytes(8).toString('hex')}.json`, makeArgonWrap({ vaultId: nb.vaultId, epoch: nb.epoch, role: 'wrap-1', secret: pass, vk: vk2, kdf })) },
            'wrap-2': { alg: ARGON_ALG, ...writeContent(L, 'wraps', `wrap-2-${crypto.randomBytes(8).toString('hex')}.json`, makeArgonWrap({ vaultId: nb.vaultId, epoch: nb.epoch, role: 'wrap-2', secret: recEnt, vk: vk2, kdf })) },
          };
          for (const [id, e] of Object.entries(body.entries)) {
            const pt = readEntryFile(L, oldVk, body.vaultId, e, { id, version: e.version, kind: 'user' });
            nb.entries[id] = { ...writeEntryFile(L, vk2, { vaultId: nb.vaultId, id, version: nb.generation, kind: 'user', purposes: e.purposes, label: e.label }, pt), version: nb.generation, purposes: e.purposes, label: e.label };
            wipe(pt);
          }
          nb.ownerEntry = { ...writeEntryFile(L, vk2, { vaultId: nb.vaultId, id: OWNER_ENTRY, version: nb.generation, kind: 'internal', purposes: [], label: 'owner signing keys' }, Buffer.from(JSON.stringify(ownerPriv))), version: nb.generation };
          nb.log = appendLog({ event: 'vault-key-rotated', entryId: null, purpose: null, requester: null });
        });
        vk = vk2; // commitManifest MACs the new manifest under the NEW VK
        try { commit(b); } catch (err) { vk = oldVk; wipe(vk2); throw err; }
        wipe(oldVk);
        return { epoch: b.epoch, recoveryWords: words };
      } finally { wipe(pass); wipe(recEnt); }
    },
    lock() { locked = true; wipe(vk); wipe(lk); ownerPriv = null; grants.clear(); },
  };
  return Object.freeze(session);
}

function readRecord(body, name) {
  const r = (body.records || {})[name];
  return r === undefined ? null : structuredClone(r);
}

function publicFromPrivate(priv) {
  const k = (b64) => crypto.createPublicKey(crypto.createPrivateKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'pkcs8' })).export({ type: 'spki', format: 'der' }).toString('base64');
  return { ed25519: k(priv.ed25519), mldsa65: k(priv.mldsa65) };
}

// ------------------------------------------------------------------------------------- recovery
/**
 * Recover on a NEW device (or after losing Wrap-1). No network, no receipt, no entitlement (H6).
 *   sourceDir   : vault files restored from backup (read-only here)
 *   dir/checkpoint : the new device's (empty) vault location and checkpoint
 *   confirm({generation, createdAtMs, epoch, vaultId}) -> boolean : the user must accept the
 *               generation being re-anchored; it is shown, logged and recorded (M7).
 * Refuses to re-anchor a checkpoint that already holds THIS vault at a different generation
 * (that would be a rollback channel). Rotates VK and issues new recovery words by default.
 */
export function recoverVault({ sourceDir, dir, checkpoint, recoveryWords, newPassphrase, confirm, now = Date.now, rotate = true }) {
  const S = layout(sourceDir), L = layout(dir);
  const gens = listDir(S.sub('manifests')).map((f) => Number(f.replace(/\.json$/, ''))).filter(Number.isSafeInteger).sort((a, b) => b - a);
  let picked = null;
  for (const g of gens) {
    const { bytes, json } = readJson(S.sub('manifests', `${g}.json`));
    const body = json?.body;
    if (body?.format === FORMAT.manifest && body.generation === g && verifyOwnerSignature(body.ownerKeys, 'manifest', bodyBytes(body), json.sig || {}) && ownerKeysFp(body.ownerKeys) === body.ownerFp) { picked = { body, mac: json.mac, digest: sha256hex(bytes) }; break; }
  }
  if (!picked) fail('recovery-failed', 'no validly signed manifest in the source');
  acquireCommitLock(L);
  try { return recoverVaultLocked({ S, L, picked, dir, checkpoint, recoveryWords, newPassphrase, confirm, now, rotate }); } finally { releaseCommitLock(L); }
}
function recoverVaultLocked({ S, L, picked, dir, checkpoint, recoveryWords, newPassphrase, confirm, now, rotate }) {
  const existing = checkpoint.read();
  if (existing && (existing.vaultId !== picked.body.vaultId || existing.generation !== picked.body.generation || existing.digest !== picked.digest)) {
    fail('recovery-would-roll-back', `this device's checkpoint already holds vault ${existing.vaultId} at generation ${existing.generation}; refusing to re-anchor to generation ${picked.body.generation}`);
  }
  if (!existing && hasArtifacts(L)) fail('vault-exists', 'destination already holds vault files');
  const shown = { vaultId: picked.body.vaultId, generation: picked.body.generation, createdAtMs: picked.body.createdAtMs, epoch: picked.body.epoch };
  if (typeof confirm !== 'function' || confirm(shown) !== true) fail('recovery-not-confirmed', 'the user did not accept the generation to restore');
  // verify every referenced file in the source, then unwrap Wrap-2
  for (const [sub, r] of [...Object.values(picked.body.wraps).map((w) => ['wraps', w]), ...Object.values(picked.body.entries).map((e) => ['entries', e]), ['entries', picked.body.ownerEntry]]) {
    const f = S.sub(sub, r.name);
    if (!fs.existsSync(f) || sha256hex(fs.readFileSync(f)) !== r.sha256) fail('vault-tamper', `source ${sub}/${r.name} missing or altered`);
  }
  const ent = wordsToEntropy(recoveryWords);
  let vk;
  try { vk = openArgonWrap(readJson(S.sub('wraps', picked.body.wraps['wrap-2'].name)).json, ent, { vaultId: picked.body.vaultId, epoch: picked.body.epoch, role: 'wrap-2' }); } finally { wipe(ent); }
  if (vkCommit(vk, picked.body.vaultId, picked.body.epoch) !== picked.body.vkCommit) { wipe(vk); fail('vk-commitment-mismatch'); }
  const pass = validatePassphrase(newPassphrase);
  // copy the source's referenced files + log into the destination, then re-anchor as a NEW generation
  for (const s of SUBDIRS) fs.mkdirSync(L.sub(s), { recursive: true, mode: 0o700 });
  for (const [sub, r] of [...Object.values(picked.body.wraps).map((w) => ['wraps', w]), ...Object.values(picked.body.entries).map((e) => ['entries', e]), ['entries', picked.body.ownerEntry]]) {
    if (path.resolve(S.sub(sub, r.name)) !== path.resolve(L.sub(sub, r.name))) fs.copyFileSync(S.sub(sub, r.name), L.sub(sub, r.name));
  }
  const ownerPriv = JSON.parse(readEntryFile(L, vk, picked.body.vaultId, picked.body.ownerEntry, { id: OWNER_ENTRY, version: picked.body.ownerEntry.version, kind: 'internal' }).toString('utf8'));
  if (ownerKeysFp(publicFromPrivate(ownerPriv)) !== picked.body.ownerFp) fail('vault-tamper', 'owner private keys do not match the manifest');
  const lk = logKeyOf(ownerPriv);
  const srcLog = readLog(S).slice(0, picked.body.log.count);
  verifyLogChain(srcLog, picked.body.log, lk);
  const b = structuredClone(picked.body);
  b.generation += 1; b.prevDigest = picked.digest; b.createdAtMs = now();
  b.reanchor = { fromGeneration: picked.body.generation, fromDigest: picked.digest, atMs: now(), reason: 'recovery-words', confirmedByUser: true };
  // new Wrap-1 under the new passphrase (same VK/epoch for now)
  const kdf = readJson(L.sub('wraps', picked.body.wraps['wrap-1'].name)).json.kdf;
  b.wraps['wrap-1'] = { alg: ARGON_ALG, ...writeContent(L, 'wraps', `wrap-1-${crypto.randomBytes(8).toString('hex')}.json`, makeArgonWrap({ vaultId: b.vaultId, epoch: b.epoch, role: 'wrap-1', secret: pass, vk, kdf })) };
  const r = { seq: srcLog.length + 1, atMs: now(), prev: picked.body.log.head, event: 'recovery-reanchor', entryId: null, purpose: `from-generation-${picked.body.generation}`, requester: null };
  const link = logLink(r); r.mac = hmac(lk, Buffer.from(link, 'hex')).toString('hex');
  atomicWrite(L.sub('log', 'release.jsonl'), [...srcLog, r].map((x) => JSON.stringify(x)).join('\n') + '\n');
  b.log = { count: r.seq, head: link };
  commitManifest(L, checkpoint, b, ownerPriv, vk, existing ? existing.generation : 0);
  wipe(vk); wipe(lk);
  let recoveryWordsOut = null;
  if (rotate) {
    // Mandatory-by-default VK rotation after recovery: the lost device's Wrap-1 opens only the old VK.
    const s = openVault({ dir, checkpoint, now }).unlock({ passphrase: newPassphrase });
    const g = s.authorize({ action: 'rotate', purpose: 'vault-key', passphrase: newPassphrase });
    recoveryWordsOut = s.rotateVaultKey({ grant: g, passphrase: newPassphrase, newRecovery: true }).recoveryWords;
    s.lock();
  }
  wipe(pass);
  return { vaultId: b.vaultId, restoredGeneration: picked.body.generation, generation: rotate ? b.generation + 1 : b.generation, recoveryWords: recoveryWordsOut };
}

export { VaultError };
export const vkCommitment = vkCommit;
