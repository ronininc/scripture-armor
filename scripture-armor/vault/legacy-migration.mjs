// Explicit, owner-approved migration of a LEGACY plaintext key file into the v5 vault, with dry-run,
// confirmation, verified round trip, optional retirement of the plaintext, and rollback.
//
// Nothing here runs by itself. There is no discovery: the caller names ONE item (a descriptor for
// a known legacy file, e.g. identity.json or the firewall device-key PEM). Every phase that writes
// needs (1) the user's confirmation callback to return true for the exact plan shown, and (2) fresh
// single-use vault grants (software tier: passphrase re-entry) minted through `authorize`.
//
// Phases (each durable step is followed by hooks.step(name), used by the crash tests):
//   plan     : read-only. Inspects the file (type, single link, mode, parse, key/public consistency),
//              the vault and any marker/journal; returns the plan and its id. Writes nothing.
//   apply    : addEntry (the file's bytes, transformed by item.toEntry) -> public record (public
//              fingerprints only) -> journal 'stored' -> release(verify purpose) and compare with the
//              file byte-for-byte (constant time) -> journal 'verified'. The plaintext file is NOT
//              touched; until 'retire' the legacy file and the vault copy coexist (stated in the plan).
//   retire   : re-verify the round trip -> write the marker -> rename the file aside -> overwrite with
//              zeros + fsync + unlink -> journal 'retired'. BEST EFFORT ONLY: APFS copy-on-write, SSD
//              wear levelling, snapshots, Time Machine and sync keep older copies. Stated in the plan.
//   rollback : restore the file from the vault (byte-identical, fingerprints re-checked) if it is
//              gone -> remove the marker -> delete the vault entry and its record -> remove journal.
//              Works from ANY partial state (crash between any two steps) and is idempotent.
// What it does NOT do: make the migrated keys hardware-backed or post-quantum, or protect them from
// same-user code while the vault is unlocked. Software tier = Argon2id passphrase wrap.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { atomicWrite } from './checkpoint.mjs';
import { canonicalJson, sha256hex, ctEqual } from './primitives.mjs';
import { IDENTITY_VAULT_MARKER, identityTag } from '../armor.mjs';

const JOURNAL_SCHEMA = 'scripture-armor.legacy-migration-journal/1';
const MARKER_SCHEMA = 'scripture-armor.legacy-migration-marker/1';
const fail = (code, detail = '') => { const e = Error(detail ? `${code}: ${detail}` : code); e.code = code; throw e; };

// ------------------------------------------------------------------------------------ file helpers
function statPrivate(file) {
  let st;
  try { st = fs.lstatSync(file); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
  if (!st.isFile() || st.isSymbolicLink()) fail('migration-source-invalid', `${path.basename(file)} is not a regular file`);
  if (st.nlink !== 1) fail('migration-source-invalid', `${path.basename(file)} has ${st.nlink} hard links`);
  return st;
}
function readPrivate(file) {
  const st = statPrivate(file);
  if (!st) return null;
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const f = fs.fstatSync(fd);
    if (f.ino !== st.ino || f.size !== st.size) fail('migration-source-changed', 'file changed while reading');
    return { bytes: fs.readFileSync(fd), st };
  } finally { fs.closeSync(fd); }
}
const readJsonFile = (file) => { const r = readPrivate(file); if (!r) return null; try { return JSON.parse(r.bytes.toString('utf8')); } catch { fail('migration-state-corrupt', `${path.basename(file)} unparseable`); } };
const writeJsonFile = (file, obj) => atomicWrite(file, `${JSON.stringify(obj, null, 2)}\n`);
/** Overwrite with zeros, fsync, unlink. BEST EFFORT (see header). */
function scrubAndUnlink(file) {
  const st = statPrivate(file);
  if (!st) return;
  const fd = fs.openSync(file, fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0));
  try { fs.writeSync(fd, Buffer.alloc(st.size), 0, st.size, 0); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.rmSync(file);
  try { const d = fs.openSync(path.dirname(file), 'r'); try { fs.fsyncSync(d); } finally { fs.closeSync(d); } } catch {}
}
const retiringFile = (item) => `${item.sourceFile}.retiring`;
const entryExists = (session, id) => session.list().some((e) => e.id === id);

// ------------------------------------------------------------------------------------- descriptor
/**
 * Descriptor for the legacy Armor identity (identity.json: X25519, Ed25519, ML-KEM-768 and ML-DSA-65
 * PRIVATE keys in plaintext JSON, mode 0600, store tag keyed from a key in the same file).
 */
export function identityMigrationItem(identityDir) {
  if (!path.isAbsolute(identityDir || '')) fail('migration-invalid', 'absolute identity directory required');
  const pubOf = (crv, x, d) => crypto.createPublicKey(crypto.createPrivateKey({ key: { kty: 'OKP', crv, x, d }, format: 'jwk' })).export({ format: 'jwk' }).x;
  const derPub = (b64) => crypto.createPublicKey(crypto.createPrivateKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }).toString('base64');
  const fp = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
  return Object.freeze({
    kind: 'armor-identity',
    label: 'Armor identity keys (identity.json)',
    sourceFile: path.join(identityDir, 'identity.json'),
    markerFile: path.join(identityDir, IDENTITY_VAULT_MARKER),
    journalFile: path.join(identityDir, 'identity.migration-journal.json'),
    entryId: 'armor-identity',
    recordName: 'armor.identity',
    fingerprintKeys: ['sealFp', 'signFp', 'kemFp', 'mldsaFp'],
    purposes: ['armor:identity-use', 'migration:verify', 'migration:rollback'],
    verifyPurpose: 'migration:verify',
    rollbackPurpose: 'migration:rollback',
    requester: 'armor-migrate',
    consequences: [
      'After RETIRE, vaultd and the armor CLI refuse to load identity.json (they need the vault, which this release does not wire in yet): unattended unwrap, mesh signing, seal-output and dock-proof STOP until you roll back. This is the unattended-use trade-off of design section 9.',
      'Packages sealed to this identity stay readable: the same keys are kept in the vault, and rollback restores identity.json byte-for-byte.',
      'Retiring the plaintext is best effort: APFS snapshots, Time Machine, sync and SSD remapping can keep older copies of identity.json.',
    ],
    inspect(bytes) {
      let id;
      try { id = JSON.parse(bytes.toString('utf8')); } catch { fail('migration-source-invalid', 'identity.json is not JSON'); }
      for (const k of ['seal_pub', 'seal_priv', 'sign_pub', 'sign_priv', 'kem_pub', 'kem_priv', 'mldsa_pub', 'mldsa_priv']) if (typeof id?.[k] !== 'string') fail('migration-source-invalid', `identity.json lacks ${k}`);
      if (id.integrity !== undefined && identityTag(id) !== id.integrity) fail('migration-source-invalid', 'identity.json fails its store integrity tag (altered outside Armor); refusing to migrate it');
      if (pubOf('X25519', id.seal_pub, id.seal_priv) !== id.seal_pub || pubOf('Ed25519', id.sign_pub, id.sign_priv) !== id.sign_pub
        || derPub(id.kem_priv) !== id.kem_pub || derPub(id.mldsa_priv) !== id.mldsa_pub) fail('migration-source-invalid', 'a private key does not match its public key');
      const fingerprints = { sealFp: fp(Buffer.from(id.seal_pub, 'base64url')), signFp: fp(Buffer.from(id.sign_pub, 'base64url')), kemFp: fp(Buffer.from(id.kem_pub, 'base64')), mldsaFp: fp(Buffer.from(id.mldsa_pub, 'base64')) };
      return { fingerprints, integrityTag: id.integrity === undefined ? 'absent' : 'valid', fields: Object.keys(id).sort(), publicRecord: { entryId: 'armor-identity', ...fingerprints } };
    },
    toEntry: (bytes) => Buffer.from(bytes),
    fromEntry: (buf) => Buffer.from(buf),
  });
}

// -------------------------------------------------------------------------------------- engine
function journal(item) { return readJsonFile(item.journalFile); }
function setJournal(item, fields) {
  writeJsonFile(item.journalFile, { schema: JOURNAL_SCHEMA, kind: item.kind, ...(journal(item) || {}), ...fields, updatedAtMs: Date.now() });
}

/** Read-only status of an item: which durable steps exist. Never writes. */
export function migrationStatus({ item, vault }) {
  const src = statPrivate(item.sourceFile);
  const s = {
    kind: item.kind,
    source: src ? { present: true, bytes: src.size, mode: (src.mode & 0o777).toString(8) } : { present: false },
    retiringCopy: Boolean(statPrivate(retiringFile(item))),
    marker: Boolean(statPrivate(item.markerFile)),
    journal: journal(item)?.state || null,
    // F-12: with no vault, openVault() yields no record()/list(): report 'no vault' instead of crashing
    vaultRecord: typeof vault?.record === 'function' ? Boolean(vault.record(item.recordName)) : null,
    vaultEntry: typeof vault?.list === 'function' ? entryExists(vault, item.entryId) : null,
  };
  s.phase = s.marker && !s.source.present && !s.retiringCopy ? 'retired'
    : s.marker || s.retiringCopy ? 'retire-interrupted'
      : s.journal === 'verified' ? 'applied-plaintext-kept'
        : s.journal || s.vaultRecord || s.vaultEntry ? 'apply-incomplete'
          : 'not-migrated';
  return s;
}

/** DRY RUN. Read-only: inspects and describes. Returns { planId, ... }. */
export function planMigration({ item, vault }) {
  const vs = vault.status();
  if (vs.state === 'absent') fail('vault-absent', 'create the vault first (explicit user action)');
  const status = migrationStatus({ item, vault });
  if (status.phase !== 'not-migrated') fail('migration-in-progress', `current phase: ${status.phase} (finish it with retire, or roll back)`);
  const src = readPrivate(item.sourceFile);
  if (!src) fail('migration-source-missing', `${path.basename(item.sourceFile)} not found`);
  const looseMode = (src.st.mode & 0o077) !== 0;
  const info = item.inspect(src.bytes);
  const roundTripOk = ctEqual(item.fromEntry(item.toEntry(src.bytes)), src.bytes);
  if (!roundTripOk) fail('migration-source-invalid', 'the file cannot be restored byte-for-byte from its vault encoding; refusing (rollback must be exact)');
  const binding = { kind: item.kind, file: item.sourceFile, dev: src.st.dev, ino: src.st.ino, size: src.st.size, mtimeMs: Math.trunc(src.st.mtimeMs), fingerprints: info.fingerprints, vaultId: vs.vaultId, entryId: item.entryId };
  const planId = sha256hex(Buffer.from(canonicalJson(binding))).slice(0, 16);
  return Object.freeze({
    schema: 'scripture-armor.legacy-migration-plan/1', planId, kind: item.kind, label: item.label,
    source: { file: item.sourceFile, bytes: src.st.size, mode: (src.st.mode & 0o777).toString(8), looseMode, integrityTag: info.integrityTag ?? null, fields: info.fields ?? null },
    fingerprints: info.fingerprints,
    vault: { vaultId: vs.vaultId, tier: vs.tier, kdfProfile: vs.kdfProfile, testParameters: vs.testParameters, checkpoint: vs.checkpoint?.kind },
    entry: { id: item.entryId, purposes: [...item.purposes], publicRecord: item.recordName },
    steps: [
      `apply: store the file's bytes as vault entry "${item.entryId}" (purposes ${item.purposes.join(', ')}), record its PUBLIC fingerprints, then release it once for "${item.verifyPurpose}" and compare byte-for-byte. The plaintext file is kept.`,
      'retire (separate confirmation): re-verify, write the marker, then overwrite and delete the plaintext file (best effort).',
      'rollback (any time): restore the file from the vault byte-for-byte, remove the marker, delete the vault entry.',
    ],
    consequences: [...(item.consequences || [])],
    writesNothing: true,
  });
}

function requireConfirm(confirm, what) {
  if (typeof confirm !== 'function' || confirm(what) !== true) fail('migration-not-confirmed', 'the user did not confirm');
}
const hook = (hooks, name) => { if (hooks?.step) hooks.step(name); };

function verifyRoundTrip(item, session, authorize, srcBytes) {
  const grant = authorize({ action: 'release', entryId: item.entryId, purpose: item.verifyPurpose, requester: item.requester });
  const out = session.release({ id: item.entryId, purpose: item.verifyPurpose, requester: item.requester, grant });
  let restored;
  try { restored = item.fromEntry(out); } finally { out.fill(0); }
  try {
    if (!ctEqual(restored, srcBytes)) fail('migration-verify-failed', 'vault copy does not match the file byte-for-byte');
  } finally { restored.fill(0); }
}

/**
 * APPLY. Needs the plan the user saw (planId must still match), confirm(plan) === true and
 * authorize(spec) -> grant. Leaves the plaintext file in place.
 */
export function applyMigration({ item, session, planId, authorize, confirm, hooks = null }) {
  const plan = planMigration({ item, vault: session });
  if (plan.planId !== planId) fail('migration-plan-changed', 'the file or vault changed since the dry run; run the dry run again');
  requireConfirm(confirm, plan);
  if (entryExists(session, item.entryId) || session.record(item.recordName)) fail('migration-in-progress', 'vault already holds this entry');
  const src = readPrivate(item.sourceFile);
  const info = item.inspect(src.bytes);
  const entryBytes = item.toEntry(src.bytes);
  try {
    session.addEntry({ id: item.entryId, label: item.label, secret: entryBytes, purposes: [...item.purposes], grant: authorize({ action: 'add', entryId: item.entryId }) });
  } finally { entryBytes.fill(0); }
  hook(hooks, 'after-add');
  session.setRecord({ name: item.recordName, value: info.publicRecord, grant: authorize({ action: 'record', purpose: item.recordName }) });
  hook(hooks, 'after-record');
  setJournal(item, { state: 'stored', planId, vaultId: plan.vault.vaultId, entryId: item.entryId, fingerprints: info.fingerprints });
  hook(hooks, 'after-journal-stored');
  verifyRoundTrip(item, session, authorize, src.bytes);
  setJournal(item, { state: 'verified' });
  hook(hooks, 'after-verified');
  return { phase: 'applied-plaintext-kept', planId, entryId: item.entryId, fingerprints: info.fingerprints, plaintextKept: true };
}

/** RETIRE the plaintext file (separate, explicit confirmation). Resumes an interrupted retire. */
export function retirePlaintext({ item, session, authorize, confirm, hooks = null }) {
  const st = migrationStatus({ item, vault: session });
  if (!['applied-plaintext-kept', 'retire-interrupted'].includes(st.phase) || !st.vaultEntry || !st.vaultRecord) fail('migration-not-applied', `phase is ${st.phase}; apply (and verify) first`);
  const j = journal(item);
  requireConfirm(confirm, { action: 'retire-plaintext', file: item.sourceFile, consequences: item.consequences || [] });
  // Re-verify against whichever plaintext copy still exists (a crash may have left only the aside copy).
  const live = readPrivate(item.sourceFile);
  if (live) {
    const info = item.inspect(live.bytes);
    if (canonicalJson(info.fingerprints) !== canonicalJson(j?.fingerprints || {})) fail('migration-verify-failed', 'plaintext file no longer matches the migrated keys');
    verifyRoundTrip(item, session, authorize, live.bytes);
  } else {
    // Resuming after a crash past the rename: the aside copy may be partly zeroed already. The vault
    // copy was verified at apply; re-check that it still opens and matches the recorded fingerprints.
    const grant = authorize({ action: 'release', entryId: item.entryId, purpose: item.verifyPurpose, requester: item.requester });
    const out = session.release({ id: item.entryId, purpose: item.verifyPurpose, requester: item.requester, grant });
    try { if (canonicalJson(item.inspect(item.fromEntry(out)).fingerprints) !== canonicalJson(j?.fingerprints || {})) fail('migration-verify-failed', 'vault copy does not match the recorded fingerprints'); } finally { out.fill(0); }
  }
  if (!st.marker) writeJsonFile(item.markerFile, { schema: MARKER_SCHEMA, kind: item.kind, vaultId: j.vaultId, entryId: item.entryId, record: item.recordName, fingerprints: j.fingerprints, atMs: Date.now(),
    note: 'This key file now lives only in the Scripture Armor vault. Roll back with the vault migration command to restore it.' });
  hook(hooks, 'after-marker');
  if (statPrivate(item.sourceFile)) fs.renameSync(item.sourceFile, retiringFile(item));
  hook(hooks, 'after-rename');
  scrubAndUnlink(retiringFile(item));
  hook(hooks, 'after-scrub');
  setJournal(item, { state: 'retired' });
  return { phase: 'retired', bestEffortErasure: true, note: 'Older copies may remain in snapshots, backups and sync.' };
}

/** ROLLBACK from any phase. Idempotent; safe to re-run after a crash at any step. */
export function rollbackMigration({ item, session, authorize, confirm, hooks = null }) {
  const st = migrationStatus({ item, vault: session });
  if (st.phase === 'not-migrated') return { phase: 'not-migrated', changed: false };
  requireConfirm(confirm, { action: 'rollback', kind: item.kind, phase: st.phase });
  const j = journal(item);
  const rec = session.record(item.recordName);
  const expectFps = j?.fingerprints || (rec ? Object.fromEntries(item.fingerprintKeys.map((k) => [k, rec[k]])) : null);
  // 1. make sure a correct plaintext file exists again (only if it was retired or is incomplete)
  const cur = readPrivate(item.sourceFile);
  if (!cur || (expectFps && canonicalJson(pickFps(item.inspect(cur.bytes).fingerprints, expectFps)) !== canonicalJson(expectFps))) {
    if (!st.vaultEntry) fail('migration-rollback-impossible', 'the plaintext file is missing and the vault holds no copy');
    const grant = authorize({ action: 'release', entryId: item.entryId, purpose: item.rollbackPurpose, requester: item.requester });
    const out = session.release({ id: item.entryId, purpose: item.rollbackPurpose, requester: item.requester, grant });
    let bytes;
    try { bytes = item.fromEntry(out); } finally { out.fill(0); }
    try {
      const info = item.inspect(bytes);
      if (expectFps && canonicalJson(pickFps(info.fingerprints, expectFps)) !== canonicalJson(expectFps)) fail('migration-rollback-impossible', 'vault copy does not match the recorded fingerprints');
      if (cur) fs.rmSync(item.sourceFile);
      atomicWrite(item.sourceFile, bytes);
    } finally { bytes.fill(0); }
  }
  hook(hooks, 'after-restore-file');
  if (statPrivate(retiringFile(item))) scrubAndUnlink(retiringFile(item));
  if (statPrivate(item.markerFile)) fs.rmSync(item.markerFile);
  hook(hooks, 'after-marker-removed');
  if (entryExists(session, item.entryId)) session.deleteEntry({ id: item.entryId, grant: authorize({ action: 'delete', entryId: item.entryId }) });
  hook(hooks, 'after-entry-deleted');
  if (session.record(item.recordName)) session.setRecord({ name: item.recordName, value: null, grant: authorize({ action: 'record', purpose: item.recordName }) });
  if (statPrivate(item.journalFile)) fs.rmSync(item.journalFile);
  return { phase: 'not-migrated', changed: true, restoredFrom: cur ? 'kept-plaintext' : 'vault' };
}
const pickFps = (got, want) => Object.fromEntries(Object.keys(want).map((k) => [k, got[k]]));
