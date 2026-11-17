// Rollback checkpoints for the vault manifest (review H3/H4/H7).
//
// Two kinds, one interface:
//   read()   -> null (no checkpoint at all) | record; THROWS on unreadable/corrupt/unavailable
//               (never maps "cannot read" to "fresh"; review H4)
//   commit({ expected, next }) -> compare-and-swap; expected = generation the caller built on
//                                 (0 for the first commit), next = new record
//   describe() -> { kind, strength, detail }
//
// digest checkpoint  record = { vaultId, generation, digest, ownerFp, epoch }
//   - file      : createFileCheckpoint(). SOFTWARE TIER, WEAK: anyone who can write the user's files
//                 can restore the checkpoint file together with the vault files. It detects a
//                 restore of vault files ALONE (e.g. from a backup that does not include it).
//   - keychain  : the native macOS helper (mac/ProtectedGenerationStore.swift style item). NOT
//                 wired here; persistence/restore tests are BLOCKED (no real Keychain writes allowed;
//                 needs a disposable Mac). See VAULT-REPORT.md.
// monotonic counter  record = { generation } only (hardware counters hold a number, not a digest)
//   - createSimulatedMonotonicCounter(): IN-MEMORY SIMULATION of a TPM NV counter used to test the
//     protocol. It is NOT a hardware counter and gives no protection by itself.
//   - createTpmNvCounter(): detects tpm2-tools + a TPM device; on this Mac it reports unavailable.
//     Commands are specified but UNTESTED (needs swtpm or Linux hardware).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

const REC_KEYS = ['schema', 'vaultId', 'generation', 'digest', 'ownerFp', 'epoch'];
const SCHEMA = 'scripture-armor.vault-checkpoint/1';

function validRecord(r) {
  return r && r.schema === SCHEMA && typeof r.vaultId === 'string' && /^[0-9a-f]{32}$/.test(r.vaultId)
    && Number.isSafeInteger(r.generation) && r.generation >= 1 && /^[0-9a-f]{64}$/.test(r.digest)
    && /^[0-9a-f]{64}$/.test(r.ownerFp) && Number.isSafeInteger(r.epoch) && r.epoch >= 1
    && Object.keys(r).every((k) => REC_KEYS.includes(k));
}

export function atomicWrite(file, data, { exclusive = false } = {}) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (exclusive) {
    const fd = fs.openSync(file, 'wx', 0o600);
    try { fs.writeSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } else {
    const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const fd = fs.openSync(tmp, 'wx', 0o600);
    try { fs.writeSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, file);
  }
  try { const d = fs.openSync(dir, 'r'); try { fs.fsyncSync(d); } finally { fs.closeSync(d); } } catch {}
}

export function createFileCheckpoint(file) {
  if (!path.isAbsolute(file || '')) throw Error('absolute checkpoint path required');
  const read = () => {
    let st;
    try { st = fs.lstatSync(file); } catch (e) { if (e.code === 'ENOENT') return null; throw Error(`checkpoint-unavailable: ${e.code}`); }
    if (!st.isFile() || st.isSymbolicLink()) throw Error('checkpoint-corrupt: not a regular file');
    let r;
    try { r = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw Error('checkpoint-corrupt: unparseable'); }
    if (!validRecord(r)) throw Error('checkpoint-corrupt: invalid record');
    return r;
  };
  return Object.freeze({
    kind: 'digest',
    describe: () => ({ kind: 'file-digest', strength: 'weak', detail: 'software tier: a same-user writer can restore this file together with the vault files; detects restoring vault files alone' }),
    read,
    commit({ expected, next }) {
      const cur = read();
      const curGen = cur ? cur.generation : 0;
      if (curGen !== expected) throw Error(`checkpoint-stale: expected generation ${expected}, checkpoint is at ${curGen}`);
      if (cur && cur.vaultId !== next.vaultId) throw Error('checkpoint-vault-mismatch');
      const rec = { schema: SCHEMA, ...next };
      // first record on a device may start at any generation (recovery re-anchors at N+1); after that, +1 only
      if (!validRecord(rec) || (cur ? rec.generation !== expected + 1 : rec.generation < 1)) throw Error('checkpoint-invalid-next');
      atomicWrite(file, `${JSON.stringify(rec)}\n`);
      return rec;
    },
  });
}

/** SIMULATION of a hardware monotonic counter (value only; can only go up by exactly 1 per commit). */
export function createSimulatedMonotonicCounter({ start = null } = {}) {
  let value = start; // null = NV index not defined yet
  return Object.freeze({
    kind: 'monotonic',
    simulated: true,
    describe: () => ({ kind: 'simulated-monotonic-counter', strength: 'simulation-only', detail: 'in-memory stand-in for a TPM NV counter; protocol tests only' }),
    read: () => (value === null ? null : { generation: value }),
    commit({ expected, next }) {
      const cur = value === null ? 0 : value;
      if (cur !== expected || (value === null ? next.generation < 1 : next.generation !== expected + 1)) throw Error(`checkpoint-stale: counter at ${cur}`);
      value = next.generation; return { generation: value };
    },
    /** Test hook: an attacker (or an orderly-counter jump after unclean shutdown) increments it. */
    bumpOutOfBand() { value = (value ?? 0) + 1; },
  });
}

/**
 * TPM 2.0 NV counter (Linux tier). Detection only on this machine. Protocol (H7):
 *  - NV index defined once with TPMA_NV_COUNTER, auth = a value derived from the vault (D cannot
 *    increment without it: prevents increment DoS by same-user code that lacks the auth),
 *    NOT TPMA_NV_ORDERLY (orderly counters may jump after unclean shutdown) — if the platform only
 *    offers orderly indices, a jump surfaces as 'counter-ahead' and needs owner re-anchor.
 *  - commit = write manifest N+1 (records counter N+1 under the owner signature), then
 *    tpm2_nvincrement. A crash before the increment leaves N+1 unreferenced (lost write).
 *  - Increments are per generation; release-log anchoring batches to limit NV wear (design).
 * Command shapes (UNTESTED): tpm2_nvread -C o <index> | tpm2_nvincrement -C <index> -P <auth> <index>
 */
export function createTpmNvCounter({ which = (cmd) => { try { return execFileSync('/usr/bin/env', ['which', cmd], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { return ''; } },
  exists = fs.existsSync } = {}) {
  const tools = ['tpm2_nvincrement', 'tpm2_nvread', 'tpm2_nvdefine'].map((c) => [c, which(c)]);
  const device = ['/dev/tpmrm0', '/dev/tpm0'].find((d) => exists(d)) || null;
  const missing = [...tools.filter(([, p]) => !p).map(([c]) => c), ...(device ? [] : ['/dev/tpmrm0'])];
  const available = missing.length === 0;
  const unavailable = () => { throw Error(`checkpoint-unavailable: TPM NV counter not available (${missing.join(', ')} missing)`); };
  return Object.freeze({
    kind: 'monotonic',
    available,
    describe: () => ({ kind: 'tpm2-nv-counter', strength: available ? 'hardware-monotonic (untested implementation)' : 'unavailable', detail: available ? 'tpm2-tools present; implementation UNTESTED' : `unavailable: missing ${missing.join(', ')}` }),
    read: available ? () => { throw Error('checkpoint-unavailable: TPM NV implementation is not built (design only; needs swtpm/hardware to test)'); } : unavailable,
    commit: available ? () => { throw Error('checkpoint-unavailable: TPM NV implementation is not built'); } : unavailable,
  });
}
