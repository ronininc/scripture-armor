// Worker half of the owner vault CLI (vault/owner-cli.mjs; `vaultd.mjs vault-create|vault-recover|vault-rotate`).
//
// The vault library's confirmation callbacks (createVault/rotateVaultKey confirmWords, recoverVault confirm) are
// SYNCHRONOUS: they run inside the library between "files written" and "commit". The owner's answer comes from a
// terminal or stdin, which is asynchronous. So the library runs HERE, in a worker thread, and each callback posts
// its question to the main thread and BLOCKS (Atomics.wait) until the main thread stores the owner's answer
// (1 = confirmed, 2 = not confirmed). Anything but an explicit 1 is "not confirmed": the library then commits
// nothing (create), rolls back the staged words (rotate) or refuses the re-anchor (recover).
//
// Secrets (passphrases, recovery words) arrive in workerData and are never written anywhere by this file; the
// only thing posted back besides the results is the freshly generated word list, which the main thread shows once.
import { workerData, parentPort } from 'node:worker_threads';
import { createVault, openVault, recoverVault } from './vault.mjs';
import { createFileCheckpoint } from './checkpoint.mjs';
import { KDF_PROFILES } from './primitives.mjs';
import fs from 'node:fs';
import crypto from 'node:crypto';

const { op, dir, checkpointFile, sourceDir, discardInterrupted, keepWords, sab } = workerData;
const answer = new Int32Array(sab);

/** Ask the main thread; block until it answers. Returns true only on an explicit confirmation. */
function ask(kind, data) {
  Atomics.store(answer, 0, 0);
  parentPort.postMessage({ type: 'ask', kind, data });
  Atomics.wait(answer, 0, 0);
  const v = Atomics.load(answer, 0);
  Atomics.store(answer, 0, 0);
  return v === 1;
}
const askWords = (words) => ask('words', { words: [...words] });

async function run() {
  const checkpoint = createFileCheckpoint(checkpointFile);
  if (op === 'create') {
    const r = createVault({ dir, checkpoint, passphrase: workerData.passphrase, kdf: KDF_PROFILES.interactive, confirmWords: askWords, discardInterrupted: discardInterrupted === true });
    return { vaultId: r.vaultId, kdfProfile: r.kdfProfile, tier: r.tier, wordsConfirmed: r.wordsConfirmed, generation: 1 };
  }
  if (op === 'recover') {
    let rotationError = null;
    let r;
    try {
      r = recoverVault({
        sourceDir, dir, checkpoint, recoveryWords: workerData.recoveryWords, newPassphrase: workerData.newPassphrase,
        confirm: (shown) => ask('generation', shown), confirmWords: askWords, discardInterrupted: discardInterrupted === true,
      });
    } catch (e) {
      // The re-anchor commits BEFORE the mandatory key rotation. A refused/failed rotation leaves a usable
      // recovered vault (old words still valid, reanchor.vkRotation 'pending'): report that state honestly.
      if (e.code !== 'recovery-words-not-confirmed') throw e;
      rotationError = e.code;
    }
    const st = openVault({ dir, checkpoint }).status();
    return {
      vaultId: st.vaultId ?? r?.vaultId ?? null, ownerFp: st.ownerFp ?? null, generation: st.generation ?? null,
      restoredGeneration: r?.restoredGeneration ?? st.reanchor?.fromGeneration ?? null,
      vkRotation: st.reanchor?.vkRotation ?? null, rotationError,
    };
  }
  if (op === 'rotate') {
    // --keep-words: the words must open THIS vault before they are re-wrapped under the new key (a valid but
    // different phrase would otherwise silently replace the owner's real recovery words).
    if (keepWords) openVault({ dir, checkpoint }).unlock({ recoveryWords: workerData.recoveryWords }).lock();
    const s = openVault({ dir, checkpoint }).unlock({ passphrase: workerData.passphrase });
    try {
      const grant = s.authorize({ action: 'rotate', purpose: 'vault-key', passphrase: workerData.passphrase });
      const r = keepWords
        ? s.rotateVaultKey({ grant, passphrase: workerData.passphrase, recoveryWords: workerData.recoveryWords })
        : s.rotateVaultKey({ grant, passphrase: workerData.passphrase, newRecovery: true, confirmWords: askWords });
      const st = s.status();
      return { vaultId: st.vaultId, ownerFp: st.ownerFp, generation: st.generation, epoch: r.epoch, newWords: !keepWords };
    } finally { s.lock(); }
  }
  if (op === 'add-secret') {
    // Custody import: the source file is opened READ-ONLY and never modified, moved or copied anywhere but into the
    // vault (encrypted). Only a regular file (no symlink) of at most 64 KiB is accepted. After the commit the entry is
    // released once under its first purpose and compared byte-for-byte; every plaintext buffer is wiped.
    const { entryId, sourceFile, purposes, label } = workerData;
    const st = fs.lstatSync(sourceFile);
    if (!st.isFile() || st.isSymbolicLink()) throw Object.assign(new Error('source must be a regular file (not a symlink)'), { code: 'source-invalid' });
    if (st.size === 0 || st.size > 65536) throw Object.assign(new Error('source must be 1 byte to 64 KiB'), { code: 'source-invalid' });
    const fd = fs.openSync(sourceFile, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    let secret;
    try { secret = Buffer.alloc(st.size); if (fs.readSync(fd, secret, 0, st.size, 0) !== st.size) throw Object.assign(new Error('short read'), { code: 'source-invalid' }); } finally { fs.closeSync(fd); }
    const digest = crypto.createHash('sha256').update(secret).digest();
    const s = openVault({ dir, checkpoint }).unlock({ passphrase: workerData.passphrase });
    try {
      if (s.list().some((e) => e.id === entryId)) throw Object.assign(new Error(`entry ${entryId} already exists; nothing was changed`), { code: 'entry-exists' });
      s.addEntry({ id: entryId, secret, purposes, ...(label ? { label } : {}), grant: s.authorize({ action: 'add', entryId, passphrase: workerData.passphrase }) });
      const r = s.release({ id: entryId, purpose: purposes[0], requester: 'custody-verify', grant: s.authorize({ action: 'release', entryId, purpose: purposes[0], requester: 'custody-verify', passphrase: workerData.passphrase }) });
      const back = Buffer.from(r.secret ?? r);
      const verified = crypto.timingSafeEqual(crypto.createHash('sha256').update(back).digest(), digest);
      back.fill(0);
      return { entryId, bytes: st.size, purposes, verified, generation: s.status().generation };
    } finally { s.lock(); secret.fill(0); digest.fill(0); }
  }
  if (op === 'list') {
    const s = openVault({ dir, checkpoint }).unlock({ passphrase: workerData.passphrase });
    try { return { entries: s.list().map((e) => ({ id: e.id, label: e.label ?? null, purposes: e.purposes })) }; } finally { s.lock(); }
  }
  throw Object.assign(new Error(`unknown vault op ${op}`), { code: 'usage' });
}

run().then(
  (result) => parentPort.postMessage({ type: 'done', result }),
  (e) => parentPort.postMessage({ type: 'error', code: e?.code ?? null, message: String(e?.message ?? e).slice(0, 400) }),
);
