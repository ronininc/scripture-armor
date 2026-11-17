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
  throw Object.assign(new Error(`unknown vault op ${op}`), { code: 'usage' });
}

run().then(
  (result) => parentPort.postMessage({ type: 'done', result }),
  (e) => parentPort.postMessage({ type: 'error', code: e?.code ?? null, message: String(e?.message ?? e).slice(0, 400) }),
);
