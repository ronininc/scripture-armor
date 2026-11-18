// Owner vault CLI: create / recover / rotate the identity's local vault (format v5, vault/vault.mjs).
//
//   vaultd.mjs vault-create  [--identity-dir D] [--passphrase-stdin] [--discard-interrupted]
//   vaultd.mjs vault-recover [--identity-dir D] [--passphrase-stdin] [--from <backup vault dir>] [--discard-interrupted]
//   vaultd.mjs vault-rotate  [--identity-dir D] [--passphrase-stdin] [--keep-words]
//
// All three run with the daemon STOPPED (they never talk to vaultd); vault-recover REFUSES while vaultd runs for
// this identity, because it re-anchors the vault and records a binding incident the running daemon would not see.
//
// Secret input. In a terminal every secret is read WITHOUT ECHO (raw mode, like vault-bind / approve) and a new
// passphrase is entered twice. With --passphrase-stdin each answer is ONE LINE of stdin, in the order the command
// asks for it (prompts go to stderr, results to stdout as JSON lines):
//   vault-create   1 new passphrase                    2 the recovery words typed back (after they are shown)
//   vault-recover  1 recovery words  2 new passphrase  3 RESTORE (after the generation is shown)  4 new words typed back
//   vault-rotate   1 passphrase                        2 the new words typed back   (--keep-words: 2 the current words)
//
// Recovery words are shown exactly ONCE, when they are created: to the terminal (stdout when it is a terminal,
// else stderr; the screen is cleared after confirmation) or, with --passphrase-stdin, as one JSON line on stdout
// ({"state":"recovery-words",...}). They are never logged: this CLI writes nothing to vaultd.log, and neither the
// passphrase nor the words are written to any file, argument or environment variable. The vault commits new words
// only after they are typed back correctly (two-phase); a wrong confirmation commits nothing.
//
// Crash safety is the library's: create/recover write an init marker before their first file; a crash leaves the
// vault 'interrupted' (never half-usable), and --discard-interrupted moves the leftovers aside (never deletes them).
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { Worker } from 'node:worker_threads';
import { openVault, validatePassphrase } from './vault.mjs';
import { createFileCheckpoint } from './checkpoint.mjs';
import { normaliseWords } from './recovery-words.mjs';

export const VAULT_OWNER_COMMANDS = Object.freeze(['vault-create', 'vault-recover', 'vault-rotate', 'vault-add-secret', 'vault-list-entries']);

const errOut = (s) => process.stderr.write(s);
const CLEAR_SCREEN = '\x1b[2J\x1b[3J\x1b[H';

// ------------------------------------------------------------------------------------------- input
function stdinInput() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });
  const it = rl[Symbol.asyncIterator]();
  const next = async (prompt) => {
    errOut(`${prompt}: (reading one line from stdin)\n`);
    const r = await it.next();
    if (r.done) throw new Error(`${prompt}: stdin closed before it was provided`);
    return String(r.value).replace(/\r$/, '');
  };
  return {
    mode: 'stdin',
    secret: next,
    line: next,
    showWords(words) {
      process.stdout.write(`${JSON.stringify({ state: 'recovery-words', count: words.length, words, notice: 'shown ONCE: write them down now, in order; then send them back on stdin to confirm. They are not stored or logged anywhere.' })}\n`);
    },
    show(obj) { process.stdout.write(`${JSON.stringify(obj)}\n`); },
    clearWords() {},
    close() { rl.close(); },
  };
}

function ttyInput() {
  if (!process.stdin.isTTY) throw new Error('vault secrets are read from a terminal without echo: run in a terminal, or pass --passphrase-stdin');
  const tty = process.stdout.isTTY ? process.stdout : process.stderr.isTTY ? process.stderr : null;
  const read = (prompt, { echo = false } = {}) => new Promise((resolve, reject) => {
    errOut(`${prompt}: `);
    const input = process.stdin; let buf = '';
    input.setRawMode(true); input.resume(); input.setEncoding('utf8');
    const done = () => { input.off('data', onData); input.setRawMode(false); input.pause(); errOut('\n'); };
    const onData = (ch) => {
      for (const c of ch) {
        if (c === '\r' || c === '\n') { done(); resolve(buf); return; }
        if (c === '\u0003' || c === '\u0004') { done(); reject(new Error('cancelled')); return; }
        if (c === '\u007f' || c === '\b') { if (buf.length && echo) errOut('\b \b'); buf = buf.slice(0, -1); } else { buf += c; if (echo) errOut(c); }
      }
    };
    input.on('data', onData);
  });
  return {
    mode: 'tty',
    secret: (prompt) => read(prompt),
    line: (prompt) => read(prompt, { echo: true }),
    showWords(words) {
      if (!tty) throw new Error('refusing to show the recovery words: neither stdout nor stderr is a terminal (scripted use: --passphrase-stdin)');
      const rows = [];
      for (let i = 0; i < words.length; i += 4) rows.push(words.slice(i, i + 4).map((w, j) => `${String(i + j + 1).padStart(2)}. ${w.padEnd(6)}`).join('   '));
      tty.write(`\nRECOVERY WORDS (shown ONCE). Write them down on paper now, in order, and keep them offline.\nWith them anyone can open this vault; without them AND without the passphrase nobody can, including support.\n\n${rows.join('\n')}\n\n`);
    },
    show(obj) { errOut(`${obj.message ?? JSON.stringify(obj)}\n`); },
    clearWords() { if (tty) tty.write(CLEAR_SCREEN); },
    close() {},
  };
}

async function newPassphrase(io, label = 'new vault passphrase (at least 12 characters)') {
  const p = await io.secret(label);
  validatePassphrase(p); // fail early (before any key derivation); the message never contains the passphrase
  if (io.mode === 'tty' && (await io.secret('repeat the new vault passphrase')) !== p) throw new Error('the two passphrases differ; nothing was changed');
  return p;
}

/** Show freshly generated words once, then require them typed back. true only on an exact match. */
async function confirmNewWords(io, words) {
  io.showWords(words);
  if (io.mode === 'tty') { await io.secret('press Enter once the words are written down (the screen is cleared next)'); io.clearWords(); }
  const typed = await io.secret(`type the ${words.length} recovery words back, in order, separated by spaces`);
  const ok = normaliseWords(typed).join(' ') === words.join(' ');
  if (!ok) errOut('the words typed back do not match: nothing new is committed\n');
  return ok;
}

// ------------------------------------------------------------------------------------------ worker
function runVaultWorker(data, onAsk) {
  return new Promise((resolve, reject) => {
    const sab = new SharedArrayBuffer(4);
    const answer = new Int32Array(sab);
    const w = new Worker(new URL('./owner-cli-worker.mjs', import.meta.url), { workerData: { ...data, sab } });
    let settled = false;
    let askError = null;
    const finish = (fn, v) => { if (!settled) { settled = true; fn(v); } };
    w.on('message', async (m) => {
      if (m.type === 'ask') {
        let ok = false;
        try { ok = (await onAsk(m.kind, m.data)) === true; } catch (e) { ok = false; askError = e; }
        Atomics.store(answer, 0, ok ? 1 : 2);
        Atomics.notify(answer, 0);
      } else if (m.type === 'done') finish(resolve, m.result);
      else if (m.type === 'error') {
        const e = new Error(askError ? `${m.message} (${askError.message})` : m.message);
        e.code = m.code;
        finish(reject, e);
      }
    });
    w.on('error', (e) => finish(reject, e));
    w.on('exit', (code) => finish(reject, new Error(`vault worker exited (${code}) before finishing; if a create/recover was under way the vault is now 'interrupted' (see --discard-interrupted)`)));
  });
}

// ----------------------------------------------------------------------------------------- helpers
function vaultPaths(dir) {
  return { vdir: path.join(dir, 'vault'), cpFile: path.join(dir, 'vault-checkpoint', 'vault-checkpoint.json') };
}
function vaultState(dir) {
  const { vdir, cpFile } = vaultPaths(dir);
  return openVault({ dir: vdir, checkpoint: createFileCheckpoint(cpFile) }).status();
}
async function bindingFor(dir) {
  const oa = await import('./owner-approval.mjs');
  const { loadIdentity } = await import('../armor.mjs');
  let idv = null;
  try { idv = loadIdentity(dir); } catch (e) { return { oa, idv: null, existing: { state: 'identity-unavailable', reason: String(e.message).slice(0, 120) } }; }
  if (!idv) return { oa, idv: null, existing: { state: 'no-identity' } };
  const key = oa.bindingTagKey(idv.seal_priv);
  const file = oa.bindingPath(dir);
  return { oa, idv, key, file, existing: oa.readBindingFile(file, key, { identitySignFp: idv.signFp }) };
}

// -------------------------------------------------------------------------------------------- main
// daemonAlive(): supplied by vaultd.mjs (a connect probe on the owner socket). The vault modules stay free of any
// network/socket import (vault/test/vault.test.mjs checks that); without a probe, vault-recover refuses.
export async function runVaultOwnerCommand(cmd, { dir, flags = {}, daemonAlive = null } = {}) {
  if (!VAULT_OWNER_COMMANDS.includes(cmd)) throw new Error(`unknown vault command ${cmd}`);
  const { vdir, cpFile } = vaultPaths(dir);
  const discardInterrupted = flags['discard-interrupted'] === true;
  // create/rotate: the vault as it is now (throws on rollback / tamper / checkpoint-missing: nothing to do then).
  // recover does not open the destination first: the library decides what may be re-anchored there.
  const before = cmd === 'vault-recover' ? null : vaultState(dir);
  const io = flags['passphrase-stdin'] ? stdinInput() : ttyInput();
  try {
    if (cmd === 'vault-create') {
      if (before.state === 'locked') throw new Error(`vault-exists: ${vdir} already holds vault ${before.vaultId}; refusing to create another (to replace a lost passphrase use vault-recover)`);
      if (before.state === 'interrupted' && !discardInterrupted) throw new Error(`vault-interrupted: an earlier ${before.op} was interrupted before its first commit (nothing in it was ever usable); rerun with --discard-interrupted to move the leftovers aside and start again`);
      const passphrase = await newPassphrase(io);
      const r = await runVaultWorker({ op: 'create', dir: vdir, checkpointFile: cpFile, passphrase, discardInterrupted }, (kind, d) => (kind === 'words' ? confirmNewWords(io, d.words) : false));
      const b = await bindingFor(dir);
      const boundTo = b.existing.state === 'ok' ? b.existing.binding.body.vaultId : null;
      process.stdout.write(`${JSON.stringify({
        ok: true, created: true, vault_id: r.vaultId, generation: r.generation, kdf_profile: r.kdfProfile, tier: r.tier, words_confirmed: r.wordsConfirmed,
        next: boundTo
          ? `this identity is bound to vault ${boundTo}; the new vault is a different vault, so docks stay refused until you replace the binding with vaultd STOPPED: vaultd.mjs vault-bind --offline --replace ${boundTo}`
          : 'bind this identity to the new vault: start vaultd, then vaultd.mjs vault-bind (or with vaultd stopped: vaultd.mjs vault-bind --offline)',
      })}\n`);
      return 0;
    }

    if (cmd === 'vault-recover') {
      if (typeof daemonAlive !== 'function') throw new Error('vault-recover: cannot check whether vaultd is running (no probe supplied); run it through vaultd.mjs');
      if (await daemonAlive()) throw new Error('vault-recover refused: vaultd is running for this identity; stop it first (recovery re-anchors the vault and the running daemon would keep the old view)');
      const sourceDir = typeof flags.from === 'string' ? path.resolve(flags.from) : vdir;
      if (!fs.existsSync(path.join(sourceDir, 'manifests'))) throw new Error(`vault-recover: no vault manifests in ${sourceDir} (pass --from <restored backup of the vault directory>)`);
      const recoveryWords = await io.secret('recovery words (24 words, separated by spaces)');
      const newPass = await newPassphrase(io);
      const r = await runVaultWorker({ op: 'recover', dir: vdir, checkpointFile: cpFile, sourceDir, recoveryWords, newPassphrase: newPass, discardInterrupted }, async (kind, d) => {
        if (kind === 'words') return confirmNewWords(io, d.words);
        if (kind === 'generation') {
          io.show({ state: 'confirm-generation', vault_id: d.vaultId, generation: d.generation, epoch: d.epoch, created_at: new Date(d.createdAtMs).toISOString(),
            message: `restore vault ${d.vaultId} at generation ${d.generation} (written ${new Date(d.createdAtMs).toISOString()}); anything newer than this generation is NOT in the backup` });
          return (await io.line('type RESTORE to restore this generation (anything else cancels)')).trim() === 'RESTORE';
        }
        return false;
      });
      // The binding must be RE-CONFIRMED by the owner through the normal vault-bind flow: record an OPEN incident
      // in the identity's binding (if it has one) so the next serve refuses docks until vaultd.mjs vault-bind.
      const b = await bindingFor(dir);
      let binding = 'none';
      if (b.existing.state === 'ok') {
        const same = b.existing.binding.body.vaultId === r.vaultId && b.existing.binding.body.ownerFp === r.ownerFp;
        const detail = `vault ${r.vaultId} recovered from recovery words (generation ${r.restoredGeneration} re-anchored as ${r.generation})${same ? '' : `; the binding names ${b.existing.binding.body.vaultId}`}`;
        b.oa.writeBindingFile(b.file, { binding: b.existing.binding, incidents: [...b.existing.incidents, { kind: 'vault-recovered', at: new Date().toISOString(), detail, resolvedAt: null }].slice(-50) }, b.key);
        binding = same ? 're-confirm required: start vaultd, then vaultd.mjs vault-bind' : `bound to another vault: with vaultd stopped run vaultd.mjs vault-bind --offline --replace ${b.existing.binding.body.vaultId}`;
      } else if (b.existing.state === 'invalid') binding = `binding unreadable (${b.existing.reason}): with vaultd stopped run vaultd.mjs vault-bind --offline --replace unreadable`;
      else if (b.existing.state === 'absent') binding = 'not bound yet: start vaultd, then vaultd.mjs vault-bind';
      else binding = `binding not checked (${b.existing.state}${b.existing.reason ? `: ${b.existing.reason}` : ''}): re-confirm it with vaultd.mjs vault-bind before relying on docks`;
      process.stdout.write(`${JSON.stringify({
        ok: true, recovered: true, vault_id: r.vaultId, generation: r.generation, restored_generation: r.restoredGeneration,
        key_rotation: r.vkRotation, ...(r.rotationError ? { warning: `${r.rotationError}: the vault is recovered and opens with the NEW passphrase, but its key was not rotated and the OLD recovery words are still the valid ones; finish with vaultd.mjs vault-rotate` } : {}),
        binding,
      })}\n`);
      return 0;
    }

    if (cmd === 'vault-add-secret' || cmd === 'vault-list-entries') {
      if (before.state !== 'locked') throw new Error(`no usable vault in ${vdir} (state ${before.state})`);
      if (cmd === 'vault-list-entries') {
        const r = await runVaultWorker({ op: 'list', dir: vdir, checkpointFile: cpFile, passphrase: await io.secret('vault passphrase') }, () => false);
        process.stdout.write(`${JSON.stringify({ ok: true, vault_id: before.vaultId, entries: r.entries })}\n`);
        return 0;
      }
      const entryId = typeof flags.id === 'string' ? flags.id : '';
      const sourceFile = typeof flags.file === 'string' ? path.resolve(flags.file) : '';
      const purposes = typeof flags.purpose === 'string' ? flags.purpose.split(',').map((x) => x.trim()).filter(Boolean) : [];
      if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(entryId) || !sourceFile || !purposes.length) throw new Error('usage: vault-add-secret --id <entry-id> --file <path> --purpose <purpose[,purpose]> [--label <text>]');
      const r = await runVaultWorker({ op: 'add-secret', dir: vdir, checkpointFile: cpFile, passphrase: await io.secret('vault passphrase'), entryId, sourceFile, purposes, label: typeof flags.label === 'string' ? flags.label.slice(0, 120) : null }, () => false);
      process.stdout.write(`${JSON.stringify({ ok: r.verified === true, added: r.entryId, bytes: r.bytes, purposes: r.purposes, verified_byte_exact: r.verified, generation: r.generation, original: 'left unchanged at its source path (not moved, not deleted)' })}\n`);
      return r.verified === true ? 0 : 1;
    }

    // vault-rotate
    if (before.state !== 'locked') throw new Error(before.state === 'interrupted' ? 'vault-interrupted: nothing to rotate (an interrupted create/recover never committed)' : `no vault in ${vdir} (create one with vaultd.mjs vault-create)`);
    const passphrase = await io.secret('vault passphrase');
    const keepWords = flags['keep-words'] === true;
    const recoveryWords = keepWords ? await io.secret('current recovery words (they stay valid)') : undefined;
    const r = await runVaultWorker({ op: 'rotate', dir: vdir, checkpointFile: cpFile, passphrase, recoveryWords, keepWords }, (kind, d) => (kind === 'words' ? confirmNewWords(io, d.words) : false));
    process.stdout.write(`${JSON.stringify({ ok: true, rotated: true, vault_id: r.vaultId, generation: r.generation, epoch: r.epoch, new_recovery_words: r.newWords, note: r.newWords ? 'the previous recovery words no longer open this vault' : 'the recovery words are unchanged' })}\n`);
    return 0;
  } finally { io.close(); }
}
