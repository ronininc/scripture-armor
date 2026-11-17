// F-7 / F-8 regression tests (security review 2026-11-17).
//   F-7: VK rotation with new recovery words is two-phase (staged Wrap-2-next -> user confirms -> rotation
//        commit): no crash point leaves the user holding words that do not open the vault.
//   F-8: an interrupted create/recover is reported as 'interrupted' and is cleaned up by ONE explicit
//        action (discardInterruptedVault = quarantine, never delete), never by hand, never silently.
// Crash matrix: SIGKILL immediately before every mutating fs call (test/security/crash-hook.mjs), one vault
// operation per process (vault-worker.mjs). Synthetic passphrase/words/secrets in temp dirs only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault, recoverVault, discardInterruptedVault } from '../../vault/vault.mjs';
import { createFileCheckpoint } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER = path.join(HERE, 'vault-worker.mjs');
const HOOK = path.join(HERE, 'crash-hook.mjs');
const PASS = 'synthetic passphrase for F-7/F-8 tests';
const SECRET = 'SYNTHETIC-SECRET-F7F8';

function root(t, tag) {
  const r = fs.mkdtempSync(path.join(os.tmpdir(), `sec-f78-${tag}-`));
  t.after(() => fs.rmSync(r, { recursive: true, force: true }));
  return r;
}
function prepRoot(r) { fs.writeFileSync(path.join(r, 'state.json'), JSON.stringify({ passphrase: PASS, secret: SECRET })); return r; }
const st = (r) => JSON.parse(fs.readFileSync(path.join(r, 'state.json'), 'utf8'));
function w(op, r, extra = {}, { crashAt = 0, countFile = null } = {}) {
  const args = [...(crashAt || countFile ? ['--import', HOOK] : []), WORKER, op, r, 'test', JSON.stringify(extra)];
  const env = { PATH: process.env.PATH, HOME: r, TMPDIR: `${r}/`, ...(crashAt ? { CRASH_AT: String(crashAt) } : {}), ...(countFile ? { CRASH_COUNT_FILE: countFile } : {}) };
  const p = spawnSync(process.execPath, args, { env, encoding: 'utf8', timeout: 60000 });
  let j = null; try { j = JSON.parse(p.stdout.trim().split('\n').at(-1)); } catch {}
  return { ...(j || { ok: false, error: `no-json ${p.stderr.slice(0, 200)}` }), signal: p.signal };
}
const mk = (r) => ({ dir: path.join(r, 'vault'), checkpoint: createFileCheckpoint(path.join(r, 'checkpoint', 'cp.json')) });

// ------------------------------------------------------------------------------ in-process API rules
test('F-7: rotateVaultKey(newRecovery) refuses without confirmWords (nothing written); a declined confirmation keeps the old words', (t) => {
  const r = root(t, 'api'); const { dir, checkpoint } = mk(r);
  const c = createVault({ dir, checkpoint, passphrase: PASS, kdf: KDF_PROFILES.test });
  let s = openVault({ dir, checkpoint }).unlock({ passphrase: PASS });
  const gen0 = s.status().generation;
  assert.throws(() => s.rotateVaultKey({ grant: s.authorize({ action: 'rotate', purpose: 'vault-key', passphrase: PASS }), passphrase: PASS, newRecovery: true }), /confirmation-required/);
  assert.equal(openVault({ dir, checkpoint }).status().generation, gen0, 'nothing committed');
  let seen = null;
  assert.throws(() => s.rotateVaultKey({ grant: s.authorize({ action: 'rotate', purpose: 'vault-key', passphrase: PASS }), passphrase: PASS, newRecovery: true, confirmWords: (wds) => { seen = wds; return false; } }), /recovery-words-not-confirmed/);
  s.lock();
  const o = openVault({ dir, checkpoint });
  assert.equal(o.status().pendingRecoveryWords, false, 'staged words were withdrawn');
  assert.equal(o.status().epoch, 1, 'VK not rotated');
  o.unlock({ recoveryWords: c.recoveryWords }).lock();
  assert.throws(() => o.unlock({ recoveryWords: seen }), /unlock-failed/, 'declined words do not open the vault');
  // confirmed: new words open it, old do not
  s = o.unlock({ passphrase: PASS });
  let shown = null;
  const rot = s.rotateVaultKey({ grant: s.authorize({ action: 'rotate', purpose: 'vault-key', passphrase: PASS }), passphrase: PASS, newRecovery: true, confirmWords: (wds) => { shown = wds; return true; } });
  assert.deepEqual(rot.recoveryWords, shown); s.lock();
  const o2 = openVault({ dir, checkpoint });
  assert.equal(o2.status().epoch, 2); assert.equal(o2.status().pendingRecoveryWords, false);
  o2.unlock({ recoveryWords: shown }).lock();
  assert.throws(() => o2.unlock({ recoveryWords: c.recoveryWords }), /unlock-failed/);
  const log = fs.readFileSync(path.join(dir, 'log', 'release.jsonl'), 'utf8');
  for (const ev of ['recovery-words-staged', 'recovery-words-discarded', 'vault-key-rotated']) assert.match(log, new RegExp(`"event":"${ev}"`));
});

test('F-7: recoverVault requires confirmWords when it rotates; the re-anchor records vkRotation pending -> done', (t) => {
  const r = root(t, 'rec'); const { dir, checkpoint } = mk(r);
  const c = createVault({ dir, checkpoint, passphrase: PASS, kdf: KDF_PROFILES.test });
  const dest = { dir: path.join(r, 'dev2', 'vault'), checkpoint: createFileCheckpoint(path.join(r, 'dev2', 'cp.json')) };
  assert.throws(() => recoverVault({ sourceDir: dir, ...dest, recoveryWords: c.recoveryWords, newPassphrase: 'new synthetic passphrase', confirm: () => true }), /confirmation-required/);
  assert.equal(fs.existsSync(dest.dir), false, 'nothing written');
  const rec = recoverVault({ sourceDir: dir, ...dest, recoveryWords: c.recoveryWords, newPassphrase: 'new synthetic passphrase', confirm: () => true, confirmWords: () => true });
  const o = openVault(dest);
  assert.equal(o.status().reanchor.vkRotation, 'done'); assert.equal(o.status().generation, rec.generation);
  o.unlock({ recoveryWords: rec.recoveryWords }).lock();
});

test('F-8: interrupted state, explicit discard (quarantine, never delete), H4 kept for files without a marker', (t) => {
  const r = root(t, 'disc'); const { dir, checkpoint } = mk(r);
  // simulate a create that died after writing files but before its checkpoint commit
  createVault({ dir, checkpoint, passphrase: PASS, kdf: KDF_PROFILES.test });
  const cpFile = path.join(r, 'checkpoint', 'cp.json');
  fs.rmSync(cpFile);
  // no marker (it is cleared at commit): files + no checkpoint is still the hard H4 error, and discard refuses
  assert.throws(() => openVault({ dir, checkpoint }), /checkpoint-missing/);
  assert.throws(() => discardInterruptedVault({ dir, checkpoint }), /vault-not-interrupted/);
  // with the init marker (what a crashed create leaves): reported as interrupted, fail-closed, not usable
  fs.writeFileSync(path.join(dir, '.init-in-progress.json'), JSON.stringify({ schema: 'scripture-armor.vault-init-marker/1', op: 'create', startedAtMs: Date.now() }));
  const o = openVault({ dir, checkpoint });
  assert.equal(o.status().state, 'interrupted');
  assert.throws(() => o.unlock({ passphrase: PASS }), /vault-interrupted/);
  assert.throws(() => createVault({ dir, checkpoint, passphrase: PASS, kdf: KDF_PROFILES.test }), /vault-interrupted/);
  const before = fs.readdirSync(path.join(dir, 'manifests'));
  const d = discardInterruptedVault({ dir, checkpoint });
  assert.equal(d.discarded, true);
  assert.deepEqual(fs.readdirSync(path.join(d.quarantine, 'manifests')), before, 'moved aside, not deleted (a forged marker cannot destroy a vault)');
  assert.equal(openVault({ dir, checkpoint }).status().state, 'absent');
  const again = createVault({ dir, checkpoint, passphrase: PASS, kdf: KDF_PROFILES.test, confirmWords: () => true });
  assert.equal(again.wordsConfirmed, true);
  // a committed vault is never "interrupted"
  assert.throws(() => discardInterruptedVault({ dir, checkpoint }), /vault-not-interrupted/);
  // createVault with a declined confirmation commits nothing and leaves nothing behind
  const r2 = root(t, 'decl'); const m2 = mk(r2);
  assert.throws(() => createVault({ ...m2, passphrase: PASS, kdf: KDF_PROFILES.test, confirmWords: () => false }), /recovery-words-not-confirmed/);
  assert.equal(openVault(m2).status().state, 'absent');
  assert.equal(fs.existsSync(path.join(m2.dir, '.init-in-progress.json')), false);
});

// ------------------------------------------------------------------------------ SIGKILL crash matrices
function crashMatrix(op, prep, extraFor, judge) {
  const T = prepRoot(fs.mkdtempSync(path.join(os.tmpdir(), `sec-f78-count-${op}-`)));
  try {
    prep(T); const cf = path.join(T, 'count'); const c = w(op, T, extraFor(T), { countFile: cf });
    assert.ok(c.ok, `uncrashed ${op}: ${c.error}`);
    const N = Number(fs.readFileSync(cf, 'utf8')); assert.ok(N > 5);
    const outcomes = {};
    for (let k = 1; k <= N; k++) {
      const R = prepRoot(fs.mkdtempSync(path.join(os.tmpdir(), `sec-f78-${op}-${k}-`)));
      try {
        prep(R);
        const res = w(op, R, extraFor(R), { crashAt: k });
        const v = res.signal === 'SIGKILL' ? judge(R) : 'not-killed';
        outcomes[v] = (outcomes[v] || 0) + 1;
      } finally { fs.rmSync(R, { recursive: true, force: true }); }
    }
    return { N, outcomes };
  } finally { fs.rmSync(T, { recursive: true, force: true }); }
}
const bad = (o) => Object.keys(o).filter((k) => /BROKEN|STUCK|STALE|LOST/.test(k));

test('F-8 crash matrix: create killed before EVERY mutating fs op -> absent, interrupted (one explicit discard + retry works), or committed with the confirmed words', { timeout: 300000 }, () => {
  const { N, outcomes } = crashMatrix('create', () => {}, () => ({}), (R) => {
    const s = w('status', R);
    if (s.ok && s.status.state === 'absent') return 'absent';
    if (s.ok && s.status.state === 'interrupted') {
      const d = w('discard-interrupted', R), c = w('create', R), u = w('status', R, { useWords: true });
      return d.ok && c.ok && u.unlock?.ok ? 'interrupted->discard->recreated' : `STUCK:${d.error || c.error || u.unlock?.error}`;
    }
    if (s.ok && s.unlock?.ok) { const u = w('status', R, { useWords: true }); return u.unlock?.ok ? 'committed(stored words open it)' : 'committed-but-words-STALE'; }
    return `BROKEN:${s.error || s.unlock?.error}`;
  });
  assert.deepEqual(bad(outcomes), [], `${N} kill points: ${JSON.stringify(outcomes)}`);
  assert.ok(outcomes['interrupted->discard->recreated'] > 0, 'the interrupted path was exercised');
});

test('F-7 crash matrix: rotate-vk (new words) killed before EVERY mutating fs op -> passphrase AND the words the user holds both open the vault', { timeout: 300000 }, () => {
  const prep = (R) => { assert.ok(w('create', R).ok); assert.ok(w('add', R).ok); };
  const { N, outcomes } = crashMatrix('rotate-vk', prep, () => ({}), (R) => {
    const a = w('release', R), b = w('release', R, { words: st(R).words });
    if (!a.ok) return `BROKEN(passphrase):${a.error}`;
    return b.ok ? 'consistent(passphrase ok, held words ok)' : `held words STALE:${b.error}`;
  });
  assert.deepEqual(bad(outcomes), [], `${N} kill points: ${JSON.stringify(outcomes)}`);
});

test('F-8 crash matrix: recover killed before EVERY mutating fs op -> absent, interrupted (explicit discard + retry works), or recovered', { timeout: 300000 }, () => {
  const prep = (R) => {
    assert.ok(w('create', R).ok); assert.ok(w('add', R).ok);
    fs.cpSync(path.join(R, 'vault'), path.join(R, 'src'), { recursive: true });
    fs.rmSync(path.join(R, 'vault'), { recursive: true }); fs.rmSync(path.join(R, 'checkpoint'), { recursive: true });
  };
  const extraFor = (R) => ({ sourceDir: path.join(R, 'src'), newPassphrase: PASS });
  const { N, outcomes } = crashMatrix('recover', prep, extraFor, (R) => {
    const s = w('status', R, { unlock: false });
    if (s.ok && s.status.state === 'absent') return 'absent(retry recovery)';
    if (s.ok && s.status.state === 'interrupted') {
      const d = w('discard-interrupted', R), c = w('recover', R, extraFor(R)), rel = w('release', R);
      return d.ok && c.ok && rel.ok ? 'interrupted->discard->recovered' : `STUCK:${d.error || c.error || rel.error}`;
    }
    if (s.ok) { const rel = w('release', R); return rel.ok ? `recovered(${s.status.reanchor?.vkRotation === 'pending' ? 'rotation pending: old words still valid' : 'rotated'})` : `BROKEN(release):${rel.error}`; }
    return `BROKEN:${s.error}`;
  });
  assert.deepEqual(bad(outcomes), [], `${N} kill points: ${JSON.stringify(outcomes)}`);
  assert.ok(outcomes['interrupted->discard->recovered'] > 0, 'the interrupted path was exercised');
});
