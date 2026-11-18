// Vault core tests: authorization, explicit-add-only, tamper, wrong key, rollback, restart,
// offline, recovery. SOFTWARE TIER with TEST KDF parameters, temp dirs only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as vaultModule from '../vault.mjs';
import { openVault, recoverVault, createVault } from '../vault.mjs';
import { createFileCheckpoint, createSimulatedMonotonicCounter, createTpmNvCounter } from '../checkpoint.mjs';
import { entropyToWords, wordsToEntropy, WORDLIST, wordlistDigest } from '../recovery-words.mjs';
import { KDF_PROFILES, sealCommitted, openCommitted, transcript, u64 } from '../primitives.mjs';
import { PASS, tmp, newVault, addSecret, releaseSecret, copyDir, files } from './helpers.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const VAULT_SRC = path.resolve(HERE, '..');
const flip = (file, at = null) => { const b = fs.readFileSync(file); const i = at ?? Math.floor(b.length / 2); b[i] ^= 0x01; fs.writeFileSync(file, b); };
const editJson = (file, fn) => { const j = JSON.parse(fs.readFileSync(file, 'utf8')); fn(j); fs.writeFileSync(file, `${JSON.stringify(j)}\n`); };

// ------------------------------------------------------------------ authorized / unauthorized
test('authorized path: create -> locked status -> unlock -> explicit add -> per-purpose release -> log anchored', (t) => {
  const v = newVault(t);
  assert.equal(v.recoveryWords.length, 24);
  const st = v.open().status();
  assert.equal(st.state, 'locked'); assert.equal(st.tier, 'software'); assert.equal(st.testParameters, true);
  assert.equal(st.checkpoint.strength, 'weak');
  const s = v.open().unlock({ passphrase: PASS });
  addSecret(s, 'gh-token', 'ghp_SENTINEL', ['git-push', 'git-fetch']);
  assert.deepEqual(s.list().map((e) => e.id), ['gh-token']);
  assert.equal(releaseSecret(s, 'gh-token').toString(), 'ghp_SENTINEL');
  const after = v.open().status();
  assert.equal(after.releases, 2, 'add + release are both in the anchored log');
  const log = fs.readFileSync(path.join(v.dir, 'log', 'release.jsonl'), 'utf8');
  assert.match(log, /"event":"release","entryId":"gh-token","purpose":"git-push","requester":"git"/);
  assert.doesNotMatch(log, /SENTINEL/, 'the log never contains the secret');
  for (const f of files(v.dir, 'entries')) assert.doesNotMatch(fs.readFileSync(path.join(v.dir, 'entries', f), 'utf8'), /SENTINEL/);
  for (const sub of ['entries', 'wraps', 'manifests', 'log']) for (const f of files(v.dir, sub)) assert.equal(fs.statSync(path.join(v.dir, sub, f)).mode & 0o077, 0, `${sub}/${f} is private`);
});

test('unauthorized: no grant, replayed grant, wrong binding, expired grant, wrong passphrase, wrong purpose, locked session', (t) => {
  const v = newVault(t);
  let clock = 1_800_000_000_000;
  const s = openVault({ dir: v.dir, checkpoint: v.cp, now: () => clock }).unlock({ passphrase: PASS });
  addSecret(s, 'k', 'secret-value', ['deploy']);
  assert.throws(() => s.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: 'nope' }), /authorization-required/);
  const g = s.authorize({ action: 'release', entryId: 'k', purpose: 'deploy', requester: 'ci', passphrase: PASS });
  assert.equal(s.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: g }).toString(), 'secret-value');
  assert.throws(() => s.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: g }), /authorization-required/, 'single use');
  const g2 = s.authorize({ action: 'release', entryId: 'k', purpose: 'deploy', requester: 'ci', passphrase: PASS });
  assert.throws(() => s.release({ id: 'k', purpose: 'deploy', requester: 'malware', grant: g2 }), /authorization-mismatch: .*requester/);
  assert.throws(() => s.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: g2 }), /authorization-required/, 'a failed attempt burns the grant');
  const g3 = s.authorize({ action: 'release', entryId: 'k', purpose: 'deploy', requester: 'ci', passphrase: PASS, ttlMs: 1000 });
  clock += 1001;
  assert.throws(() => s.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: g3 }), /authorization-expired/);
  assert.throws(() => s.authorize({ action: 'release', entryId: 'k', purpose: 'deploy', requester: 'ci', passphrase: 'wrong passphrase 123' }), /unlock-failed: wrong passphrase/);
  assert.throws(() => s.authorize({ action: 'release', entryId: 'k', purpose: 'deploy', requester: 'ci' }), /authorization-required/);
  assert.throws(() => s.authorize({ action: 'release', entryId: 'k', purpose: 'deploy', requester: 'ci', passphrase: PASS, ttlMs: 10 * 60_000 }), /ttl/);
  const g4 = s.authorize({ action: 'release', entryId: 'k', purpose: 'git-push', requester: 'ci', passphrase: PASS });
  assert.throws(() => s.release({ id: 'k', purpose: 'git-push', requester: 'ci', grant: g4 }), /purpose-not-allowed/);
  const g5 = s.authorize({ action: 'add', entryId: 'x', passphrase: PASS });
  assert.throws(() => s.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: g5 }), /authorization-mismatch/, 'an add grant cannot release');
  const g6 = s.authorize({ action: 'release', entryId: 'k', purpose: 'deploy', requester: 'ci', passphrase: PASS });
  s.lock();
  assert.throws(() => s.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: g6 }), /locked/);
  assert.throws(() => s.list(), /locked/);
  // a grant from one session is useless in another
  const s2 = v.open().unlock({ passphrase: PASS });
  assert.throws(() => s2.release({ id: 'k', purpose: 'deploy', requester: 'ci', grant: g6 }), /authorization-required/);
});

test('explicit-add-only: bytes only, no paths, no discovery/import API; ids and purposes validated', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  const g = () => s.authorize({ action: 'add', entryId: 'a', passphrase: PASS });
  assert.throws(() => s.addEntry({ id: 'a', secret: '/Users/someone/.aws/credentials', purposes: ['x'], grant: g() }), /paths are not accepted/);
  assert.throws(() => s.addEntry({ id: 'a', secret: Buffer.from('x'), purposes: [], grant: g() }), /purpose/);
  assert.throws(() => s.addEntry({ id: '../a', secret: Buffer.from('x'), purposes: ['x'], grant: s.authorize({ action: 'add', entryId: '../a', passphrase: PASS }) }), /entry-invalid/);
  assert.throws(() => s.addEntry({ id: 'a', secret: Buffer.from('x'), purposes: ['x'] }), /authorization-required/);
  // 2026-11-17 (F-4 D1(b)): + ROOT_PIN_IGNORE, the frozen token the admin re-pin step passes to openVault (see
  // test/security/f4-owner-approval.test.mjs "ROOT_PIN_IGNORE: export / consumers consistent"). Still no path/import API.
  assert.deepEqual(Object.keys(vaultModule).sort(), ['FORMAT', 'ROOT_PIN_IGNORE', 'VaultError', 'createVault', 'discardInterruptedVault', 'openVault', 'ownerKeysFp', 'recoverVault', 'validatePassphrase', 'verifyOwnerSignature', 'vkCommitment']);
  assert.deepEqual(Object.keys(s).sort(), ['addEntry', 'authorize', 'deleteEntry', 'list', 'lock', 'ownerPublicKeys', 'ownerSign', 'record', 'release', 'rotateOwnerKeys', 'rotateVaultKey', 'setRecord', 'status', 'unlockedWith']);
  // 2026-11-17 (F-7/F-8): + discardInterruptedVault; recoverVault/rotateVaultKey(newRecovery) take confirmWords.
  // 2026-11-17: record/setRecord hold PUBLIC, non-secret bindings only (records-airlock.test.mjs).
  for (const f of fs.readdirSync(VAULT_SRC).filter((x) => x.endsWith('.mjs'))) {
    const src = fs.readFileSync(path.join(VAULT_SRC, f), 'utf8');
    const code = src.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n'); // code, not comments
    assert.doesNotMatch(code, /homedir\(|['"`][^'"`\n]*\.(ssh|aws|gnupg)\b|login\.keychain|add-generic-password|SecItem|readdirSync\(\s*(os|process)/i, `${f} must not discover or collect secrets`);
  }
});

// ------------------------------------------------------------------------------- tampering
test('tamper: entry, wrap, manifest, log and checkpoint changes are detected while LOCKED', (t) => {
  const base = newVault(t);
  const s = base.open().unlock({ passphrase: PASS });
  addSecret(s, 'one', 'first'); addSecret(s, 'two', 'second'); releaseSecret(s, 'one');
  s.lock();
  const pristine = path.join(base.root, 'pristine'); copyDir(base.dir, pristine);
  const cpFile = path.join(base.root, 'checkpoint', 'vault-checkpoint.json');
  const cpPristine = fs.readFileSync(cpFile);
  const reset = () => { copyDir(pristine, base.dir); fs.writeFileSync(cpFile, cpPristine); };
  const cases = {
    'entry byte flip': () => flip(path.join(base.dir, 'entries', files(base.dir, 'entries').find((f) => f.startsWith('one-')))),
    'entry swapped for another entry': () => { const e = files(base.dir, 'entries'); const one = e.find((f) => f.startsWith('one-')), two = e.find((f) => f.startsWith('two-')); fs.copyFileSync(path.join(base.dir, 'entries', two), path.join(base.dir, 'entries', one)); },
    'entry deleted': () => fs.rmSync(path.join(base.dir, 'entries', files(base.dir, 'entries').find((f) => f.startsWith('one-')))),
    'wrap-1 flip': () => flip(path.join(base.dir, 'wraps', files(base.dir, 'wraps').find((f) => f.startsWith('wrap-1')))),
    'wrap-2 kdf params lowered': () => editJson(path.join(base.dir, 'wraps', files(base.dir, 'wraps').find((f) => f.startsWith('wrap-2'))), (w) => { w.kdf.passes = 1; w.kdf.memoryKiB = 8192; w.salt = Buffer.alloc(16).toString('base64'); }),
    'manifest body edited': () => editJson(path.join(base.dir, 'manifests', files(base.dir, 'manifests')[0]), (m) => { m.body.entries.one.purposes = ['anything']; }),
    'log record edited': () => { const f = path.join(base.dir, 'log', 'release.jsonl'); fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace('"requester":"git"', '"requester":"gix"')); },
    'log truncated': () => { const f = path.join(base.dir, 'log', 'release.jsonl'); const l = fs.readFileSync(f, 'utf8').trim().split('\n'); fs.writeFileSync(f, l.slice(0, -1).join('\n') + '\n'); },
    'checkpoint digest edited': () => editJson(cpFile, (c) => { c.digest = 'f'.repeat(64); }),
    'checkpoint owner key edited': () => editJson(cpFile, (c) => { c.ownerFp = '0'.repeat(64); }),
  };
  for (const [name, mutate] of Object.entries(cases)) {
    reset(); mutate();
    assert.throws(() => base.open(), /vault-tamper|rollback|log-tamper|checkpoint/, name);
  }
  reset();
  assert.equal(base.open().unlock({ passphrase: PASS }).list().length, 2, 'pristine copy still opens');
});

test('tamper: a resurrected (deleted) entry file is ignored and reported, never listed', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  addSecret(s, 'gone', 'old-secret');
  const saved = path.join(v.root, 'saved-entry');
  const ef = files(v.dir, 'entries').find((f) => f.startsWith('gone-'));
  fs.copyFileSync(path.join(v.dir, 'entries', ef), saved);
  s.deleteEntry({ id: 'gone', grant: s.authorize({ action: 'delete', entryId: 'gone', passphrase: PASS }) });
  assert.equal(fs.existsSync(path.join(v.dir, 'entries', ef)), false, 'GC removed the old entry file');
  fs.copyFileSync(saved, path.join(v.dir, 'entries', ef));
  const o = v.open();
  assert.ok(o.status().warnings.some((w) => w.startsWith('unreferenced-files-ignored')));
  assert.deepEqual(o.unlock({ passphrase: PASS }).list(), []);
});

test('AEAD: key-committing wrapper refuses wrong key, changed AAD, swapped nonce/tag, and binds alg', () => {
  const key = crypto.randomBytes(32), aad = Buffer.from('aad');
  for (const alg of ['aes-256-gcm', 'chacha20-poly1305']) {
    const box = sealCommitted({ key, aad, plaintext: Buffer.from('pt'), alg });
    assert.equal(openCommitted({ key, aad, box }).toString(), 'pt');
    assert.throws(() => openCommitted({ key: crypto.randomBytes(32), aad, box }), /aead-open-failed/);
    assert.throws(() => openCommitted({ key, aad: Buffer.from('aad2'), box }), /aead-open-failed/);
    assert.throws(() => openCommitted({ key, aad, box: { ...box, nonce: crypto.randomBytes(12).toString('base64') } }), /aead-open-failed/);
    assert.throws(() => openCommitted({ key, aad, box: { ...box, alg: alg === 'aes-256-gcm' ? 'chacha20-poly1305' : 'aes-256-gcm' } }), /aead-open-failed/);
    const b2 = sealCommitted({ key, aad, plaintext: Buffer.from('pt'), alg });
    assert.notEqual(b2.nonce, box.nonce, 'random nonces');
  }
  // transcript encoding is unambiguous where plain concatenation is not
  assert.notDeepEqual(transcript('L', 'a1', '23'), transcript('L', 'a12', '3'));
  assert.notDeepEqual(transcript('L', u64(1)), transcript('L', Buffer.from([0, 0, 0, 0, 0, 0, 0, 1])));
});

// ------------------------------------------------------------------- wrong key / words
test('wrong passphrase, wrong recovery words, typos, and normalisation', (t) => {
  const v = newVault(t);
  assert.throws(() => v.open().unlock({ passphrase: 'not the right one!' }), /unlock-failed: wrong passphrase/);
  assert.throws(() => v.open().unlock({ passphrase: 'short' }), /passphrase-too-weak/);
  const other = entropyToWords(crypto.randomBytes(32));
  assert.throws(() => v.open().unlock({ recoveryWords: other }), /unlock-failed: wrong recovery words/);
  // A one-word typo is caught by the 8-bit checksum unless (p≈1/256) it happens to be checksum-valid; then it decodes
  // to different entropy and must be refused as wrong words. Test BOTH cases deterministically (was flaky at ~1/256).
  const variants = WORDLIST.filter((w) => w !== v.recoveryWords[3]).map((w) => { const x = [...v.recoveryWords]; x[3] = w; return x; });
  const isChecksumBad = (x) => { try { wordsToEntropy(x); return false; } catch (e) { return /checksum/.test(e.message); } };
  const badSum = variants.find(isChecksumBad), goodSum = variants.find((x) => !isChecksumBad(x));
  assert.ok(badSum && goodSum, 'both a checksum-failing and a checksum-valid typo exist in the wordlist');
  assert.throws(() => v.open().unlock({ recoveryWords: badSum }), /recovery-words-checksum/);
  assert.throws(() => v.open().unlock({ recoveryWords: goodSum }), /unlock-failed: wrong recovery words/);
  assert.throws(() => v.open().unlock({ recoveryWords: v.recoveryWords.slice(1) }), /recovery-words-count/);
  assert.throws(() => v.open().unlock({ recoveryWords: [...v.recoveryWords.slice(0, 23), 'zzzz'] }), /recovery-words-unknown/);
  const messy = `  ${v.recoveryWords.map((w, i) => (i % 2 ? w.toUpperCase() : w)).join(' ,\n ')}  `;
  assert.equal(v.open().unlock({ recoveryWords: messy }).unlockedWith, 'recovery-words');
  // wordlist invariants
  assert.equal(new Set(WORDLIST).size, 2048);
  const e = crypto.randomBytes(32);
  assert.deepEqual(wordsToEntropy(entropyToWords(e)), e);
  assert.match(wordlistDigest(), /^[0-9a-f]{64}$/);
});

// ------------------------------------------------------------- rollback / checkpoint semantics
test('rollback: restoring older vault files alone is refused; files+file-checkpoint together is NOT detectable (weak tier)', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  addSecret(s, 'a', 'v1');
  const oldFiles = path.join(v.root, 'old'); copyDir(v.dir, oldFiles);
  const cpFile = path.join(v.root, 'checkpoint', 'vault-checkpoint.json');
  const oldCp = fs.readFileSync(cpFile);
  s.deleteEntry({ id: 'a', grant: s.authorize({ action: 'delete', entryId: 'a', passphrase: PASS }) });
  addSecret(s, 'b', 'v2');
  copyDir(oldFiles, v.dir);
  assert.throws(() => v.open(), /rollback-detected/);
  fs.writeFileSync(cpFile, oldCp);
  const rolled = v.open();
  assert.equal(rolled.status().checkpoint.strength, 'weak');
  assert.deepEqual(rolled.unlock({ passphrase: PASS }).list().map((e) => e.id), ['a'], 'DOCUMENTED LIMIT: a consistent restore of files + file checkpoint is accepted on the software tier');
});

test('rollback: a (simulated) monotonic counter refuses restored files+everything; counter-ahead and crash windows', (t) => {
  const counter = createSimulatedMonotonicCounter();
  const v = newVault(t, { checkpoint: counter });
  const s = v.open().unlock({ passphrase: PASS });
  addSecret(s, 'a', 'v1');
  const old = path.join(v.root, 'old'); copyDir(v.dir, old);
  addSecret(s, 'b', 'v2');
  copyDir(old, v.dir); // attacker restores every file; the counter cannot go back
  assert.throws(() => v.open(), /rollback-detected/);
  const fresh = createSimulatedMonotonicCounter();
  const w = newVault(t, { checkpoint: fresh });
  fresh.bumpOutOfBand(); // orderly-counter jump or an unauthorized increment
  assert.throws(() => w.open(), /rollback-detected: counter ahead|rollback-detected/);
  assert.equal(counter.describe().strength, 'simulation-only');
});

test('H4: missing checkpoint with files present, files missing with checkpoint, corrupt checkpoint: all hard errors, never fresh', (t) => {
  const v = newVault(t);
  const cpFile = path.join(v.root, 'checkpoint', 'vault-checkpoint.json');
  const saved = fs.readFileSync(cpFile);
  fs.rmSync(cpFile);
  assert.throws(() => v.open(), /checkpoint-missing/);
  assert.throws(() => createVault({ dir: v.dir, checkpoint: v.cp, passphrase: PASS, kdf: KDF_PROFILES.test }), /vault-exists/, 'cannot silently re-initialise over existing files');
  fs.writeFileSync(cpFile, '{not json');
  assert.throws(() => v.open(), /checkpoint-corrupt/);
  fs.writeFileSync(cpFile, saved);
  fs.rmSync(path.join(v.dir, 'manifests'), { recursive: true });
  assert.throws(() => v.open(), /vault-files-missing/);
  const empty = tmp(t);
  assert.equal(openVault({ dir: path.join(empty, 'v'), checkpoint: createFileCheckpoint(path.join(empty, 'cp.json')) }).status().state, 'absent', 'only no-files + no-checkpoint is fresh');
  const tpm = createTpmNvCounter({ which: () => '', exists: () => false });
  assert.equal(tpm.available, false);
  assert.throws(() => tpm.read(), /checkpoint-unavailable/);
});

test('crash between manifest write and checkpoint commit: previous generation stays in force; next commit succeeds', (t) => {
  const root = tmp(t);
  const real = createFileCheckpoint(path.join(root, 'cp.json'));
  let failNext = false;
  const flaky = { ...real, kind: real.kind, describe: real.describe, read: real.read, commit: (a) => { if (failNext) { failNext = false; throw Error('simulated crash before checkpoint update'); } return real.commit(a); } };
  createVault({ dir: path.join(root, 'v'), checkpoint: flaky, passphrase: PASS, kdf: KDF_PROFILES.test });
  const s = openVault({ dir: path.join(root, 'v'), checkpoint: flaky }).unlock({ passphrase: PASS });
  addSecret(s, 'a', 'kept');
  failNext = true;
  assert.throws(() => addSecret(s, 'b', 'lost'), /simulated crash/);
  const o = openVault({ dir: path.join(root, 'v'), checkpoint: flaky });
  assert.ok(o.status().warnings.some((w) => w.startsWith('uncommitted-generation-ignored')));
  assert.ok(o.status().warnings.some((w) => w.startsWith('unanchored-log-records')));
  const s2 = o.unlock({ passphrase: PASS });
  assert.deepEqual(s2.list().map((e) => e.id), ['a']);
  addSecret(s2, 'c', 'after-crash');
  assert.deepEqual(openVault({ dir: path.join(root, 'v'), checkpoint: flaky }).unlock({ passphrase: PASS }).list().map((e) => e.id).sort(), ['a', 'c']);
});

// ------------------------------------------------------------------- restart / offline
// Offline: on macOS the child runs under sandbox-exec with (deny network*) — an OS-level denial
// (Node's --permission model cannot be used: it disables fsync, which the vault needs).
// Elsewhere the child replaces the network entry points with throwing stubs (weaker; labelled).
const SANDBOX = fs.existsSync('/usr/bin/sandbox-exec');
test('restart + offline: a separate node process with network DENIED unlocks, releases and recovers', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  addSecret(s, 'tok', 'restart-secret');
  s.lock();
  const script = path.join(v.root, 'child.mjs');
  fs.writeFileSync(script, `
    import path from 'node:path';
    import { openVault, recoverVault } from ${JSON.stringify(path.join(VAULT_SRC, 'vault.mjs'))};
    import { createFileCheckpoint } from ${JSON.stringify(path.join(VAULT_SRC, 'checkpoint.mjs'))};
    const net = (await import('node:net')).default;
    if (!${SANDBOX}) { net.Socket.prototype.connect = () => { throw Object.assign(Error('net disabled'), { code: 'EPERM' }); }; globalThis.fetch = () => { throw Error('net disabled'); }; }
    const netDenied = await new Promise((res) => { try { const c = net.connect(9, '1.1.1.1'); c.on('error', (e) => res(e.code === 'EPERM')); c.on('connect', () => res(false)); } catch (e) { res(e.code === 'EPERM'); } });
    const [dir, cp, root, words] = process.argv.slice(2);
    const s = openVault({ dir, checkpoint: createFileCheckpoint(cp) }).unlock({ passphrase: ${JSON.stringify(PASS)} });
    const g = s.authorize({ action: 'release', entryId: 'tok', purpose: 'git-push', requester: 'child', passphrase: ${JSON.stringify(PASS)} });
    const out = s.release({ id: 'tok', purpose: 'git-push', requester: 'child', grant: g }).toString();
    const r = recoverVault({ sourceDir: dir, dir: path.join(root, 'recovered'), checkpoint: createFileCheckpoint(path.join(root, 'cp-new.json')), recoveryWords: words, newPassphrase: 'new device passphrase', confirmWords: () => true, confirm: () => true });
    process.stdout.write(JSON.stringify({ out, netDenied, recovered: r.generation > 0 }));
  `);
  const cp = path.join(v.root, 'checkpoint', 'vault-checkpoint.json');
  const argv = [script, v.dir, cp, v.root, v.recoveryWords.join(' ')];
  const r = SANDBOX ? spawnSync('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)(deny network*)', process.execPath, ...argv], { encoding: 'utf8' })
    : spawnSync(process.execPath, argv, { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), { out: 'restart-secret', netDenied: true, recovered: true });
  for (const f of fs.readdirSync(VAULT_SRC).filter((x) => x.endsWith('.mjs'))) {
    const src = fs.readFileSync(path.join(VAULT_SRC, f), 'utf8');
    const code = src.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    assert.doesNotMatch(code, /from 'node:(net|http|https|dns|tls|dgram)'|fetch\(|entitlement|receipt/i, `${f}: no network or entitlement dependency`);
  }
});

// ------------------------------------------------------------------------------- recovery
test('recovery: device loss with words -> new device, VK rotated, new words; old words and old Wrap-1 no longer open it', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  addSecret(s, 'tok', 'survives-device-loss');
  s.lock();
  const backup = path.join(v.root, 'backup'); copyDir(v.dir, backup); // the only thing the user still has + the words
  const dev2 = tmp(t);
  const cp2 = createFileCheckpoint(path.join(dev2, 'cp.json'));
  let shown = null;
  const r = recoverVault({ sourceDir: backup, dir: path.join(dev2, 'vault'), checkpoint: cp2, recoveryWords: v.recoveryWords, newPassphrase: 'brand new device passphrase', confirmWords: () => true, confirm: (x) => { shown = x; return true; } });
  assert.equal(shown.generation, r.restoredGeneration); assert.equal(typeof shown.createdAtMs, 'number');
  assert.equal(r.recoveryWords.length, 24); assert.notDeepEqual(r.recoveryWords, v.recoveryWords);
  const o = openVault({ dir: path.join(dev2, 'vault'), checkpoint: cp2 });
  assert.equal(o.status().reanchor.reason, 'recovery-words', 'the re-anchor stays visible in later generations');
  const s2 = o.unlock({ passphrase: 'brand new device passphrase' });
  const g = s2.authorize({ action: 'release', entryId: 'tok', purpose: 'git-push', requester: 'git', passphrase: 'brand new device passphrase' });
  assert.equal(s2.release({ id: 'tok', purpose: 'git-push', requester: 'git', grant: g }).toString(), 'survives-device-loss');
  assert.throws(() => o.unlock({ recoveryWords: v.recoveryWords }), /unlock-failed/, 'old words do not open the rotated vault');
  assert.ok(s2.status().epoch > 1);
  const log = fs.readFileSync(path.join(dev2, 'vault', 'log', 'release.jsonl'), 'utf8');
  assert.match(log, /"event":"recovery-reanchor"/); assert.match(log, /"event":"vault-key-rotated"/);
  // the lost device's Wrap-1 (old passphrase) yields the OLD VK, which is not this vault's key any more
  assert.throws(() => openVault({ dir: backup, checkpoint: createFileCheckpoint(path.join(v.root, 'cp-for-backup.json')) }), /checkpoint-missing/, 'a stray backup without its checkpoint never opens as a vault');
});

test('recovery: refused when not confirmed, when it would roll a device back, and with wrong words (lost words + lost device = unrecoverable)', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  addSecret(s, 'a', '1');
  const old = path.join(v.root, 'old'); copyDir(v.dir, old);
  addSecret(s, 'b', '2');
  const dev2 = tmp(t);
  const mk = () => ({ dir: path.join(dev2, 'vault'), checkpoint: createFileCheckpoint(path.join(dev2, 'cp.json')) });
  assert.throws(() => recoverVault({ sourceDir: v.dir, ...mk(), recoveryWords: v.recoveryWords, newPassphrase: 'brand new device passphrase', confirmWords: () => true, confirm: () => false }), /recovery-not-confirmed/);
  // same device, checkpoint at generation N; presenting older files would roll it back
  assert.throws(() => recoverVault({ sourceDir: old, dir: v.dir, checkpoint: v.cp, recoveryWords: v.recoveryWords, newPassphrase: 'brand new device passphrase', confirmWords: () => true, confirm: () => true }), /recovery-would-roll-back/);
  assert.throws(() => recoverVault({ sourceDir: v.dir, ...mk(), recoveryWords: entropyToWords(crypto.randomBytes(32)), newPassphrase: 'brand new device passphrase', confirmWords: () => true, confirm: () => true }), /unlock-failed: wrong recovery words/);
  // same device, lost passphrase, current files: allowed (re-anchors at N+1, sets a new passphrase)
  const r = recoverVault({ sourceDir: v.dir, dir: v.dir, checkpoint: v.cp, recoveryWords: v.recoveryWords, newPassphrase: 'a replacement passphrase', confirm: () => true, rotate: false });
  assert.equal(r.recoveryWords, null);
  const o = v.open();
  assert.equal(o.status().reanchor.reason, 'recovery-words');
  assert.deepEqual(o.unlock({ passphrase: 'a replacement passphrase' }).list().map((e) => e.id).sort(), ['a', 'b']);
});

test('owner keys: rotation revokes the old fingerprint; manifests are signed by both Ed25519 and ML-DSA-65', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  const before = s.ownerPublicKeys();
  s.rotateOwnerKeys({ grant: s.authorize({ action: 'rotate', purpose: 'owner-keys', passphrase: PASS }) });
  const after = v.open().ownerPublicKeys();
  assert.notEqual(after.fp, before.fp); assert.deepEqual(after.revokedFps, [before.fp]);
  assert.equal(JSON.parse(fs.readFileSync(path.join(v.root, 'checkpoint', 'vault-checkpoint.json'), 'utf8')).ownerFp, after.fp, 'checkpoint pins the new owner key');
  // a manifest carrying only one of the two signatures is refused
  const mf = path.join(v.dir, 'manifests', files(v.dir, 'manifests')[0]);
  const cpFile = path.join(v.root, 'checkpoint', 'vault-checkpoint.json');
  editJson(mf, (m) => { m.sig.mldsa65 = m.sig.ed25519; });
  editJson(cpFile, (c) => { c.digest = crypto.createHash('sha256').update(fs.readFileSync(mf)).digest('hex'); });
  assert.throws(() => v.open(), /owner signature invalid/);
});
