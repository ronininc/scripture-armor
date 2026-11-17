// Explicit migration of the plaintext identity.json (and the firewall device-key PEM) into the v5
// vault: dry run writes nothing; apply needs the plan id, confirmation and fresh grants; verified
// round trip; retire; rollback from every phase, including after a child process is SIGKILLed between
// write steps. SOFTWARE TIER, temp dirs, TEST identities created in-test (createIdentity on a temp dir),
// TEST Argon2id parameters (8 MiB, t=1; flagged kdfProfile:'test'). No real store, Keychain or network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createIdentity, loadIdentity, IDENTITY_VAULT_MARKER } from '../../armor.mjs';
import { openVault } from '../vault.mjs';
import { identityMigrationItem, planMigration, applyMigration, retirePlaintext, rollbackMigration, migrationStatus } from '../legacy-migration.mjs';
import { deviceKeyMigrationItem, vaultDeviceKeyCustody, DEVICE_KEY_RECORD } from '../../firewall/device-key-custody.mjs';
import { ensureDeviceKey, createEnrollmentRequest } from '../../firewall/enrollment.mjs';
import { verifyDeviceSigned } from '../../firewall/signing.mjs';
import { PASS, tmp, newVault } from './helpers.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(HERE, '..');
const ROOT = path.resolve(SRC, '..');
const yes = () => true;

function world(t) {
  const v = newVault(t);
  const idDir = path.join(tmp(t), 'identity');
  createIdentity(idDir, 'TEST-ONLY identity');
  const original = fs.readFileSync(path.join(idDir, 'identity.json'));
  const item = identityMigrationItem(idDir);
  const session = () => v.open().unlock({ passphrase: PASS });
  const authorizeFor = (s, passphrase = PASS) => (spec) => s.authorize({ ...spec, passphrase });
  return { v, idDir, original, item, session, authorizeFor };
}
const snapshot = (dir) => fs.readdirSync(dir, { recursive: true }).sort().map((f) => { const p = path.join(dir, f); const st = fs.statSync(p); return `${f}:${st.isFile() ? st.size + ':' + st.mtimeMs : 'd'}`; }).join('\n');

test('dry run: read-only, shows the plan and consequences, never prints a private key', (t) => {
  const w = world(t);
  const before = [snapshot(w.v.root), snapshot(w.idDir)];
  const plan = planMigration({ item: w.item, vault: w.v.open() });
  assert.deepEqual([snapshot(w.v.root), snapshot(w.idDir)], before, 'nothing written');
  assert.equal(plan.writesNothing, true);
  assert.match(plan.planId, /^[0-9a-f]{16}$/);
  assert.equal(plan.vault.testParameters, true, 'TEST KDF flagged');
  assert.equal(plan.source.integrityTag, 'valid');
  assert.ok(plan.consequences.some((c) => /vaultd .*refuse|STOP until you roll back/.test(c)));
  const id = JSON.parse(w.original.toString());
  const text = JSON.stringify(plan);
  for (const k of ['seal_priv', 'sign_priv', 'kem_priv', 'mldsa_priv']) assert.ok(!text.includes(id[k]), `${k} not in the plan`);
  assert.equal(migrationStatus({ item: w.item, vault: w.v.open() }).phase, 'not-migrated');
});

test('apply is refused without confirmation, with a stale plan id, without approval (wrong passphrase) and on a tampered identity.json', (t) => {
  const w = world(t);
  const plan = planMigration({ item: w.item, vault: w.v.open() });
  const s = w.session();
  const gen = s.status().generation;
  assert.throws(() => applyMigration({ item: w.item, session: s, planId: plan.planId, authorize: w.authorizeFor(s), confirm: () => false }), /migration-not-confirmed/);
  assert.throws(() => applyMigration({ item: w.item, session: s, planId: 'deadbeefdeadbeef', authorize: w.authorizeFor(s), confirm: yes }), /migration-plan-changed/);
  assert.throws(() => applyMigration({ item: w.item, session: s, planId: plan.planId, authorize: w.authorizeFor(s, 'not the passphrase!!'), confirm: yes }), /unlock-failed: wrong passphrase/);
  assert.throws(() => applyMigration({ item: w.item, session: s, planId: plan.planId, authorize: () => 'forged-grant-id', confirm: yes }), /authorization-required/);
  assert.equal(s.status().generation, gen, 'vault unchanged by refused applies');
  assert.deepEqual(s.list(), []);
  assert.equal(migrationStatus({ item: w.item, vault: s }).phase, 'not-migrated');
  // tamper: change one private key character -> integrity tag fails -> refused at dry run
  const doc = JSON.parse(w.original.toString());
  doc.label = 'tampered';
  fs.writeFileSync(w.item.sourceFile, JSON.stringify(doc, null, 2), { mode: 0o600 });
  assert.throws(() => planMigration({ item: w.item, vault: w.v.open() }), /integrity tag/);
});

test('apply -> verified round trip, plaintext kept; retire -> loadIdentity refuses, no silent re-creation; rollback -> byte-identical identity.json', (t) => {
  const w = world(t);
  const fps = loadIdentity(w.idDir);
  const plan = planMigration({ item: w.item, vault: w.v.open() });
  const s = w.session();
  const r = applyMigration({ item: w.item, session: s, planId: plan.planId, authorize: w.authorizeFor(s), confirm: yes });
  assert.equal(r.plaintextKept, true);
  assert.equal(migrationStatus({ item: w.item, vault: s }).phase, 'applied-plaintext-kept');
  assert.equal(loadIdentity(w.idDir).sealFp, fps.sealFp, 'legacy path untouched until retire');
  assert.deepEqual(w.v.open().record('armor.identity'), { entryId: 'armor-identity', sealFp: fps.sealFp, signFp: fps.signFp, kemFp: fps.kemFp, mldsaFp: fps.mldsaFp }, 'public fingerprints only');
  // the release log shows the verification release (metadata only)
  const log = fs.readFileSync(path.join(w.v.dir, 'log', 'release.jsonl'), 'utf8');
  assert.match(log, /"purpose":"migration:verify"/); assert.ok(!log.includes(JSON.parse(w.original).seal_priv));
  // retire
  assert.throws(() => retirePlaintext({ item: w.item, session: s, authorize: w.authorizeFor(s), confirm: () => false }), /not-confirmed/);
  retirePlaintext({ item: w.item, session: s, authorize: w.authorizeFor(s), confirm: yes });
  assert.equal(fs.existsSync(w.item.sourceFile), false);
  assert.equal(fs.existsSync(`${w.item.sourceFile}.retiring`), false);
  assert.throws(() => loadIdentity(w.idDir), /identity-in-vault/);
  assert.throws(() => createIdentity(w.idDir, 'x'), /identity-in-vault/);
  assert.equal(fs.existsSync(w.item.sourceFile), false, 'createIdentity did not write a new identity');
  assert.equal(migrationStatus({ item: w.item, vault: s }).phase, 'retired');
  // the vault copy is the exact file
  const g = s.authorize({ action: 'release', entryId: 'armor-identity', purpose: 'armor:identity-use', requester: 'test', passphrase: PASS });
  assert.ok(s.release({ id: 'armor-identity', purpose: 'armor:identity-use', requester: 'test', grant: g }).equals(w.original));
  // rollback
  const rb = rollbackMigration({ item: w.item, session: s, authorize: w.authorizeFor(s), confirm: yes });
  assert.equal(rb.restoredFrom, 'vault');
  assert.ok(fs.readFileSync(w.item.sourceFile).equals(w.original), 'byte-identical');
  assert.equal((fs.statSync(w.item.sourceFile).mode & 0o777).toString(8), '600');
  assert.equal(loadIdentity(w.idDir).signFp, fps.signFp);
  assert.equal(fs.existsSync(path.join(w.idDir, IDENTITY_VAULT_MARKER)), false);
  assert.deepEqual(s.list(), []); assert.equal(w.v.open().record('armor.identity'), null);
  assert.equal(migrationStatus({ item: w.item, vault: s }).phase, 'not-migrated');
  assert.equal(rollbackMigration({ item: w.item, session: s, authorize: w.authorizeFor(s), confirm: yes }).changed, false, 'idempotent');
});

test('tamper while retired: an altered vault entry file is refused while LOCKED (pinned digest), so no wrong key can be restored; marker deletion is NOT detected by armor.mjs (documented limit)', (t) => {
  const w = world(t);
  const s = w.session();
  applyMigration({ item: w.item, session: s, planId: planMigration({ item: w.item, vault: s }).planId, authorize: w.authorizeFor(s), confirm: yes });
  retirePlaintext({ item: w.item, session: s, authorize: w.authorizeFor(s), confirm: yes });
  s.lock();
  const entryFile = fs.readdirSync(path.join(w.v.dir, 'entries')).find((f) => f.startsWith('armor-identity-'));
  const saved = fs.readFileSync(path.join(w.v.dir, 'entries', entryFile));
  const e = JSON.parse(saved); e.box.ct = Buffer.from(e.box.ct, 'base64').map((b, i) => (i === 3 ? b ^ 1 : b)).toString('base64');
  fs.writeFileSync(path.join(w.v.dir, 'entries', entryFile), JSON.stringify(e) + '\n');
  assert.throws(() => w.v.open(), /vault-tamper/, 'entry tamper detected while locked (pinned digest)');
  fs.writeFileSync(path.join(w.v.dir, 'entries', entryFile), saved);
  assert.equal(w.v.open().status().state, 'locked');
  // marker deletion: armor.mjs only sees files; with the marker gone, loadIdentity reports "no identity"
  const marker = path.join(w.idDir, IDENTITY_VAULT_MARKER);
  const m = fs.readFileSync(marker);
  fs.rmSync(marker);
  assert.equal(loadIdentity(w.idDir), null, 'NOT DETECTED by armor.mjs: same-user deletion of the marker (needs the vault wired into loadIdentity)');
  assert.equal(migrationStatus({ item: w.item, vault: w.v.open() }).phase, 'apply-incomplete', 'the migration status still sees the vault record and journal');
  fs.writeFileSync(marker, m, { mode: 0o600 });
});

// ------------------------------------------------------------------------------ crash recovery
// SIMULATED CRASH: a child process runs the phase and SIGKILLs ITSELF right after the named durable
// step (hooks.step), or inside the vault's checkpoint commit (after the new manifest file is written,
// before the checkpoint CAS). The parent then inspects and recovers. This is a process kill, not a
// power cut: the OS page cache survives, so it does not test fsync ordering on power loss.
function runChild(w, phase, killAt, killInCommit = 0) {
  const script = path.join(w.v.root, `child-${phase}-${killAt}.mjs`);
  fs.writeFileSync(script, `
    import { openVault } from ${JSON.stringify(path.join(SRC, 'vault.mjs'))};
    import { createFileCheckpoint } from ${JSON.stringify(path.join(SRC, 'checkpoint.mjs'))};
    import * as m from ${JSON.stringify(path.join(SRC, 'legacy-migration.mjs'))};
    const [dir, cpFile, idDir, phase, killAt, killInCommit] = process.argv.slice(2);
    const real = createFileCheckpoint(cpFile);
    let commits = 0;
    const cp = { ...real, commit(a) { if (Number(killInCommit) && ++commits === Number(killInCommit)) process.kill(process.pid, 'SIGKILL'); return real.commit(a); } };
    const item = m.identityMigrationItem(idDir);
    const s = openVault({ dir, checkpoint: cp }).unlock({ passphrase: ${JSON.stringify(PASS)} });
    const authorize = (spec) => s.authorize({ ...spec, passphrase: ${JSON.stringify(PASS)} });
    const hooks = { step: (n) => { if (n === killAt) process.kill(process.pid, 'SIGKILL'); } };
    const args = { item, session: s, authorize, confirm: () => true, hooks };
    if (phase === 'apply') m.applyMigration({ ...args, planId: m.planMigration({ item, vault: s }).planId });
    else if (phase === 'retire') m.retirePlaintext(args);
    else m.rollbackMigration(args);
    process.stdout.write('completed');
  `);
  return spawnSync(process.execPath, [script, w.v.dir, path.join(w.v.root, 'checkpoint', 'vault-checkpoint.json'), w.idDir, phase, killAt, String(killInCommit)], { encoding: 'utf8' });
}
function assertBackToStart(w, label) {
  const s = w.session();
  rollbackMigration({ item: w.item, session: s, authorize: w.authorizeFor(s), confirm: yes });
  assert.ok(fs.readFileSync(w.item.sourceFile).equals(w.original), `${label}: identity.json byte-identical after recovery`);
  assert.equal(loadIdentity(w.idDir).label, 'TEST-ONLY identity');
  assert.deepEqual(s.list(), [], `${label}: vault entry removed`);
  assert.equal(migrationStatus({ item: w.item, vault: s }).phase, 'not-migrated', label);
  for (const f of fs.readdirSync(w.idDir)) assert.ok(!/retiring|migrated|journal/.test(f), `${label}: leftover ${f}`);
}

test('crash mid-apply (SIGKILL after each step, and inside the vault commit) -> status shows the partial phase -> rollback restores the start', (t) => {
  for (const [killAt, inCommit] of [['after-add', 0], ['after-record', 0], ['after-journal-stored', 0], ['none', 1], ['none', 2], ['none', 3]]) {
    const w = world(t);
    const r = runChild(w, 'apply', killAt, inCommit);
    assert.equal(r.signal, 'SIGKILL', `${killAt}/${inCommit}: child killed (${r.stderr})`);
    const v = w.v.open(); // must open: never a corrupt or half-committed vault
    const st = migrationStatus({ item: w.item, vault: v });
    assert.ok(['apply-incomplete', 'not-migrated'].includes(st.phase), `${killAt}/${inCommit}: ${st.phase}`);
    if (inCommit) assert.ok(v.status().warnings.some((x) => x.startsWith('uncommitted-generation-ignored')), 'manifest written but not committed: previous generation stays in force');
    assert.ok(fs.readFileSync(w.item.sourceFile).equals(w.original), 'plaintext untouched during apply');
    assertBackToStart(w, `apply ${killAt}/${inCommit}`);
  }
});

test('crash mid-retire (after marker, after rename, after scrub) -> retire can be resumed OR rolled back', (t) => {
  for (const killAt of ['after-marker', 'after-rename', 'after-scrub']) {
    for (const resolve of ['resume', 'rollback']) {
      const w = world(t);
      const s = w.session();
      applyMigration({ item: w.item, session: s, planId: planMigration({ item: w.item, vault: s }).planId, authorize: w.authorizeFor(s), confirm: yes });
      s.lock();
      const r = runChild(w, 'retire', killAt);
      assert.equal(r.signal, 'SIGKILL', r.stderr);
      const st = migrationStatus({ item: w.item, vault: w.v.open() });
      assert.equal(st.phase, killAt === 'after-scrub' ? 'retired' : 'retire-interrupted', `${killAt}: ${JSON.stringify(st)}`);
      assert.throws(() => loadIdentity(w.idDir), /identity-in-vault/, `${killAt}: legacy loader refuses while the marker exists`);
      if (resolve === 'resume') {
        const s2 = w.session();
        if (st.phase !== 'retired') retirePlaintext({ item: w.item, session: s2, authorize: w.authorizeFor(s2), confirm: yes });
        assert.equal(migrationStatus({ item: w.item, vault: s2 }).phase, 'retired');
        assert.equal(fs.existsSync(w.item.sourceFile) || fs.existsSync(`${w.item.sourceFile}.retiring`), false);
      }
      assertBackToStart(w, `retire ${killAt} then ${resolve}`);
    }
  }
});

test('crash mid-rollback (after restoring the file, after removing the marker, after deleting the entry) -> re-running rollback completes', (t) => {
  for (const killAt of ['after-restore-file', 'after-marker-removed', 'after-entry-deleted']) {
    const w = world(t);
    const s = w.session();
    applyMigration({ item: w.item, session: s, planId: planMigration({ item: w.item, vault: s }).planId, authorize: w.authorizeFor(s), confirm: yes });
    retirePlaintext({ item: w.item, session: s, authorize: w.authorizeFor(s), confirm: yes });
    s.lock();
    const r = runChild(w, 'rollback', killAt);
    assert.equal(r.signal, 'SIGKILL', r.stderr);
    assert.ok(fs.readFileSync(w.item.sourceFile).equals(w.original), `${killAt}: file already restored`);
    assertBackToStart(w, `rollback ${killAt}`);
  }
});

// ------------------------------------------------------------------------------------- CLI
test('CLI: no default paths; plan -> apply needs passphrase + typed confirmation; wrong confirmation changes nothing; retire; rollback', (t) => {
  const w = world(t);
  const cli = path.join(SRC, 'migrate-cli.mjs');
  const base = ['--vault-dir', w.v.dir, '--checkpoint', path.join(w.v.root, 'checkpoint', 'vault-checkpoint.json'), '--identity-dir', w.idDir];
  const run = (args, input = '') => spawnSync(process.execPath, [cli, ...args], { input, encoding: 'utf8' });
  assert.match(run(['identity', 'plan']).stderr, /--vault-dir <absolute path> is required/);
  const plan = JSON.parse(run(['identity', 'plan', ...base]).stdout);
  const bad = run(['identity', 'apply', ...base, '--plan-id', plan.planId], `${PASS}\nyes please\n`);
  assert.equal(bad.status, 1); assert.match(bad.stderr, /confirmation did not match; nothing was changed/);
  assert.equal(JSON.parse(run(['identity', 'status', ...base]).stdout).phase, 'not-migrated');
  const wrongPass = run(['identity', 'apply', ...base, '--plan-id', plan.planId], `wrong passphrase 123\nMIGRATE ${plan.planId}\n`);
  assert.equal(wrongPass.status, 1); assert.match(wrongPass.stderr, /unlock-failed/);
  const ok = run(['identity', 'apply', ...base, '--plan-id', plan.planId], `${PASS}\nMIGRATE ${plan.planId}\n`);
  assert.equal(ok.status, 0, ok.stderr); assert.equal(JSON.parse(ok.stdout).phase, 'applied-plaintext-kept');
  assert.ok(!ok.stdout.includes(JSON.parse(w.original).seal_priv) && !ok.stderr.includes(JSON.parse(w.original).seal_priv), 'no secret printed');
  const ret = run(['identity', 'retire', ...base], `${PASS}\nRETIRE identity\n`);
  assert.equal(ret.status, 0, ret.stderr); assert.equal(fs.existsSync(w.item.sourceFile), false);
  const rb = run(['identity', 'rollback', ...base], `${PASS}\nROLLBACK identity\n`);
  assert.equal(rb.status, 0, rb.stderr);
  assert.ok(fs.readFileSync(w.item.sourceFile).equals(w.original));
});

// --------------------------------------------------------------------- firewall device key
test('firewall device-key PEM: migrate (same key, enrollment binding kept) -> file custody refuses to regenerate -> vault custody signs with a grant -> rollback restores the PEM byte-identically', (t) => {
  const v = newVault(t);
  const profileDir = path.join(tmp(t), 'profile');
  const dev = ensureDeviceKey(profileDir);
  const item = deviceKeyMigrationItem(profileDir);
  const pem = fs.readFileSync(item.sourceFile);
  const s = v.open().unlock({ passphrase: PASS });
  const authorize = (spec) => s.authorize({ ...spec, passphrase: PASS });
  applyMigration({ item, session: s, planId: planMigration({ item, vault: s }).planId, authorize, confirm: yes });
  retirePlaintext({ item, session: s, authorize, confirm: yes });
  assert.equal(fs.existsSync(item.sourceFile), false);
  assert.throws(() => ensureDeviceKey(profileDir), /device-key-in-vault/, 'a missing PEM never silently becomes a new device identity');
  const custody = vaultDeviceKeyCustody({ getVault: () => v.open() });
  assert.equal(custody.publicKey().fingerprint, dev.fingerprint, 'same device identity (enrollment and device-bound bundles stay valid)');
  assert.equal(v.open().record(DEVICE_KEY_RECORD).fingerprint, dev.fingerprint);
  assert.throws(() => createEnrollmentRequest(profileDir, { installationId: 'i', nonce: 'n', wallNowMs: Date.now(), custody }), /device-key-locked/);
  const grant = s.authorize({ action: 'release', entryId: 'firewall-device-key', purpose: 'firewall:sign:enrollment-request', requester: 'firewall', passphrase: PASS });
  const req = createEnrollmentRequest(profileDir, { installationId: 'i', nonce: 'n', wallNowMs: Date.now(), custody, signer: { session: s, grant } });
  assert.equal(verifyDeviceSigned(req, dev.publicKeyB64).deviceFingerprint, dev.fingerprint);
  rollbackMigration({ item, session: s, authorize, confirm: yes });
  assert.ok(fs.readFileSync(item.sourceFile).equals(pem), 'PEM byte-identical');
  assert.equal(ensureDeviceKey(profileDir).fingerprint, dev.fingerprint);
  assert.equal(v.open().record(DEVICE_KEY_RECORD), null);
});

test('source code: the migration and integration modules have no network use', () => {
  for (const f of ['vault/legacy-migration.mjs', 'vault/migrate-cli.mjs', 'vault/airlock-profiles.mjs', 'firewall/device-key-custody.mjs', 'firewall/vault-binding.mjs']) {
    const code = fs.readFileSync(path.join(ROOT, f), 'utf8').split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    assert.doesNotMatch(code, /from 'node:(net|http|https|dns|tls|dgram)'|fetch\(/, f);
  }
});

test('F-12: migrate-cli status with no vault reports not-migrated instead of crashing (and changes nothing)', async () => {
  const { spawnSync } = await import('node:child_process');
  const fs2 = await import('node:fs'); const os2 = await import('node:os'); const path2 = await import('node:path');
  const T = fs2.mkdtempSync(path2.join(os2.tmpdir(), 'mig-status-'));
  try {
    const cli = path2.join(path2.dirname(new URL(import.meta.url).pathname), '..', 'migrate-cli.mjs');
    const r = spawnSync(process.execPath, [cli, 'identity', 'status', '--vault-dir', path2.join(T, 'v'), '--checkpoint', path2.join(T, 'c.json'), '--identity-dir', path2.join(T, 'id')], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.match(r.stdout, /not-migrated/);
    assert.equal(fs2.existsSync(path2.join(T, 'v')), false, 'status must not create a vault');
  } finally { fs2.rmSync(T, { recursive: true, force: true }); }
});
