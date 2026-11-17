// Public manifest records + airlock dock profiles at the vault boundary. SOFTWARE TIER, temp dirs,
// TEST vault parameters (Argon2id 8 MiB, t=1, flagged). The airlock child is the real airlock.mjs,
// spawned on a short /tmp session dir (unix socket paths under macOS $TMPDIR exceed 104 bytes); no
// peer, no vaultd, no network. Nothing here is a TPM, Secure Enclave or user-presence result.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { authorizeDockProfile, dockProfileGate, DOCK_PROFILE_CONTEXT } from '../airlock-profiles.mjs';
import { PASS, newVault, copyDir, tmp } from './helpers.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const recGrant = (s, name, passphrase = PASS) => s.authorize({ action: 'record', purpose: name, passphrase });

test('records: need a fresh record grant for that name; public, readable LOCKED and after restart; size/name/value validated; clearing works; tamper detected', (t) => {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  assert.throws(() => s.setRecord({ name: 'a.b', value: { x: 1 }, grant: 'nope' }), /authorization-required/);
  assert.throws(() => s.setRecord({ name: 'a.b', value: { x: 1 }, grant: recGrant(s, 'other') }), /authorization-mismatch/);
  assert.throws(() => recGrant(s, 'a.b', 'wrong passphrase!!'), /unlock-failed|authorization-failed/);
  assert.throws(() => s.setRecord({ name: 'Bad Name', value: 1, grant: 'x' }), /record-invalid/);
  assert.throws(() => s.setRecord({ name: 'a.b', value: { f: 1.5 }, grant: 'x' }), /record-invalid/);
  assert.throws(() => s.setRecord({ name: 'a.b', value: 'x'.repeat(20000), grant: 'x' }), /record-invalid/);
  s.setRecord({ name: 'a.b', value: { x: 1, s: 'pub' }, grant: recGrant(s, 'a.b') });
  s.lock();
  assert.deepEqual(v.open().record('a.b'), { x: 1, s: 'pub' }, 'readable while locked, from a fresh open (restart)');
  assert.equal(v.open().record('missing'), null);
  const log = fs.readFileSync(path.join(v.dir, 'log', 'release.jsonl'), 'utf8');
  assert.match(log, /"event":"record-set","entryId":null,"purpose":"a.b"/);
  // tamper with the record value in the manifest -> refused while locked
  const mf = path.join(v.dir, 'manifests', fs.readdirSync(path.join(v.dir, 'manifests'))[0]);
  const saved = fs.readFileSync(mf);
  fs.writeFileSync(mf, saved.toString().replace('"s":"pub"', '"s":"evil"'));
  assert.throws(() => v.open(), /rollback-or-tamper|vault-tamper/);
  fs.writeFileSync(mf, saved);
  const s2 = v.open().unlock({ passphrase: PASS });
  s2.setRecord({ name: 'a.b', value: null, grant: recGrant(s2, 'a.b') });
  assert.equal(v.open().record('a.b'), null);
});

// --------------------------------------------------------------------------------- airlock
const profile = { classes: ['text', 'source'], limits: { max_message_bytes: 4096 }, plaintext_code: false };
function signed(t) {
  const v = newVault(t);
  const s = v.open().unlock({ passphrase: PASS });
  const authorization = authorizeDockProfile(s, { name: 'review', profile, grant: s.authorize({ action: 'owner-sign', purpose: DOCK_PROFILE_CONTEXT, passphrase: PASS }) });
  s.lock();
  const policy = { airlock: { profiles: { review: profile }, profile_authorizations: { review: authorization } } };
  return { v, s, authorization, policy, keys: () => v.open().ownerPublicKeys() };
}

test('dock profile gate: owner-signed profile opens with the vault LOCKED; unsigned, edited, renamed or revoked-key profiles and a rolled-back vault are refused; no vault = legacy, labelled unsigned', (t) => {
  const w = signed(t);
  const ok = dockProfileGate({ policy: w.policy, name: 'review', getOwnerKeys: w.keys });
  assert.equal(ok.ok, true); assert.equal(ok.mode, 'vault-owner-signed');
  assert.equal(dockProfileGate({ policy: { airlock: { profiles: { review: profile } } }, name: 'review', getOwnerKeys: w.keys }).reason, 'dock-profile-unsigned');
  const widened = structuredClone(w.policy); widened.airlock.profiles.review.classes.push('binary');
  assert.equal(dockProfileGate({ policy: widened, name: 'review', getOwnerKeys: w.keys }).reason, 'dock-profile-mismatch', 'widening the classes breaks the signature');
  const renamed = { airlock: { profiles: { other: profile }, profile_authorizations: { other: w.authorization } } };
  assert.equal(dockProfileGate({ policy: renamed, name: 'other', getOwnerKeys: w.keys }).reason, 'dock-profile-mismatch', 'a signature for one name cannot open another');
  const forged = structuredClone(w.policy); forged.airlock.profile_authorizations.review.sig.mldsa65 = forged.airlock.profile_authorizations.review.sig.ed25519;
  assert.equal(dockProfileGate({ policy: forged, name: 'review', getOwnerKeys: w.keys }).reason, 'bad-signature', 'Ed25519 alone is not enough');
  assert.equal(dockProfileGate({ policy: w.policy, name: 'nope', getOwnerKeys: w.keys }).reason, 'unknown-profile');
  // vault rolled back (older files restored alone) -> fail closed
  const old = path.join(tmp(t), 'old'); copyDir(w.v.dir, old);
  const s = w.v.open().unlock({ passphrase: PASS });
  s.setRecord({ name: 'bump', value: 1, grant: recGrant(s, 'bump') });
  copyDir(old, w.v.dir);
  assert.match(dockProfileGate({ policy: w.policy, name: 'review', getOwnerKeys: w.keys }).reason, /^vault-unavailable:rollback-detected/);
  // owner key rotated (suspected compromise) -> old authorizations refused
  const w2 = signed(t);
  const s2 = w2.v.open().unlock({ passphrase: PASS });
  s2.rotateOwnerKeys({ grant: s2.authorize({ action: 'rotate', purpose: 'owner-keys', passphrase: PASS }) });
  assert.equal(dockProfileGate({ policy: w2.policy, name: 'review', getOwnerKeys: w2.keys }).reason, 'owner-key-revoked');
  // no vault on this identity: legacy behaviour, labelled
  const legacy = dockProfileGate({ policy: { airlock: { profiles: { review: profile } } }, name: 'review', getOwnerKeys: null });
  assert.deepEqual([legacy.ok, legacy.mode], [true, 'legacy-unsigned']);
});

function spawnAirlock(t, config) {
  const sdir = fs.mkdtempSync('/tmp/sa-al-');
  t.after(() => fs.rmSync(sdir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(sdir, 'chamber'), { mode: 0o700 });
  fs.writeFileSync(path.join(sdir, 'config.json'), JSON.stringify({ session: 'TEST', profile_name: 'review', limits: {}, ...config }), { mode: 0o600 });
  fs.writeFileSync(path.join(sdir, 'policy.json'), '{}', { mode: 0o600 });
  const child = spawn(process.execPath, [path.join(ROOT, 'airlock.mjs'), 'serve', '--session-dir', sdir], { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH, HOME: sdir } });
  t.after(() => { try { child.kill('SIGKILL'); } catch {} });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((res) => child.on('exit', (code) => res(code)));
  const ready = (async () => {
    const sock = path.join(sdir, 'ctrl.sock');
    for (let i = 0; i < 100 && !fs.existsSync(sock); i++) { if (child.exitCode !== null) return null; await new Promise((r) => setTimeout(r, 30)); }
    if (!fs.existsSync(sock)) return null;
    return new Promise((res) => { const c = net.connect(sock); let b = ''; c.on('data', (d) => { b += d; if (b.includes('\n')) { c.destroy(); res(JSON.parse(b.split('\n')[0])); } }); c.on('error', () => res(null)); });
  })();
  return { sdir, child, exited, ready, stderr: () => stderr };
}

test('airlock child: serves a profile whose owner signature matches the handoff; refuses (exit 3, no sockets) an edited profile, a dropped signature, or swapped owner keys', async (t) => {
  const w = signed(t);
  const g = dockProfileGate({ policy: w.policy, name: 'review', getOwnerKeys: w.keys });
  const good = spawnAirlock(t, { profile, profile_mode: g.mode, profile_authorization: g.authorization, owner_keys: g.ownerKeys });
  const hello = await good.ready;
  assert.equal(hello?.type, 'ready', good.stderr());
  good.child.kill('SIGTERM');
  const cases = {
    'edited profile': { profile: { ...profile, classes: ['binary'] }, profile_mode: g.mode, profile_authorization: g.authorization, owner_keys: g.ownerKeys },
    'signature dropped': { profile, profile_mode: 'vault-owner-signed', profile_authorization: null, owner_keys: null },
    'owner keys swapped': { profile, profile_mode: g.mode, profile_authorization: g.authorization, owner_keys: { ...signed(t).keys(), fp: g.ownerKeys.fp } },
  };
  for (const [name, cfg] of Object.entries(cases)) {
    const bad = spawnAirlock(t, cfg);
    assert.equal(await bad.exited, 3, `${name}: ${bad.stderr()}`);
    assert.match(bad.stderr(), /refusing to serve: dock profile authorization failed/);
    assert.equal(fs.existsSync(path.join(bad.sdir, 'peer.sock')), false, `${name}: no peer socket`);
  }
  // legacy session (no vault): unchanged behaviour
  const legacy = spawnAirlock(t, { profile });
  assert.equal((await legacy.ready)?.type, 'ready');
  legacy.child.kill('SIGTERM');
});
