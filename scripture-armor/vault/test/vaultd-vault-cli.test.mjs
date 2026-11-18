// Owner vault CLI (vaultd.mjs vault-create / vault-recover / vault-rotate) driven as a real child process with
// --passphrase-stdin, on TEST identities in disposable /tmp roots (HOME/TMPDIR pointed there). The CLI ships only the
// production Argon2id profile (256 MiB, t=3), so these vaults use it. Synthetic passphrases; nothing real touched.
// Also: dock-close on the requester socket is limited to the opening connection (or the owner channel).
// No Keychain, no network, no signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { openVault, createVault } from '../vault.mjs';
import { createFileCheckpoint } from '../checkpoint.mjs';
import { KDF_PROFILES } from '../primitives.mjs';
import { authorizeDockProfile, DOCK_PROFILE_CONTEXT } from '../airlock-profiles.mjs';
import { signDockApproval, DOCK_APPROVAL_CONTEXT } from '../owner-approval.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const PASS = `synthetic owner passphrase ${crypto.randomBytes(3).toString('hex')}`;
const PASS2 = `synthetic recovered passphrase ${crypto.randomBytes(3).toString('hex')}`;
const PROMPT = '(reading one line from stdin)';

function fixture(t, label) {
  const T = fs.mkdtempSync(`/tmp/sa-vcli-${label}-`);
  const env = { PATH: process.env.PATH, HOME: T, TMPDIR: `${T}/`, ...(process.env.NODE_OPTIONS ? { NODE_OPTIONS: process.env.NODE_OPTIONS } : {}), ...(process.env.HARNESS_KEYCHAIN_MARKER ? { HARNESS_KEYCHAIN_MARKER: process.env.HARNESS_KEYCHAIN_MARKER } : {}) };
  const ID = path.join(T, 'id');
  const f = { T, env, ID, vdir: path.join(ID, 'vault'), cpFile: path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json'), sock: path.join(ID, 'vaultd.sock'), ownerSock: path.join(ID, 'owner', 'vaultd.sock.owner'), daemon: null, out: '' };
  const tokenFile = `${f.ownerSock}.token`;
  t.after(async () => {
    if (f.daemon && f.daemon.exitCode === null) { f.daemon.kill('SIGTERM'); for (let i = 0; i < 50 && f.daemon.exitCode === null; i++) await sleep(100); try { f.daemon.kill('SIGKILL'); } catch {} }
    spawnSync('/usr/bin/pkill', ['-f', `airlock.mjs serve --session-dir ${T}/`]);
    fs.rmSync(T, { recursive: true, force: true });
  });
  const mk = spawnSync(process.execPath, [path.join(ROOT, 'armor.mjs'), 'identity', '--label', `TEST-ONLY vault-cli ${label}`, '--identity-dir', ID], { env, encoding: 'utf8' });
  assert.equal(mk.status, 0, mk.stderr);
  f.state = () => openVault({ dir: f.vdir, checkpoint: createFileCheckpoint(f.cpFile) }).status();
  f.unlocks = (auth) => { try { openVault({ dir: f.vdir, checkpoint: createFileCheckpoint(f.cpFile) }).unlock(auth).lock(); return true; } catch { return false; } };
  f.token = () => fs.readFileSync(tokenFile, 'utf8').trim();
  /**
   * Drive `vaultd.mjs <args> --identity-dir ID --passphrase-stdin`. answers: one entry per stdin prompt, in order;
   * a function gets { words } (the words shown on stdout, if any) and returns the line. killAtWords: SIGKILL the CLI
   * as soon as the words are shown (a crash between "files written" and "commit").
   */
  f.cli = (args, answers = [], { killAtWords = false, timeoutMs = 180000 } = {}) => new Promise((resolve) => {
    const p = spawn(process.execPath, [VAULTD, ...args, '--identity-dir', ID, '--passphrase-stdin'], { env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', prompts = 0, words = null, wordsLines = 0;
    const to = setTimeout(() => p.kill('SIGKILL'), timeoutMs);
    const feed = () => {
      const n = stderr.split(PROMPT).length - 1;
      while (prompts < n) {
        const a = answers[prompts++];
        if (a === undefined) { p.stdin.end(); return; }
        p.stdin.write(`${typeof a === 'function' ? a({ words }) : a}\n`);
      }
    };
    p.stdout.on('data', (d) => {
      stdout += d;
      for (const l of stdout.split('\n')) { try { const m = JSON.parse(l); if (m.state === 'recovery-words' && !words) { words = m.words; wordsLines++; if (killAtWords) p.kill('SIGKILL'); } } catch {} }
    });
    p.stderr.on('data', (d) => { stderr += d; feed(); });
    p.stdin.on('error', () => {});
    p.on('close', (code, signal) => {
      clearTimeout(to);
      const json = stdout.trim().split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      resolve({ code, signal, stdout, stderr, words, wordsShownTimes: stdout.split('"state":"recovery-words"').length - 1, last: json.at(-1) ?? null, prompts });
    });
  });
  f.start = async () => {
    const prev = fs.existsSync(tokenFile) ? f.token() : null;
    f.out = '';
    f.daemon = spawn(process.execPath, [VAULTD, 'serve', '--identity-dir', ID, '--socket', f.sock], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    f.daemon.stdout.on('data', (d) => { f.out += d; }); f.daemon.stderr.on('data', (d) => { f.out += d; });
    for (let i = 0; i < 200; i++) {
      const tok = fs.existsSync(tokenFile) ? f.token() : null;
      if (tok && tok !== prev && /listening/.test(f.out) && fs.existsSync(f.ownerSock)) return;
      if (f.daemon.exitCode !== null) break; await sleep(100);
    }
    throw Error(`vaultd did not start: ${f.out.slice(-400)}`);
  };
  f.stop = async () => { f.daemon.kill('SIGTERM'); for (let i = 0; i < 80 && f.daemon.exitCode === null; i++) await sleep(100); };
  f.sync = (args, input = '') => spawnSync(process.execPath, [VAULTD, ...args, '--identity-dir', ID], { env, input, encoding: 'utf8', timeout: 180000 });
  return f;
}
function rpc(sock, obj, until = () => true, timeoutMs = 15000) {
  return new Promise((resolve) => {
    const c = net.connect(sock); const msgs = []; let buf = '';
    const done = () => { clearTimeout(to); try { c.destroy(); } catch {} resolve(msgs); };
    const to = setTimeout(done, timeoutMs);
    c.on('connect', () => c.write(`${JSON.stringify(obj)}\n`));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { msgs.push(JSON.parse(l)); if (until(msgs.at(-1))) return done(); } } });
    c.on('error', (e) => { msgs.push({ ok: false, error: `socket:${e.code}` }); done(); });
  });
}
const echoWords = ({ words }) => words.join(' ');
const wrongWords = ({ words }) => { const w = [...words]; w[5] = w[5] === 'baba' ? 'babe' : 'baba'; return w.join(' '); };
function filesUnder(dir) {
  const out = [];
  (function walk(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.isFile()) out.push(p); } })(dir);
  return out;
}

test('vault-create: wrong word confirmation commits nothing; an existing vault is refused; words shown once, never logged', { timeout: 300000 }, async (t) => {
  const f = fixture(t, 'create');
  // 1. a passphrase the library would refuse is refused before any key derivation
  const weak = await f.cli(['vault-create'], ['short']);
  assert.notEqual(weak.code, 0); assert.match(weak.stderr, /passphrase-too-weak/); assert.equal(weak.words, null);
  // 2. the words are shown once, typed back WRONG: nothing is committed (no checkpoint, no files, no marker)
  const bad = await f.cli(['vault-create'], [PASS, wrongWords]);
  assert.notEqual(bad.code, 0, bad.stdout); assert.match(bad.stderr, /recovery-words-not-confirmed/);
  assert.equal(bad.wordsShownTimes, 1); assert.equal(bad.words.length, 24);
  assert.equal(fs.existsSync(f.cpFile), false, 'no checkpoint');
  assert.equal(f.state().state, 'absent');
  assert.deepEqual(fs.existsSync(f.vdir) ? filesUnder(f.vdir) : [], [], 'no vault files, no init marker left behind');
  // 3. typed back correctly: created
  const ok = await f.cli(['vault-create'], [PASS, echoWords]);
  assert.equal(ok.code, 0, ok.stderr); assert.equal(ok.last.ok, true); assert.equal(ok.last.created, true);
  assert.equal(ok.last.kdf_profile, 'interactive', 'the CLI creates production-strength vaults only');
  assert.equal(ok.wordsShownTimes, 1);
  const st = f.state(); assert.equal(st.state, 'locked'); assert.equal(st.vaultId, ok.last.vault_id); assert.equal(st.generation, 1);
  assert.ok(f.unlocks({ passphrase: PASS })); assert.ok(f.unlocks({ recoveryWords: ok.words }));
  assert.ok(!f.unlocks({ recoveryWords: bad.words }), 'the discarded words of the failed attempt open nothing');
  // 4. an existing vault is refused before anything is asked (no passphrase prompt, no words, nothing changed)
  const cpBefore = fs.readFileSync(f.cpFile, 'utf8');
  const again = await f.cli(['vault-create'], [PASS, echoWords]);
  assert.notEqual(again.code, 0); assert.match(again.stderr, /vault-exists/); assert.equal(again.prompts, 0); assert.equal(again.words, null);
  assert.equal(fs.readFileSync(f.cpFile, 'utf8'), cpBefore);
  // 5. leak check: the passphrase never in any CLI output; the words only in the one display line
  for (const r of [weak, bad, ok, again]) {
    assert.ok(!r.stdout.includes(PASS) && !r.stderr.includes(PASS), 'passphrase never printed');
    assert.ok(!r.stderr.includes(ok.words.slice(0, 3).join(' ')), 'words never on stderr');
  }
  assert.equal(ok.stdout.split(ok.words[0]).length - 1 >= 1, true);
  assert.ok(!ok.last.words && !JSON.stringify(ok.last).includes(ok.words.slice(0, 2).join('","')), 'the result line does not repeat the words');
});

test('vault-create: interrupted create (SIGKILL while the words are shown) is reported, refused, then discarded explicitly', { timeout: 300000 }, async (t) => {
  const f = fixture(t, 'intr');
  const killed = await f.cli(['vault-create'], [PASS], { killAtWords: true });
  assert.equal(killed.signal, 'SIGKILL'); assert.equal(killed.words.length, 24);
  assert.equal(fs.existsSync(f.cpFile), false);
  assert.equal(f.state().state, 'interrupted', 'files + init marker + no checkpoint = interrupted, never half-usable');
  assert.ok(fs.existsSync(path.join(f.vdir, '.init-in-progress.json')));
  // a plain create refuses (nothing asked)
  const refused = await f.cli(['vault-create'], [PASS, echoWords]);
  assert.notEqual(refused.code, 0); assert.match(refused.stderr, /vault-interrupted/); assert.equal(refused.prompts, 0);
  assert.equal(f.state().state, 'interrupted');
  // rotate has nothing to rotate
  const rot = await f.cli(['vault-rotate'], [PASS]);
  assert.notEqual(rot.code, 0); assert.match(rot.stderr, /vault-interrupted/);
  // explicit discard: leftovers MOVED aside (quarantine next to the vault), then a fresh vault is created
  const ok = await f.cli(['vault-create', '--discard-interrupted'], [PASS, echoWords]);
  assert.equal(ok.code, 0, ok.stderr); assert.equal(ok.last.created, true);
  assert.equal(f.state().state, 'locked');
  const quarantined = fs.readdirSync(f.ID).filter((n) => n.startsWith('vault.interrupted-'));
  assert.equal(quarantined.length, 1, 'the interrupted leftovers are kept aside, not deleted');
  assert.ok(!f.unlocks({ recoveryWords: killed.words }), 'words of the killed attempt were never committed');
  assert.ok(f.unlocks({ recoveryWords: ok.words }));
});

test('vault-rotate: new words two-phase (wrong confirmation keeps the old words); --keep-words needs the real words', { timeout: 300000 }, async (t) => {
  const f = fixture(t, 'rot');
  const c = await f.cli(['vault-create'], [PASS, echoWords]);
  assert.equal(c.code, 0, c.stderr);
  const epoch0 = f.state().epoch;
  // wrong confirmation: not rotated, old words still valid
  const bad = await f.cli(['vault-rotate'], [PASS, wrongWords]);
  assert.notEqual(bad.code, 0); assert.match(bad.stderr, /recovery-words-not-confirmed/);
  assert.equal(f.state().epoch, epoch0); assert.equal(f.state().pendingRecoveryWords, false);
  assert.ok(f.unlocks({ recoveryWords: c.words })); assert.ok(!f.unlocks({ recoveryWords: bad.words }));
  // wrong passphrase: refused before any words are generated
  const wp = await f.cli(['vault-rotate'], ['not the passphrase at all']);
  assert.notEqual(wp.code, 0); assert.equal(wp.words, null);
  // rotate with new words
  const ok = await f.cli(['vault-rotate'], [PASS, echoWords]);
  assert.equal(ok.code, 0, ok.stderr); assert.equal(ok.last.rotated, true); assert.equal(ok.last.new_recovery_words, true);
  assert.equal(f.state().epoch, epoch0 + 1);
  assert.ok(!f.unlocks({ recoveryWords: c.words }), 'old words no longer open the vault');
  assert.ok(f.unlocks({ recoveryWords: ok.words })); assert.ok(f.unlocks({ passphrase: PASS }));
  // --keep-words with valid-looking but WRONG words (the old set) is refused; nothing changes
  const kw = await f.cli(['vault-rotate', '--keep-words'], [PASS, c.words.join(' ')]);
  assert.notEqual(kw.code, 0); assert.equal(f.state().epoch, epoch0 + 1);
  assert.ok(f.unlocks({ recoveryWords: ok.words }));
  const kw2 = await f.cli(['vault-rotate', '--keep-words'], [PASS, ok.words.join(' ')]);
  assert.equal(kw2.code, 0, kw2.stderr); assert.equal(kw2.words, null, 'no new words shown with --keep-words');
  assert.equal(f.state().epoch, epoch0 + 2); assert.ok(f.unlocks({ recoveryWords: ok.words }));
});

test('vault-recover then re-bind: daemon must be stopped; recovery opens a binding incident that only vault-bind resolves; nothing secret in vaultd.log or the identity dir', { timeout: 600000 }, async (t) => {
  const f = fixture(t, 'rec');
  const c = await f.cli(['vault-create'], [PASS, echoWords]);
  assert.equal(c.code, 0, c.stderr);
  await f.start();
  const b = f.sync(['vault-bind', '--passphrase-stdin'], `${PASS}\n`);
  assert.equal(b.status, 0, b.stderr + b.stdout); assert.match(b.stdout, /"bound":"new"/);
  // recover is refused while vaultd runs for this identity (nothing asked, nothing changed)
  const gen0 = f.state().generation;
  const busy = await f.cli(['vault-recover'], [c.words.join(' '), PASS2, 'RESTORE', echoWords]);
  assert.notEqual(busy.code, 0); assert.match(busy.stderr, /vaultd is running/); assert.equal(busy.prompts, 0);
  assert.equal(f.state().generation, gen0);
  await f.stop();
  // declining the generation restores nothing
  const declined = await f.cli(['vault-recover'], [c.words.join(' '), PASS2, 'no']);
  assert.notEqual(declined.code, 0); assert.match(declined.stderr, /recovery-not-confirmed/);
  assert.equal(f.state().generation, gen0); assert.ok(f.unlocks({ passphrase: PASS }));
  // wrong words: refused (no new passphrase takes effect)
  const ww = await f.cli(['vault-recover'], [wrongWords({ words: c.words }), PASS2, 'RESTORE', echoWords]);
  assert.notEqual(ww.code, 0); assert.ok(f.unlocks({ passphrase: PASS }));
  // "forgot the passphrase": recover in place from the words, new passphrase, rotation to new words
  const r = await f.cli(['vault-recover'], [c.words.join(' '), PASS2, 'RESTORE', echoWords]);
  assert.equal(r.code, 0, r.stderr); assert.equal(r.last.recovered, true); assert.equal(r.last.key_rotation, 'done');
  assert.equal(r.last.vault_id, c.last.vault_id); assert.match(r.last.binding, /re-confirm required/);
  assert.equal(r.wordsShownTimes, 1);
  assert.ok(f.unlocks({ passphrase: PASS2 })); assert.ok(!f.unlocks({ passphrase: PASS }));
  assert.ok(f.unlocks({ recoveryWords: r.words })); assert.ok(!f.unlocks({ recoveryWords: c.words }), 'recovery rotated the key: the old words are retired');
  // after restart the binding carries an OPEN incident: docks refused until the owner re-confirms with vault-bind
  fs.writeFileSync(path.join(f.ID, 'policy.json'), JSON.stringify({ airlock: { profiles: { review: { classes: ['text'], plaintext_code: false } } } }), { mode: 0o600 });
  await f.start();
  const st1 = JSON.parse(f.sync(['status']).stdout.trim().split('\n').at(-1));
  assert.equal(st1.vault_binding.open_incidents.length, 1, JSON.stringify(st1.vault_binding)); assert.equal(st1.vault_binding.open_incidents[0].kind, 'vault-recovered');
  const dock = (await rpc(f.sock, { cmd: 'dock-open', profile: 'review' }, (m) => m.ok === false || m.state === 'pending-approval')).at(-1);
  assert.equal(dock.ok, false); assert.match(dock.error, /vault-identity-incident-unresolved: vault-recovered/);
  // the OLD passphrase cannot re-confirm; the new one can (the existing vault-bind flow, binding checks unchanged)
  const oldBind = f.sync(['vault-bind', '--passphrase-stdin'], `${PASS}\n`);
  assert.notEqual(oldBind.status, 0);
  const rebind = f.sync(['vault-bind', '--passphrase-stdin'], `${PASS2}\n`);
  assert.equal(rebind.status, 0, rebind.stderr + rebind.stdout); assert.match(rebind.stdout, /"bound":"re-confirmed"/);
  const st2 = JSON.parse(f.sync(['status']).stdout.trim().split('\n').at(-1));
  assert.equal(st2.vault_binding.open_incidents.length, 0);
  const dock2 = (await rpc(f.sock, { cmd: 'dock-open', profile: 'review' }, (m) => m.ok === false || m.state === 'pending-approval')).at(-1);
  assert.doesNotMatch(String(dock2.error || ''), /incident-unresolved/, 'the incident no longer blocks docks (the unsigned profile is refused on its own grounds)');
  await f.stop();
  // a rotate after recovery works with the new passphrase
  const rot = await f.cli(['vault-rotate'], [PASS2, echoWords]);
  assert.equal(rot.code, 0, rot.stderr);

  // LEAK CHECK: no passphrase and no recovery phrase (any set ever shown) in vaultd.log or anywhere in the identity dir
  const secrets = [PASS, PASS2];
  const phrases = [c.words, r.words, rot.words, ww.words, busy.words, declined.words].filter(Boolean);
  const log = fs.readFileSync(path.join(f.ID, 'vaultd.log'), 'utf8');
  assert.ok(log.length > 0);
  for (const file of filesUnder(f.ID)) {
    let text; try { text = fs.readFileSync(file).toString('latin1'); } catch { continue; }
    for (const s of secrets) assert.ok(!text.includes(s), `passphrase found in ${path.relative(f.ID, file)}`);
    for (const w of phrases) {
      for (const form of [w.slice(0, 3).join(' '), w.slice(0, 3).join(','), JSON.stringify(w.slice(0, 3)).slice(1, -1), w.slice(0, 3).join('')]) {
        assert.ok(!text.includes(form), `recovery words found in ${path.relative(f.ID, file)}`);
      }
    }
  }
  for (const res of [c, busy, declined, ww, r, rot]) for (const s of secrets) assert.ok(!res.stdout.includes(s) && !res.stderr.includes(s));
  for (const res of [b, oldBind, rebind]) for (const s of secrets) assert.ok(!res.stdout.includes(s) && !res.stderr.includes(s));
  assert.ok(!f.out.includes(PASS2) && !f.out.includes(r.words.slice(0, 3).join(' ')), 'daemon output never carries secrets');
});

test('dock-close: only the connection that opened the dock (or the owner channel) may close it', { timeout: 120000 }, async (t) => {
  const f = fixture(t, 'dock');
  // D5 (F-4, 2026-11-17): docks need a vault bound to the identity; the owner signs the profile and each approval
  const cp = createFileCheckpoint(f.cpFile);
  createVault({ dir: f.vdir, checkpoint: cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  const withOwner = (purpose, fn) => { const s = openVault({ dir: f.vdir, checkpoint: cp }).unlock({ passphrase: PASS }); try { return fn(s, s.authorize({ action: 'owner-sign', purpose, passphrase: PASS })); } finally { s.lock(); } };
  const review = { classes: ['text'], plaintext_code: false };
  fs.writeFileSync(path.join(f.ID, 'policy.json'), JSON.stringify({ airlock: { profiles: { review }, profile_authorizations: { review: withOwner(DOCK_PROFILE_CONTEXT, (s, grant) => authorizeDockProfile(s, { name: 'review', profile: review, grant })) } } }), { mode: 0o600 });
  await f.start();
  const bind = f.sync(['vault-bind', '--socket', f.sock, '--passphrase-stdin'], `${PASS}\n`);
  assert.equal(bind.status, 0, bind.stderr + bind.stdout);
  const approveSigned = async (id) => {
    const e = ((await rpc(f.ownerSock, { cmd: 'pending', owner_token: f.token() }))[0]?.pending || []).find((x) => x.id === id);
    const owner_approval = withOwner(DOCK_APPROVAL_CONTEXT, (s, grant) => signDockApproval(s, { requestId: e.id, challenge: e.approval_challenge, profileName: e.profile, profile: e.profile_body, grant }));
    return (await rpc(f.ownerSock, { cmd: 'approve', id, owner_token: f.token(), owner_approval }))[0];
  };
  const airlockPids = () => spawnSync('/usr/bin/pgrep', ['-f', `airlock.mjs serve --session-dir ${f.T}/`], { encoding: 'utf8' }).stdout.trim().split('\n').filter(Boolean);
  // opener A keeps its connection open
  const openDock = () => {
    const c = net.connect(f.sock); let buf = ''; const waiters = []; const msgs = [];
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (!l.trim()) continue; msgs.push(JSON.parse(l)); for (const w of [...waiters]) if (w.pred(msgs.at(-1))) { waiters.splice(waiters.indexOf(w), 1); w.res(msgs.at(-1)); } } });
    c.on('error', () => {});
    const until = (pred) => new Promise((res) => { const hit = msgs.find(pred); if (hit) res(hit); else waiters.push({ pred, res }); });
    c.write(`${JSON.stringify({ cmd: 'dock-open', profile: 'review' })}\n`);
    return { c, until };
  };
  const A = openDock();
  const pend = await A.until((m) => m.state === 'pending-approval' || m.ok === false);
  assert.equal(pend.state, 'pending-approval', JSON.stringify(pend));
  const tokOnly = (await rpc(f.ownerSock, { cmd: 'approve', id: pend.id, owner_token: f.token() }))[0];
  assert.equal(tokOnly.ok, false, 'the owner token alone does not approve a vault-bound dock');
  const ap = await approveSigned(pend.id);
  assert.equal(ap.ok, true, JSON.stringify(ap));
  const sess = await A.until((m) => m.state === 'session-open' || m.ok === false);
  assert.equal(sess.state, 'session-open', JSON.stringify(sess));
  assert.equal(airlockPids().length, 1);
  // another same-user requester-socket client: refused, the dock stays open
  const foreign = (await rpc(f.sock, { cmd: 'dock-close', session: sess.session }))[0];
  assert.equal(foreign.ok, false); assert.match(foreign.error, /dock-close-refused/);
  const unknown = (await rpc(f.sock, { cmd: 'dock-close', session: crypto.randomUUID() }))[0];
  assert.equal(unknown.error, foreign.error, 'same refusal for an unknown session: no session-id oracle');
  // the owner socket without the token: refused
  const noTok = (await rpc(f.ownerSock, { cmd: 'dock-close', session: sess.session }))[0];
  assert.equal(noTok.ok, false); assert.match(noTok.error, /owner-auth-required/);
  await sleep(500);
  assert.equal(airlockPids().length, 1, 'the dock survived the foreign close attempts');
  // the opener closes its own dock on its own connection
  A.c.write(`${JSON.stringify({ cmd: 'dock-close', session: sess.session })}\n`);
  const closed = await A.until((m) => m.closing === sess.session || (m.ok === false && /dock-close/.test(m.error || '')));
  assert.equal(closed.ok, true, JSON.stringify(closed));
  for (let i = 0; i < 50 && airlockPids().length; i++) await sleep(100);
  assert.equal(airlockPids().length, 0);
  A.c.destroy();
  // the CLI workflow: dock-open (process exits once the session is open), then `vaultd.mjs dock-close` (owner channel)
  const cliOpen = spawn(process.execPath, [VAULTD, 'dock-open', '--profile', 'review', '--identity-dir', f.ID, '--socket', f.sock], { env: f.env, stdio: ['ignore', 'pipe', 'pipe'] });
  let cliOut = ''; cliOpen.stdout.on('data', (d) => { cliOut += d; });
  let p2 = null;
  for (let i = 0; i < 100 && !p2; i++) { await sleep(100); p2 = cliOut.split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } }).find((m) => m?.state === 'pending-approval'); }
  assert.ok(p2, cliOut);
  assert.equal((await approveSigned(p2.id)).ok, true);
  await new Promise((r) => cliOpen.on('close', r));
  const s2 = cliOut.split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } }).find((m) => m?.state === 'session-open');
  assert.ok(s2, cliOut);
  const cl = f.sync(['dock-close', '--session', s2.session, '--socket', f.sock]);
  assert.equal(cl.status, 0, cl.stderr); assert.match(cl.stdout, /"closing"/);
  for (let i = 0; i < 50 && airlockPids().length; i++) await sleep(100);
  assert.equal(airlockPids().length, 0);
  const log = fs.readFileSync(path.join(f.ID, 'vaultd.log'), 'utf8');
  assert.match(log, /close-refused: not the opener/);
});

test('custody: vault-add-secret imports a key file encrypted and verified; original untouched; refusals; list shows ids only', { timeout: 300000 }, async (t) => {
  const f = fixture(t, 'custody');
  const ok = await f.cli(['vault-create'], [PASS, echoWords]);
  assert.equal(ok.code, 0, ok.stderr);
  const src = path.join(f.T, 'synthetic-release-key.pem');
  const body = `-----BEGIN PRIVATE KEY-----\n${crypto.randomBytes(48).toString('base64')}\n-----END PRIVATE KEY-----\n`;
  fs.writeFileSync(src, body, { mode: 0o600 });
  const before = { sha: crypto.createHash('sha256').update(fs.readFileSync(src)).digest('hex'), mtime: fs.statSync(src).mtimeMs, mode: fs.statSync(src).mode };
  const add = await f.cli(['vault-add-secret', '--id', 'synthetic-release-key', '--file', src, '--purpose', 'release-signing'], [PASS]);
  assert.equal(add.code, 0, add.stderr); assert.equal(add.last.verified_byte_exact, true); assert.equal(add.last.bytes, Buffer.byteLength(body));
  const after = fs.statSync(src);
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(src)).digest('hex'), before.sha, 'original unchanged');
  assert.equal(after.mtimeMs, before.mtime); assert.equal(after.mode, before.mode);
  const leakDirs = [f.vdir, path.dirname(f.cpFile)];
  for (const p of leakDirs.flatMap((d) => filesUnder(d))) assert.equal(fs.readFileSync(p).includes(Buffer.from(body.slice(28, 60))), false, `no plaintext in ${p}`);
  for (const out of [add.stdout, add.stderr]) assert.equal(out.includes(body.slice(28, 60)), false, 'secret never printed');
  const dup = await f.cli(['vault-add-secret', '--id', 'synthetic-release-key', '--file', src, '--purpose', 'release-signing'], [PASS]);
  assert.notEqual(dup.code, 0); assert.match(dup.stderr, /already exists/);
  const link = path.join(f.T, 'link.pem'); fs.symlinkSync(src, link);
  const viaLink = await f.cli(['vault-add-secret', '--id', 'via-link', '--file', link, '--purpose', 'release-signing'], [PASS]);
  assert.notEqual(viaLink.code, 0); assert.match(viaLink.stderr, /regular file/);
  const big = path.join(f.T, 'big.bin'); fs.writeFileSync(big, crypto.randomBytes(70000));
  const tooBig = await f.cli(['vault-add-secret', '--id', 'too-big', '--file', big, '--purpose', 'x'], [PASS]);
  assert.notEqual(tooBig.code, 0); assert.match(tooBig.stderr, /64 KiB/);
  const wrong = await f.cli(['vault-add-secret', '--id', 'other', '--file', src, '--purpose', 'x'], ['wrong passphrase 0000000']);
  assert.notEqual(wrong.code, 0);
  const list = await f.cli(['vault-list-entries'], [PASS]);
  assert.equal(list.code, 0, list.stderr);
  assert.deepEqual(list.last.entries.map((e) => [e.id, e.purposes]), [['synthetic-release-key', ['release-signing']]]);
  assert.equal(list.stdout.includes(body.slice(28, 60)), false);
});
