// C2 root cause (OroSolu demo s5, 2026-11-17): a same-user process read owner/vaultd.sock.owner.token, approved its
// OWN unwrap of an unused package and received the secret. Every owner act — unwrap / activation / recovery
// APPROVAL, revoke, revoke-grant, clear-anomaly — now needs a passphrase-backed owner signature by the bound vault
// keys over the exact request and a single-use daemon nonce. For EACH act this file shows: token-only REFUSED,
// token + the attacker's own vault signature REFUSED, a replayed signature REFUSED, the legitimate owner WORKS.
// No vault bound: refused ("create and bind a vault first"); the documented legacy token-only mode is OFF by default
// (its default refusal is tested) and, when the owner chooses it, logged.
// Honest limit (not tested as closed): an attacker that captures the passphrase or patches user-writable code (C1).
// Real vaultd on TEST identities in disposable /tmp roots, TEST KDF, synthetic data. No Keychain, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault } from '../../vault/vault.mjs';
import { createFileCheckpoint } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';
import { signOwnerAct, OWNER_ACT_CONTEXT } from '../../vault/owner-approval.mjs';
import { parseScriptureFile } from '../../armor.mjs';
import { probeCells } from '../../cell.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const ARMOR = path.join(ROOT, 'armor.mjs'), VAULTD = path.join(ROOT, 'vaultd.mjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const PASS = `synthetic owner passphrase ${crypto.randomBytes(3).toString('hex')}`;
const ATT_PASS = 'synthetic attacker passphrase 7777';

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
// streaming request on the requester socket: .pend at pending-approval, .final at the end
function stream(sock, obj) {
  const c = net.connect(sock); let buf = ''; const msgs = []; let pr, fr;
  const pend = new Promise((r) => { pr = r; }); const final = new Promise((r) => { fr = r; });
  c.on('connect', () => c.write(`${JSON.stringify(obj)}\n`));
  c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (!l.trim()) continue; const m = JSON.parse(l); msgs.push(m); if (m.state === 'pending-approval' || m.ok === false || m.beacon) pr(m); if (m.state === 'unwrapped' || m.ok === false || m.beacon || m.state === 'exited' || m.exit !== undefined) fr(m); } });
  c.on('close', () => { pr({ ok: false, error: 'closed' }); fr({ ok: false, error: 'closed', msgs }); });
  c.on('error', () => {});
  return { conn: c, pend, final, msgs };
}

function fixture(t, { vault = true, label = 'c2' } = {}) {
  const T = fs.mkdtempSync('/tmp/sa-c2-');
  const env = { PATH: process.env.PATH, HOME: T, TMPDIR: `${T}/`, ...(process.env.NODE_OPTIONS ? { NODE_OPTIONS: process.env.NODE_OPTIONS } : {}) };
  const ID = path.join(T, 'id');
  const f = { T, env, ID, sock: path.join(ID, 'vaultd.sock'), ownerSock: path.join(ID, 'owner', 'vaultd.sock.owner'), vdir: path.join(ID, 'vault'), cpFile: path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json'), daemon: null, out: '' };
  const tokenFile = `${f.ownerSock}.token`;
  t.after(async () => {
    if (f.daemon && f.daemon.exitCode === null) { f.daemon.kill('SIGKILL'); await sleep(200); }
    fs.rmSync(T, { recursive: true, force: true });
  });
  const run = (file, args, input = '') => spawnSync(process.execPath, [file, ...args], { env, input, encoding: 'utf8', timeout: 120000 });
  f.armor = (args, input) => run(ARMOR, [...args, '--identity-dir', ID], input);
  f.cli = (args, input = '') => run(VAULTD, [...args, '--identity-dir', ID, '--socket', f.sock], input);
  assert.equal(f.armor(['identity', '--label', label]).status, 0);
  const block = f.armor(['identity']).stdout.trim();
  assert.equal(f.armor(['trust', label, block]).status, 0, 'self-trust');
  if (vault) {
    f.cp = createFileCheckpoint(f.cpFile);
    createVault({ dir: f.vdir, checkpoint: f.cp, passphrase: PASS, kdf: KDF_PROFILES.test });
    const A = path.join(T, 'attacker'); f.attCp = createFileCheckpoint(path.join(A, 'cp.json'));
    createVault({ dir: path.join(A, 'vault'), checkpoint: f.attCp, passphrase: ATT_PASS, kdf: KDF_PROFILES.test });
    f.OWNER = { dir: f.vdir, checkpoint: f.cp, pass: PASS };
    f.ATT = { dir: path.join(A, 'vault'), checkpoint: f.attCp, pass: ATT_PASS };
  }
  f.token = () => fs.readFileSync(tokenFile, 'utf8').trim();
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
  f.owner = async (obj) => (await rpc(f.ownerSock, { ...obj, owner_token: f.token() }))[0];
  f.challenge = async () => (await rpc(f.ownerSock, { cmd: 'owner-act-challenge', owner_token: f.token() }))[0];
  /** owner_act signed by `who` (OWNER or ATT) over obj with a fresh daemon nonce */
  f.signAct = async (who, obj) => {
    const ch = await f.challenge();
    assert.equal(ch.mode, 'owner-signature', JSON.stringify(ch));
    const s = openVault({ dir: who.dir, checkpoint: who.checkpoint }).unlock({ passphrase: who.pass });
    try { return signOwnerAct(s, { act: obj.cmd, params: obj, nonce: ch.nonce, identitySignFp: ch.identity_sign_fp, grant: s.authorize({ action: 'owner-sign', purpose: OWNER_ACT_CONTEXT, passphrase: who.pass }) }); } finally { s.lock(); }
  };
  f.wrapSelf = (name, text, extra = []) => {
    const p = path.join(T, name); fs.writeFileSync(p, text);
    const w = f.armor(['wrap', p, '--to', label, '--socket', f.sock, ...extra]);
    assert.equal(w.status, 0, w.stderr);
    return { file: `${p}.scripture`, canary: parseScriptureFile(fs.readFileSync(`${p}.scripture`, 'utf8')).frame.canary };
  };
  return f;
}

/** The four-way matrix for one act. makeObj() -> the act's request (a fresh target where the act consumes it). */
async function matrix(f, name, makeObj, { onLegit = async () => {}, legitOk = (r) => r?.ok === true } = {}) {
  const obj1 = await makeObj();
  const tok = await f.owner(obj1);
  assert.equal(tok?.ok, false, `${name}: token-only must be refused`); assert.match(tok.error, /owner-approval-required/, name);
  const att = await f.owner({ ...obj1, owner_act: await f.signAct(f.ATT, obj1) });
  assert.equal(att?.ok, false, `${name}: attacker vault signature must be refused`); assert.match(att.error, /approval-not-by-bound-owner/, name);
  // a signature for ANOTHER request (same act, different parameters) is refused too
  const other = await f.owner({ ...obj1, owner_act: await f.signAct(f.OWNER, { ...obj1, tampered: 1 }) });
  assert.equal(other?.ok, false); assert.match(other.error, /approval-payload-mismatch/, name);
  const act = await f.signAct(f.OWNER, obj1);
  const ok = await f.owner({ ...obj1, owner_act: act });
  assert.ok(legitOk(ok), `${name}: legitimate owner must work: ${JSON.stringify(ok)}`);
  await onLegit(ok);
  const replay = await f.owner({ ...obj1, owner_act: act });
  assert.equal(replay?.ok, false, `${name}: replay must be refused`); assert.match(replay.error, /nonce-unknown-or-used/, name);
  return ok;
}

test('C2: every owner act on a vault-bound identity — token-only, attacker-vault and replayed signatures REFUSED; the owner WORKS', { timeout: 240000 }, async (t) => {
  const f = fixture(t);
  await f.start();
  const b = f.cli(['vault-bind', '--passphrase-stdin'], `${PASS}\n`);
  assert.equal(b.status, 0, b.stderr + b.stdout);
  const log = () => fs.readFileSync(path.join(f.ID, 'vaultd.log'), 'utf8');

  // 1. UNWRAP approval (the s5 case: the attacker presents an unused package and approves its own unwrap)
  {
    const SECRET = `SYNTHETIC-SECRET-${crypto.randomBytes(6).toString('hex')}`;
    const pkg = f.wrapSelf('secret.txt', SECRET);
    fs.rmSync(path.join(f.T, 'secret.txt'));
    const s = stream(f.sock, { cmd: 'unwrap', path: pkg.file, out: 'secret-back.txt' });
    const p = await s.pend;
    assert.equal(p.state, 'pending-approval', JSON.stringify(p));
    await matrix(f, 'unwrap approval', async () => ({ cmd: 'approve', id: p.id }), {
      onLegit: async () => {
        const fin = await s.final;
        assert.equal(fin.state, 'unwrapped', JSON.stringify(fin));
        assert.equal(fs.readFileSync(fin.out, 'utf8'), SECRET);
      },
    });
    s.conn.destroy();
    assert.match(log(), /"event":"owner-act","act":"approve","result":"refused: owner-approval-required/);
  }
  // 2. RECOVERY approval: a package whose issuance never reached the registry (outbox lost) -> recovery candidate
  {
    const p = path.join(f.T, 'lost.txt'); fs.writeFileSync(p, 'recoverable synthetic text\n');
    const w = f.armor(['wrap', p, '--to', 'c2', '--register-socket', path.join(f.T, 'nowhere.sock')]);
    assert.equal(w.status, 0, w.stderr);
    fs.rmSync(path.join(f.ID, 'registry-outbox.jsonl'), { force: true });
    const pres = await rpc(f.sock, { cmd: 'unwrap', path: `${p}.scripture`, out: 'recovered.txt' }, (m) => m.ok === false || m.beacon);
    assert.ok(pres.at(-1).beacon, JSON.stringify(pres.at(-1)));
    const cand = (await f.owner({ cmd: 'recovery' })).recovery_candidates?.[0];
    assert.ok(cand, 'recovery candidate recorded');
    await matrix(f, 'recovery approval', async () => ({ cmd: 'approve', id: cand.id }), { legitOk: (r) => r?.ok === true && r.recovered === cand.canary });
  }
  // 4. REVOKE-GRANT and 5. CLEAR-ANOMALY on a registered canary
  {
    const pkg = f.wrapSelf('reg.txt', 'registered synthetic text\n');
    await matrix(f, 'revoke-grant', async () => ({ cmd: 'revoke-grant', canary: pkg.canary }), { legitOk: (r) => r?.ok === true && r.canary === pkg.canary });
    await matrix(f, 'clear-anomaly', async () => ({ cmd: 'clear-anomaly', canary: pkg.canary }), { legitOk: (r) => r?.ok === true && r.canary === pkg.canary });
  }
  // 6. REVOKE a trusted peer
  {
    const P = path.join(f.T, 'peer');
    const mk = spawnSync(process.execPath, [ARMOR, 'identity', '--label', 'peer-x', '--identity-dir', P], { env: f.env, encoding: 'utf8' });
    assert.equal(mk.status, 0, mk.stderr);
    const blk = spawnSync(process.execPath, [ARMOR, 'identity', '--identity-dir', P], { env: f.env, encoding: 'utf8' }).stdout.trim();
    assert.equal(f.armor(['trust', 'peer-x', blk]).status, 0);
    await matrix(f, 'revoke', async () => ({ cmd: 'revoke', label: 'peer-x', reason: 'synthetic test revocation' }), { legitOk: (r) => r?.ok === true && !!r.record });
  }
  assert.match(log(), /"event":"owner-act","act":"revoke","result":"accepted: owner-signature"/);
});

test('C2: the vaultd.mjs CLI signs owner acts with the passphrase (approve of an unwrap end to end); a wrong passphrase approves nothing', { timeout: 120000 }, async (t) => {
  const f = fixture(t);
  await f.start();
  assert.equal(f.cli(['vault-bind', '--passphrase-stdin'], `${PASS}\n`).status, 0);
  const pkg = f.wrapSelf('cli.txt', 'cli synthetic secret\n');
  const s = stream(f.sock, { cmd: 'unwrap', path: pkg.file, out: 'cli-back.txt' });
  const p = await s.pend;
  const bad = f.cli(['approve', '--id', p.id, '--passphrase-stdin'], 'wrong passphrase entirely\n');
  assert.notEqual(bad.status, 0);
  const ok = f.cli(['approve', '--id', p.id, '--passphrase-stdin'], `${PASS}\n`);
  assert.equal(ok.status, 0, ok.stderr + ok.stdout);
  assert.equal((await s.final).state, 'unwrapped');
  s.conn.destroy();
});

test('C2: NO vault bound -> owner acts REFUSED by default ("create and bind a vault first"); the legacy token-only mode is opt-in, logged, and refused once a vault exists', { timeout: 120000 }, async (t) => {
  const f = fixture(t, { vault: false });
  await f.start();
  const pkg = f.wrapSelf('novault.txt', 'no vault synthetic\n');
  let s = stream(f.sock, { cmd: 'unwrap', path: pkg.file, out: 'nv-back.txt' });
  let p = await s.pend;
  assert.equal(p.state, 'pending-approval', JSON.stringify(p));
  const ch = await f.challenge();
  assert.equal(ch.mode, 'refused'); assert.match(ch.reason, /create and bind a vault first/);
  for (const obj of [{ cmd: 'approve', id: p.id }, { cmd: 'revoke-grant', canary: pkg.canary }, { cmd: 'clear-anomaly', canary: pkg.canary }, { cmd: 'revoke', label: 'nobody' }]) {
    const r = await f.owner(obj);
    assert.equal(r.ok, false, obj.cmd); assert.match(r.error, /create and bind a vault first/, obj.cmd);
  }
  const cliRefused = f.cli(['approve', '--id', p.id]);
  assert.notEqual(cliRefused.status, 0); assert.match(cliRefused.stderr, /create and bind a vault first/);
  // the owner explicitly chooses the legacy mode (documented command, warning printed, logged on every act)
  const en = f.cli(['owner-acts-legacy', '--enable']);
  assert.equal(en.status, 0, en.stderr); assert.match(en.stderr, /WARNING: token-only owner acts/);
  const a = await f.owner({ cmd: 'approve', id: p.id });
  assert.equal(a.ok, true, JSON.stringify(a));
  assert.equal((await s.final).state, 'unwrapped');
  s.conn.destroy();
  assert.match(fs.readFileSync(path.join(f.ID, 'vaultd.log'), 'utf8'), /"act":"approve","result":"accepted: LEGACY token-only mode/);
  // once a vault exists, the legacy choice no longer applies and cannot be re-chosen
  f.cp = createFileCheckpoint(f.cpFile);
  createVault({ dir: f.vdir, checkpoint: f.cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  const pkg2 = f.wrapSelf('novault2.txt', 'second synthetic\n');
  s = stream(f.sock, { cmd: 'unwrap', path: pkg2.file, out: 'nv2-back.txt' });
  p = await s.pend;
  const r2 = await f.owner({ cmd: 'approve', id: p.id });
  assert.equal(r2.ok, false); assert.match(r2.error, /vault-binding-missing|owner-approval-required/);
  s.conn.destroy();
  const en2 = f.cli(['owner-acts-legacy', '--enable']);
  assert.notEqual(en2.status, 0); assert.match(en2.stderr, /has a vault/);
});

// Activation pendings are approved through the same `approve` owner act and the same gate (kind-agnostic). An
// activation only PENDS where a cell substrate exists; elsewhere vaultd refuses it before any owner act
// (cell-unavailable), so this case SKIPS with that reason instead of pretending.
const cells = probeCells();
const noCell = !cells.soft.available && !cells.hard.available;
test('C2: ACTIVATION approval — token-only, attacker-vault, replay REFUSED; owner WORKS', { timeout: 120000, skip: noCell ? `no cell substrate on this host (HARD: ${cells.hard.missing.join('; ')}; SOFT unavailable) — vaultd refuses activation before it pends` : false }, async (t) => {
  const f = fixture(t);
  await f.start();
  assert.equal(f.cli(['vault-bind', '--passphrase-stdin'], `${PASS}\n`).status, 0);
  const pkg = f.wrapSelf('act.mjs', 'console.log("synthetic activation subject");\n', ['--for-activation']);
  const s = stream(f.sock, { cmd: 'activate', path: pkg.file, entry: null });
  const p = await s.pend;
  assert.equal(p.state, 'pending-approval', JSON.stringify(p));
  await matrix(f, 'activation approval', async () => ({ cmd: 'approve', id: p.id }), { legitOk: (r) => r?.ok === true });
  s.conn.destroy();
});
