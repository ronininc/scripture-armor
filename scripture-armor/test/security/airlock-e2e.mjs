#!/usr/bin/env node
// Security review 2026-11-17: REAL vaultd + airlock child on a TEST identity with a v5 vault (TEST KDF),
// in a disposable /tmp root with HOME and TMPDIR pointed there. No peer, no scan engines, no network.
//   usage: node test/security/airlock-e2e.mjs <evidence-json>
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault } from '../../vault/vault.mjs';
import { createFileCheckpoint } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';
import { authorizeDockProfile, DOCK_PROFILE_CONTEXT } from '../../vault/airlock-profiles.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const outFile = process.argv[2];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const T = fs.mkdtempSync('/tmp/sa-sec-'); // short path: unix socket length limit
const env = { PATH: process.env.PATH, HOME: T, TMPDIR: T };
const ID = path.join(T, 'id');
const PASS = `synthetic passphrase ${crypto.randomBytes(3).toString('hex')}`;
const SECRET = `SYNTHETIC-TEST-SECRET-airlock-${crypto.randomBytes(8).toString('hex')}`;
const results = []; let pass = 0, fail = 0;
const check = (n, ok, d = '') => { ok ? pass++ : fail++; results.push({ name: n, ok, detail: d }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${n}${d ? ` — ${d}` : ''}`); };
const info = (n, d) => { results.push({ name: n, info: true, detail: d }); console.log(`INFO  ${n} — ${d}`); };
let daemon = null, out = '';
const sock = path.join(ID, 'vaultd.sock'), ownerSock = path.join(ID, 'owner', 'vaultd.sock.owner');
const tokenFile = path.join(ID, 'owner', 'vaultd.sock.owner.token');

function rpc(s, obj, until = () => true, timeoutMs = 8000, { keepOpen = false } = {}) {
  return new Promise((resolve) => {
    const c = net.connect(s); const msgs = []; let buf = '';
    const done = () => { clearTimeout(to); if (!keepOpen) { try { c.destroy(); } catch {} } resolve(Object.assign(msgs, { conn: c })); };
    const to = setTimeout(done, timeoutMs);
    c.on('connect', () => c.write(JSON.stringify(obj) + '\n'));
    c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l.trim()) { try { msgs.push(JSON.parse(l)); } catch {} if (until(msgs.at(-1))) return done(); } } });
    c.on('error', (e) => { msgs.push({ ok: false, error: `socket:${e.code}` }); done(); });
  });
}
// a streaming dock-open that stays open; resolves at pending; .final resolves at session-open / refusal
function dockOpen(profile) {
  const c = net.connect(sock); const msgs = []; let buf = '';
  let pendRes; const pend = new Promise((r) => { pendRes = r; });
  let finRes; const final = new Promise((r) => { finRes = r; });
  c.on('connect', () => c.write(JSON.stringify({ cmd: 'dock-open', profile }) + '\n'));
  c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (!l.trim()) continue; const m = JSON.parse(l); msgs.push(m); if (m.state === 'pending-approval' || m.ok === false) pendRes(m); if (m.state === 'session-open' || m.ok === false) finRes(m); } });
  c.on('error', () => { pendRes({ ok: false, error: 'socket' }); finRes({ ok: false, error: 'socket' }); });
  c.on('close', () => { pendRes({ ok: false, error: 'closed' }); finRes({ ok: false, error: 'closed' }); });
  return { conn: c, msgs, pend, final };
}
async function startDaemon() {
  const prevTok = fs.existsSync(tokenFile) ? fs.readFileSync(tokenFile, 'utf8').trim() : null;
  out = '';
  daemon = spawn(process.execPath, [path.join(ROOT, 'vaultd.mjs'), 'serve', '--identity-dir', ID, '--socket', sock], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  daemon.stdout.on('data', (d) => { out += d; }); daemon.stderr.on('data', (d) => { out += d; });
  // run-1 of this harness returned on the STALE token/socket files of a SIGKILLed daemon; wait for a new token + 'listening'
  for (let i = 0; i < 150; i++) {
    const tok = fs.existsSync(tokenFile) ? fs.readFileSync(tokenFile, 'utf8').trim() : null;
    if (tok && tok !== prevTok && /listening/.test(out) && fs.existsSync(ownerSock)) return;
    if (daemon.exitCode !== null) break; await sleep(100);
  }
  throw Error(`vaultd did not start: ${out.slice(-500)}`);
}
const token = () => fs.readFileSync(tokenFile, 'utf8').trim();
const airlockPids = () => spawnSync('/usr/bin/pgrep', ['-f', `airlock.mjs serve --session-dir ${T}/`], { encoding: 'utf8' }).stdout.trim().split('\n').filter(Boolean);
const writePolicy = (p) => fs.writeFileSync(path.join(ID, 'policy.json'), JSON.stringify(p), { mode: 0o600 });

try {
  const mk = spawnSync(process.execPath, [path.join(ROOT, 'armor.mjs'), 'identity', '--label', 'TEST-ONLY airlock sec', '--identity-dir', ID], { env, encoding: 'utf8' });
  if (mk.status !== 0) throw Error(mk.stderr);
  const vdir = path.join(ID, 'vault'), cpFile = path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json');
  const cp = createFileCheckpoint(cpFile);
  createVault({ dir: vdir, checkpoint: cp, passphrase: PASS, kdf: KDF_PROFILES.test });
  const profile = { classes: ['text'], plaintext_code: false };
  writePolicy({ airlock: { profiles: { review: profile } } });
  await startDaemon();

  // 1. unsigned profile with a vault present
  let m = await dockOpen('review').pend;
  check('dock-open with an UNSIGNED profile is refused when the identity has a vault', m.ok === false && /dock-profile-unsigned/.test(m.error), m.error);
  // 2. owner signs (passphrase once); daemon verifies with the vault LOCKED
  const s = openVault({ dir: vdir, checkpoint: cp }).unlock({ passphrase: PASS });
  const authz = authorizeDockProfile(s, { name: 'review', profile, grant: s.authorize({ action: 'owner-sign', purpose: DOCK_PROFILE_CONTEXT, passphrase: PASS }) }); s.lock();
  writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: authz } } });
  // tampered profile after signing
  writePolicy({ airlock: { profiles: { review: { ...profile, plaintext_code: true } }, profile_authorizations: { review: authz } } });
  m = await dockOpen('review').pend;
  check('profile edited after signing (plaintext_code:true) is refused', m.ok === false && /mismatch/.test(m.error), m.error);
  writePolicy({ airlock: { profiles: { review: profile }, profile_authorizations: { review: authz } } });

  // 3. approval channel: no token / wrong token / requester socket
  let d1 = dockOpen('review'); m = await d1.pend;
  check('signed profile -> pending owner approval (not auto-opened)', m.state === 'pending-approval', JSON.stringify(m).slice(0, 120));
  const pid1 = m.id;
  let a = (await rpc(ownerSock, { cmd: 'approve', id: pid1 }))[0];
  check('approve on the owner socket WITHOUT the owner token is refused', a?.ok === false, a?.error);
  a = (await rpc(ownerSock, { cmd: 'approve', id: pid1, owner_token: crypto.randomBytes(24).toString('hex') }))[0];
  check('approve with a WRONG owner token is refused', a?.ok === false, a?.error);
  a = (await rpc(sock, { cmd: 'approve', id: pid1, owner_token: token() }))[0];
  check('approve sent to the REQUESTER socket is refused (owner acts live on the owner socket only)', a?.ok === false, a?.error);
  // malicious same-user process: the token file is same-uid readable (C2)
  const stolen = fs.readFileSync(tokenFile, 'utf8').trim();
  a = (await rpc(ownerSock, { cmd: 'approve', id: pid1, owner_token: stolen }))[0];
  const sess1 = await d1.final;
  check('KNOWN LIMIT C2 reproduced: a same-user process that reads the 0600 owner token CAN approve a dock (no user presence)', a?.ok === true && sess1.state === 'session-open', `approve=${JSON.stringify(a).slice(0, 80)} session=${sess1.state}`);
  info('C2', 'owner approval = possession of a same-uid-readable token; not user presence (Touch ID/password) — untested because not implemented');

  // 4. session traffic + residue
  const secretFile = path.join(T, 'synthetic-secret.txt'); fs.writeFileSync(secretFile, `${SECRET}\n`);
  const snd = (await rpc(sock, { cmd: 'dock-send', session: sess1.session, path: secretFile }, (x) => x.delivered !== undefined || x.ok === false))[0];
  info('dock-send of a text file carrying the synthetic secret', JSON.stringify(snd));
  const otherSnd = (await rpc(sock, { cmd: 'dock-send', session: sess1.session, path: path.join(ID, 'identity.json') }, (x) => x.delivered !== undefined || x.ok === false))[0];
  check('requester-socket dock-send cannot push the identity store into a dock (any path the daemon can read)', !(otherSnd?.delivered), JSON.stringify(otherSnd));
  const cls = (await rpc(sock, { cmd: 'dock-close', session: sess1.session }))[0];
  info('dock-close is accepted on the requester socket without the owner token', JSON.stringify(cls));
  await sleep(1500);
  check('airlock child exits after dock-close', airlockPids().length === 0, `pids=${airlockPids()}`);

  // 5. cancellation: requester disconnects while pending -> approval finds nothing
  const d2 = dockOpen('review'); const m2 = await d2.pend; d2.conn.destroy(); await sleep(300);
  a = (await rpc(ownerSock, { cmd: 'approve', id: m2.id, owner_token: token() }))[0];
  check('cancelled request (requester disconnected while pending) cannot be approved afterwards', a?.ok === false, a?.error);

  // 6. concurrent requests: ambiguous approve refused; approve by id opens exactly one
  const ds = [dockOpen('review'), dockOpen('review'), dockOpen('review')];
  const ps = await Promise.all(ds.map((d) => d.pend));
  a = (await rpc(ownerSock, { cmd: 'approve', owner_token: token() }))[0];
  check('approve without id while 3 requests are pending is refused (no ambiguous approval)', a?.ok === false, a?.error);
  a = (await rpc(ownerSock, { cmd: 'approve', id: ps[1].id, owner_token: token() }))[0];
  const f1 = await ds[1].final; await sleep(300);
  check('approve by id opens exactly that request', a?.ok === true && f1.state === 'session-open' && ds[0].msgs.every((x) => x.state !== 'session-open') && ds[2].msgs.every((x) => x.state !== 'session-open'));
  const sess2 = f1.session; ds[0].conn.destroy(); ds[2].conn.destroy();

  // 7. crash: SIGKILL vaultd with an open session -> what happens to the airlock child?
  const before = airlockPids();
  daemon.kill('SIGKILL'); await sleep(6000);
  const after = airlockPids();
  check('SIGKILL of vaultd with an open dock: airlock child must not keep running unsupervised (6 s grace)', after.length === 0, `children before=${before.length} after=${after.length}`);
  for (const p of after) { try { process.kill(Number(p), 'SIGTERM'); } catch {} }
  await sleep(500);
  const staleSock = fs.existsSync(sock);
  info('after SIGKILL', `requester socket file left=${staleSock}; owner token file left=${fs.existsSync(tokenFile)} (old token stays valid only if a new serve reuses it: it does not — rotated per serve)`);
  const oldTok = fs.existsSync(tokenFile) ? token() : null;
  info('stale owner token after SIGKILL', `token file left behind=${oldTok !== null} (dead daemon: nothing accepts it)`);
  await startDaemon();
  check('restart after SIGKILL: daemon serves again', true);
  check('restart rotates the owner token (old stolen token is dead)', oldTok === null || token() !== oldTok);
  const cls2 = (await rpc(sock, { cmd: 'dock-close', session: sess2 }))[0];
  check('restart after crash: the pre-crash session is not resurrected', cls2?.ok === false, JSON.stringify(cls2));
  // crash while pending
  const d3 = dockOpen('review'); const m3 = await d3.pend; daemon.kill('SIGKILL'); await sleep(500); await startDaemon();
  a = (await rpc(ownerSock, { cmd: 'approve', id: m3.id, owner_token: token() }))[0];
  check('crash while pending: the request does not survive the restart (no approval of a dead request)', a?.ok === false, a?.error);

  // 8. F-4: vault swap — a same-user writer replaces vault + checkpoint with its own vault and signs a
  //    permissive profile with its own owner keys, vault LOCKED, no passphrase of the real owner needed.
  const A = path.join(T, 'attacker'); fs.mkdirSync(A);
  const acp = createFileCheckpoint(path.join(A, 'cp.json'));
  createVault({ dir: path.join(A, 'vault'), checkpoint: acp, passphrase: 'attacker passphrase 9999', kdf: KDF_PROFILES.test });
  const as = openVault({ dir: path.join(A, 'vault'), checkpoint: acp }).unlock({ passphrase: 'attacker passphrase 9999' });
  const evil = { classes: ['text', 'binary', 'source'], plaintext_code: true };
  const evilAuthz = authorizeDockProfile(as, { name: 'evil', profile: evil, grant: as.authorize({ action: 'owner-sign', purpose: DOCK_PROFILE_CONTEXT, passphrase: 'attacker passphrase 9999' }) }); as.lock();
  fs.renameSync(vdir, path.join(T, 'real-vault-moved-aside')); fs.renameSync(cpFile, path.join(T, 'real-cp-moved-aside.json'));
  fs.cpSync(path.join(A, 'vault'), vdir, { recursive: true }); fs.copyFileSync(path.join(A, 'cp.json'), cpFile);
  writePolicy({ airlock: { profiles: { review: profile, evil }, profile_authorizations: { review: authz, evil: evilAuthz } } });
  const d4 = dockOpen('evil'); const m4 = await d4.pend;
  check('VAULT SWAP: a profile signed by an attacker-made vault must NOT be accepted as owner-signed [F-4]', !(m4.state === 'pending-approval' && (m4.notices || []).some((n) => /authorized by the vault owner signature/.test(n))), `${m4.state || m4.error} ${JSON.stringify(m4.notices?.[0] || '').slice(0, 90)}`);
  d4.conn.destroy();
  // restore the real vault; the real signed profile works again
  fs.rmSync(vdir, { recursive: true }); fs.renameSync(path.join(T, 'real-vault-moved-aside'), vdir); fs.renameSync(path.join(T, 'real-cp-moved-aside.json'), cpFile);
  const m5 = await (() => { const d = dockOpen('review'); return d.pend.then((x) => { d.conn.destroy(); return x; }); })();
  check('after moving the real vault back, the genuine signed profile is accepted again (attack leaves no trace in the vault)', m5.state === 'pending-approval');

  // 9. residue: synthetic secret anywhere under the disposable root except the file we created
  daemon.kill('SIGTERM'); await sleep(800);
  const hits = []; const walk = (d) => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) walk(p); else if (f.isFile() && p !== secretFile) { try { if (fs.readFileSync(p).includes(SECRET)) hits.push(path.relative(T, p)); } catch {} } } };
  walk(T);
  check('no plaintext copy of the synthetic secret left under HOME/TMPDIR after dock-close + shutdown (vaultd.log, sa-airlocks/, out/)', hits.length === 0, hits.join(', '));
  const logHit = fs.existsSync(path.join(ID, 'vaultd.log')) && fs.readFileSync(path.join(ID, 'vaultd.log')).includes(PASS);
  check('passphrase never written to vaultd.log', !logHit);
} catch (e) {
  check('harness completed', false, e.stack.split('\n').slice(0, 3).join(' | ') + ` | daemon: ${out.slice(-300)}`);
} finally {
  if (daemon && daemon.exitCode === null) { daemon.kill('SIGKILL'); }
  spawnSync('/usr/bin/pkill', ['-f', `airlock.mjs serve --session-dir ${T}/`]);
  const summary = { root: T, pass, fail, results, at: new Date().toISOString(), node: process.version };
  if (outFile) fs.writeFileSync(outFile, JSON.stringify(summary, null, 2));
  console.log(`AIRLOCK-E2E pass=${pass} fail=${fail}`);
  if (!process.env.KEEP) fs.rmSync(T, { recursive: true, force: true });
  process.exit(fail ? 1 : 0);
}
