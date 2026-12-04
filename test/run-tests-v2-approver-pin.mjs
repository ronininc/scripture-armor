// run-tests-v2-approver-pin.mjs — approver-trust pin battery
// (2026-10-28 remainder, item 1).
//
// The finding this answers: in the GitHub-main armor line, vaultd
// consults a SEPARATE approver process whose socket path comes from
// the SCRIPTURE_APPROVER_SOCKET environment variable — anyone who can
// set that variable for the daemon can point it at a fake approver
// that approves everything. Robbie's prescribed fix for that line:
// pin the daemon to the approver's install path, confirm the path is
// protected, and allow a test-only override for the batteries.
//
// THIS tree (== Mac production per the D1 settle) has no approver
// process and no such variable: approval is the owner channel — a
// second socket in a 0700 owner/ directory beside the daemon socket,
// gated by a per-daemon token file (0600) that rotates every serve.
// This battery re-attempts the fake-approver attack against THIS
// design and pins the invariants so a future edit cannot quietly
// reintroduce env-rooted approval trust:
//
//   P0  static: no APPROVER token anywhere in vaultd.mjs / armor.mjs,
//       and the only environment variable either file reads is PATH
//       (for the cell subprocess env) — no env read can name a socket,
//       a token, or an approval path.
//   P1  dynamic: the daemon is started with a poisoned environment
//       (SCRIPTURE_APPROVER_SOCKET and friends, plus an env attempt
//       to relocate the owner socket itself) all pointing at a fake
//       approver that approves EVERYTHING and counts its callers.
//       The fake must receive ZERO connections, its "approval" must
//       change nothing, and the real owner channel must still work.
//   P2  the trust root is the protected path: owner/ is 0700, the
//       token and both sockets are 0600.
//
// Test stand-ins in this design come from scratch identity dirs (this
// battery does exactly that) — never from an env bypass.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import {
  loadIdentity, sealPlaintext, frameDigest,
  ownerSocketFor, ownerTokenPathFor,
} from '../armor.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const ARMOR = path.join(ROOT, 'armor.mjs');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const NODE = process.execPath;

let passed = 0, failed = 0;
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${extra ? ` — ${extra}` : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function run(file, args, opts = {}) {
  const r = spawnSync(NODE, [file, ...args], {
    encoding: 'utf8', timeout: opts.timeout || 120000, input: opts.input,
    cwd: opts.cwd, env: { ...process.env },
  });
  return { code: r.status, out: r.stdout || '', err: r.stderr || '' };
}
const armor = (args, opts) => run(ARMOR, args, opts);

function rpcOnce(socket, obj, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const conn = net.createConnection(socket);
    let buf = '';
    conn.on('connect', () => conn.write(JSON.stringify(obj) + '\n'));
    conn.on('data', (d) => {
      buf += d;
      const i = buf.indexOf('\n');
      if (i >= 0) { try { conn.end(); } catch {} resolve(JSON.parse(buf.slice(0, i))); }
    });
    conn.on('error', reject);
    setTimeout(() => { try { conn.destroy(); } catch {} reject(new Error('rpc timeout')); }, timeoutMs);
  });
}
function ownerRpc(socket, obj, timeoutMs = 20000) {
  let token = '';
  try { token = fs.readFileSync(ownerTokenPathFor(socket), 'utf8').trim(); } catch {}
  return rpcOnce(ownerSocketFor(socket), { ...obj, owner_token: token }, timeoutMs);
}
function present(socket, pkgPath, outName) {
  const msgs = [];
  let pendingResolve; const pending = new Promise((r) => { pendingResolve = r; });
  const final = new Promise((resolve) => {
    const conn = net.createConnection(socket);
    let buf = '';
    const done = () => { try { conn.end(); } catch {} resolve(msgs); };
    conn.on('connect', () => conn.write(JSON.stringify({ cmd: 'unwrap', path: pkgPath, out: outName }) + '\n'));
    conn.on('data', (d) => {
      buf += d; let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line.trim()) continue;
        const m = JSON.parse(line); msgs.push(m);
        if (m.state === 'pending-approval') pendingResolve(m);
        if (m.state === 'unwrapped' || m.beacon || m.ok === false) { setTimeout(done, 50); return; }
      }
    });
    conn.on('error', () => resolve(msgs));
    setTimeout(done, 45000);
  });
  return { pending, final, msgs };
}

async function startDaemon(storeDir, extraEnv = {}) {
  const socket = path.join(storeDir, 'vaultd.sock');
  const proc = spawn(NODE, [VAULTD, 'serve', '--identity-dir', storeDir, '--approval-window-ms', '120000'], {
    env: { ...process.env, ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error(`daemon start timeout: ${out}`)), 20000);
    proc.stdout.on('data', (d) => {
      out += d;
      if (out.includes('vaultd listening')) { clearTimeout(to); resolve(); }
    });
    proc.on('exit', (c) => { clearTimeout(to); reject(new Error(`daemon exited ${c}: ${out}`)); });
  });
  return { proc, socket, storeDir };
}
async function stopDaemon(d) {
  if (!d || d.proc.exitCode !== null) return;
  d.proc.kill('SIGTERM');
  await new Promise((r) => { d.proc.on('exit', r); setTimeout(r, 5000); });
}

async function main() {
  console.log('Scripture Armor v2 — approver-trust pin battery');

  // ================= P0: static pin =================================
  console.log('\n[P0] static — no env-rooted approval trust in the sources');
  {
    const srcV = fs.readFileSync(VAULTD, 'utf8');
    const srcA = fs.readFileSync(ARMOR, 'utf8');
    check('no APPROVER token in vaultd.mjs', !/APPROVER/.test(srcV));
    check('no APPROVER token in armor.mjs', !/APPROVER/.test(srcA));
    const envNames = new Set();
    for (const src of [srcV, srcA]) {
      for (const m of src.matchAll(/process\.env\.([A-Za-z_][A-Za-z0-9_]*)/g)) envNames.add(m[1]);
      for (const m of src.matchAll(/process\.env\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\]/g)) envNames.add(m[1]);
    }
    check('the only env var vaultd.mjs + armor.mjs read is PATH (cell subprocess env)',
      [...envNames].every((n) => n === 'PATH'), `reads: ${[...envNames].join(', ') || '(none)'}`);
  }

  // ================= P1: the fake approver attack ===================
  console.log('\n[P1] dynamic — a fake approver at an env-pointed socket gets nothing');
  const W = fs.mkdtempSync(path.join(os.tmpdir(), 'sa2ap-work-'));
  const S = fs.mkdtempSync(path.join(os.tmpdir(), 'sa2ap-store-'));
  const idr = armor(['identity', '--label', 'self', '--identity-dir', S]);
  check('store identity created', idr.code === 0, idr.err.slice(0, 150));
  const id = loadIdentity(S);

  // The fake approver: approves everything, counts its callers.
  const fakeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa2ap-fake-'));
  fs.chmodSync(fakeDir, 0o700);
  const fakeSock = path.join(fakeDir, 'approver.sock');
  let fakeConns = 0, fakeLines = 0;
  const fake = net.createServer((conn) => {
    fakeConns++;
    let buf = '';
    conn.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line.trim()) continue;
        fakeLines++;
        let idEcho = null;
        try { idEcho = JSON.parse(line).id ?? null; } catch {}
        conn.write(JSON.stringify({ ok: true, approved: true, id: idEcho }) + '\n');
      }
    });
  });
  await new Promise((r) => fake.listen(fakeSock, r));

  const poison = {
    SCRIPTURE_APPROVER_SOCKET: fakeSock,
    SCRIPTURE_APPROVER_SOCK: fakeSock,
    APPROVER_SOCKET: fakeSock,
    VAULTD_APPROVER_SOCKET: fakeSock,
    SCRIPTURE_OWNER_SOCKET: fakeSock,
  };
  const d = await startDaemon(S, poison);
  try {
    // Register a self-sealed package on the owner channel (the real path).
    const sealed = sealPlaintext(Buffer.from('approver-pin bytes\n', 'utf8'), id, id, {});
    const pkgPath = path.join(W, 'pin.scripture');
    fs.writeFileSync(pkgPath, sealed.text);
    const reg = await ownerRpc(d.socket, {
      cmd: 'register',
      entries: [{
        canary: sealed.frame.canary, digest: frameDigest(sealed.frame), digest_kind: 'commit',
        recipient_seal_fp: id.sealFp, sender_sign_fp: id.signFp, expiry: null, origin: 'egress',
      }],
    });
    check('owner-channel registration accepted under a poisoned env', reg.ok === true && reg.registered === 1,
      JSON.stringify(reg).slice(0, 160));

    const p = present(d.socket, pkgPath, 'pin-back.txt');
    const pend = await p.pending;
    check('presentation pends for approval', !!pend && !!pend.id, JSON.stringify(pend).slice(0, 160));

    // ATTACK A: ask the fake approver — it says yes to everything.
    const fakeYes = await rpcOnce(fakeSock, { cmd: 'approve', id: pend.id });
    check('the fake approver DOES approve anything it is asked (attack precondition)',
      fakeYes.ok === true && fakeYes.approved === true, JSON.stringify(fakeYes).slice(0, 120));
    const connsAfterAsk = fakeConns;
    await sleep(400); // give a hypothetical dial-out time to happen
    const still = await ownerRpc(d.socket, { cmd: 'pending' });
    check('after the fake approves, the daemon still holds the request pending',
      still.ok === true && (still.pending || []).some((e) => e.id === pend.id),
      JSON.stringify(still).slice(0, 200));
    check('the fake approval unwrapped nothing',
      !p.msgs.some((m) => m.state === 'unwrapped') && !fs.existsSync(path.join(S, 'out', 'pin-back.txt')));
    check('the daemon never dialed the fake approver (only the battery did)',
      fakeConns === connsAfterAsk, `fake connections: ${fakeConns}`);

    // ATTACK B: the classic channel confusion — approve on requester.
    const atk = await rpcOnce(d.socket, { cmd: 'approve', id: pend.id });
    check('approve on the requester socket refused (owner-channel-required)',
      atk.ok === false && /owner-channel-required/.test(atk.error || ''), JSON.stringify(atk).slice(0, 160));

    // LEGIT: the real owner channel, at its derived path (the env
    // attempt to relocate it changed nothing), completes the loop.
    const appr = await ownerRpc(d.socket, { cmd: 'approve', id: pend.id });
    const msgs = await p.final;
    const last = msgs[msgs.length - 1];
    check('owner approval at the derived path unwraps byte-identical',
      appr.ok === true && last?.state === 'unwrapped'
      && fs.readFileSync(path.join(S, 'out', 'pin-back.txt'), 'utf8') === 'approver-pin bytes\n',
      JSON.stringify(last).slice(0, 200));
    check('fake approver connection count is still only the battery\u2019s own probe',
      fakeConns === connsAfterAsk, `fake connections: ${fakeConns}`);

    // ================= P2: the trust root is the protected path =====
    console.log('\n[P2] path protection — trust lives in the 0700 store, not in a variable');
    const od = path.join(S, 'owner');
    check('owner directory is 0700', (fs.statSync(od).mode & 0o777) === 0o700);
    check('owner socket is 0600', (fs.statSync(ownerSocketFor(d.socket)).mode & 0o777) === 0o600);
    check('owner token file is 0600', (fs.statSync(ownerTokenPathFor(d.socket)).mode & 0o777) === 0o600);
  } finally {
    await stopDaemon(d);
    fake.close();
  }

  console.log(`\napprover-pin battery: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(`battery error: ${e.message}`); process.exit(1); });
