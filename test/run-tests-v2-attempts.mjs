#!/usr/bin/env node
// run-tests-v2-attempts.mjs — scripture-armor.attempts/1 acceptance battery.
//
// Owner ruling (2026-10-29): the vault daemon publishes its refused
// consumption attempts on the OWNER channel as a feed of records, so
// the Launcher's attempted-breaches surfaces have something to render.
// Before this the daemon published counts alone.
//
// Coverage: one fixture refusal per headline class (never-issued,
// superseded, expired ×2 shapes, revoked via register-revoked,
// store-integrity, anomaly-held + the anomaly placement itself,
// tamper-evidence via hash-mismatch, policy-hold via reseal-overdue);
// the ~20 s churn aggregation (30 identical refusals → ONE entry,
// count 30, first/last seen); the aggregation window honored when
// shrunk; the retention cap; persistence across a daemon restart;
// and the channel discipline — the feed answers ONLY on the owner
// channel behind the owner token, and the PUBLIC status carries no
// attempt fields (its key set is asserted exactly).

import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  loadIdentity, parseScriptureFile, ownerSocketFor, ownerTokenPathFor, ownerConfirmPathFor,
} from '../armor.mjs';
import { craftResignedFile } from './craft-helper.mjs';

const HERE = path.dirname(new URL(import.meta.url).pathname);
const ROOT = path.join(HERE, '..');
const ARMOR = path.join(ROOT, 'armor.mjs');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const NODE = process.execPath;

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; failures.push(name); console.log(`  FAIL  ${name}${extra ? ` — ${extra}` : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function run(file, args, { input = null, env = {}, cwd = ROOT } = {}) {
  const r = spawnSync(file, args, { input, env: { ...process.env, ...env }, cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return { code: r.status, out: r.stdout || '', err: r.stderr || '' };
}
const armor = (args, opts) => run(NODE, [ARMOR, ...args], opts);
const vaultdCli = (args, opts) => run(NODE, [VAULTD, ...args], opts);

const BLOCKS = new Map();
function mkStore(label) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `sa-att-${label}-`));
  const r = armor(['identity', '--label', label, '--identity-dir', dir]);
  if (r.code !== 0) throw new Error(`identity ${label}: ${r.err}`);
  const block = r.out.trim();
  if (block.length > 40) BLOCKS.set(dir, block);
  return dir;
}
function publicBlockOf(dir) {
  if (BLOCKS.has(dir)) return BLOCKS.get(dir);
  const r = armor(['identity', '--identity-dir', dir]);
  const block = r.out.trim();
  if (block.length > 40) { BLOCKS.set(dir, block); return block; }
  return null;
}
function trustPeer(storeDir, peerDir) {
  const peer = loadIdentity(peerDir);
  const block = publicBlockOf(peerDir);
  if (!block) throw new Error('no public block for peer');
  const r = armor(['trust', peer.label, block, '--identity-dir', storeDir]);
  if (r.code !== 0) throw new Error(`trust ${peer.label}: ${r.err}`);
}
function writePolicy(storeDir, policy) {
  fs.writeFileSync(path.join(storeDir, 'policy.json'), JSON.stringify(policy, null, 2), { mode: 0o600 });
}
async function startDaemon(storeDir, extraArgs = []) {
  const socket = path.join(storeDir, 'vaultd.sock');
  const proc = spawn(NODE, [VAULTD, 'serve', '--identity-dir', storeDir, ...extraArgs],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  await new Promise((resolve, reject) => {
    const to = setTimeout(() => reject(new Error(`daemon start timeout: ${out}`)), 15000);
    proc.stdout.on('data', (d) => { out += d; if (out.includes('listening')) { clearTimeout(to); resolve(); } });
    proc.on('exit', (c) => { clearTimeout(to); reject(new Error(`daemon exited ${c}: ${out}`)); });
  });
  return { proc, socket, storeDir };
}
async function stopDaemon(d) {
  if (!d?.proc) return;
  const exited = new Promise((r) => d.proc.on('exit', r));
  d.proc.kill('SIGTERM');
  await Promise.race([exited, sleep(3000)]);
}
function rpcOnce(socket, obj) {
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
    setTimeout(() => { try { conn.destroy(); } catch {} reject(new Error('rpc timeout')); }, 15000);
  });
}
function ownerRpc(socket, obj) {
  let token = '';
  try { token = fs.readFileSync(ownerTokenPathFor(socket), 'utf8').trim(); } catch {}
  return rpcOnce(ownerSocketFor(socket), { ...obj, owner_token: token });
}
// Present a package for unwrap; resolves with all response messages.
function present(socket, pkgPath, outName) {
  return new Promise((resolve) => {
    const conn = net.createConnection(socket);
    let buf = ''; const msgs = [];
    const done = () => { try { conn.end(); } catch {} resolve(msgs); };
    conn.on('connect', () => conn.write(JSON.stringify({ cmd: 'unwrap', path: pkgPath, out: outName }) + '\n'));
    conn.on('data', (d) => {
      buf += d; let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line.trim()) continue;
        const m = JSON.parse(line); msgs.push(m);
        if (m.state === 'unwrapped' || m.beacon || m.ok === false) { setTimeout(done, 50); return; }
      }
    });
    conn.on('error', () => resolve(msgs));
    setTimeout(done, 20000);
  });
}
const lastMsg = (msgs) => msgs[msgs.length - 1];
async function feedOf(socket, limit) {
  const f = await ownerRpc(socket, { cmd: 'attempts', ...(limit ? { limit } : {}) });
  if (!f?.ok) throw new Error(`attempts feed refused: ${JSON.stringify(f)}`);
  return f;
}
const findEntry = (feed, pred) => feed.attempts.find(pred);
function registryOf(storeDir) {
  try { return JSON.parse(fs.readFileSync(path.join(storeDir, 'registry.json'), 'utf8')); }
  catch { return { entries: {} }; }
}

const T = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-att-battery-'));

async function main() {
  console.log('Scripture Armor — attempts/1 feed battery');

  // ============ Section 1: core classes, churn, gates, persistence ===
  console.log('\n[1] core refusal classes + aggregation + channel discipline');
  const S1 = mkStore('att-s1');
  const R1 = mkStore('att-r1');
  trustPeer(S1, R1); trustPeer(R1, S1);
  const D1 = await startDaemon(R1);
  const f1 = path.join(T, 'one.txt');
  fs.writeFileSync(f1, 'attempts battery one\n');
  const w1 = armor(['wrap', f1, '--to', 'att-r1', '--socket', D1.socket, '--identity-dir', S1]);
  const pkg1 = `${f1}.scripture`;
  check('fixture package wraps and registers', w1.code === 0 && fs.existsSync(pkg1), w1.err.slice(0, 200));
  const canary1 = parseScriptureFile(fs.readFileSync(pkg1, 'utf8')).frame.canary;

  // never-issued: a re-signed frame naming a canary the daemon never issued.
  const ghostCanary = crypto.randomUUID();
  const ghostPkg = path.join(T, 'ghost.scripture');
  craftResignedFile(pkg1, ghostPkg, (f) => { f.canary = ghostCanary; }, S1);
  const g1 = await present(D1.socket, ghostPkg, 'ghost.out');
  check('never-issued presentation beacon-refuses', lastMsg(g1)?.beacon === true && lastMsg(g1)?.reason_class === 'never-issued', JSON.stringify(lastMsg(g1)).slice(0, 200));

  // The 20 s churn shape: 29 more identical presentations (30 total).
  for (let i = 0; i < 29; i++) await present(D1.socket, ghostPkg, 'ghost.out');
  {
    const feed = await feedOf(D1.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'never-issued');
    check('feed carries the never-issued record (class, canary, local source)',
      !!e && e.class === 'never-issued' && e.canaryId === ghostCanary
      && e.source?.kind === 'local' && e.source?.channel === 'requester'
      && /never issued/.test(e.nature), JSON.stringify(e));
    check('30 identical refusals aggregate into ONE entry with count 30',
      !!e && e.count === 30 && feed.attempts.filter((x) => x.reason_class === 'never-issued').length === 1
      && Date.parse(e.lastSeen) >= Date.parse(e.at), JSON.stringify(e));
    check('feed header is the attempts/1 contract', feed.schema === 'scripture-armor.attempts/1' && feed.cap === 500 && feed.window_ms === 600000, JSON.stringify({ schema: feed.schema, cap: feed.cap, window_ms: feed.window_ms }));
  }

  // hash-mismatch → tamper-evidence. frameDigest reads commit ?? sha256,
  // so the tamper edits whichever digest field this frame carries.
  const hmPkg = path.join(T, 'hashmis.scripture');
  craftResignedFile(pkg1, hmPkg, (f) => { if (f.commit != null) f.commit = '0'.repeat(64); else f.sha256 = '0'.repeat(64); }, S1);
  await present(D1.socket, hmPkg, 'hm.out');
  {
    const feed = await feedOf(D1.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'hash-mismatch');
    check('hash-mismatch records as tamper-evidence', !!e && e.class === 'tamper-evidence' && e.canaryId === canary1, JSON.stringify(e));
  }

  // expiry-mismatch → expired family.
  const emPkg = path.join(T, 'expmis.scripture');
  craftResignedFile(pkg1, emPkg, (f) => { f.expiry = new Date(Date.now() + 3600e3).toISOString(); }, S1);
  await present(D1.socket, emPkg, 'em.out');
  {
    const feed = await feedOf(D1.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'expiry-mismatch');
    check('expiry-mismatch records under the expired family', !!e && e.class === 'expired', JSON.stringify(e));
  }

  // Genuinely expired package → refuse() 'expired'.
  const f2 = path.join(T, 'two.txt');
  fs.writeFileSync(f2, 'attempts battery two\n');
  const w2 = armor(['wrap', f2, '--to', 'att-r1', '--socket', D1.socket, '--identity-dir', S1,
    '--expires', new Date(Date.now() + 2500).toISOString()]);
  const pkg2 = `${f2}.scripture`;
  check('short-expiry fixture wraps', w2.code === 0 && fs.existsSync(pkg2), w2.err.slice(0, 200));
  const canary2 = parseScriptureFile(fs.readFileSync(pkg2, 'utf8')).frame.canary;
  await sleep(3200);
  const ex = await present(D1.socket, pkg2, 'two.out');
  check('expired package refuses as expired', lastMsg(ex)?.ok === false && lastMsg(ex)?.error === 'expired', JSON.stringify(lastMsg(ex)).slice(0, 200));
  {
    const feed = await feedOf(D1.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'expired' && x.canaryId === canary2);
    check('the expired refusal is in the feed', !!e && e.class === 'expired', JSON.stringify(e));
  }

  // Channel discipline: owner-only, token-gated, public status untouched.
  {
    const onRequester = await rpcOnce(D1.socket, { cmd: 'attempts' });
    check('attempts on the requester channel refuses owner-channel-required',
      onRequester?.ok === false && /owner-channel-required/.test(onRequester?.error || ''), JSON.stringify(onRequester));
    const noToken = await rpcOnce(ownerSocketFor(D1.socket), { cmd: 'attempts' });
    check('attempts on the owner socket without the token refuses owner-auth-required',
      noToken?.ok === false && /owner-auth-required/.test(noToken?.error || ''), JSON.stringify(noToken));
    const cli = vaultdCli(['attempts', '--socket', D1.socket, '--identity-dir', R1]);
    const cliMsg = JSON.parse(cli.out.trim().split('\n').pop());
    check('the vaultd attempts CLI reads the feed over the owner channel',
      cli.code === 0 && cliMsg?.schema === 'scripture-armor.attempts/1', (cli.out + cli.err).slice(0, 200));
    const pub = await rpcOnce(D1.socket, { cmd: 'status' });
    const pubKeys = Object.keys(pub).sort();
    const wantPub = ['activations_running', 'airlock_sessions', 'anomalies', 'cells', 'label', 'ok',
      'pending', 'registry_issued', 'registry_returned', 'terms_accepted_by_owner', 'terms_version', 'uptime_s'];
    check('PUBLIC status key set is byte-identical to before (no attempt fields)',
      JSON.stringify(pubKeys) === JSON.stringify(wantPub), pubKeys.join(','));
    const own = await ownerRpc(D1.socket, { cmd: 'status' });
    check('owner status gains no attempts field either (the feed is its own command)',
      own?.ok === true && !('attempts' in own) && Array.isArray(own.anomaly_canaries), JSON.stringify(Object.keys(own || {})));
  }

  // Revoked: owner revokes the sender; its next registration refuses.
  {
    const rv = await ownerRpc(D1.socket, { cmd: 'revoke', label: 'att-s1', reason: 'attempts battery' });
    check('owner revoke of the sender succeeds', rv?.ok === true, JSON.stringify(rv).slice(0, 200));
    const f3 = path.join(T, 'three.txt');
    fs.writeFileSync(f3, 'attempts battery three\n');
    armor(['wrap', f3, '--to', 'att-r1', '--socket', D1.socket, '--identity-dir', S1]);
    const feed = await feedOf(D1.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'register-revoked');
    check('post-revocation registration records under the revoked family',
      !!e && e.class === 'revoked', JSON.stringify(e));
    const logTxt = fs.readFileSync(path.join(R1, 'vaultd.log'), 'utf8');
    check('daemon log testifies register-revoked', logTxt.includes('register-revoked'));
  }

  // Store-integrity: tamper the registry on disk; the honest package refuses.
  {
    const regPath = path.join(R1, 'registry.json');
    const regDoc = JSON.parse(fs.readFileSync(regPath, 'utf8'));
    const ent = regDoc.entries[canary1];
    ent.sender_sign_fp = (ent.sender_sign_fp[0] === 'a' ? 'b' : 'a') + ent.sender_sign_fp.slice(1);
    fs.writeFileSync(regPath, JSON.stringify(regDoc, null, 2), { mode: 0o600 });
    const si = await present(D1.socket, pkg1, 'one.out');
    check('tampered registry refuses the presentation as store-integrity',
      lastMsg(si)?.ok === false && /store-integrity/.test(lastMsg(si)?.error || ''), JSON.stringify(lastMsg(si)).slice(0, 200));
    const feed = await feedOf(D1.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'store-integrity');
    check('the store-integrity refusal is in the feed', !!e && e.class === 'store-integrity' && e.canaryId === canary1, JSON.stringify(e));
  }

  // Persistence: the feed survives a daemon restart (attempts.json).
  await stopDaemon(D1);
  const D1b = await startDaemon(R1);
  {
    const feed = await feedOf(D1b.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'never-issued');
    check('feed persists across a daemon restart', !!e && e.count === 30 && feed.total >= 5,
      `total=${feed.total} ghost=${JSON.stringify(e)}`);
  }
  await stopDaemon(D1b);

  // ============ Section 2: tier-2 — anomaly placement/hold, superseded ==
  console.log('\n[2] tier-2 anomaly placement + hold, reseal-overdue + superseded');
  const BIN = path.join(T, 'bin'); fs.mkdirSync(BIN, { recursive: true });
  const gcc = run('gcc', ['-O1', '-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=0', '-o', path.join(BIN, 'bad.bin'), path.join(HERE, 'fixtures-src', 'bad.c')]);
  check('gcc fixture builds', gcc.code === 0, gcc.err.slice(0, 200));
  const badBin = path.join(BIN, 'bad.bin');
  const S2 = mkStore('att-s2');
  const R2 = mkStore('att-r2');
  trustPeer(S2, R2); trustPeer(R2, S2);
  writePolicy(S2, { scan: { tiers: { 2: { reseal_hours: 2400 } } } });
  const D2 = await startDaemon(R2);
  const wBad = armor(['wrap', badBin, '--to', 'att-r2', '--socket', D2.socket, '--identity-dir', S2,
    '--override-scan', 'attempts battery: tier-2 anomaly subject'], { input: 'OVERRIDE\n' });
  const badPkg = `${badBin}.scripture`;
  check('tier-2 package wraps under a signed override', wBad.code === 0 && fs.existsSync(badPkg), wBad.err.slice(0, 200));
  const badFrame = parseScriptureFile(fs.readFileSync(badPkg, 'utf8')).frame;
  check('the fixture really is tier 2 (beacon_anomaly territory)', badFrame.armor_tier === 2, `tier=${badFrame.armor_tier}`);

  // A beacon against the tier-2 entry places the anomaly hold.
  const mismPkg = path.join(T, 't2-mismatch.scripture');
  craftResignedFile(badPkg, mismPkg, (f) => { f.expiry = new Date(Date.parse(f.expiry) + 3600e3).toISOString(); }, S2);
  await present(D2.socket, mismPkg, 'mism.out');
  {
    const feed = await feedOf(D2.socket);
    const set = findEntry(feed, (x) => x.reason_class === 'anomaly-set' && x.canaryId === badFrame.canary);
    check('the beacon that trips a tier-2 entry also records the anomaly PLACEMENT',
      !!set && set.class === 'anomaly-held' && set.anomalySet === true, JSON.stringify(set));
    const bc = findEntry(feed, (x) => x.reason_class === 'expiry-mismatch' && x.canaryId === badFrame.canary);
    check('the tripping beacon itself is recorded too', !!bc && bc.class === 'expired', JSON.stringify(bc));
  }
  // The honest package now refuses anomaly-hold — and that refusal records.
  const held = await present(D2.socket, badPkg, 'held.out');
  check('the honest tier-2 package refuses anomaly-hold', lastMsg(held)?.ok === false && /anomaly-hold/.test(lastMsg(held)?.error || ''), JSON.stringify(lastMsg(held)).slice(0, 200));
  {
    const feed = await feedOf(D2.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'anomaly-hold' && x.canaryId === badFrame.canary);
    check('the anomaly-hold refusal is in the feed', !!e && e.class === 'anomaly-held', JSON.stringify(e));
    const cleared = await ownerRpc(D2.socket, { cmd: 'clear-anomaly', canary: badFrame.canary });
    check('owner clear-anomaly still releases the hold', cleared?.ok === true && cleared.cleared >= 1, JSON.stringify(cleared));
  }

  // Superseded, through the governed reseal path (as in the scan battery).
  const bad2Src = path.join(BIN, 'bad2.bin');
  fs.copyFileSync(badBin, bad2Src);
  writePolicy(S2, { scan: { tiers: { 2: { reseal_hours: 0 } } } });
  const wBad2 = armor(['wrap', bad2Src, '--to', 'att-r2', '--socket', D2.socket, '--identity-dir', S2,
    '--override-scan', 'attempts battery: superseded subject'], { input: 'OVERRIDE\n' });
  const bad2Pkg = `${bad2Src}.scripture`;
  check('second tier-2 package wraps (reseal due immediately)', wBad2.code === 0 && fs.existsSync(bad2Pkg), wBad2.err.slice(0, 200));
  {
    const od = await present(D2.socket, bad2Pkg, 'bad2.out');
    check('past-deadline tier-2 unwrap refuses reseal-overdue', lastMsg(od)?.ok === false && /reseal-overdue/.test(lastMsg(od)?.error || ''), JSON.stringify(lastMsg(od)).slice(0, 200));
    const feed = await feedOf(D2.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'reseal-overdue');
    check('the reseal-overdue refusal records as policy-hold', !!e && e.class === 'policy-hold', JSON.stringify(e));
  }
  writePolicy(S2, { scan: { tiers: { 2: { reseal_hours: 2400 } } } });
  {
    const proc = spawn(NODE, [ARMOR, 'reseal', bad2Pkg, '--socket', D2.socket, '--identity-dir', S2],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    proc.stdout.on('data', (d) => { out += d; });
    proc.stderr.on('data', (d) => { err += d; });
    const exitP = new Promise((r) => proc.on('exit', r));
    let doneFlag = false;
    exitP.then(() => { doneFlag = true; });
    const t0 = Date.now();
    while (!doneFlag && Date.now() - t0 < 90000) {
      const pend = await rpcOnce(D2.socket, { cmd: 'pending' }).catch(() => null);
      const item = pend?.pending?.[0];
      if (item) {
        const a1 = await ownerRpc(D2.socket, { cmd: 'approve', id: item.id });
        if (a1?.approved_stage === 1) {
          let code = null;
          try { code = JSON.parse(fs.readFileSync(ownerConfirmPathFor(D2.socket, item.id), 'utf8'))?.code; } catch {}
          if (code) await ownerRpc(D2.socket, { cmd: 'approve', id: item.id, confirm: code });
        }
      }
      await sleep(250);
    }
    const code = await exitP;
    const resealedPkg = out.trim().split('\n').pop();
    check('reseal completes through the governed path', code === 0 && !!resealedPkg && fs.existsSync(resealedPkg), `code=${code} err=${err.slice(0, 200)}`);
    const oldCanary = parseScriptureFile(fs.readFileSync(bad2Pkg, 'utf8')).frame.canary;
    check('registry marks the old issuance superseded', registryOf(R2).entries[oldCanary]?.superseded_by != null);
    const pOld = await present(D2.socket, bad2Pkg, 'bad2-old.out');
    check('the superseded old package beacon-refuses', pOld.some((m) => m.beacon === true && m.reason_class === 'superseded'), JSON.stringify(pOld).slice(0, 200));
    const feed = await feedOf(D2.socket);
    const e = findEntry(feed, (x) => x.reason_class === 'superseded' && x.canaryId === oldCanary);
    check('the superseded refusal is in the feed, nature naming the re-seal',
      !!e && e.class === 'superseded' && /re-sealed as/.test(e.nature), JSON.stringify(e));
  }
  await stopDaemon(D2);

  // ============ Section 3: retention cap ================================
  console.log('\n[3] retention cap (last 500 by default; 5 here)');
  const S3 = mkStore('att-s3');
  const R3 = mkStore('att-r3');
  trustPeer(S3, R3); trustPeer(R3, S3);
  const D3 = await startDaemon(R3, ['--attempts-cap', '5']);
  const f5 = path.join(T, 'five.txt');
  fs.writeFileSync(f5, 'attempts battery five\n');
  armor(['wrap', f5, '--to', 'att-r3', '--socket', D3.socket, '--identity-dir', S3]);
  const pkg5 = `${f5}.scripture`;
  const canaries = [];
  for (let i = 0; i < 8; i++) {
    const c = crypto.randomUUID();
    canaries.push(c);
    const p = path.join(T, `cap-${i}.scripture`);
    craftResignedFile(pkg5, p, (f) => { f.canary = c; }, S3);
    await present(D3.socket, p, 'cap.out');
  }
  {
    const feed = await feedOf(D3.socket);
    check('cap holds the feed at 5 entries', feed.total === 5 && feed.attempts.length === 5, `total=${feed.total}`);
    check('the cap keeps the NEWEST (last canary in, first canary out)',
      feed.attempts.some((x) => x.canaryId === canaries[7]) && !feed.attempts.some((x) => x.canaryId === canaries[0]),
      JSON.stringify(feed.attempts.map((x) => x.canaryId)));
    const onDisk = JSON.parse(fs.readFileSync(path.join(R3, 'attempts.json'), 'utf8'));
    check('attempts.json on disk is the capped store', onDisk.schema === 'scripture-armor.attempts/1' && onDisk.entries.length === 5);
  }
  await stopDaemon(D3);

  // ============ Section 4: aggregation window honored ===================
  console.log('\n[4] aggregation window (1 ms — repeats must NOT fold)');
  const S4 = mkStore('att-s4');
  const R4 = mkStore('att-r4');
  trustPeer(S4, R4); trustPeer(R4, S4);
  const D4 = await startDaemon(R4, ['--attempts-window-ms', '1']);
  const f6 = path.join(T, 'six.txt');
  fs.writeFileSync(f6, 'attempts battery six\n');
  armor(['wrap', f6, '--to', 'att-r4', '--socket', D4.socket, '--identity-dir', S4]);
  const pkg6 = `${f6}.scripture`;
  const winCanary = crypto.randomUUID();
  const winPkg = path.join(T, 'win.scripture');
  craftResignedFile(pkg6, winPkg, (f) => { f.canary = winCanary; }, S4);
  await present(D4.socket, winPkg, 'win.out');
  await sleep(60);
  await present(D4.socket, winPkg, 'win.out');
  {
    const feed = await feedOf(D4.socket);
    const es = feed.attempts.filter((x) => x.canaryId === winCanary);
    check('outside the window, identical refusals open separate entries',
      es.length === 2 && es.every((x) => x.count === 1), JSON.stringify(es));
  }
  await stopDaemon(D4);

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failures.length) console.log(`failures: ${failures.join(' | ')}`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(`battery error: ${e.stack || e.message}`); process.exit(1); });
