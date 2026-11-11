#!/usr/bin/env node
// run-tests-codex-gaps.mjs — acceptance battery for the Codex gap
// report fix pass (lane 2, 2026-10-26). One section per gap:
//
//   G1 recovery key/fingerprint binding — frames are bound to their
//      EMBEDDED keys; recovery binds to the address-book entry.
//   G5 newline JSON cap — every extracted line capped before parse;
//      the residual buffer capped unconditionally.
//   G6 policy fail-closed — defaults only on ENOENT; named errors.
//   G7 identity migration atomicity — backup + verify + restore.
//   G8 outbox corruption — quarantine, never silent queue deletion.
//   G3 return-consumption crash atomicity — the returning/ record.
//   G13 doc drift — the standalone opener says what it proves.

import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import {
  loadIdentity, ownerSocketFor, ownerTokenPathFor, verifyFrameSignature,
  frameSignData, sealPlaintext, publicBlock, parsePublicBlock, outboxSummary,
} from '../armor.mjs';
import { loadPolicy, DEFAULT_POLICY } from '../scan.mjs';

const exec = promisify(execFile);
import { licenseTestStore, licenseTestDaemon, licenseTestSealPermit } from './license-helper.mjs';
const HERE = path.dirname(new URL(import.meta.url).pathname);
const ROOT = path.resolve(HERE, '..');
const ARMOR = path.join(ROOT, 'armor.mjs');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const STANDALONE = path.join(ROOT, 'open-standalone.mjs');
const NODE = process.execPath;

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, ok: !!cond });
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
}
const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function run(file, args, opts = {}) {
  try {
    const { stdout, stderr } = await exec(file, args, { maxBuffer: 64 * 1024 * 1024, ...opts });
    return { code: 0, stdout, stderr };
  } catch (e) {
    return { code: e.code ?? 1, stdout: e.stdout || '', stderr: e.stderr || String(e.message) };
  }
}
const armor = (args) => run(NODE, [ARMOR, ...args]);
const vaultd = (args) => run(NODE, [VAULTD, ...args]);

function rpcOnce(socket, obj, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const conn = net.createConnection(socket);
    let buf = '';
    const done = (v) => { try { conn.destroy(); } catch {} resolve(v); };
    conn.on('connect', () => conn.write(JSON.stringify(obj) + '\n'));
    conn.on('data', (d) => {
      buf += d;
      const i = buf.indexOf('\n');
      if (i >= 0) { try { done(JSON.parse(buf.slice(0, i))); } catch { done(null); } }
    });
    conn.on('error', () => done(null));
    conn.on('close', () => done(null));
    setTimeout(() => done(null), timeoutMs);
  });
}
function ownerRpc(socket, obj, timeoutMs = 8000) {
  let token = '';
  try { token = fs.readFileSync(ownerTokenPathFor(socket), 'utf8').trim(); } catch {}
  return rpcOnce(ownerSocketFor(socket), { ...obj, owner_token: token }, timeoutMs);
}
function present(socket, pkgPath, outName = null) {
  return new Promise((resolve) => {
    const conn = net.createConnection(socket);
    const msgs = [];
    let buf = '';
    conn.on('connect', () => conn.write(JSON.stringify({ cmd: 'unwrap', path: pkgPath, out: outName }) + '\n'));
    conn.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (!line.trim()) continue;
        const m = JSON.parse(line); msgs.push(m);
        if (m.state === 'unwrapped' || m.ok === false) { try { conn.end(); } catch {} resolve(msgs); return; }
      }
    });
    conn.on('error', () => resolve(msgs));
    setTimeout(() => { try { conn.destroy(); } catch {} resolve(msgs); }, 15000);
  });
}
async function startDaemon(sockPath, outDir, idDir, windowMs = '30000') {
  licenseTestStore(idDir); // test-only: throwaway TOTP + library membership
  const proc = spawn(NODE, [VAULTD, 'serve', '--identity-dir', idDir, '--socket', sockPath,
    '--out-dir', outDir, '--approval-window-ms', String(windowMs)], { stdio: ['ignore', 'pipe', 'pipe'] });
  const args = ['--socket', sockPath, '--identity-dir', idDir];
  let up = false;
  for (let i = 0; i < 60 && !up; i++) {
    await sleep(150);
    if (fs.existsSync(sockPath)) {
      const st = await vaultd(['status', ...args]);
      up = st.code === 0 && st.stdout.includes('"ok":true');
    }
  }
  if (up) await licenseTestDaemon(sockPath, idDir);
  return { proc, args, up };
}
async function stopDaemon(handle) {
  if (!handle || !handle.proc) return;
  const exited = new Promise((r) => handle.proc.on('exit', r));
  handle.proc.kill('SIGTERM');
  await Promise.race([exited, sleep(3000)]);
}
const registryOf = (dir) => JSON.parse(fs.readFileSync(path.join(dir, 'registry.json'), 'utf8'));
const frameOf = (pkg) => JSON.parse(fs.readFileSync(pkg, 'utf8').split('\n')[1]);
const bodyOf = (pkg) => fs.readFileSync(pkg, 'utf8').split('\n').slice(2).join('\n').replace(/\n+$/, '');
// Re-sign a mutated frame with the signer's OWN keys — the honest
// forgery: every signature valid, the CLAIMS false. This is exactly
// the frame Codex's gap 1 describes.
function resign(pkgPath, signerIdDir, mutate) {
  const text = fs.readFileSync(pkgPath, 'utf8');
  const lines = text.split('\n');
  const frame = JSON.parse(lines[1]);
  const body = lines.slice(2).join('\n').replace(/\n+$/, '');
  mutate(frame);
  const signer = loadIdentity(signerIdDir);
  const data = frameSignData(frame, body);
  frame.sig = crypto.sign(null, data, signer.signPriv).toString('base64');
  if (frame.v >= 4) frame.sig_pq = crypto.sign(null, data, signer.mldsaPriv).toString('base64');
  lines[1] = JSON.stringify(frame);
  const out = `${pkgPath}.forged`;
  fs.writeFileSync(out, lines.join('\n'), { mode: 0o600 });
  return out;
}
async function candidates(sock) {
  const r = await ownerRpc(sock, { cmd: 'recovery' });
  return r?.recovery_candidates || [];
}

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-codex-gaps-'));
  const idA = path.join(tmp, 'idA');
  const idB = path.join(tmp, 'idB');
  const idC = path.join(tmp, 'idC');
  const idD = path.join(tmp, 'idD');
  const sockB = path.join(tmp, 'b.sock');
  const outB = path.join(tmp, 'outB');
  fs.mkdirSync(outB, { recursive: true });

  // ---- pairing: A<->B, C<->B (enrolled), D->B only (stranger) -------
  const blkA = (await armor(['identity', '--label', 'vault-a', '--identity-dir', idA])).stdout.trim();
  licenseTestSealPermit(idA); // a licensed copy holds a seal permit
  const blkB = (await armor(['identity', '--label', 'vault-b', '--identity-dir', idB])).stdout.trim();
  licenseTestSealPermit(idB); // a licensed copy holds a seal permit
  const blkC = (await armor(['identity', '--label', 'vault-c', '--identity-dir', idC])).stdout.trim();
  licenseTestSealPermit(idC); // a licensed copy holds a seal permit
  const blkD = (await armor(['identity', '--label', 'vault-d', '--identity-dir', idD])).stdout.trim();
  licenseTestSealPermit(idD); // a licensed copy holds a seal permit
  await armor(['trust', 'vault-b', blkB, '--identity-dir', idA, '--daemon-socket', sockB]);
  await armor(['trust', 'vault-a', blkA, '--identity-dir', idB, '--daemon-socket', path.join(tmp, 'a.sock')]);
  await armor(['trust', 'vault-b', blkB, '--identity-dir', idC, '--daemon-socket', sockB]);
  await armor(['trust', 'vault-c', blkC, '--identity-dir', idB, '--daemon-socket', path.join(tmp, 'c.sock')]);
  await armor(['trust', 'vault-b', blkB, '--identity-dir', idD, '--daemon-socket', sockB]);
  const idALoaded = loadIdentity(idA);
  const idBLoaded = loadIdentity(idB);
  const idCLoaded = loadIdentity(idC);
  check('setup: four identities, A and C enrolled at B, D unknown to B',
    blkA.length > 40 && blkD.length > 40 && idALoaded.signFp !== idCLoaded.signFp);

  // ---- offline wraps (B's daemon down: issuances queue, then the
  // queues are lost — the recovery desync) ----------------------------
  const dA = Buffer.from('honest peer package from A\n');
  const pA = path.join(tmp, 'from-a.txt'); fs.writeFileSync(pA, dA);
  await armor(['wrap', pA, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sockB]);
  const pkgA = `${pA}.scripture`;
  const dA2 = Buffer.from('second A package, revoked later\n');
  const pA2 = path.join(tmp, 'from-a2.txt'); fs.writeFileSync(pA2, dA2);
  await armor(['wrap', pA2, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sockB]);
  const pkgA2 = `${pA2}.scripture`;
  const dA3 = Buffer.from('third A package, swapped at approval\n');
  const pA3 = path.join(tmp, 'from-a3.txt'); fs.writeFileSync(pA3, dA3);
  await armor(['wrap', pA3, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sockB]);
  const pkgA3 = `${pA3}.scripture`;
  const dC = Buffer.from('honest enrolled package from C\n');
  const pC = path.join(tmp, 'from-c.txt'); fs.writeFileSync(pC, dC);
  await armor(['wrap', pC, '--to', 'vault-b', '--identity-dir', idC, '--register-socket', sockB]);
  const pkgC = `${pC}.scripture`;
  // Two more C packages whose HONEST versions are never presented:
  // their canaries stay unregistered at B, so the forgeries built
  // from them exercise the never-issued presentation path itself.
  const pC2 = path.join(tmp, 'from-c2.txt'); fs.writeFileSync(pC2, 'classical lie source\n');
  await armor(['wrap', pC2, '--to', 'vault-b', '--identity-dir', idC, '--register-socket', sockB]);
  const pkgC2 = `${pC2}.scripture`;
  const pC3 = path.join(tmp, 'from-c3.txt'); fs.writeFileSync(pC3, 'pq lie source\n');
  await armor(['wrap', pC3, '--to', 'vault-b', '--identity-dir', idC, '--register-socket', sockB]);
  const pkgC3 = `${pC3}.scripture`;
  const dD = Buffer.from('stranger package from D\n');
  const pD = path.join(tmp, 'from-d.txt'); fs.writeFileSync(pD, dD);
  await armor(['wrap', pD, '--to', 'vault-b', '--identity-dir', idD, '--register-socket', sockB]);
  const pkgD = `${pD}.scripture`;
  // Self package: sealed by B to B in-process, never registered.
  const dSelf = Buffer.from('B sealed to itself, queue lost\n');
  const selfPkg = sealPlaintext(dSelf, idBLoaded, parsePublicBlock(publicBlock(idBLoaded)));
  const pkgSelf = path.join(tmp, 'self.scripture');
  fs.writeFileSync(pkgSelf, selfPkg.text, { mode: 0o600 });
  // G8 setup on C's store: corrupt C's outbox with one garbage line —
  // the valid queued entry must survive (checked in the G8 section).
  fs.appendFileSync(path.join(idC, 'registry-outbox.jsonl'), 'GARBAGE{{{not json\n');
  // The other queues are lost outright.
  fs.unlinkSync(path.join(idA, 'registry-outbox.jsonl'));
  fs.unlinkSync(path.join(idD, 'registry-outbox.jsonl'));
  check('setup: offline wraps produced packages for A, C, D and self',
    [pkgA, pkgA2, pkgA3, pkgC, pkgC2, pkgC3, pkgD, pkgSelf].every((p) => fs.existsSync(p)));

  // ================= G1 unit: fingerprint binding ====================
  const honestFrame = frameOf(pkgC);
  check('G1: an honest frame verifies',
    verifyFrameSignature(honestFrame, bodyOf(pkgC)) === true);
  const lieClassical = resign(pkgC, idC, (f) => { f.sender_sign_fp = idALoaded.signFp; });
  check('G1: C-signed frame CLAIMING A\'s sign fingerprint does not verify (classical binding)',
    verifyFrameSignature(frameOf(lieClassical), bodyOf(lieClassical)) === false);
  const liePq = resign(pkgC, idC, (f) => { f.sender_mldsa_fp = idALoaded.mldsaFp; });
  check('G1: frame claiming A\'s ML-DSA fingerprint over C\'s PQ key does not verify (PQ binding)',
    verifyFrameSignature(frameOf(liePq), bodyOf(liePq)) === false);

  // ================= G1 daemon: recovery binding =====================
  let daemonB = await startDaemon(sockB, outB, idB);
  check('G1: recipient daemon up', daemonB.up);

  // Honest enrolled peer A: candidate carries label + derived fps.
  await present(sockB, pkgA, 'a-back.txt');
  const candA = (await candidates(sockB)).find((c) => c.canary === frameOf(pkgA).canary);
  check('G1: honest lost-outbox package from enrolled A is a recovery candidate',
    !!candA);
  check('G1: approval surface shows the address-book label and DERIVED fingerprints',
    candA?.sender_label === 'vault-a'
    && candA?.sender_sign_fp_derived === idALoaded.signFp
    && candA?.sender_mldsa_fp_derived === idALoaded.mldsaFp,
    JSON.stringify(candA || {}).slice(0, 220));
  const apprA = await vaultd(['approve', '--id', candA.id, '--socket', sockB, '--identity-dir', idB]);
  // PR #6 removed owner-recovery adoption (no owner exemption): the
  // candidate is still surfaced above, but approving it is refused.
  check('G1: recovery approval is refused (recovery disabled by PR #6), nothing opened',
    /recovery-disabled/.test(apprA.stdout) && !fs.existsSync(path.join(outB, 'a-back.txt')),
    apprA.stdout.trim().split('\n').pop() || '');
  const regAfterA = fs.existsSync(path.join(idB, 'registry.json')) ? registryOf(idB) : { entries: {} };
  check('G1+G3: refused recovery adopts nothing into the registry',
    !regAfterA.entries?.[frameOf(pkgA).canary]);
  check('G3: a completed return leaves NO transaction record or staging file behind',
    !fs.existsSync(path.join(idB, 'returning', `${frameOf(pkgA).canary}.json`))
    && !fs.readdirSync(outB).some((f) => f.startsWith('.returning-')));

  // Honest enrolled peer C (whose outbox was corrupted, not lost).
  await present(sockB, pkgC, 'c-back.txt');
  const candC = (await candidates(sockB)).find((c) => c.canary === frameOf(pkgC).canary);
  const apprC = candC && await vaultd(['approve', '--id', candC.id, '--socket', sockB, '--identity-dir', idB]);
  check('G1: honest enrolled C is a candidate (label vault-c) but its approval is refused',
    candC?.sender_label === 'vault-c' && !!apprC && /recovery-disabled/.test(apprC.stdout)
    && !fs.existsSync(path.join(outB, 'c-back.txt')));

  // Self recovery.
  await present(sockB, pkgSelf, 'self-back.txt');
  const candSelf = (await candidates(sockB)).find((c) => c.canary === selfPkg.frame.canary);
  const apprSelf = candSelf && await vaultd(['approve', '--id', candSelf.id, '--socket', sockB, '--identity-dir', idB]);
  check('G1: self-sealed lost-queue candidate binds own label + fps; approval refused (no owner exemption)',
    candSelf?.sender_label === 'vault-b'
    && candSelf?.sender_sign_fp_derived === idBLoaded.signFp
    && !!apprSelf && /recovery-disabled/.test(apprSelf.stdout)
    && !fs.existsSync(path.join(outB, 'self-back.txt')));

  // The classical forgery at the daemon: C signs, A is claimed, and
  // the canary was never registered — refused pre-candidate.
  const lieClassicalD = resign(pkgC2, idC, (f) => { f.sender_sign_fp = idALoaded.signFp; });
  const msgsLie = await present(sockB, lieClassicalD, 'lie.txt');
  check('G1: B-signs/A-claimed forgery beacons never-issued and earns NO candidate',
    msgsLie[msgsLie.length - 1]?.reason_class === 'never-issued'
    && !(await candidates(sockB)).some((c) => c.canary === frameOf(lieClassicalD).canary)
    && !fs.existsSync(path.join(outB, 'lie.txt')),
    JSON.stringify(msgsLie[msgsLie.length - 1] || {}).slice(0, 160));
  // The PQ forgery: C's keys, A's ML-DSA fingerprint claimed.
  const liePqD = resign(pkgC3, idC, (f) => { f.sender_mldsa_fp = idALoaded.mldsaFp; });
  await present(sockB, liePqD, 'liepq.txt');
  check('G1: PQ-mismatch forgery earns NO candidate',
    !(await candidates(sockB)).some((c) => c.canary === frameOf(liePqD).canary)
    && !fs.existsSync(path.join(outB, 'liepq.txt')));
  // The stranger: honestly signed, never enrolled.
  await present(sockB, pkgD, 'd-back.txt');
  check('G1: unknown sender earns NO candidate',
    !(await candidates(sockB)).some((c) => c.canary === frameOf(pkgD).canary)
    && !fs.existsSync(path.join(outB, 'd-back.txt')));

  // Approval-time swap: candidate recorded for A's honest package;
  // the file is then replaced by C's same-canary forgery (A's canary
  // and claimed fp, C's embedded key + C's valid signatures).
  await present(sockB, pkgA3, 'a3-back.txt');
  const candA3 = (await candidates(sockB)).find((c) => c.canary === frameOf(pkgA3).canary);
  check('G1: swap target candidate recorded', !!candA3);
  const honestA3Text = fs.readFileSync(pkgA3, 'utf8');
  const swap = resign(pkgA3, idC, (f) => { f.sender_sign_pub = idCLoaded.sign_pub; f.sender_mldsa_pub = idCLoaded.mldsa_pub; });
  fs.copyFileSync(swap, pkgA3);
  const apprSwap = await vaultd(['approve', '--id', candA3.id, '--socket', sockB, '--identity-dir', idB]);
  check('G1: approval REFUSES a package swapped after presentation (keys no longer the book entry\'s)',
    /recovery-(refused|disabled)/.test(apprSwap.stdout)
    && !(fs.existsSync(path.join(idB, 'registry.json')) && registryOf(idB).entries[frameOf(pkgA3).canary])
    && !fs.existsSync(path.join(outB, 'a3-back.txt')),
    apprSwap.stdout.trim().split('\n').pop() || '');
  fs.writeFileSync(pkgA3, honestA3Text, { mode: 0o600 });
  await present(sockB, pkgA3, 'a3-back.txt');
  const candA3b = (await candidates(sockB)).find((c) => c.canary === frameOf(pkgA3).canary);
  const apprA3 = candA3b && await vaultd(['approve', '--id', candA3b.id, '--socket', sockB, '--identity-dir', idB]);
  check('G1: honest bytes restored and re-presented — approval still refused (recovery disabled)',
    !!apprA3 && /recovery-disabled/.test(apprA3.stdout)
    && !fs.existsSync(path.join(outB, 'a3-back.txt')));

  // Revoked sender: A's remaining package presented after revocation.
  const rv = await vaultd(['revoke', 'vault-a', '--socket', sockB, '--identity-dir', idB]);
  await present(sockB, pkgA2, 'a2-back.txt');
  check('G1: revoked sender earns NO candidate',
    !(await candidates(sockB)).some((c) => c.canary === frameOf(pkgA2).canary)
    && !fs.existsSync(path.join(outB, 'a2-back.txt')),
    (rv.stdout || '').trim().split('\n').pop() || '');

  // ================= G5: newline JSON cap ============================
  const logPath = path.join(idB, 'vaultd.log');
  const oversizedCount = () => (fs.readFileSync(logPath, 'utf8').match(/refused: oversized-frame/g) || []).length;
  const over0 = oversizedCount();
  // (a) One COMPLETE line one byte over the cap, newline-terminated:
  // before the fix the newline laundered it into JSON.parse.
  const bigLine = `{"cmd":"status","pad":"${'x'.repeat(1024 * 1024)}"}\n`;
  const gotBig = await new Promise((resolve) => {
    const c = net.createConnection(sockB);
    let buf = '';
    c.on('connect', () => c.write(bigLine));
    c.on('data', (d) => { buf += d; });
    c.on('close', () => resolve(buf));
    c.on('error', () => resolve(buf));
    setTimeout(() => { try { c.destroy(); } catch {} resolve(buf); }, 6000);
  });
  check('G5: a newline-terminated line over the 1 MiB cap is refused pre-parse (no reply, connection dropped)',
    !gotBig.includes('"ok":true') && oversizedCount() > over0,
    `log oversized-frame count ${over0} -> ${oversizedCount()}`);
  // (b) Legal frames first, then an unterminated residual over the
  // cap: the earlier newlines must not exempt the tail.
  const over1 = oversizedCount();
  await new Promise((resolve) => {
    const c = net.createConnection(sockB);
    c.on('connect', () => {
      c.write('{"cmd":"status"}\n');
      const chunk = Buffer.alloc(600 * 1024, 0x61);
      c.write(chunk); c.write(chunk); // 1.2 MB, no newline, ever
    });
    c.on('close', () => resolve());
    c.on('error', () => resolve());
    setTimeout(() => { try { c.destroy(); } catch {} resolve(); }, 6000);
  });
  const stAfterG5 = await ownerRpc(sockB, { cmd: 'status' });
  check('G5: residual buffer is capped even after legal newline-terminated frames; daemon unharmed',
    oversizedCount() > over1 && stAfterG5?.ok === true,
    `log oversized-frame count ${over1} -> ${oversizedCount()}`);

  // ================= G6: policy fail-closed (unit) ===================
  const polDir = path.join(tmp, 'pol');
  fs.mkdirSync(polDir, { recursive: true });
  const polFile = path.join(polDir, 'policy.json');
  check('G6: absent policy file yields the built-in defaults',
    loadPolicy(polDir).scan.timeout_s === DEFAULT_POLICY.scan.timeout_s
    && loadPolicy(polDir).scan.repo_critical === 'refuse-all');
  const throwsWith = (content, re) => {
    if (content !== null) fs.writeFileSync(polFile, content);
    try { loadPolicy(polDir); return false; } catch (e) { return re.test(e.message); }
  };
  check('G6: malformed JSON fails closed NAMING the error',
    throwsWith('{not json', /policy-malformed/));
  check('G6: a limit with the wrong type fails closed',
    throwsWith(JSON.stringify({ scan: { timeout_s: '600' } }), /policy-invalid.*scan\.timeout_s/));
  check('G6: a non-finite limit (1e999) fails closed',
    throwsWith('{"scan":{"timeout_s":1e999}}', /policy-invalid/));
  check('G6: an unknown enum value fails closed',
    throwsWith(JSON.stringify({ scan: { repo_critical: 'ignore' } }), /policy-invalid.*repo_critical/));
  check('G6: valid values load — including estate staleness, lane-1\'s drain cap, and unknown future keys',
    (() => {
      fs.writeFileSync(polFile, JSON.stringify({
        scan: { timeout_s: 5 }, estate: { revocation_max_stale: 3 },
        cell: { egress_drain_cap_ms: 1234 }, future: { thing: true },
      }));
      const p = loadPolicy(polDir);
      return p.scan.timeout_s === 5 && p.estate.revocation_max_stale === 3
        && p.cell.egress_drain_cap_ms === 1234;
    })());
  check('G6: tier hour fields accept 0 (reseal_hours: 0 = overdue immediately is a real setting)',
    (() => {
      fs.writeFileSync(polFile, JSON.stringify({ scan: { tiers: { 2: { reseal_hours: 0 } } } }));
      return loadPolicy(polDir).scan.tiers[2].reseal_hours === 0;
    })());
  fs.rmSync(polFile, { force: true });
  fs.mkdirSync(polFile); // a directory where the file belongs: EISDIR, not ENOENT
  check('G6: an unreadable policy (EISDIR) fails closed instead of defaulting',
    throwsWith(null, /policy-unreadable/));
  fs.rmdirSync(polFile);

  // ============ G6: policy fail-closed (daemon behavior) ==============
  fs.writeFileSync(path.join(idB, 'policy.json'), '{broken policy');
  const stBadPol = await ownerRpc(sockB, { cmd: 'status' });
  check('G6: a policy broken MID-RUN refuses operations with the named error (daemon stays up)',
    stBadPol?.ok === false && String(stBadPol?.error || '').includes('policy-'),
    JSON.stringify(stBadPol || {}).slice(0, 200));
  fs.rmSync(path.join(idB, 'policy.json'), { force: true });
  const stGoodPol = await ownerRpc(sockB, { cmd: 'status' });
  check('G6: policy removed, the same daemon serves again (defaults are for ABSENT files)',
    stGoodPol?.ok === true);
  const idF = path.join(tmp, 'idF');
  await armor(['identity', '--label', 'vault-f', '--identity-dir', idF]);
  licenseTestSealPermit(idF); // a licensed copy holds a seal permit
  fs.writeFileSync(path.join(idF, 'policy.json'), '{broken from birth');
  const daemonF = await startDaemon(path.join(tmp, 'f.sock'), path.join(tmp, 'outF'), idF);
  check('G6: a daemon born with a malformed policy never reports healthy',
    daemonF.up === false);
  await stopDaemon(daemonF);

  // ================= G7: identity migration atomicity ================
  const idG = path.join(tmp, 'idG');
  await armor(['identity', '--label', 'vault-g', '--identity-dir', idG]);
  licenseTestSealPermit(idG); // a licensed copy holds a seal permit
  const gFile = path.join(idG, 'identity.json');
  const gDoc = JSON.parse(fs.readFileSync(gFile, 'utf8'));
  const gSealFp = crypto.createHash('sha256').update(Buffer.from(gDoc.seal_pub, 'base64url')).digest('hex');
  const gSignFp = crypto.createHash('sha256').update(Buffer.from(gDoc.sign_pub, 'base64url')).digest('hex');
  // Strip to a pre-v4, pre-tag identity: no PQ keys, no integrity tag.
  delete gDoc.kem_pub; delete gDoc.kem_priv; delete gDoc.mldsa_pub; delete gDoc.mldsa_priv;
  delete gDoc.integrity;
  const strippedBytes = JSON.stringify(gDoc, null, 2);
  fs.writeFileSync(gFile, strippedBytes, { mode: 0o600 });
  const gLoaded = loadIdentity(idG);
  check('G7: migration adds PQ keys IN PLACE — classical fingerprints untouched',
    gLoaded.sealFp === gSealFp && gLoaded.signFp === gSignFp && !!gLoaded.kemFp && !!gLoaded.mldsaFp);
  const gBackup = `${gFile}.pre-migration-backup`;
  check('G7: a verified pre-migration backup is retained, byte-identical to the pre-migration file',
    fs.existsSync(gBackup) && fs.readFileSync(gBackup, 'utf8') === strippedBytes);
  const gAfter = JSON.parse(fs.readFileSync(gFile, 'utf8'));
  check('G7: the migrated file on disk is complete (PQ keys + integrity tag)',
    !!gAfter.kem_pub && !!gAfter.mldsa_pub && typeof gAfter.integrity === 'string');
  loadIdentity(idG); // second load: no re-migration, backup untouched
  check('G7: the backup is never overwritten by a later load',
    fs.readFileSync(gBackup, 'utf8') === strippedBytes);
  fs.writeFileSync(`${gFile}.tmp-999999-deadbeef`, 'torn partial write from a crashed process');
  let gOk = true;
  try { loadIdentity(idG); } catch { gOk = false; }
  check('G7: a corrupt leftover tmp file beside the identity changes nothing',
    gOk);

  // ================= G8: outbox corruption ===========================
  const sumC1 = outboxSummary(idC);
  check('G8: one bad line deletes NOTHING — all three of C\'s queued entries survive',
    sumC1.count === 3 && sumC1.corrupt_lines === 1,
    JSON.stringify(sumC1));
  check('G8: the bad line is quarantined verbatim and the original file preserved',
    fs.existsSync(path.join(idC, 'registry-outbox.quarantine.jsonl'))
    && fs.readFileSync(path.join(idC, 'registry-outbox.quarantine.jsonl'), 'utf8').includes('GARBAGE')
    && fs.readdirSync(idC).some((f) => f.startsWith('registry-outbox.jsonl.corrupt-')));
  const liveOutbox = fs.readFileSync(path.join(idC, 'registry-outbox.jsonl'), 'utf8');
  check('G8: the live outbox was rewritten with only the valid entries (reported once, not per read)',
    liveOutbox.trim().split('\n').length === 3 && outboxSummary(idC).corrupt_lines === 0);
  const stB8 = await ownerRpc(sockB, { cmd: 'status' });
  check('G8: corruption does not leak into another store\'s status (B clean)',
    stB8?.outbox_quarantined_total === 0);

  // ============ G3: staged-state recovery at restart =================
  // PR #6 disabled recovery adoption, so pkgA is no longer a committed
  // return. Make a genuinely committed one: C seals to B (registered),
  // B's owner approves it, and that canary's return is consumed.
  const pG3 = path.join(tmp, 'g3-committed.txt');
  fs.writeFileSync(pG3, 'g3 committed return\n');
  await armor(['wrap', pG3, '--to', 'vault-b', '--identity-dir', idC, '--register-socket', sockB]);
  const g3Present = present(sockB, `${pG3}.scripture`, 'g3-back.txt');
  let g3Pend = null;
  for (let i = 0; i < 60 && !g3Pend; i++) {
    await sleep(150);
    const pl = await ownerRpc(sockB, { cmd: 'pending' });
    g3Pend = (pl?.pending || []).find((e) => e.canary === frameOf(`${pG3}.scripture`).canary) || null;
  }
  if (g3Pend) await ownerRpc(sockB, { cmd: 'approve', id: g3Pend.id });
  const g3Msgs = await g3Present;
  check('G3 setup: a registered package returns normally (committed return)',
    g3Msgs[g3Msgs.length - 1]?.state === 'unwrapped', JSON.stringify(g3Msgs[g3Msgs.length - 1] || {}).slice(0, 200));
  const canaryDone = frameOf(`${pG3}.scripture`).canary;
  const returningDirB = path.join(idB, 'returning');
  fs.mkdirSync(returningDirB, { recursive: true });
  // Committed-but-unpublished: registry says returned, staging holds
  // the plaintext, destination absent -> restart must publish.
  fs.writeFileSync(path.join(outB, '.returning-staged-tmp'), dA, { mode: 0o600 });
  fs.writeFileSync(path.join(returningDirB, `${canaryDone}.json`), JSON.stringify({
    v: 1, canary: canaryDone, via: 'unwrap', dest: 'late-copy.bin', tmp: '.returning-staged-tmp',
    sha256: sha(dA), digest: 'test', at: new Date().toISOString(), state: 'prepared',
  }, null, 2), { mode: 0o600 });
  // Never-committed: no registry entry, staging holds plaintext that
  // must NOT survive -> restart must destroy it.
  const deadCanary = 'deadbeef'.repeat(8);
  fs.writeFileSync(path.join(outB, '.returning-dead-tmp'), 'plaintext that was never committed', { mode: 0o600 });
  fs.writeFileSync(path.join(returningDirB, `${deadCanary}.json`), JSON.stringify({
    v: 1, canary: deadCanary, via: 'unwrap', dest: 'never.bin', tmp: '.returning-dead-tmp',
    sha256: '00', digest: 'test', at: new Date().toISOString(), state: 'prepared',
  }, null, 2), { mode: 0o600 });
  await stopDaemon(daemonB); daemonB = null;
  daemonB = await startDaemon(sockB, outB, idB);
  const logAfter = fs.readFileSync(logPath, 'utf8');
  check('G3: restart publishes a committed-but-unpublished return',
    daemonB.up && fs.existsSync(path.join(outB, 'late-copy.bin'))
    && sha(fs.readFileSync(path.join(outB, 'late-copy.bin'))) === sha(dA)
    && logAfter.includes('published-after-restart'));
  check('G3: restart destroys staging for a return whose consumption never committed',
    !fs.existsSync(path.join(outB, '.returning-dead-tmp'))
    && !fs.existsSync(path.join(outB, 'never.bin'))
    && logAfter.includes('discarded-uncommitted'));
  check('G3: both transaction records are resolved and removed at restart',
    !fs.readdirSync(returningDirB).some((f) => f.endsWith('.json')));

  // ================= G13: standalone opener wording ==================
  const soOut = path.join(tmp, 'standalone-out.txt');
  const so1 = await run(NODE, [STANDALONE, pkgA, '--identity-dir', idB, '--out', soOut]);
  check('G13: standalone --out mode states what its verification proves and what it bypasses',
    so1.code === 0 && so1.stderr.includes('SELF-CONSISTENT')
    && so1.stderr.includes('bypasses the daemon registry')
    && sha(fs.readFileSync(soOut)) === sha(dA),
    so1.stderr.trim().split('\n').pop() || '');
  const so2 = await run(NODE, [STANDALONE, pkgA, '--identity-dir', idB]);
  check('G13: standalone stdout mode carries the same note on stderr, plaintext intact on stdout',
    so2.code === 0 && so2.stderr.includes('SELF-CONSISTENT') && sha(Buffer.from(so2.stdout)) === sha(dA));

  await stopDaemon(daemonB); daemonB = null;

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) {
    console.log(`FAILED: ${failed.map((f) => f.name).join('; ')}`);
    console.log(`artifacts kept for inspection: ${tmp}`);
    process.exit(1);
  }
  console.log('ALL CODEX-GAP TESTS PASSED');
}

main().catch((e) => { console.error(e); process.exit(1); });
