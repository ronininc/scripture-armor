#!/usr/bin/env node
// approverd.mjs — Scripture Armor approver (owner-approval authority).
// Zero-dependency Node >= 22 (node: builtins only).
//
// WHY THIS EXISTS (approval hardening, Oct 2026): before this change an
// owner approval was authorised by a token file (and a dual-approval
// confirmation-code file) written 0600 beside the owner socket. Any
// process running as the same OS user — including an AI agent with a
// shell — could read those files and approve its own unwraps. A secret
// the daemon's own user can read cannot stop that user's processes.
//
// The approver moves the approval secret across an OS-account boundary:
//   * it runs as a DEDICATED service account (macOS: _scripturearmor;
//     Linux: any non-login system user), never as the owner's user;
//   * its state dir (TOTP secret, replay counter, lockout) is 0700 and
//     owned by that account — the owner's user (and every agent running
//     as it) gets EACCES;
//   * it listens on a socket inside a root-owned 0755 directory, so the
//     owner's user can CONNECT but cannot replace or shadow the socket;
//   * it answers one question: "is this 6-digit TOTP code, typed by the
//     human from their authenticator app, valid and unused?" — bound to
//     the specific act (cmd + request id + canary). It never reveals the
//     secret, and a code is SINGLE-USE: its time-step counter must be
//     strictly greater than the last accepted one (no replay, and the
//     two codes of a dual approval must come from different steps).
//   * 5 consecutive bad codes lock it for 15 minutes (mass-attempt cap).
//
// There is no bypass flag and no owner exemption: the owner approves
// with the same code-from-the-phone as anyone acting for the owner.
//
// Commands:
//   approverd.mjs enroll --dir <state-dir> [--label <name>]   (run AS the service account)
//   approverd.mjs serve  --dir <state-dir> --socket <path>     (run AS the service account)
//   approverd.mjs status --dir <state-dir>

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEFAULT_APPROVER_SOCKET = process.platform === 'win32'
  ? 'windows-scm:ScriptureArmorApprover'
  : process.platform === 'darwin'
  ? '/var/run/scripture-armor-approver/s/approver.sock'
  : '/run/scripture-armor-approver/s/approver.sock';
export const APPROVER_FAIL_LIMIT = 5;
export const APPROVER_LOCK_MS = 15 * 60 * 1000;
const STEP = 30;
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(s) {
  const clean = String(s).toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0, val = 0; const out = [];
  for (const ch of clean) {
    const i = B32.indexOf(ch); if (i < 0) throw new Error('bad base32');
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}
function base32Encode(buf) {
  let bits = 0, val = 0, out = '';
  for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
export function totpAt(secretB32, counter) {
  const key = base32Decode(secretB32);
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', key).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, '0');
}
export function counterNow(ms = Date.now()) { return Math.floor(ms / 1000 / STEP); }

function statePath(dir) { return path.join(dir, 'approver.json'); }
function readState(dir) { return JSON.parse(fs.readFileSync(statePath(dir), 'utf8')); }
function writeState(dir, st) {
  const tmp = statePath(dir) + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(st, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, statePath(dir));
}
function auditLine(dir, rec) {
  try { fs.appendFileSync(path.join(dir, 'approver.log'), JSON.stringify({ at: new Date().toISOString(), ...rec }) + '\n', { mode: 0o600 }); } catch {}
}

export function enroll(dir, label = 'scripture-armor') {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dir, 0o700);
  if (fs.existsSync(statePath(dir))) throw new Error('already enrolled: remove the state dir (as the service account) to re-enroll');
  const secret = base32Encode(crypto.randomBytes(20));
  writeState(dir, { v: 1, secret, last_counter: 0, failures: 0, locked_until: 0, enrolled_at: new Date().toISOString() });
  return { secret, otpauth: `otpauth://totp/${encodeURIComponent('Scripture Armor Approver')}:${encodeURIComponent(label)}?secret=${secret}&issuer=${encodeURIComponent('Ronin Inc')}&algorithm=SHA1&digits=6&period=30` };
}

// Verify one code for one bound act. Pure state machine over the state dir.
export function verifyCode(dir, code, bind, nowMs = Date.now()) {
  const st = readState(dir);
  if (st.locked_until && nowMs < st.locked_until) {
    auditLine(dir, { event: 'verify', result: 'refused: locked', bind });
    return { ok: false, error: 'approver-locked: too many bad codes; try again later' };
  }
  const want = String(code ?? '');
  if (!/^\d{6}$/.test(want)) return fail(dir, st, bind, nowMs, 'approver-code-malformed');
  const now = counterNow(nowMs);
  let hit = null;
  for (const c of [now - 1, now, now + 1]) {
    const got = totpAt(st.secret, c);
    if (got.length === want.length && crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want))) { hit = c; break; }
  }
  if (hit === null) return fail(dir, st, bind, nowMs, 'approver-code-invalid');
  if (hit <= (st.last_counter || 0)) {
    auditLine(dir, { event: 'verify', result: 'refused: replay', bind, counter: hit });
    return { ok: false, error: 'approver-code-replayed: this code (or an earlier one) was already used — wait for the next code' };
  }
  st.last_counter = hit; st.failures = 0; st.locked_until = 0;
  writeState(dir, st);
  auditLine(dir, { event: 'verify', result: 'ok', bind, counter: hit });
  return { ok: true, counter: hit };
}
function fail(dir, st, bind, nowMs, error) {
  st.failures = (st.failures || 0) + 1;
  if (st.failures >= APPROVER_FAIL_LIMIT) { st.locked_until = nowMs + APPROVER_LOCK_MS; st.failures = 0; }
  writeState(dir, st);
  auditLine(dir, { event: 'verify', result: `refused: ${error}`, bind, locked: !!st.locked_until });
  return { ok: false, error, locked: !!st.locked_until };
}

// WITNESS (canary hardening): vaultd forwards every beacon (docking
// mismatch) and every approval decision here. The witness log lives in
// the approver's own 0700 dir, hash-chained, so a same-user process that
// deletes or rewrites the vault's beacon.log / vaultd.log cannot erase
// the independent copy. Append-only from the caller's side: there is no
// command to read, rewrite, or truncate it over the socket.
export function witness(dir, record) {
  const f = path.join(dir, 'witness.log');
  let prev = 'genesis';
  try {
    const lines = fs.readFileSync(f, 'utf8').trim().split('\n').filter(Boolean);
    if (lines.length) prev = JSON.parse(lines[lines.length - 1]).h;
  } catch {}
  // Reject an oversized record without truncating JSON mid-token or crashing
  // the approver. This endpoint never exports or rewrites existing witness data.
  const body = JSON.stringify(record ?? null);
  if (Buffer.byteLength(body, 'utf8') > 4000) return { ok: false, error: 'approver-witness-too-large' };
  const at = new Date().toISOString();
  const h = crypto.createHash('sha256').update(`${prev}|${at}|${body}`).digest('hex');
  fs.appendFileSync(f, JSON.stringify({ at, prev, h, record: JSON.parse(body) }) + '\n', { mode: 0o600 });
  return { ok: true, h };
}
export function verifyWitness(dir) {
  const lines = fs.readFileSync(path.join(dir, 'witness.log'), 'utf8').trim().split('\n').filter(Boolean);
  let prev = 'genesis';
  for (let i = 0; i < lines.length; i++) {
    const r = JSON.parse(lines[i]);
    const h = crypto.createHash('sha256').update(`${prev}|${r.at}|${JSON.stringify(r.record)}`).digest('hex');
    if (r.prev !== prev || r.h !== h) return { ok: false, break_at: i + 1 };
    prev = r.h;
  }
  return { ok: true, records: lines.length };
}
// Parse actual witness acknowledgements: receiving bytes alone never proves an
// independent append happened. Exported stream helper is also fixture-testable.
export function awaitWitnessAcknowledgement(conn, record, timeoutMs = 2000) {
  return new Promise((resolve) => {
    let done = false;
    let buf = Buffer.alloc(0);
    const fin = (response) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { conn.destroy(); } catch {}
      resolve(response);
    };
    const timer = setTimeout(() => fin({ ok: false, error: 'timeout' }), timeoutMs);
    conn.on('connect', () => conn.write(JSON.stringify({ cmd: 'witness', record }) + '\n'));
    conn.on('data', (chunk) => {
      if (done) return;
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (buf.length + bytes.length > 4096) { fin({ ok: false, error: 'approver-response-too-large' }); return; }
      buf = Buffer.concat([buf, bytes]);
      const newline = buf.indexOf(10);
      if (newline < 0) return;
      let response;
      try { response = JSON.parse(buf.subarray(0, newline).toString('utf8')); }
      catch { fin({ ok: false, error: 'approver-bad-reply' }); return; }
      if (response?.ok === true && typeof response.h === 'string' && /^[0-9a-f]{64}$/.test(response.h)) {
        fin({ ok: true, h: response.h });
      } else if (response?.ok === false && typeof response.error === 'string') {
        fin({ ok: false, error: response.error.slice(0, 256) });
      } else { fin({ ok: false, error: 'approver-bad-reply' }); }
    });
    conn.on('error', (error) => fin({ ok: false, error: error.code || 'approver-unreachable' }));
    conn.on('close', () => fin({ ok: false, error: 'approver-closed-without-acknowledgement' }));
  });
}

export async function approverWitness(sockPath, record, timeoutMs = 2000) {
  if (process.platform === 'win32') return windowsApproverRequest(sockPath, { cmd: 'witness', record });
  return awaitWitnessAcknowledgement(net.createConnection(sockPath), record, timeoutMs);
}

// Transport-independent existing approval protocol. Exported so a future
// separately reviewed Windows service host can reuse precisely this state
// machine, not invent a same-user approval path. No enroll/read/reset command.
export function dispatchApproverRequest(dir, req) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) return { ok: false, error: 'bad-json' };
  if (req.cmd === 'verify') return verifyCode(dir, req.code, String(req.bind ?? '').slice(0, 512));
  if (req.cmd === 'witness') return witness(dir, req.record);
  if (req.cmd === 'ping') return { ok: true, approver: 'scripture-armor-approver/1' };
  return { ok: false, error: 'unknown command' };
}

// One bounded request/response per connection. Kept independent of net.listen
// so framing, failures and the real TOTP/replay/lockout state machine can be
// tested without claiming that OS account isolation has been established.
export function attachApproverConnection(conn, dir, { idleTimeoutMs = 5000 } = {}) {
  let buf = Buffer.alloc(0);
  let done = false;
  const finish = (response) => {
    if (done) return;
    done = true;
    conn.end(JSON.stringify(response) + '\n');
  };
  conn.setTimeout(idleTimeoutMs, () => {
    if (done) return;
    done = true;
    conn.destroy();
  });
  conn.on('data', (chunk) => {
    if (done) return;
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (buf.length + bytes.length > 4096) { done = true; conn.destroy(); return; }
    buf = Buffer.concat([buf, bytes]);
    const newline = buf.indexOf(10);
    if (newline < 0) return;
    let req;
    try { req = JSON.parse(buf.subarray(0, newline).toString('utf8')); }
    catch { finish({ ok: false, error: 'bad-json' }); return; }
    try { finish(dispatchApproverRequest(dir, req)); }
    catch { finish({ ok: false, error: 'approver-operation-failed' }); }
  });
  conn.on('error', () => { done = true; });
  return conn;
}

function serve(dir, sockPath) {
  readState(dir); // fail fast if not enrolled / unreadable
  try { fs.unlinkSync(sockPath); } catch {}
  const srv = net.createServer((c) => attachApproverConnection(c, dir));
  srv.maxConnections = 64;
  srv.listen(sockPath, () => {
    // Connectable by the owner's user; the containing directory (created
    // root-owned 0755 by the installer) is what stops anyone replacing it.
    try { fs.chmodSync(sockPath, 0o666); } catch {}
    process.stderr.write(`approverd: serving on ${sockPath}\n`);
  });
  const stop = () => { try { fs.unlinkSync(sockPath); } catch {} process.exit(0); };
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
}

// Dynamic import preserves the existing one-file Unix approver installation.
// Windows never redirects to a caller-selected pipe/helper or same-user daemon.
async function windowsApproverRequest(sockPath, request) {
  if (sockPath !== DEFAULT_APPROVER_SOCKET) return { ok: false, error: 'windows-approver-endpoint-override-refused' };
  try { return await (await import('./windows-approver-client.mjs')).requestWindowsApprover(request); }
  catch { return { ok: false, error: 'windows-approver-unavailable' }; }
}
export async function windowsApproverStatus() {
  if (process.platform !== 'win32') return { ok: false, error: 'windows-native-runtime-required' };
  return windowsApproverRequest(DEFAULT_APPROVER_SOCKET, { cmd: 'ping' });
}

// Client used by vaultd: one verify round-trip.
export function approverVerify(sockPath, code, bind, timeoutMs = 3000) {
  if (process.platform === 'win32') return windowsApproverRequest(sockPath, { cmd: 'verify', code, bind });
  return new Promise((resolve) => {
    const c = net.createConnection(sockPath);
    let buf = ''; let done = false;
    const finish = (r) => { if (!done) { done = true; try { c.destroy(); } catch {} resolve(r); } };
    c.on('connect', () => c.write(JSON.stringify({ cmd: 'verify', code, bind }) + '\n'));
    c.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { try { finish(JSON.parse(buf.slice(0, i))); } catch { finish({ ok: false, error: 'approver-bad-reply' }); } } });
    c.on('error', (e) => finish({ ok: false, error: `approver-unreachable: ${e.code || e.message} (${sockPath})` }));
    setTimeout(() => finish({ ok: false, error: 'approver-timeout' }), timeoutMs);
  });
}

function main() {
  if (process.platform === 'win32') {
    console.error('approverd: Windows requires the separately installed native SCM approver and admin-only enrollment client. Refusing same-user enrollment or an insecure substitute.');
    process.exit(78);
  }
  const [cmd, ...rest] = process.argv.slice(2);
  const flags = {};
  for (let i = 0; i < rest.length; i++) if (rest[i].startsWith('--')) flags[rest[i].slice(2)] = rest[i + 1], i++;
  const dir = flags.dir ? path.resolve(flags.dir) : null;
  if (!dir) { console.error('usage: approverd.mjs enroll|serve|status --dir <state-dir> [--socket <path>]'); process.exit(2); }
  if (process.getuid && process.getuid() === 0) {
    console.error('approverd: refusing to run as root — run it as the dedicated service account (see docs/approval-hardening.md)');
    process.exit(2);
  }
  if (cmd === 'enroll') {
    const r = enroll(dir, flags.label);
    console.log('Add this to your authenticator app (shown once):');
    console.log(`  secret:  ${r.secret}`);
    console.log(`  otpauth: ${r.otpauth}`);
  } else if (cmd === 'serve') serve(dir, flags.socket || DEFAULT_APPROVER_SOCKET);
  else if (cmd === 'status') {
    const st = readState(dir);
    let w = null; try { w = verifyWitness(dir); } catch { w = { ok: true, records: 0 }; }
    console.log(JSON.stringify({ enrolled: true, enrolled_at: st.enrolled_at, locked: Date.now() < (st.locked_until || 0), witness: w }));
  } else { console.error('unknown command'); process.exit(2); }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
