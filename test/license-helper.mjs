// test/license-helper.mjs — TEST-ONLY licensing for temporary daemon stores.
//
// PR #6's production gate requires every vault to have an enrolled +
// verified TOTP and (for the free tier) a registered Discord-library
// membership. The daemon suites run against throwaway stores, so this
// helper does exactly what a real owner would do, through the same
// public license.mjs functions and the same owner-channel RPC:
//   1. enrollTotp(store)                      (throwaway secret, kept in memory)
//   2. registerLibraryMember(store, token)    + store/library.token
//   3. after the daemon is up: owner-channel 'license-verify-2fa'
// It adds NO code path to production modules and nothing here can be
// switched on by an env var or flag in a shipped install — it lives only
// under test/ (not in package.json "files") and refuses to touch any
// directory that is not under the OS temp dir.

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { enrollTotp, totpCode, registerLibraryMember, authPath, verifyTotp, evaluateLicense } from '../license.mjs';
import { ownerSocketFor, loadIdentity, writeSealPermit } from '../armor.mjs';

const secrets = new Map();

// Test approver: PR #6 sends every owner act to an approver. Start the
// test-only stub once per suite process (children inherit the env var).
// The approval-hardening suite does not import this helper; it runs the
// real approverd.mjs under a separate account.
if (!process.env.SCRIPTURE_APPROVER_SOCKET) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-approver-stub-'));
  const sock = path.join(dir, 'approver.sock');
  const stub = spawn(process.execPath, [new URL('./approver-stub.mjs', import.meta.url).pathname, sock],
    { stdio: ['ignore', 'ignore', 'inherit'] });
  stub.unref();
  process.on('exit', () => { try { stub.kill('SIGTERM'); } catch {} try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  for (let i = 0; i < 100 && !fs.existsSync(sock); i++) await new Promise((r) => setTimeout(r, 30));
  process.env.SCRIPTURE_APPROVER_SOCKET = sock;
}

function assertTemp(dir) {
  const real = fs.realpathSync(dir);
  const tmp = fs.realpathSync(os.tmpdir());
  if (!real.startsWith(tmp + path.sep)) throw new Error(`license-helper: refusing non-temp store ${dir}`);
  return real;
}

/** Enroll a throwaway TOTP + library membership in a temp store (idempotent). */
export function licenseTestStore(storeDir, { approver = false } = {}) {
  const key = assertTemp(storeDir);
  if (secrets.has(key)) return secrets.get(key);
  let auth = null; try { auth = JSON.parse(fs.readFileSync(authPath(storeDir), 'utf8')); } catch { /* none */ }
  if (auth?.totp?.secret_enc) throw new Error(`license-helper: ${storeDir} already enrolled outside the helper`);
  const { secret } = enrollTotp(storeDir, { label: 'test-' + path.basename(storeDir) });
  const tok = 'test-lib-' + crypto.randomBytes(16).toString('hex');
  registerLibraryMember(storeDir, tok, { member_id: 'test-member' });
  fs.writeFileSync(path.join(storeDir, 'library.token'), tok, { mode: 0o600 });
  const rec = { secret, token: tok, approver };
  secrets.set(key, rec);
  return rec;
}

/**
 * A seal permit for a temp store that seals without ever running a daemon
 * (a sender-only copy). It is earned the way the daemon earns it: the
 * store is licensed, its TOTP is verified, the license evaluates as
 * allowed — only then is the permit written.
 */
export function licenseTestSealPermit(storeDir) {
  const rec = licenseTestStore(storeDir);
  const v = verifyTotp(storeDir, totpCode(rec.secret));
  if (!v.ok) throw new Error(`license-helper: TOTP verify failed for ${storeDir}`);
  const st = evaluateLicense({ storeDir, env: { SCRIPTURE_LIBRARY_TOKEN: rec.token }, streamDiscord: false });
  if (st.state !== 'noncommercial-free') throw new Error(`license-helper: ${storeDir} is not licensed (${st.state})`);
  const me = loadIdentity(storeDir);
  if (!me) throw new Error(`license-helper: no identity in ${storeDir}`);
  return writeSealPermit(storeDir, me, { licenseState: st.state });
}

function rpc(sock, obj, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const c = net.createConnection(sock);
    let buf = '';
    const t = setTimeout(() => { c.destroy(); resolve({ ok: false, error: 'timeout' }); }, timeoutMs);
    c.on('connect', () => c.write(JSON.stringify(obj) + '\n'));
    c.on('data', (d) => {
      buf += d;
      const i = buf.indexOf('\n');
      if (i >= 0) { clearTimeout(t); c.end(); try { resolve(JSON.parse(buf.slice(0, i))); } catch { resolve({ ok: false, error: 'bad-json' }); } }
    });
    c.on('error', (e) => { clearTimeout(t); resolve({ ok: false, error: e.message }); });
  });
}

/** Verify the store's throwaway TOTP against a running daemon's owner channel. */
export async function licenseTestDaemon(sock, storeDir) {
  const rec = secrets.get(assertTemp(storeDir)) || licenseTestStore(storeDir);
  const osock = ownerSocketFor(sock);
  for (let i = 0; i < 50 && !fs.existsSync(osock); i++) await new Promise((r) => setTimeout(r, 100));
  const r = await rpc(osock, { cmd: 'license-verify-2fa', code: totpCode(rec.secret) });
  if (!r.ok) throw new Error(`license-helper: verify failed for ${storeDir}: ${JSON.stringify(r).slice(0, 200)}`);
  return r;
}

// Approver codes for dual-approval tests: each call is a later "time step"
// than the last (the stub maps a 6-digit code to its counter).
let nextStep = 100000;
export function nextApproverCode() { return String(++nextStep); }
