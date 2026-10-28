#!/usr/bin/env node
// test/approver-stub.mjs — TEST-ONLY stand-in for approverd.mjs.
//
// The real approver accepts each TOTP time-step once (≈1 owner act per
// 30 s) and is meant to run under a separate OS account; the daemon
// suites perform dozens of owner acts per minute as one user. This stub
// speaks the same socket protocol (verify / witness / ping) and approves
// every act (reporting a time-step counter for each), so the suites exercise the daemon's real approval path
// (vaultd still calls out and still refuses when the approver says no or
// is unreachable). It is never shipped (not in package.json "files"),
// never started by any production code, and the real approver's
// replay / lockout / account-boundary behaviour stays covered by
// run-tests-approval-hardening.mjs, which uses the real approverd.mjs.
import fs from 'node:fs';
import net from 'node:net';
const sock = process.argv[2];
if (!sock) { console.error('usage: approver-stub.mjs <socket>'); process.exit(2); }
try { fs.unlinkSync(sock); } catch {}
// Explicit 6-digit codes map to that time-step counter (so a suite can
// replay a step and watch the daemon's dual-approval check refuse it);
// '000000' is always refused as invalid (so suites can prove the daemon
// obeys an approver refusal); any other request gets a fresh counter
// above the 6-digit range.
let counter = 2_000_000;
const srv = net.createServer((c) => {
  let buf = '';
  c.on('data', (d) => {
    buf += d; const i = buf.indexOf('\n'); if (i < 0) return;
    let req; try { req = JSON.parse(buf.slice(0, i)); } catch { c.end('{"ok":false,"error":"bad-json"}\n'); return; }
    const res = req.cmd === 'verify' && String(req.code ?? '') === '000000' ? { ok: false, error: 'approver-code-invalid' }
      : req.cmd === 'verify' ? { ok: true, counter: /^\d{6}$/.test(String(req.code ?? '')) ? Number(req.code) : ++counter }
      : req.cmd === 'witness' ? { ok: true } : req.cmd === 'ping' ? { ok: true, approver: 'test-stub' }
      : { ok: false, error: 'unknown command' };
    c.end(JSON.stringify(res) + '\n');
  });
  c.on('error', () => {});
});
srv.listen(sock, () => process.stdout.write('stub-ready\n'));
process.on('SIGTERM', () => { try { fs.unlinkSync(sock); } catch {} process.exit(0); });
