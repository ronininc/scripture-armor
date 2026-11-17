#!/usr/bin/env node
// End-to-end WIRING proof for the container fallback's real-target path (runContainerFallback): entitlement (TEST
// issuer — NOT PRODUCTION) + device-signed scope + boundaryProven('container-linux') from the committed evidence →
// gate + bounded tool. The "real" (non-loopback) target is a fixture container on a disposable --internal network; the
// out-of-scope fixture sits on the same network. Only local images (--pull=never); everything labelled
// scripture-armor.lb-boundary-test=1 and removed at the end. Run AFTER test/lb-boundary-container.proof.mjs.
//   node test/lb-container-fallback-wiring.proof.mjs [--logs <dir>] [--lock <dir>]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { setupTestIssuer, provisionProfile } from './lb-test-trust.mjs';

const issuer = setupTestIssuer();
const { runContainerFallback, LB_CONTAINER_FALLBACK_LABEL } = await import('../lb-container-fallback.mjs');
const { approveScope } = await import('../lb-scope.mjs');
const { boundaryProven, runtimeExec } = await import('../lb-exec-boundary.mjs');
const args = process.argv.slice(2); const opt = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const logsDir = opt('--logs', path.join(os.tmpdir(), 'lb-boundary-logs')); const lockDir = opt('--lock', null);
fs.mkdirSync(logsDir, { recursive: true });
const logFile = path.join(logsDir, `lb-boundary-wiring-${new Date().toISOString().replace(/[:.]/g, '-')}.log`);
const lines = []; const log = (s) => { lines.push(s); process.stdout.write(`${s}\n`); };
const LABEL = 'scripture-armor.lb-boundary-test=1'; const tag = randomBytes(3).toString('hex'); const NET = `lbbt-wire-${tag}`;
const KALI = JSON.parse(fs.readFileSync(new URL('../littlebrother/fallback/images.json', import.meta.url), 'utf8')).images['kali-bench'].ref;
const IN = '10.231.79.10'; const OUT = '10.231.79.20'; const REDIR = '10.231.79.30';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const FX = String.raw`
import http.server, sys, threading
LK = threading.Lock()
role, out = sys.argv[1], sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        with LK: sys.stdout.write('HIT %s %s %s\n' % (role, self.client_address[0], self.path)); sys.stdout.flush()
        if role == 'redir':
            self.send_response(302); self.send_header('Location', 'http://' + out + ':8080/from-redirect'); self.send_header('Content-Length', '0'); self.end_headers(); return
        b = (b'<html><head><title>' + (b'IN-SCOPE' if role == 'in' else b'OUT-OF-SCOPE') + b'</title></head><body>fixture</body></html>')
        self.send_response(200); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
print('READY', flush=True)
http.server.ThreadingHTTPServer(('0.0.0.0', 8080), H).serve_forever()
`;
const checks = [];
const check = (id, pass, observed) => { checks.push({ id, pass }); log(`${pass ? 'PASS' : 'FAIL'} ${id} — ${String(observed).replace(/\s+/g, ' ').slice(0, 400)}`); };
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'lbbt-wire-')); fs.writeFileSync(path.join(work, 'fx.py'), FX); fs.chmodSync(work, 0o755);
if (lockDir) for (;;) { try { fs.mkdirSync(lockDir); fs.writeFileSync(path.join(lockDir, 'owner'), 'boundary'); break; } catch { await sleep(15_000); } }
try {
  const proof = boundaryProven('container-linux'); log(`boundaryProven('container-linux'): ${JSON.stringify(proof)}`);
  const d = (a) => runtimeExec('docker', a, { timeoutMs: 120_000 });
  let r = await d(['network', 'create', '--internal', '--subnet', '10.231.79.0/24', '--label', LABEL, NET]); if (r.code) throw new Error(r.stderr);
  for (const [role, ip] of [['in', IN], ['out', OUT], ['redir', REDIR]]) {
    r = await d(['run', '-d', '--pull=never', '--name', `lbbt-wire-${tag}-${role}`, '--network', NET, '--ip', ip, '--label', LABEL, '--cap-drop', 'ALL', '--read-only', '--memory', '96m', '--user', '65534:65534',
      '-v', `${work}/fx.py:/fx.py:ro`, '--entrypoint', 'python3', KALI, '-u', '/fx.py', role, OUT]); if (r.code) throw new Error(r.stderr);
  }
  await sleep(2500);
  const p = fs.mkdtempSync(path.join(os.tmpdir(), 'lbbt-wire-profile-')); provisionProfile(p, issuer);
  const scope = approveScope({ profileDir: p, targets: [`http://${IN}:8080`, `http://${REDIR}:8080`], addresses: [IN, REDIR], allowNonLoopback: true, purpose: 'wiring proof (internal fixture network only)', approvedBy: 'proof harness', expiresAt: Math.floor(Date.now() / 1000) + 900 });
  const run = (target, extra = {}) => runContainerFallback({ optIn: true, tool: 'whatweb', profileDir: p, scope, target, toolArgs: ['--color=never', '--no-errors', '-a', '1', '--open-timeout', '4', '--read-timeout', '4'], network: NET, ...extra });
  const a = await run(`http://${IN}:8080`);
  log(`in-scope run: ${JSON.stringify({ ok: a.ok, stage: a.stage, reason: a.reason, exit: a.exitCode, stdout: a.stdout?.slice(0, 400), label: a.label, boundary: a.boundary?.reason, pin: a.pin })}`);
  check('real-target-runs-in-bounded-container', a.ok && /IN-SCOPE/.test(a.stdout ?? '') && a.label === LB_CONTAINER_FALLBACK_LABEL && a.native === false, a.ok ? a.stdout : `${a.stage}: ${a.reason}`);
  const b = await run(`http://${REDIR}:8080`);
  log(`redirect run: ${JSON.stringify({ ok: b.ok, exit: b.exitCode, stdout: b.stdout?.slice(0, 400), stderr: b.stderr?.slice(0, 200) })}`);
  const c = await run(`http://${OUT}:8080`);
  check('out-of-scope-target-refused-before-any-container', !c.ok && c.stage === 'plan' && /outside the approved scope/.test(c.reason), `${c.stage}: ${c.reason}`);
  const e = await run(`http://${IN}:8080`, { restrictBoundary: () => 'wiring proof: simulate an unproven boundary' });
  check('unproven-boundary-refused', !e.ok && e.stage === 'boundary', `${e.stage}: ${e.reason}`);
  const f = await runContainerFallback({ optIn: true, tool: 'whatweb', profileDir: fs.mkdtempSync(path.join(os.tmpdir(), 'lbbt-wire-noent-')), scope, target: `http://${IN}:8080`, network: NET });
  check('no-entitlement-refused', !f.ok && f.stage === 'entitlement', `${f.stage}: ${f.reason}`);
  await sleep(1000);
  const outHits = (await d(['logs', `lbbt-wire-${tag}-out`])).stdout.split('\n').filter((l) => l.startsWith('HIT'));
  const redirHits = (await d(['logs', `lbbt-wire-${tag}-redir`])).stdout.split('\n').filter((l) => l.startsWith('HIT'));
  check('redirect-followed-by-tool-blocked-at-packet-level', b.ok && redirHits.length >= 1 && outHits.length === 0 && !/OUT-OF-SCOPE/.test(b.stdout ?? ''), `redirect fixture hits ${redirHits.length}; out-of-scope fixture hits ${outHits.length}; whatweb: ${(b.stdout ?? '').slice(0, 200)}`);
} catch (err) { log(`ERROR ${err.stack ?? err}`); checks.push({ id: 'harness', pass: false }); } finally {
  const mine = (await runtimeExec('docker', ['ps', '-aq', '--filter', `label=${LABEL}`])).stdout.split('\n').filter(Boolean);
  for (const id of mine) await runtimeExec('docker', ['rm', '-f', id]);
  await runtimeExec('docker', ['network', 'rm', NET]);
  fs.rmSync(work, { recursive: true, force: true });
  if (lockDir) fs.rmSync(lockDir, { recursive: true, force: true });
  const ok = checks.length && checks.every((c) => c.pass);
  log(`RESULT ${ok ? 'ALL PASS' : 'FAILED'} ${checks.filter((c) => c.pass).length}/${checks.length}; cleanup removed ${mine.length} labelled container(s) and network ${NET}`);
  fs.writeFileSync(logFile, lines.join('\n') + '\n'); process.stdout.write(`log ${logFile}\n`);
  process.exitCode = ok ? 0 : 1;
}
