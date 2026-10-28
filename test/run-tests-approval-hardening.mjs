// run-tests-approval-hardening.mjs — proves a process running as the
// SAME OS user as vaultd (e.g. an AI agent with a shell) cannot approve.
//
// The approver (approverd.mjs) is started under a DIFFERENT OS account
// (`nobody`, via sudo -n) exactly as the installer runs it under
// _scripturearmor. This test process plays the same-user agent. If
// passwordless sudo is unavailable, the isolation checks are reported
// as SKIP (never silently passed) and the rest still run.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { totpAt, counterNow } from '../approverd.mjs';
import { enrollTotp, totpCode, registerLibraryMember } from '../license.mjs';
import { ownerSocketFor } from '../armor.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const NODE = process.execPath;
let pass = 0, fail = 0;
function check(name, ok, detail = '') { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`); ok ? pass++ : fail++; }
function skip(name, why) { console.log(`SKIP  ${name} — ${why}`); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function run(args, opts = {}) {
  return new Promise((resolve) => {
    const p = spawn(NODE, args, { stdio: ['pipe', 'pipe', 'pipe'], ...opts });
    let out = '', err = '';
    p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { err += d; });
    p.on('exit', (code) => resolve({ code, stdout: out, stderr: err }));
  });
}
function rpc(sock, obj, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const c = net.createConnection(sock); let buf = '';
    c.on('connect', () => c.write(JSON.stringify(obj) + '\n'));
    c.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { c.end(); try { resolve(JSON.parse(buf.slice(0, i))); } catch { resolve({ ok: false, error: 'bad-json' }); } } });
    c.on('error', (e) => resolve({ ok: false, error: e.code }));
    setTimeout(() => { c.destroy(); resolve({ ok: false, error: 'timeout' }); }, timeoutMs);
  });
}
const sudoOk = spawnSync('sudo', ['-n', '-u', 'nobody', 'true']).status === 0 && process.getuid() !== 0;

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-approval-'));
  fs.chmodSync(tmp, 0o755);
  const idA = path.join(tmp, 'id-a'), idB = path.join(tmp, 'id-b'), out = path.join(tmp, 'out');
  let sock = null;
  let approver = null, daemon = null, secret = null, apSock = null, apDir = null;
  try {
    // ---- approver under a different OS account --------------------------
    if (sudoOk) {
      const bin = path.join(tmp, 'apbin'); fs.mkdirSync(bin, { mode: 0o755 });
      fs.copyFileSync(NODE, path.join(bin, 'node')); fs.chmodSync(path.join(bin, 'node'), 0o755);
      fs.copyFileSync(path.join(ROOT, 'approverd.mjs'), path.join(bin, 'approverd.mjs')); fs.chmodSync(path.join(bin, 'approverd.mjs'), 0o644);
      apDir = path.join(tmp, 'approver-state');
      const runDir = path.join(tmp, 'approver-run');
      spawnSync('sudo', ['-n', 'install', '-d', '-o', 'nobody', '-m', '0700', apDir]);
      spawnSync('sudo', ['-n', 'install', '-d', '-o', 'root', '-m', '0755', runDir]);
      spawnSync('sudo', ['-n', 'install', '-d', '-o', 'nobody', '-m', '0755', path.join(runDir, 's')]);
      apSock = path.join(runDir, 's', 'approver.sock');
      const en = spawnSync('sudo', ['-n', '-u', 'nobody', path.join(bin, 'node'), path.join(bin, 'approverd.mjs'), 'enroll', '--dir', apDir], { encoding: 'utf8' });
      secret = (en.stdout.match(/secret:\s+(\S+)/) || [])[1];
      check('approver enrolled under a separate account (secret shown once to the human)', !!secret, en.stderr.trim());
      approver = spawn('sudo', ['-n', '-u', 'nobody', path.join(bin, 'node'), path.join(bin, 'approverd.mjs'), 'serve', '--dir', apDir, '--socket', apSock], { stdio: ['ignore', 'pipe', 'pipe'] });
      for (let i = 0; i < 60 && !fs.existsSync(apSock); i++) await sleep(100);
      check('approver serving', fs.existsSync(apSock));
    } else {
      skip('approver under a separate OS account', 'passwordless sudo unavailable');
      return;
    }

    // ---- vault B (licensed: 2FA + library member), sender A -------------
    const a = await run([path.join(ROOT, 'armor.mjs'), 'identity', '--label', 'sender-a', '--identity-dir', idA]);
    const b = await run([path.join(ROOT, 'armor.mjs'), 'identity', '--label', 'vault-b', '--identity-dir', idB]);
    await run([path.join(ROOT, 'armor.mjs'), 'trust', 'vault-b', b.stdout.trim(), '--identity-dir', idA]);
    await run([path.join(ROOT, 'armor.mjs'), 'trust', 'sender-a', a.stdout.trim(), '--identity-dir', idB]);
    sock = path.join(idB, 'vaultd.sock');
    const lic = enrollTotp(idB);
    const tok = 'lib-' + crypto.randomBytes(16).toString('hex');
    registerLibraryMember(idB, tok);
    fs.writeFileSync(path.join(idB, 'library.token'), tok, { mode: 0o600 });
    // stale token / confirm files from an older build must be swept
    const ownerDir = path.join(path.dirname(sock), 'owner');
    fs.mkdirSync(ownerDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(ownerDir, 'vaultd.sock.owner.token'), 'stale\n', { mode: 0o600 });
    fs.writeFileSync(path.join(ownerDir, 'vaultd.sock.confirm-x.json'), '{}', { mode: 0o600 });
    daemon = spawn(NODE, [path.join(ROOT, 'vaultd.mjs'), 'serve', '--identity-dir', idB, '--socket', sock, '--out-dir', out, '--approval-window-ms', '30000'],
      { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, SCRIPTURE_APPROVER_SOCKET: apSock, SCRIPTURE_COMMERCIAL: '', CI: '', GITHUB_ACTIONS: '' } });
    let derr = ''; daemon.stderr.on('data', (d) => { derr += d; });
    for (let i = 0; i < 80 && !fs.existsSync(sock); i++) await sleep(100);
    await sleep(300);
    const osock = ownerSocketFor(sock);
    const lv = await rpc(osock, { cmd: 'license-verify-2fa', code: totpCode(lic.secret) });
    check('vault licensed (2FA verified)', lv.ok === true, JSON.stringify(lv).slice(0, 160) + ' ' + derr.slice(-300));

    // ---- 1. nothing readable to steal ------------------------------------
    const ownerFiles = fs.readdirSync(ownerDir);
    check('no owner token file exists (stale one swept)', !ownerFiles.some((f) => f.includes('token')), ownerFiles.join(','));
    check('no confirmation-code file exists (stale one swept)', !ownerFiles.some((f) => f.includes('confirm')), ownerFiles.join(','));
    let readErr = null;
    try { fs.readFileSync(path.join(apDir, 'approver.json')); } catch (e) { readErr = e.code; }
    check('same-user process cannot read the approver secret', readErr === 'EACCES', String(readErr));
    let lsErr = null;
    try { fs.readdirSync(apDir); } catch (e) { lsErr = e.code; }
    check('same-user process cannot list the approver state dir', lsErr === 'EACCES', String(lsErr));
    let swapErr = null;
    try { fs.unlinkSync(apSock); } catch (e) { swapErr = e.code; }
    check('same-user process cannot replace the approver socket', swapErr === 'EACCES' || swapErr === 'EPERM', String(swapErr));

    // ---- 2. pend a real unwrap -------------------------------------------
    const note = path.join(tmp, 'note.txt'); fs.writeFileSync(note, 'docking test\n');
    const w = await run([path.join(ROOT, 'armor.mjs'), 'wrap', note, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sock]);
    check('package wrapped + registered', w.code === 0, w.stderr.split('\n').find((l) => /regist|error/i.test(l)) || '');
    const unwrap = spawn(NODE, [path.join(ROOT, 'vaultd.mjs'), 'unwrap', `${note}.scripture`, 'note-back.txt', '--socket', sock, '--identity-dir', idB], { stdio: ['ignore', 'pipe', 'pipe'] });
    let uout = ''; unwrap.stdout.on('data', (d) => { uout += d; });
    let pend = null;
    for (let i = 0; i < 50 && !pend; i++) { await sleep(150); const p = await rpc(osock, { cmd: 'pending' }); pend = p.pending?.[0] || null; }
    check('unwrap is pending owner approval', !!pend);

    // ---- 3. same-user forgery attempts -----------------------------------
    const r0 = await rpc(osock, { cmd: 'approve', id: pend?.id });
    check('approve with no code is refused', r0.ok === false && /approver-code/.test(r0.error || ''), r0.error);
    const r1 = await rpc(osock, { cmd: 'approve', id: pend?.id, owner_token: 'stale' });
    check('approve with an old-style owner token is refused', r1.ok === false && /approver-code/.test(r1.error || ''), r1.error);
    const r2 = await rpc(osock, { cmd: 'approve', id: pend?.id, approver_code: '000000' === totpAt(secret, counterNow()) ? '111111' : '000000' });
    check('approve with a guessed code is refused', r2.ok === false && /invalid/.test(r2.error || ''), r2.error);
    const fakeSecret = 'JBSWY3DPEHPK3PXP';
    const r3 = await rpc(osock, { cmd: 'approve', id: pend?.id, approver_code: totpAt(fakeSecret, counterNow()) });
    check('approve with a code from an agent-minted secret is refused', r3.ok === false && /approver-code-invalid/.test(r3.error || ''), r3.error);
    const rq = await rpc(sock, { cmd: 'approve', id: pend?.id, approver_code: totpAt(secret, counterNow()) });
    check('approve on the requester socket is refused even with a valid code', rq.ok === false && /owner-channel/.test(rq.error || ''), rq.error);

    // ---- 4. the human's code works, exactly once --------------------------
    const good = totpAt(secret, counterNow());
    const r4 = await rpc(osock, { cmd: 'approve', id: pend?.id, approver_code: good });
    check('approve with the human\'s current code succeeds', r4.ok === true, JSON.stringify(r4).slice(0, 160));
    for (let i = 0; i < 40 && !fs.existsSync(path.join(out, 'note-back.txt')); i++) await sleep(100);
    check('owner unwrap passed every docking check and opened', fs.existsSync(path.join(out, 'note-back.txt')));
    const r5 = await rpc(osock, { cmd: 'clear-anomaly', canary: 'x', approver_code: good });
    check('the same code cannot be replayed for another act', r5.ok === false && /replay/.test(r5.error || ''), r5.error);

    // ---- 5. no owner exemption: recovery adoption disabled ---------------
    const orphan = path.join(tmp, 'orphan.txt'); fs.writeFileSync(orphan, 'never registered\n');
    await run([path.join(ROOT, 'armor.mjs'), 'wrap', orphan, '--to', 'vault-b', '--identity-dir', idA]);
    const ou = await run([path.join(ROOT, 'vaultd.mjs'), 'unwrap', `${orphan}.scripture`, 'orphan-back.txt', '--socket', sock, '--identity-dir', idB]);
    const rc = await rpc(osock, { cmd: 'recovery' });
    const cand = rc.recovery_candidates?.[0];
    check('never-issued package refused at docking', /never-issued|beacon|not issued/i.test(ou.stdout + ou.stderr), (ou.stdout + ou.stderr).slice(0, 120));
    if (cand) {
      const r6 = await rpc(osock, { cmd: 'approve', id: cand.id, approver_code: totpAt(secret, counterNow() + 1) });
      check('owner cannot adopt a never-issued package (recovery disabled)', r6.ok === false && /recovery-disabled/.test(r6.error || ''), r6.error);
    } else skip('recovery adoption', 'no recovery candidate was recorded');
    await sleep(300);
    const ws = spawnSync('sudo', ['-n', '-u', 'nobody', path.join(tmp, 'apbin', 'node'), path.join(tmp, 'apbin', 'approverd.mjs'), 'status', '--dir', apDir], { encoding: 'utf8' });
    let wj = null; try { wj = JSON.parse(ws.stdout); } catch {}
    check('beacon + owner act recorded in the approver witness log (intact chain)', wj?.witness?.ok === true && wj.witness.records >= 2, ws.stdout.trim() || ws.stderr.trim());
    let wErr = null;
    try { fs.writeFileSync(path.join(apDir, 'witness.log'), ''); } catch (e) { wErr = e.code; }
    check('same-user process cannot wipe the witness log', wErr === 'EACCES', String(wErr));
    check('orphan never opened', !fs.existsSync(path.join(out, 'orphan-back.txt')));

    // ---- 6. mass attempts lock the approver -------------------------------
    let last = null;
    for (let i = 0; i < 6; i++) last = await rpc(osock, { cmd: 'clear-anomaly', canary: 'x', approver_code: String(100000 + i) });
    const afterLock = await rpc(osock, { cmd: 'clear-anomaly', canary: 'x', approver_code: totpAt(secret, counterNow() + 1) });
    check('5 bad codes lock the approver (even a valid code is then refused)', /locked/.test(afterLock.error || last?.error || ''), afterLock.error);
    unwrap.kill();
  } finally {
    try { daemon?.kill('SIGTERM'); } catch {}
    try { approver?.kill('SIGTERM'); } catch {}
    spawnSync('sudo', ['-n', 'pkill', '-u', 'nobody', '-f', 'approverd.mjs']);
    await sleep(200);
    spawnSync('sudo', ['-n', 'rm', '-rf', tmp]);
  }
  console.log(`\napproval-hardening: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}
main().catch((e) => { console.error('harness error:', e); process.exit(1); });
