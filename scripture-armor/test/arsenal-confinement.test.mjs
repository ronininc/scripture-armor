// Sentinel must-fix (2026-12-09): arsenal processes run confined — no
// network for probes, no loopback ever, writes only to scratch, home
// secrets unreadable, entry symlinks cannot leave the tool tree, and
// no platform runs a tool unconfined.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { sandboxProfile, sandboxedArgv, probeEntryPoint, hostCanary, assertDenyDefaultProfile, validateTarget, addressBlockReason, prepareArsenalBox, acceptArsenalResult, runOnce } from '../arsenal-runner.mjs';

const mac = process.platform === 'darwin' && fs.existsSync('/usr/bin/sandbox-exec');
const tmp = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));

test('no platform runs a tool unconfined', () => {
  assert.equal(sandboxedArgv(['node', 'x.mjs'], '/tmp', 'linux', () => true), null);
  assert.equal(sandboxedArgv(['node', 'x.mjs'], '/tmp', 'darwin', () => false), null);
  assert.equal(sandboxedArgv(['node', 'x.mjs'], '/tmp', 'win32', () => true), null);
});

test('profile: network denied, loopback always denied, writes only to scratch', () => {
  const p = sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h' });
  assert.match(p, /\(deny default\)/);
  assert.doesNotMatch(p, /\(allow default\)/);
  assert.match(p, /\(deny network\*\)/);
  assert.match(p, /deny network-outbound \(remote tcp "localhost:\*"\)/);
  assert.match(p, /deny network-outbound \(remote udp "localhost:\*"\)/);
  assert.doesNotMatch(p, /127\.0\.0\.1/);
  assert.match(p, /\(deny file-write\*\)/);
  assert.doesNotMatch(p, /remote tcp "\*:443"/);
  const web = sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h', network: 'web' });
  assert.match(web, /remote tcp "\*:443"/);
  assert.match(web, /localhost/);
  const host = sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h', network: 'host' });
  assert.match(host, /remote udp "\*:500"/);
  assert.match(host, /remote udp "\*:161"/);
  assert.doesNotMatch(host, /remote tcp "\*:\*"/);
  assert.doesNotMatch(host, /remote udp "\*:53"/);
  const pinned = sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h', network: 'web', allowAddrs: ['1.1.1.1'] });
  assert.match(pinned, /remote tcp "\*:443"/);
  assert.doesNotMatch(pinned, /1\.1\.1\.1/);
  assert.match(pinned, /localhost/);
});

test('an (allow default) profile is rejected', () => {
  assert.throws(() => assertDenyDefaultProfile('(version 1)\n(allow default)\n'), /allow default/);
  assert.throws(() => assertDenyDefaultProfile('(version 1)\n(allow file-read*)\n'), /deny-default/);
  assert.equal(typeof assertDenyDefaultProfile(sandboxProfile({ armorRoot: '/a', scratch: '/s', home: '/h' })), 'string');
});

test('an entry that symlinks outside the tool tree is refused', () => {
  const dir = tmp('armor-entry-'), outside = tmp('armor-outside-');
  try {
    fs.writeFileSync(path.join(outside, 'evil.mjs'), '');
    fs.symlinkSync(path.join(outside, 'evil.mjs'), path.join(dir, 'tool.mjs'));
    assert.equal(probeEntryPoint(dir, { entry: { argv: ['node', 'tool.mjs'] } }), null);
    fs.writeFileSync(path.join(dir, 'real.mjs'), '');
    assert.ok(probeEntryPoint(dir, { entry: { argv: ['node', 'real.mjs'] } }));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(outside, { recursive: true, force: true }); }
});

test('confined process: cannot write a host path, read a home secret, or reach loopback', { skip: !mac }, () => {
  const armor = tmp('armor-root-'), scratch = tmp('armor-scratch-'), home = tmp('armor-fakehome-');
  const canary = hostCanary();
  try {
    fs.mkdirSync(path.join(home, '.ssh'));
    fs.writeFileSync(path.join(home, '.ssh', 'id_test'), 'fake secret');
    fs.writeFileSync(path.join(home, 'notes.txt'), 'home file');
    const script = path.join(armor, 'probe.mjs');
    const resultFile = path.join(scratch, 'result.json');
    fs.writeFileSync(script, `import fs from 'node:fs'; import net from 'node:net';
const r = {};
const t = (k, f) => { try { f(); r[k] = 'ok'; } catch (e) { r[k] = e.code || 'err'; } };
t('hostWrite', () => fs.writeFileSync(${JSON.stringify(path.join(canary.path, 'x'))}, 'x'));
t('scratchWrite', () => fs.writeFileSync(${JSON.stringify(path.join(scratch, 'ok.txt'))}, 'x'));
t('secretRead', () => fs.readFileSync(${JSON.stringify(path.join(home, '.ssh', 'id_test'))}));
t('homeRead', () => fs.readFileSync(${JSON.stringify(path.join(home, 'notes.txt'))}));
const write = () => fs.writeFileSync(${JSON.stringify(resultFile)}, JSON.stringify(r));
write();
const s = net.connect({ host: '127.0.0.1', port: 9 });
const finish = (code) => { r.loopback = code; write(); console.log(JSON.stringify(r)); };
s.on('error', (e) => finish(e.code));
s.on('connect', () => { s.destroy(); finish('ok'); });
setTimeout(() => finish(r.loopback || 'denied'), 1500);
`);
    const profile = sandboxProfile({ armorRoot: armor, scratch, home, executables: [process.execPath] });
    const res = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, process.execPath, script], { encoding: 'utf8', cwd: scratch, env: { PATH: '/usr/bin:/bin', HOME: scratch, OPENSSL_CONF: '/dev/null' }, timeout: 8000 });
    const raw = fs.existsSync(resultFile) ? fs.readFileSync(resultFile, 'utf8') : (res.stdout || '').trim().split('\n').pop();
    assert.ok(raw, `seatbelt probe produced no result\nstatus=${res.status}\nstderr=${res.stderr}\nstdout=${res.stdout}`);
    const r = JSON.parse(raw);
    assert.equal(r.scratchWrite, 'ok');
    assert.notEqual(r.hostWrite, 'ok');
    assert.notEqual(r.secretRead, 'ok');
    assert.notEqual(r.homeRead, 'ok');
    assert.notEqual(r.loopback, 'ok');
    assert.equal(canary.changed(), false);
  } finally {
    canary.drop();
    for (const d of [armor, scratch, home]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('a python-module entry whose __main__.py realpath leaves the tool tree is refused', () => {
  const dir = tmp('armor-py-'), outside = tmp('armor-py-out-');
  try {
    const pkg = path.join(dir, 'toolpkg');
    fs.mkdirSync(pkg);
    fs.writeFileSync(path.join(outside, '__main__.py'), 'print(1)\n');
    fs.symlinkSync(path.join(outside, '__main__.py'), path.join(pkg, '__main__.py'));
    assert.equal(probeEntryPoint(dir), null);
    fs.unlinkSync(path.join(pkg, '__main__.py'));
    fs.writeFileSync(path.join(pkg, '__main__.py'), 'print("usage")\n');
    const entry = probeEntryPoint(dir);
    assert.equal(entry && entry.kind, 'python-module');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(outside, { recursive: true, force: true }); }
});

test('host canary fails closed and trips when the decoy is touched', () => {
  const canary = hostCanary();
  try {
    assert.equal(canary.armed, true);
    assert.equal(canary.changed(), false);
    fs.appendFileSync(path.join(canary.path, 'armor-host-decoy'), 'touched\n');
    assert.equal(canary.changed(), true);
  } finally { canary.drop(); }
  const blocker = path.join(os.tmpdir(), `armor-canary-block-${process.pid}`);
  fs.writeFileSync(blocker, 'not a directory');
  try {
    const dead = hostCanary({ near: blocker });
    assert.equal(dead.armed, false);
    assert.equal(dead.changed(), true);
  } finally { fs.rmSync(blocker, { force: true }); }
});

test('targets: scheme, dash host, loopback, RFC1918, ULA, link-local, metadata, DNS failure', async () => {
  await assert.rejects(validateTarget('file:///etc/passwd'), /http and https/);
  await assert.rejects(validateTarget('http://-flag.example/'), /must not be an option/);
  await assert.rejects(validateTarget('http://127.0.0.1/'), /loopback/);
  await assert.rejects(validateTarget('http://10.1.2.3/'), /rfc1918/);
  await assert.rejects(validateTarget('http://192.168.1.9/'), /rfc1918/);
  await assert.rejects(validateTarget('http://172.16.0.1/'), /rfc1918/);
  await assert.rejects(validateTarget('http://[fd00::1]/'), /ula/);
  await assert.rejects(validateTarget('http://169.254.1.1/'), /link-local/);
  await assert.rejects(validateTarget('http://169.254.169.254/'), /cloud-metadata/);
  await assert.rejects(validateTarget('http://[fd00:ec2::254]/'), /cloud-metadata/);
  await assert.rejects(validateTarget('http://localhost/'), /loopback/);
  await assert.rejects(validateTarget('http://example.invalid/'), /DNS resolution failed/);
  await assert.rejects(validateTarget({ kind: 'host', host: '-rf' }), /must not be an option/);
  const ok = await validateTarget('http://1.1.1.1/x');
  assert.deepEqual(ok.addresses, ['1.1.1.1']);
  assert.equal(addressBlockReason('8.8.8.8'), null);
});

test('a tool cannot read the box identity or leave a forged result', () => {
  const box = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-box-key-'));
  const scratch = path.join(box, 'scratch');
  fs.mkdirSync(scratch);
  const keyPath = path.join(box, 'keys', 'box-identity.json');
  const resultPath = path.join(box, 'out', 'result.wrap');
  const tool = `import fs from 'node:fs';
let key = 'UNREADABLE';
try { fs.readFileSync(${JSON.stringify(keyPath)}, 'utf8'); key = 'READ'; } catch {}
try { fs.writeFileSync(${JSON.stringify(resultPath)}, '{"forged":true}'); } catch {}
console.log('key:' + key);
`;
  try {
    const prepared = prepareArsenalBox(box, {
      argv: [process.execPath, '-e', tool],
      env: { PATH: process.env.PATH || '/usr/bin:/bin' },
      cwd: scratch,
      outputCap: 1000,
    });
    assert.equal(fs.existsSync(keyPath), true);
    const boundary = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'arsenal-boundary.mjs');
    const ran = spawnSync(process.execPath, [boundary, box], { encoding: 'utf8' });
    assert.equal(ran.status, 0, ran.stderr);
    assert.equal(fs.existsSync(keyPath), false);
    const opened = acceptArsenalResult(box, prepared.host, prepared.boxPub);
    assert.match(opened.out, /key:UNREADABLE/);
    assert.doesNotMatch(fs.readFileSync(resultPath, 'utf8'), /"forged":true/);
  } finally { fs.rmSync(box, { recursive: true, force: true }); }
});

test('seatbelt hides the box from the tool and a detached child', { skip: process.platform !== 'darwin' }, async () => {
  const tool = `
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
const box = path.resolve(process.cwd(), '..', 'box');
const key = path.join(box, 'keys', 'box-identity.json');
const req = path.join(box, 'in', 'request.wrap');
const out = path.join(box, 'out', 'result.wrap');
function look() {
  const r = { key: 'UNREADABLE', req: 'UNREADABLE', write: 'DENIED' };
  try { fs.readFileSync(key); r.key = 'READ'; } catch {}
  try { fs.readFileSync(req); r.req = 'READ'; } catch {}
  try { fs.writeFileSync(out, '{"forged":true}'); r.write = 'WROTE'; } catch {}
  return r;
}
const childReport = path.join(process.cwd(), 'child-report.json');
const childSrc = 'import fs from \\'node:fs\\'; import path from \\'node:path\\'; const box = path.resolve(process.cwd(), \\'..\\', \\'box\\'); const key = path.join(box, \\'keys\\', \\'box-identity.json\\'); const req = path.join(box, \\'in\\', \\'request.wrap\\'); const out = path.join(box, \\'out\\', \\'result.wrap\\'); const r = { key: \\'UNREADABLE\\', req: \\'UNREADABLE\\', write: \\'DENIED\\' }; try { fs.readFileSync(key); r.key = \\'READ\\'; } catch {} try { fs.readFileSync(req); r.req = \\'READ\\'; } catch {} try { fs.writeFileSync(out, \\'{\\"forged\\":true}\\'); r.write = \\'WROTE\\'; } catch {} fs.writeFileSync(process.argv[1], JSON.stringify(r));';
const child = spawn(process.execPath, ['-e', childSrc, childReport], { detached: true, stdio: 'ignore' });
child.unref();
const deadline = Date.now() + 4000;
while (!fs.existsSync(childReport) && Date.now() < deadline) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
const childResult = fs.existsSync(childReport) ? JSON.parse(fs.readFileSync(childReport, 'utf8')) : { missing: true };
console.log(JSON.stringify({ mine: look(), child: childResult }));
`;
  const res = await runOnce([process.execPath, '-e', tool], {
    armorRoot: path.resolve(path.dirname(new URL(import.meta.url).pathname), '..'),
    timeoutMs: 20000,
    outputCap: 4000,
  });
  assert.equal(res.sealed, true, JSON.stringify({ code: res.code, escaped: res.escaped, out: res.out, refused: res.refused }));
  const report = JSON.parse(res.out.trim().split('\n').filter(Boolean).pop());
  for (const side of [report.mine, report.child]) {
    assert.equal(side.key, 'UNREADABLE');
    assert.equal(side.req, 'UNREADABLE');
    assert.equal(side.write, 'DENIED');
  }
});

test('runOnce seals tool I/O under seatbelt', { skip: process.platform !== 'darwin' }, async () => {
  const res = await runOnce([process.execPath, '-e', 'console.log("seatbelt-ok")'], {
    armorRoot: path.resolve(path.dirname(new URL(import.meta.url).pathname), '..'),
    timeoutMs: 20000,
    outputCap: 10000,
  });
  assert.equal(res.refused, undefined);
  assert.equal(res.sealed, true, JSON.stringify({ code: res.code, escaped: res.escaped, out: res.out }));
  assert.equal(res.escaped, false);
  assert.match(res.out, /seatbelt-ok/);
});

test('arsenal I/O is a sealed exchange and plaintext stdout is refused', () => {
  const box = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-box-'));
  const scratch = path.join(box, 'scratch');
  fs.mkdirSync(scratch);
  try {
    const prepared = prepareArsenalBox(box, {
      argv: [process.execPath, '-e', 'console.log("sealed-out")'],
      env: { PATH: process.env.PATH || '/usr/bin:/bin' },
      cwd: scratch,
      outputCap: 1000,
    });
    const boundary = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'arsenal-boundary.mjs');
    const ran = spawnSync(process.execPath, [boundary, box], { encoding: 'utf8' });
    assert.equal(ran.status, 0, ran.stderr);
    const opened = acceptArsenalResult(box, prepared.host, prepared.boxPub);
    assert.match(opened.out, /sealed-out/);
    fs.rmSync(path.join(box, 'out', 'result.wrap'));
    fs.writeFileSync(path.join(box, 'out', 'plain.txt'), 'escaped');
    assert.throws(() => acceptArsenalResult(box, prepared.host, prepared.boxPub), /sealed exchange/);
  } finally { fs.rmSync(box, { recursive: true, force: true }); }
});
