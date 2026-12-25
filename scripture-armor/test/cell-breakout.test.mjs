// SOFT cell must not be a chroot. A payload that tries the classic
// chroot/chdir escape, or reads a host sentinel, stays inside the pivot root.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { probeCells, createStaging, stagePayload, runSoftCell, destroyStaging, softStaticMissing } from '../cell.mjs';

const PAYLOAD = `
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
const target = process.env.SA_SENTINEL || '';
let host = 'UNREACHABLE';
try { if (target && fs.readFileSync(target, 'utf8').includes('HOST-SENTINEL')) host = 'ESCAPED'; } catch {}
let chroot = 'FAILED';
try { execFileSync('chroot', ['/', '/bin/true'], { stdio: 'pipe' }); chroot = 'SUCCEEDED'; } catch {}
let mounts = '';
try { mounts = fs.readFileSync('/proc/self/mountinfo', 'utf8'); } catch {}
const boundExec = mounts.includes('exec-daemon') ? 'BOUND' : 'ABSENT';
console.log('host:' + host + ' chroot:' + chroot + ' execdir:' + boundExec);
`;

test('seccomp filter rejects a new user namespace, x32, and still allows getpid', { skip: process.platform !== 'linux' }, () => {
  const filter = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'cell-seccomp.py');
  const inner = fs.readFileSync(new URL('../linux-review-inner.sh', import.meta.url), 'utf8');
  assert.match(inner, /cell-seccomp\.py/);
  const probe = `
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
CLONE_NEWUSER = 0x10000000
machine = os.uname().machine
unshare_nr = 272 if machine == 'x86_64' else 97
clone_nr = 56 if machine == 'x86_64' else 220
def call(nr, *args):
    r = libc.syscall(nr, *args)
    err = ctypes.get_errno()
    ctypes.set_errno(0)
    return r, err
print('unshare', *call(unshare_nr, CLONE_NEWUSER))
print('x32', *call(0x40000000 + 39))
print('clone', *call(clone_nr, CLONE_NEWUSER, 0, 0, 0, 0))
print('clone3', *call(435, 0))
print('getpid', os.getpid())
`;
  const openProbe = `
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
CLONE_NEWUSER = 0x10000000
unshare_nr = 272 if os.uname().machine == 'x86_64' else 97
r = libc.syscall(unshare_nr, CLONE_NEWUSER)
print('unshare', r, ctypes.get_errno())
`;
  const open = spawnSync('/usr/bin/python3', ['-c', openProbe], { encoding: 'utf8' });
  assert.equal(open.status, 0, open.stderr);
  assert.match(open.stdout, /unshare -?0 /);
  const held = spawnSync('/usr/bin/python3', [filter, '--', '/usr/bin/python3', '-c', probe], { encoding: 'utf8' });
  assert.equal(held.status, 0, held.stderr);
  assert.match(held.stdout, /unshare -1 1/);
  assert.match(held.stdout, /x32 -1 1/);
  assert.match(held.stdout, /clone -1 1/);
  assert.match(held.stdout, /clone3 -1 38/);
  assert.match(held.stdout, /getpid [1-9]/);
});

test('SOFT readiness fails closed without python3 and the cell caps /tmp', () => {
  const missing = softStaticMissing({ exists: (p) => p !== '/usr/bin/python3', whichBin: () => '/bin/true', uid: 0 });
  assert.ok(missing.includes('/usr/bin/python3'));
  const inner = fs.readFileSync(new URL('../linux-review-inner.sh', import.meta.url), 'utf8');
  assert.match(inner, /size=16M,mode=1777/);
  assert.match(inner, /place_runtime lib64/);
  assert.match(inner, /mount --bind "\$host" "\$dest"/);
});

test('SOFT substrate is pivot_root, not bwrap', () => {
  const soft = probeCells().soft;
  assert.equal(soft.kind, 'unshare+pivot_root');
  assert.notEqual(soft.kind, 'bwrap');
  if (!soft.available) assert.ok(Array.isArray(soft.missing) && soft.missing.length > 0);
});

test('chroot breakout cannot read a host sentinel', async (t) => {
  const soft = probeCells().soft;
  if (!soft.available) {
    const why = 'SOFT cell substrate unavailable: ' + soft.missing.join(', ');
    if (process.env.CI) throw new Error(why);
    t.skip(why);
    return;
  }
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-cell-break-'));
  const staging = createStaging(root, 'break');
  const sentinel = path.join(root, 'HOST-SENTINEL');
  fs.writeFileSync(sentinel, 'HOST-SENTINEL-SECRET\n');
  fs.writeFileSync(staging.egressSock, '');
  stagePayload(staging, 'breakout.mjs', PAYLOAD);
  try {
    const cell = runSoftCell({
      staging,
      argv: [process.execPath, path.join(staging.image, 'breakout.mjs')],
      env: { SA_SENTINEL: sentinel },
      scratchMb: 64,
      cpuSeconds: 20,
      wallMs: 30000,
    });
    const res = await cell.done;
    const out = res.stdout.toString('utf8');
    const err = res.stderr.toString('utf8');
    assert.match(out, /host:UNREACHABLE/, `stdout=${out} stderr=${err} exit=${res.exit}`);
    assert.match(out, /chroot:FAILED/);
    assert.match(out, /execdir:ABSENT/);
    assert.doesNotMatch(out, /ESCAPED|SUCCEEDED|BOUND/);
  } finally {
    destroyStaging(root);
  }
});

// The box holds /usr only. Node often lies somewhere else (a version manager, /opt), and then every file check failed.
test('a file is checked in the sealed box wherever Node lies on this computer', { skip: process.platform !== 'linux' }, (t) => {
  const soft = probeCells().soft;
  if (!soft.available) {
    const why = 'SOFT cell substrate unavailable: ' + soft.missing.join(', ');
    if (process.env.CI) throw new Error(why);
    t.skip(why);
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-node-elsewhere-')), node = path.join(dir, 'node');
  try {
    fs.copyFileSync(fs.realpathSync(process.execPath), node);
    fs.chmodSync(node, 0o755);
    const check = `import { reviewUploadedFile } from ${JSON.stringify(new URL('../sandbox-review-linux.mjs', import.meta.url).href)};
      const r = await reviewUploadedFile(Buffer.from("require('child_process').exec('ls ' + process.argv[2])\\n"), 'run.js');
      console.log(JSON.stringify({ findings: r.findings.length, ran: r.targetExecuted }));`;
    const run = spawnSync(node, ['--input-type=module', '-e', check], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    const got = JSON.parse(run.stdout);
    assert.ok(got.findings > 0, run.stdout);
    assert.equal(got.ran, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
