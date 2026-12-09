// SOFT cell must not be a chroot. A payload that tries the classic
// chroot/chdir escape, or reads a host sentinel, stays inside the pivot root.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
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
  if (!soft.available) { t.skip('SOFT cell substrate unavailable: ' + soft.missing.join(', ')); return; }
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
