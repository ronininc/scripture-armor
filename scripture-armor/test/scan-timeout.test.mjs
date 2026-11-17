// A timed-out scan must not hang: the analyzer wrapper's children (Ghidra's Java) hold the pipes open, so the timeout
// must kill the whole process group. Reproduces the supply-gate finding with a shell wrapper + long-lived grandchild.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnWithTimeout } from '../scan.mjs';
test('timeout kills the whole process group, including a grandchild holding stdout', { skip: process.platform === 'win32' && 'POSIX process groups' }, async () => {
  const t0 = Date.now();
  const r = await spawnWithTimeout('/bin/sh', ['-c', 'sleep 30 & echo started; wait'], { timeoutMs: 800, env: { PATH: '/usr/bin:/bin' } });
  const ms = Date.now() - t0;
  assert.equal(r.timedOut, true); assert.match(r.out, /started/);
  assert.ok(ms < 5000, `returned after ${ms} ms (a hang means the grandchild kept the pipe open)`);
  const { execFileSync } = await import('node:child_process');
  let left = ''; try { left = execFileSync('/usr/bin/pgrep', ['-f', 'sleep 30'], { encoding: 'utf8' }); } catch {}
  assert.equal(left.trim(), '', 'the grandchild must be gone');
});
