// The Linux review box drops to nobody (65534) when that id is mapped.
// Inside a single-id user namespace (`unshare -Ur`) only the caller's id is
// mapped, so the opt-in SCRIPTURE_ARMOR_USERNS_BOX=1 lets the box run as that
// one id. The default path must still refuse. No flag, no box.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { linuxReviewPlan } from '../sandbox-review-linux.mjs';

const MODULE = pathToFileURL(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'sandbox-review-linux.mjs')).href;
const BINS = ['/usr/bin/unshare', '/usr/bin/setpriv', '/usr/bin/prlimit'];
const linux = process.platform === 'linux' && BINS.every((f) => fs.existsSync(f));
const canUserns = linux && spawnSync(BINS[0], ['-Ur', '/usr/bin/true']).status === 0;
const skip = canUserns ? false : 'unshare -Ur is not available here';

// Run one probe inside `unshare -Ur`. mode 'flag' sets SCRIPTURE_ARMOR_USERNS_BOX=1.
function runProbe(t, mode) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-userns-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = path.join(base, 'work'), code = path.join(base, 'code');
  fs.mkdirSync(root); fs.mkdirSync(code);
  fs.writeFileSync(path.join(root, 'upload'), 'test\n');
  fs.writeFileSync(path.join(code, 'marker.txt'), 'code root\n');
  const probe = path.join(base, 'probe.mjs');
  fs.writeFileSync(probe, `
import { linuxReviewPlan, runSandboxedCommand } from ${JSON.stringify(MODULE)};
const [mode, root, code] = process.argv.slice(2);
if (mode === 'flag') process.env.SCRIPTURE_ARMOR_USERNS_BOX = '1'; else delete process.env.SCRIPTURE_ARMOR_USERNS_BOX;
const plan = linuxReviewPlan({node: process.execPath, codeRoot: code, root});
try {
  const run = await runSandboxedCommand({root, codeRoot: code, timeoutMs: 20000,
    env: {PATH: '/usr/bin:/bin', HOME: '/work/scratch', TMPDIR: '/work/scratch'},
    command: ['/usr/bin/sh', '-c', 'id -u; test -f /work/upload && echo upload-visible']});
  console.log(JSON.stringify({planUid: plan.process.uid, caps: plan.process.capabilities, code: run.code, stdout: run.stdout.trim(), stderr: run.stderr.trim().slice(0, 200)}));
} catch (e) { console.log(JSON.stringify({planUid: plan.process.uid, error: String(e?.message || e)})); }
`);
  const env = {...process.env};
  delete env.SCRIPTURE_ARMOR_USERNS_BOX;
  const r = spawnSync(BINS[0], ['-Ur', process.execPath, probe, mode, root, code], {encoding: 'utf8', env, timeout: 40000});
  assert.equal(r.status, 0, `probe failed: ${r.stderr}`);
  return JSON.parse(r.stdout.trim().split('\n').pop());
}

test('the review plan still drops to nobody by default, even with the flag set outside a user namespace', () => {
  const plan = () => linuxReviewPlan({node: process.execPath, codeRoot: '/tmp/code', root: '/tmp/work'});
  assert.equal(plan().process.uid, 65534);
  assert.equal(plan().process.gid, 65534);
  assert.equal(plan().process.capabilities, 'none inherited');
  process.env.SCRIPTURE_ARMOR_USERNS_BOX = '1';
  try {
    assert.equal(plan().process.uid, 65534, 'nobody is mapped here, so the flag must not change the drop');
  } finally { delete process.env.SCRIPTURE_ARMOR_USERNS_BOX; }
});

test('inside a single-id user namespace, the default path refuses', {skip, timeout: 60000}, (t) => {
  const got = runProbe(t, 'default');
  assert.equal(got.planUid, 65534, 'the default plan asks for nobody');
  assert.ok(!got.error, `the probe itself must run: ${got.error}`);
  assert.notEqual(got.code, 0, `the box must not start: ${JSON.stringify(got)}`);
  assert.equal(got.stdout, '');
});

test('inside a single-id user namespace, SCRIPTURE_ARMOR_USERNS_BOX=1 runs the box as that one id', {skip, timeout: 60000}, (t) => {
  const got = runProbe(t, 'flag');
  assert.ok(!got.error, `the probe itself must run: ${got.error}`);
  assert.equal(got.planUid, 0, 'the flagged plan keeps the one id that exists');
  assert.equal(got.caps, 'single-id user namespace');
  assert.equal(got.code, 0, `the box must start: ${JSON.stringify(got)}`);
  assert.match(got.stdout, /^0\nupload-visible$/m, 'runs as uid 0 in the namespace and sees only the staged upload');
});
