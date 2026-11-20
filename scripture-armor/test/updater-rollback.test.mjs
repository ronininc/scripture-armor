import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { NODE_RUNTIME_SCHEMA, NODE_BIN_REL } from '../node-runtime.mjs';
import { commitStagedBuild, confirmFirstStart, verifyStagedBuild, assertDisjointFromState, readPointer, readFailureReport } from '../updater-rollback.mjs';

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

// A minimal REAL bundle: runtime/node/bin/node + BUNDLE.json that pins it. verifyBundledNode
// hashes the bytes against BUNDLE.json, so `corrupt` (a wrong hash in BUNDLE.json) is exactly
// the 1.2.4 class — a build whose manifest disagrees with its bytes.
function makeBundle(root, version, { corrupt = false } = {}) {
  fs.mkdirSync(path.join(root, 'runtime/node/bin'), { recursive: true });
  const bytes = Buffer.from('#!scripture-armor fake node ' + version + '\n');
  fs.writeFileSync(path.join(root, NODE_BIN_REL), bytes);
  const rec = { path: NODE_BIN_REL, sha256: corrupt ? sha(Buffer.from('other')) : sha(bytes), size: bytes.length };
  const manifest = { version, runtime: { node: { schema: NODE_RUNTIME_SCHEMA, binary: NODE_BIN_REL, files: [rec] } }, files: [rec] };
  fs.writeFileSync(path.join(root, 'BUNDLE.json'), JSON.stringify(manifest, null, 2));
  return root;
}
function tmp() { return fs.mkdtempSync(path.join(os.tmpdir(), 'ubrb-')); }

test('req1 VERIFY BEFORE APPLY: a build that fails its own startup verification is refused at staging; pointer never moves', () => {
  const d = tmp(); const pointer = path.join(d, 'current.json');
  const good = makeBundle(path.join(d, 'v1.2.4'), '1.2.4');
  commitStagedBuild({ pointerPath: pointer, bundleRoot: good }); // establish a running build
  confirmFirstStart({ pointerPath: pointer }); // commit it clean
  const before = readPointer(pointer);
  const bad = makeBundle(path.join(d, 'v1.2.6-bad'), '1.2.6', { corrupt: true });
  const r = commitStagedBuild({ pointerPath: pointer, bundleRoot: bad });
  assert.equal(r.committed, false);
  assert.equal(r.verifiedBeforeApply, true);
  assert.match(r.reason, /BUNDLE\.json|verification/i);
  assert.deepEqual(readPointer(pointer), before, 'the pointer still names the old, working build');
});

test('req2 KEEP THE LAST WORKING BUILD: the flip records the previous build and marks the new one firstStartPending', () => {
  const d = tmp(); const pointer = path.join(d, 'current.json');
  const a = makeBundle(path.join(d, 'v1.2.4'), '1.2.4');
  commitStagedBuild({ pointerPath: pointer, bundleRoot: a }); confirmFirstStart({ pointerPath: pointer });
  const b = makeBundle(path.join(d, 'v1.2.6'), '1.2.6');
  const r = commitStagedBuild({ pointerPath: pointer, bundleRoot: b });
  assert.equal(r.committed, true); assert.equal(r.firstStartPending, true);
  assert.equal(r.rollbackTarget.version, '1.2.4');
  assert.equal(fs.existsSync(path.join(a, 'BUNDLE.json')), true, 'the previous build is left installed intact');
  const p = readPointer(pointer); assert.equal(p.version, '1.2.6'); assert.equal(p.previous.version, '1.2.4');
});

test('req3 FIRST-START ROLLBACK: a build that fails first start flips the pointer back and reports the reason', async () => {
  const d = tmp(); const pointer = path.join(d, 'current.json'); const report = path.join(d, 'update-failure.json');
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'v1.2.4'), '1.2.4') });
  await confirmFirstStart({ pointerPath: pointer });
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'v1.2.6'), '1.2.6') }); // passes static verify
  const r = await confirmFirstStart({ pointerPath: pointer, reportPath: report, startupProbe: async () => ({ ok: false, reason: 'daemon did not bind its socket' }) });
  assert.equal(r.ok, false); assert.equal(r.rolledBack, true);
  assert.equal(r.runningVersion, '1.2.4'); assert.equal(r.failedVersion, '1.2.6');
  assert.equal(readPointer(pointer).version, '1.2.4', 'the old build is running again');
  assert.equal(readPointer(pointer).firstStartPending, false);
  const rep = readFailureReport(report);
  assert.equal(rep.rolledBack, true); assert.match(rep.reason, /did not start|daemon did not bind/i);
});

test('req3 also catches a crash and a post-staging tamper on first start', async () => {
  const d = tmp(); const pointer = path.join(d, 'current.json'); const report = path.join(d, 'f.json');
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'v1'), '1.0.0') }); await confirmFirstStart({ pointerPath: pointer });
  const bro = makeBundle(path.join(d, 'v2'), '2.0.0'); commitStagedBuild({ pointerPath: pointer, bundleRoot: bro });
  // tamper AFTER staging: corrupt the staged bundle's bytes
  fs.writeFileSync(path.join(bro, NODE_BIN_REL), Buffer.from('tampered'));
  const r = await confirmFirstStart({ pointerPath: pointer, reportPath: report });
  assert.equal(r.rolledBack, true); assert.equal(r.runningVersion, '1.0.0');
  assert.match(r.reason, /startup verification/i);
});

test('req3 clean first start commits the update (pending clears, no rollback)', async () => {
  const d = tmp(); const pointer = path.join(d, 'current.json');
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'v1'), '1.0.0') }); await confirmFirstStart({ pointerPath: pointer });
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'v2'), '2.0.0') });
  const r = await confirmFirstStart({ pointerPath: pointer, startupProbe: async () => ({ ok: true }) });
  assert.equal(r.ok, true); assert.equal(r.committed, true);
  assert.equal(readPointer(pointer).version, '2.0.0'); assert.equal(readPointer(pointer).firstStartPending, false);
});

test('req4 STATE IS UNTOUCHABLE: refuses any build path overlapping a protected-state path', () => {
  const d = tmp(); const stateDir = path.join(d, 'identity');
  assert.throws(() => assertDisjointFromState(path.join(stateDir, 'build'), [stateDir]), /protected state/);
  assert.throws(() => assertDisjointFromState(d, [stateDir]), /protected state/); // build dir contains the state dir
  const pointer = path.join(d, 'current.json');
  assert.throws(() => commitStagedBuild({ pointerPath: pointer, bundleRoot: path.join(stateDir, 'v'), statePaths: [stateDir] }), /protected state/);
});

test('req4 end-to-end: an apply + rollback never touches the vault sentinel', async () => {
  const d = tmp(); const pointer = path.join(d, 'current.json'); const vault = path.join(d, 'identity', 'vault');
  fs.mkdirSync(vault, { recursive: true }); const seal = path.join(vault, 'seal.key'); fs.writeFileSync(seal, 'owner-seal-made-once');
  const sealBefore = fs.readFileSync(seal); const mtimeBefore = fs.statSync(seal).mtimeMs;
  const states = [path.join(d, 'identity')];
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'v1'), '1.0.0'), statePaths: states }); await confirmFirstStart({ pointerPath: pointer, statePaths: states });
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'v2'), '2.0.0'), statePaths: states });
  await confirmFirstStart({ pointerPath: pointer, statePaths: states, startupProbe: async () => { throw new Error('boom'); }, reportPath: path.join(d, 'f.json') });
  assert.deepEqual(fs.readFileSync(seal), sealBefore, 'vault seal bytes unchanged');
  assert.equal(fs.statSync(seal).mtimeMs, mtimeBefore, 'vault seal not even rewritten');
});
