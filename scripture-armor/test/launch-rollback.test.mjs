import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { NODE_RUNTIME_SCHEMA, NODE_BIN_REL } from '../node-runtime.mjs';
import { commitStagedBuild, confirmFirstStart, readPointer, readFailureReport } from '../updater-rollback.mjs';
import { updateAwareFirstStart } from '../launch.mjs';

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
function makeBundle(root, version, { bind }) {
  fs.mkdirSync(path.join(root, 'runtime/node/bin'), { recursive: true });
  const b = Buffer.from('node ' + version + '\n'); fs.writeFileSync(path.join(root, NODE_BIN_REL), b);
  const rec = { path: NODE_BIN_REL, sha256: sha(b), size: b.length };
  fs.writeFileSync(path.join(root, 'BUNDLE.json'), JSON.stringify({ version, runtime: { node: { schema: NODE_RUNTIME_SCHEMA, binary: NODE_BIN_REL, files: [rec] } }, files: [rec] }));
  fs.writeFileSync(path.join(root, 'daemon.mjs'), bind
    ? `import net from 'node:net';net.createServer(c=>c.on('data',()=>c.end(JSON.stringify({ok:true,label:'${version}'})+'\\n'))).listen(process.argv[2],()=>{});setTimeout(()=>{},1e9);`
    : `process.exit(1);`);
  return root;
}
const spawnDaemon = (socketPath) => (bundleRoot) => spawn(process.execPath, [path.join(bundleRoot, 'daemon.mjs'), socketPath], { stdio: 'ignore' });
function answers(sp) { return new Promise((res) => { const c = net.createConnection(sp); let buf = ''; c.setTimeout(1000, () => { c.destroy(); res(null); }); c.on('connect', () => c.write('{"cmd":"status"}\n')); c.on('data', (x) => { buf += x; if (buf.includes('\n')) { c.end(); try { res(JSON.parse(buf.split('\n')[0])); } catch { res(null); } } }); c.on('error', () => res(null)); }); }

test('launcher rolls back a build that fails first start and runs the previous build', async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'lrb-')); const pointer = path.join(d, 'cur.json'), report = path.join(d, 'f.json'), sock = path.join(d, 's.sock');
  const state = [path.join(d, 'identity')];
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'a'), '1.0.0', { bind: true }), statePaths: state });
  await confirmFirstStart({ pointerPath: pointer, statePaths: state, startupProbe: async () => ({ ok: true }) });
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'b'), '2.0.0', { bind: false }), statePaths: state });
  const g = await updateAwareFirstStart({ pointerPath: pointer, reportPath: report, statePaths: state, identityDir: state[0], socketPath: sock, spawnBuildDaemon: spawnDaemon(sock), timeoutMs: 1500 });
  assert.equal(g.rolledBack, true); assert.equal(g.runningVersion, '1.0.0'); assert.equal(g.failedVersion, '2.0.0');
  assert.equal(readPointer(pointer).version, '1.0.0');
  let a = null; for (let i = 0; i < 20 && !(a && a.ok); i++) { a = await answers(sock); if (!(a && a.ok)) await new Promise(r => setTimeout(r, 80)); }
  assert.equal(a?.label, '1.0.0', 'the previous build is running and answering');
  assert.match(readFailureReport(report).reason, /did not bind/i);
  try { g.child?.kill('SIGKILL'); } catch {} fs.rmSync(d, { recursive: true, force: true });
});

test('launcher commits a build that starts clean (no rollback)', async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'lrc-')); const pointer = path.join(d, 'cur.json'), sock = path.join(d, 's.sock');
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'a'), '1.0.0', { bind: true }) });
  await confirmFirstStart({ pointerPath: pointer, startupProbe: async () => ({ ok: true }) });
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'b'), '2.0.0', { bind: true }) });
  const g = await updateAwareFirstStart({ pointerPath: pointer, identityDir: path.join(d, 'identity'), socketPath: sock, spawnBuildDaemon: spawnDaemon(sock), timeoutMs: 2500 });
  assert.equal(g.committed, true); assert.equal(g.version, '2.0.0');
  assert.equal(readPointer(pointer).version, '2.0.0'); assert.equal(readPointer(pointer).firstStartPending, false);
  try { g.child?.kill('SIGKILL'); } catch {} fs.rmSync(d, { recursive: true, force: true });
});

test('no pending update: the gate is a no-op', async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'lrn-')); const pointer = path.join(d, 'cur.json');
  commitStagedBuild({ pointerPath: pointer, bundleRoot: makeBundle(path.join(d, 'a'), '1.0.0', { bind: true }) });
  await confirmFirstStart({ pointerPath: pointer, startupProbe: async () => ({ ok: true }) });
  const g = await updateAwareFirstStart({ pointerPath: pointer, identityDir: path.join(d, 'identity'), socketPath: path.join(d, 's.sock'), spawnBuildDaemon: () => { throw new Error('should not spawn'); } });
  assert.equal(g.pending, false);
  fs.rmSync(d, { recursive: true, force: true });
});
