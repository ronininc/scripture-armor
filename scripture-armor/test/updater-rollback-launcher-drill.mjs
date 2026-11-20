// BAD-UPDATE DRILL — THROUGH THE LAUNCHER PATH (owner "updates never brick", req 5 + seam).
// The actor is the real launcher: launch.mjs's updateAwareFirstStart spawns each build's
// daemon on a real socket and observes it bind (a real liveness probe). A build rigged to
// exit before binding is rolled back by the launcher, the previous build is run and answers
// on the socket, the failure is reported (what the app surfaces), and the vault is untouched.
// A clean run IS the proof (every invariant is asserted). Run: node test/updater-rollback-launcher-drill.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
import { NODE_RUNTIME_SCHEMA, NODE_BIN_REL } from '../node-runtime.mjs';
import { commitStagedBuild, confirmFirstStart, readPointer, readFailureReport } from '../updater-rollback.mjs';
import { updateAwareFirstStart } from '../launch.mjs';

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
// A valid bundle (passes static startup verification) whose daemon either BINDS the socket
// and answers {ok:true} (a good build) or EXITS before binding (rigged to fail first start).
function makeBundle(root, version, { bind }) {
  fs.mkdirSync(path.join(root, 'runtime/node/bin'), { recursive: true });
  const b = Buffer.from('node ' + version + '\n'); fs.writeFileSync(path.join(root, NODE_BIN_REL), b);
  const rec = { path: NODE_BIN_REL, sha256: sha(b), size: b.length };
  fs.writeFileSync(path.join(root, 'BUNDLE.json'), JSON.stringify({ version, runtime: { node: { schema: NODE_RUNTIME_SCHEMA, binary: NODE_BIN_REL, files: [rec] } }, files: [rec] }));
  const daemon = bind
    ? `import net from 'node:net';const s=process.argv[2];const srv=net.createServer(c=>{c.on('data',()=>c.end(JSON.stringify({ok:true,label:'${version}',registry_issued:0,pending:0})+'\\n'));});srv.listen(s,()=>{});setTimeout(()=>{},1e9);`
    : `process.stderr.write('rigged ${version}: exiting before bind\\n');process.exit(1);`;
  fs.writeFileSync(path.join(root, 'daemon.mjs'), daemon);
  return root;
}
const line = (s) => console.log(s);

const d = fs.mkdtempSync(path.join(os.tmpdir(), 'brick-launch-'));
const pointer = path.join(d, 'current.json'), report = path.join(d, 'update-failure.json');
const socketPath = path.join(d, 'armor.sock');
const identityDir = path.join(d, 'identity'); const vault = path.join(identityDir, 'vault');
fs.mkdirSync(vault, { recursive: true }); const seal = path.join(vault, 'seal.key'); fs.writeFileSync(seal, 'owner-seal-made-once');
const sealBefore = fs.readFileSync(seal), sealMtime = fs.statSync(seal).mtimeMs;
const statePaths = [identityDir];

// Spawn a build's daemon on real Node + real socket — this is what the launcher invokes.
const spawnBuildDaemon = (bundleRoot) => spawn(process.execPath, [path.join(bundleRoot, 'daemon.mjs'), socketPath], { stdio: 'ignore' });
const answers = (sp) => new Promise((res) => { const c = net.createConnection(sp); let buf = ''; c.setTimeout(1500, () => { c.destroy(); res(null); }); c.on('connect', () => c.write(JSON.stringify({ cmd: 'status' }) + '\n')); c.on('data', (x) => { buf += x; if (buf.includes('\n')) { c.end(); try { res(JSON.parse(buf.split('\n')[0])); } catch { res(null); } } }); c.on('error', () => res(null)); });

line('=== BAD-UPDATE DRILL — THROUGH THE LAUNCHER ===');
// current working build v1.2.4 (binds), committed clean
const good = makeBundle(path.join(d, 'v1.2.4'), '1.2.4', { bind: true });
commitStagedBuild({ pointerPath: pointer, bundleRoot: good, statePaths });
await confirmFirstStart({ pointerPath: pointer, statePaths, startupProbe: async () => ({ ok: true }) });
// stage v1.2.6: passes verify-before-apply, but its daemon is rigged to fail first start
const rigged = makeBundle(path.join(d, 'v1.2.6'), '1.2.6', { bind: false });
const commit = commitStagedBuild({ pointerPath: pointer, bundleRoot: rigged, statePaths });
assert.equal(commit.committed, true); assert.equal(readPointer(pointer).version, '1.2.6');
line('staged v1.2.6 (verify-before-apply passed); pointer -> 1.2.6, firstStartPending');

// THE LAUNCHER performs the first start and the rollback.
const gate = await updateAwareFirstStart({ pointerPath: pointer, reportPath: report, statePaths, identityDir, socketPath, spawnBuildDaemon, timeoutMs: 2500 });

// === RECEIPT (asserted) ===
assert.equal(gate.rolledBack, true);
assert.equal(gate.failedVersion, '1.2.6'); assert.equal(gate.runningVersion, '1.2.4');
assert.equal(readPointer(pointer).version, '1.2.4', 'launcher rolled the pointer back');
// the OLD build is actually running: it answers on the socket
let ans = null; for (let i = 0; i < 20 && !(ans && ans.ok); i++) { ans = await answers(socketPath); if (!(ans && ans.ok)) await new Promise(r => setTimeout(r, 100)); }
assert.ok(ans && ans.ok === true && ans.label === '1.2.4', 'the old build (1.2.4) is running and answering on the socket');
const rep = readFailureReport(report);
assert.equal(rep.rolledBack, true); assert.equal(rep.failedVersion, '1.2.6'); assert.ok(/did not bind/i.test(rep.reason));
assert.deepEqual(fs.readFileSync(seal), sealBefore, 'vault seal bytes unchanged');
assert.equal(fs.statSync(seal).mtimeMs, sealMtime, 'vault seal not even rewritten');

line('');
line('RECEIPT (actor: launch.mjs updateAwareFirstStart):');
line('  new build spawned, observed on socket : did NOT bind -> first start failed');
line('  launcher rolled pointer back to        : ' + readPointer(pointer).version);
line('  old build running (answers on socket)  : v' + ans.label);
line('  failure reported (app surfaces this)   : "' + rep.reason + '"');
line('  owner vault seal                        : UNTOUCHED (same bytes, same mtime)');
line('=== LAUNCHER DRILL PASSED ===');
try { gate.child?.kill('SIGKILL'); } catch {}
await new Promise(r => setTimeout(r, 100));
fs.rmSync(d, { recursive: true, force: true });
process.exit(0);
