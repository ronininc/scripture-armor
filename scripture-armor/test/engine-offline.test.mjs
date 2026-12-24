// Ghidra, Java and UPX are outside programs that read the owner's files.
// They run locally and get no network, so nothing they read can leave.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import fs from 'node:fs';
import { offlineCommand, spawnEngine } from '../scan.mjs';

test('macOS and Linux both wrap the engine in a no-network command', () => {
  const mac = offlineCommand('/x/analyzeHeadless', ['a'], { platform: 'darwin', exists: () => true });
  assert.equal(mac[0], '/usr/bin/sandbox-exec');
  assert.match(mac[2], /\(deny network\*\)/);
  assert.deepEqual(mac.slice(3), ['/x/analyzeHeadless', 'a']);
  assert.deepEqual(offlineCommand('/x/g', ['a'], { platform: 'linux', exists: () => true, uid: 0 }), ['/usr/bin/unshare', '--net', '--', '/x/g', 'a']);
  assert.deepEqual(offlineCommand('/x/g', ['a'], { platform: 'linux', exists: () => true, uid: 1000 }), ['/usr/bin/unshare', '--map-root-user', '--net', '--', '/x/g', 'a']);
});

test('without a way to cut the network the engine is refused, not run', () => {
  assert.throws(() => offlineCommand('/x/g', [], { platform: 'darwin', exists: () => false }), /ENGINE_OFFLINE_UNAVAILABLE/);
  assert.throws(() => offlineCommand('/x/g', [], { platform: 'linux', exists: () => false }), /ENGINE_OFFLINE_UNAVAILABLE/);
  assert.throws(() => offlineCommand('/x/g', [], { platform: 'win32' }), /ENGINE_OFFLINE_UNAVAILABLE/);
});

test('the review worker already runs in a no-network sandbox and is not wrapped twice', () => {
  assert.deepEqual(offlineCommand('/x/g', ['a'], { platform: 'darwin', parentSandboxed: true }), ['/x/g', 'a']);
  const users = ['scan.mjs', 'review-worker.mjs', 'dashboard.mjs', 'armor.mjs', 'vaultd.mjs', 'airlock.mjs']
    .filter((f) => /parentSandboxed:\s*true/.test(fs.readFileSync(new URL('../' + f, import.meta.url), 'utf8')));
  assert.deepEqual(users, ['review-worker.mjs'], 'only the already-sandboxed worker may skip the wrapper');
});

test('an engine that tries to reach a server cannot; the same program unwrapped can', { skip: !['linux', 'darwin'].includes(process.platform) }, async () => {
  let hits = 0;
  const server = net.createServer((s) => { hits += 1; s.destroy(); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const code = `const s=require('net').connect(${server.address().port},'127.0.0.1');s.on('connect',()=>{console.log('REACHED');process.exit(0)});s.on('error',e=>{console.log('BLOCKED '+e.code);process.exit(0)})`;
  const opts = { timeoutMs: 15000, env: process.env, cwd: process.cwd() };
  try {
    const open = await spawnEngine(process.execPath, ['-e', code], { ...opts, parentSandboxed: true });
    assert.match(open.out, /REACHED/, 'control: the probe itself works');
    const cut = await spawnEngine(process.execPath, ['-e', code], opts);
    assert.match(cut.out, /BLOCKED/, cut.err);
    assert.equal(hits, 1);
  } finally { server.close(); }
});
