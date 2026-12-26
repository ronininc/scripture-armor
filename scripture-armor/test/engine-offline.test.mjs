// Ghidra, Java and UPX are outside programs that read the owner's files.
// They run locally and get no network, so nothing they read can leave.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  offlineCommand, spawnEngine, scrubEngineEnv, findGhidra, findJdk, productMode, macEnginePolicy, engineConfinement,
} from '../scan.mjs';
import { loadGhidraPruneManifest, STRIPPED_GHIDRA_SURFACES, UNUSED_JDK_BINARIES, stripUnusedJdkBinaries } from '../build-standalone.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('macOS and Linux both wrap the engine in a deny-default offline jail', () => {
  const mac = offlineCommand('/x/analyzeHeadless', ['a'], { platform: 'darwin', exists: () => true });
  assert.equal(mac[0], '/usr/bin/sandbox-exec');
  assert.match(mac[2], /\(deny default\)/);
  assert.match(mac[2], /\(deny network\*\)/);
  assert.match(mac[2], /\(subpath "\/dev\/fd"\)/);
  assert.doesNotMatch(mac[2], /\(allow default\)/);
  assert.deepEqual(mac.slice(3), ['/x/analyzeHeadless', 'a']);
  const linuxRoot = offlineCommand('/x/g', ['a'], { platform: 'linux', exists: () => true, uid: 0, jailDir: '/tmp/jail' });
  assert.equal(linuxRoot[0], '/usr/bin/unshare');
  assert.ok(linuxRoot.includes('--mount') && linuxRoot.includes('--net') && linuxRoot.includes('--pid'));
  assert.ok(linuxRoot.includes('/bin/sh'));
  assert.ok(linuxRoot.some((part) => String(part).endsWith('linux-scan-inner.sh')));
  assert.match(fs.readFileSync(new URL('../linux-scan-inner.sh', import.meta.url), 'utf8'), /--bounding-set=-all/);
  const linuxUser = offlineCommand('/x/g', ['a'], { platform: 'linux', exists: () => true, uid: 1000, jailDir: '/tmp/jail' });
  assert.ok(linuxUser.includes('--map-root-user'));
});

test('without a way to confine the engine it is refused, not run', () => {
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

test('engine environment drops inherited JVM, Ghidra, and loader variables and pins the JDK bin first', () => {
  const scrubbed = scrubEngineEnv({
    PATH: '/evil/bin:/usr/bin',
    JAVA_HOME: '/opt/jdk',
    JAVA_TOOL_OPTIONS: '-javaagent:/tmp/x.jar',
    _JAVA_OPTIONS: '-agentlib:jdwp=transport=dt_socket,address=*:5005',
    CLASSPATH: '/tmp/evil',
    GHIDRA_JAVA_OPTIONS: '-Dfoo=bar',
    GHIDRA_HEADLESS_JAVA_OPTIONS: '-Dbar=baz',
    DEBUG_ADDRESS: '*:18001',
    DYLD_INSERT_LIBRARIES: '/tmp/x.dylib',
    DYLD_LIBRARY_PATH: '/tmp',
    LD_PRELOAD: '/tmp/x.so',
    LD_LIBRARY_PATH: '/tmp',
    LD_AUDIT: '/tmp/audit.so',
    KEEP: 'yes',
  }, { jdkHome: '/opt/jdk', home: '/tmp/work' });
  for (const key of ['JAVA_TOOL_OPTIONS', 'CLASSPATH', 'GHIDRA_JAVA_OPTIONS', 'DEBUG_ADDRESS', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT']) {
    assert.equal(scrubbed[key], undefined, key);
  }
  assert.equal(scrubbed.KEEP, 'yes');
  assert.equal(scrubbed.JAVA_HOME, '/opt/jdk');
  assert.equal(scrubbed.PATH.split(path.delimiter)[0], path.join('/opt/jdk', 'bin'));
  assert.equal(scrubbed.HOME, '/tmp/work');
  assert.match(scrubbed._JAVA_OPTIONS, /-Xmx512m/);
  assert.doesNotMatch(scrubbed._JAVA_OPTIONS, /jdwp|javaagent/);
  const spaced = scrubEngineEnv({}, { home: '/tmp/Application Support/work' });
  assert.match(spaced._JAVA_OPTIONS, /-Duser\.home="\/tmp\/Application Support\/work"/);
});

test('product mode refuses ~/workspace/tools discovery', () => {
  const previous = process.env.SCRIPTURE_ARMOR_PRODUCT_MODE;
  const previousGhidra = process.env.SCRIPTURE_GHIDRA_HOME;
  const previousJava = process.env.JAVA_HOME;
  process.env.SCRIPTURE_ARMOR_PRODUCT_MODE = '1';
  delete process.env.SCRIPTURE_GHIDRA_HOME;
  delete process.env.JAVA_HOME;
  try {
    assert.equal(productMode(), true);
    const source = fs.readFileSync(path.join(ROOT, 'scan.mjs'), 'utf8');
    assert.match(source, /if \(!productMode\(\)\) ghidraHomesIn\(path\.join\(os\.homedir\(\), 'workspace', 'tools'\)/);
    assert.match(source, /if \(!productMode\(\)\) \{\s*candidates\.push\(path\.join\(os\.homedir\(\), 'workspace', 'tools', 'jdk25'\)\)/);
    const ghidra = findGhidra(null);
    if (ghidra) assert.equal(ghidra.home.includes(`${path.sep}workspace${path.sep}tools${path.sep}`), false);
    const jdk = findJdk(null);
    if (jdk) assert.equal(jdk.includes(`${path.sep}workspace${path.sep}tools${path.sep}`), false);
  } finally {
    if (previous === undefined) delete process.env.SCRIPTURE_ARMOR_PRODUCT_MODE; else process.env.SCRIPTURE_ARMOR_PRODUCT_MODE = previous;
    if (previousGhidra === undefined) delete process.env.SCRIPTURE_GHIDRA_HOME; else process.env.SCRIPTURE_GHIDRA_HOME = previousGhidra;
    if (previousJava === undefined) delete process.env.JAVA_HOME; else process.env.JAVA_HOME = previousJava;
  }
});

test('prune manifest and packaging strip dormant Ghidra and JDK network surfaces', () => {
  const manifest = loadGhidraPruneManifest();
  const denied = new Set([...manifest.deny, ...(manifest.denyIfPresent || [])].map((entry) => entry.path));
  for (const rel of STRIPPED_GHIDRA_SURFACES) assert.equal(denied.has(rel), true, rel);
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-jdk-strip-'));
  try {
    fs.mkdirSync(path.join(temp, 'bin'));
    for (const name of UNUSED_JDK_BINARIES) fs.writeFileSync(path.join(temp, 'bin', name), 'fixture');
    fs.writeFileSync(path.join(temp, 'bin', 'java'), 'java');
    const stripped = stripUnusedJdkBinaries(temp);
    assert.deepEqual(stripped.removed.sort(), [...UNUSED_JDK_BINARIES].sort());
    assert.equal(fs.existsSync(path.join(temp, 'bin', 'java')), true);
    for (const name of UNUSED_JDK_BINARIES) assert.equal(fs.existsSync(path.join(temp, 'bin', name)), false);
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test('prerequisite readiness wraps analyzeHeadless in the offline jail', () => {
  const source = fs.readFileSync(path.join(ROOT, 'prerequisite-readiness.mjs'), 'utf8');
  assert.match(source, /offlineCommand/);
  assert.match(source, /scrubEngineEnv/);
  assert.match(source, /analyzeHeadless/);
});

test('macOS engine policy is deny-default and names no network allow', { skip: process.platform !== 'darwin' && 'Seatbelt profile text is asserted on every platform above' }, () => {
  const policy = macEnginePolicy(engineConfinement({ cmd: process.execPath, cwd: process.cwd(), env: process.env }));
  assert.match(policy, /\(deny default\)/);
  assert.match(policy, /\(deny network\*\)/);
  assert.match(policy, /\(subpath "\/dev\/fd"\)/);
  assert.doesNotMatch(policy, /\(allow network/);
});

test('the confined engine can use bash process substitution through /dev/fd', { skip: !['linux', 'darwin'].includes(process.platform) }, async () => {
  const cut = await spawnEngine('/bin/bash', ['-c', 'read -r line < <(printf "ok\\n"); printf "%s" "$line"'], { timeoutMs: 15000, env: process.env, cwd: process.cwd() });
  assert.equal(cut.code, 0, cut.err || cut.out);
  assert.equal(cut.out, 'ok');
});

async function blockedProbe(code) {
  const opts = { timeoutMs: 15000, env: process.env, cwd: process.cwd() };
  const cut = await spawnEngine(process.execPath, ['-e', code], opts);
  return cut;
}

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

test('the confined engine cannot resolve DNS', { skip: !['linux', 'darwin'].includes(process.platform) }, async () => {
  const cut = await blockedProbe(`require('dns').lookup('example.com',(e,a)=>{console.log(e?('BLOCKED '+e.code):('RESOLVED '+a));process.exit(0)})`);
  assert.match(cut.out, /BLOCKED/, cut.err + cut.out);
});

test('the confined engine cannot connect over IPv6', { skip: !['linux', 'darwin'].includes(process.platform) }, async () => {
  const cut = await blockedProbe(`const s=require('net').connect(80,'::1');s.on('connect',()=>{console.log('REACHED');process.exit(0)});s.on('error',e=>{console.log('BLOCKED '+e.code);process.exit(0)})`);
  assert.match(cut.out, /BLOCKED/, cut.err + cut.out);
});

test('the confined engine cannot send UDP', { skip: !['linux', 'darwin'].includes(process.platform) }, async () => {
  const cut = await blockedProbe(`const d=require('dgram').createSocket('udp4');d.on('error',e=>{console.log('BLOCKED '+e.code);process.exit(0)});d.send(Buffer.from('x'),53,'1.1.1.1',(e)=>{console.log(e?('BLOCKED '+e.code):'SENT');process.exit(0)})`);
  assert.match(cut.out + cut.err, /BLOCKED|EPERM|EACCES/, cut.err + cut.out);
  assert.doesNotMatch(cut.out, /SENT/);
});

test('the confined engine cannot bind or listen on TCP or UDP', { skip: !['linux', 'darwin'].includes(process.platform) }, async () => {
  const tcp = await blockedProbe(`const s=require('net').createServer();s.on('error',e=>{console.log('BLOCKED '+e.code);process.exit(0)});s.listen(0,'127.0.0.1',()=>{console.log('LISTEN_OK');process.exit(0)})`);
  assert.match(tcp.out, /BLOCKED/, tcp.err + tcp.out);
  const udp = await blockedProbe(`const d=require('dgram').createSocket('udp4');d.on('error',e=>{console.log('BLOCKED '+e.code);process.exit(0)});d.bind(0,'127.0.0.1',()=>{console.log('BIND_OK');process.exit(0)})`);
  assert.match(udp.out + udp.err, /BLOCKED|EPERM|EACCES/, udp.err + udp.out);
  assert.doesNotMatch(udp.out, /BIND_OK/);
});

test('the confined engine cannot connect to a host Unix domain socket', { skip: !['linux', 'darwin'].includes(process.platform) }, async () => {
  const sock = path.join(os.tmpdir(), `armor-host-${process.pid}.sock`);
  try { fs.unlinkSync(sock); } catch {}
  const server = net.createServer((s) => s.destroy());
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(sock, resolve); });
  try {
    const cut = await blockedProbe(`const s=require('net').connect(${JSON.stringify(sock)});s.on('connect',()=>{console.log('REACHED');process.exit(0)});s.on('error',e=>{console.log('BLOCKED '+e.code);process.exit(0)})`);
    assert.match(cut.out, /BLOCKED/, cut.err + cut.out);
  } finally {
    server.close();
    try { fs.unlinkSync(sock); } catch {}
  }
});
