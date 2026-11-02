import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { once } from 'node:events';
import {
  ipcEndpointFor, ensurePrivateDirectory, assertPrivateDirectory, assertPrivateFile,
  WINDOWS_ACL_SCRIPT, createAuthenticatedServer, connectAuthenticated,
  connectLocal, createLocalServer,
} from '../platform.mjs';

function temp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-ipc-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}
async function start(t, endpoint, key, identity, handler, options) {
  const server = createAuthenticatedServer(endpoint, key, identity, handler, options);
  server.listen(endpoint);
  await once(server, 'listening');
  if (typeof endpoint === 'object') endpoint.port = server.address().port;
  t.after(() => server.close());
  return server;
}
function result(stream) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    stream.on('data', chunk => chunks.push(chunk));
    stream.on('end', () => resolve(Buffer.concat(chunks).toString()));
    stream.on('error', reject);
  });
}

test('Windows logical endpoints are deterministic, case-insensitive, and disjoint', () => {
  const a = ipcEndpointFor('C:\\Users\\User\\.scripture-armor\\vaultd.sock', 'win32');
  assert.match(a, /^\\\\\.\\pipe\\scripture-armor-[a-f0-9]{64}$/);
  assert.equal(a, ipcEndpointFor('c:/users/user/.scripture-armor/vaultd.sock', 'win32'));
  assert.notEqual(a, ipcEndpointFor('C:\\Users\\User\\.scripture-armor\\owner\\vaultd.sock.owner', 'win32'));
  assert.notEqual(a, ipcEndpointFor('C:\\Users\\Other\\.scripture-armor\\vaultd.sock', 'win32'));
  assert.equal(ipcEndpointFor('/tmp/test.sock', 'linux'), '/tmp/test.sock');
});

test('Windows logical endpoints reject UNC, device, relative, ADS, and control characters', () => {
  for (const p of ['\\\\server\\share\\vaultd.sock', '\\\\?\\C:\\test', '\\\\.\\pipe\\raw', 'relative.sock', 'C:relative.sock', 'C:\\private\\file:stream', 'C:\\bad\npath']) {
    assert.throws(() => ipcEndpointFor(p, 'win32'));
  }
});

test('Windows ACL check uses fixed script and stdin JSON, never interpolated paths or policy bypass', () => {
  let invocation;
  const run = (...args) => { invocation = args; return { status: 0, stdout: 'private-storage-ok\r\n', stderr: '' }; };
  const p = "C:\\Users\\O'Brien & Co\\.scripture-armor";
  ensurePrivateDirectory(p, { platform: 'win32', run });
  assert.match(invocation[0], /powershell\.exe$/);
  assert.equal(invocation[1].at(-1), WINDOWS_ACL_SCRIPT);
  assert.ok(!invocation[1].some(arg => /ExecutionPolicy|Bypass/i.test(arg)));
  assert.deepEqual(JSON.parse(invocation[2].input), { action: 'ensure', path: p });
  assert.ok(!WINDOWS_ACL_SCRIPT.includes(p));
  assert.match(WINDOWS_ACL_SCRIPT, /SetAccessRuleProtection\(\$true, \$false\)/);
  assert.match(WINDOWS_ACL_SCRIPT, /ReparsePoint/);
  assert.match(WINDOWS_ACL_SCRIPT, /\[Environment\]::GetFolderPath\('UserProfile'\)/);
  assert.match(WINDOWS_ACL_SCRIPT, /must be inside the current Windows user profile/);
  assert.match(WINDOWS_ACL_SCRIPT, /not the profile directory itself/);
  assert.match(WINDOWS_ACL_SCRIPT, /grants access to another principal/);
});

test('Windows ACL failure, timeout, and unrecognized success output all fail closed', () => {
  for (const outcome of [
    { status: 1, stdout: '', stderr: 'Access denied' },
    { status: null, error: new Error('timed out') },
    { status: 0, stdout: 'unexpected' },
  ]) {
    assert.throws(() => assertPrivateDirectory('C:\\private', { platform: 'win32', run: () => outcome }), /private storage check failed/);
  }
});

test('Unix directory and file privacy checks reject symlinks and permissive files', t => {
  if (process.platform === 'win32') return t.skip('POSIX mode semantics');
  const root = temp(t), dir = path.join(root, 'private');
  ensurePrivateDirectory(dir);
  assertPrivateDirectory(dir);
  fs.chmodSync(dir, 0o755);
  assert.throws(() => assertPrivateDirectory(dir));
  fs.symlinkSync(dir, path.join(root, 'link'));
  assert.throws(() => ensurePrivateDirectory(path.join(root, 'link')));
  const file = path.join(root, 'secret'); fs.writeFileSync(file, 'secret', { mode: 0o600 });
  assertPrivateFile(file);
  fs.chmodSync(file, 0o644);
  assert.throws(() => assertPrivateFile(file));
});

test('TLS-PSK over test loopback transports only authenticated application bytes and emits connect once', async t => {
  const endpoint = { host: '127.0.0.1', port: 0 }, key = crypto.randomBytes(32);
  let received;
  await start(t, endpoint, key, 'identity', socket => {
    assert.equal(socket.getProtocol(), 'TLSv1.2');
    assert.equal(socket.getCipher().name, 'PSK-AES256-GCM-SHA384');
    socket.once('data', data => { received = data.toString(); socket.end('confirmed\n'); });
  });
  const client = connectAuthenticated(endpoint, key, 'identity');
  let connects = 0;
  client.on('connect', () => { connects++; client.write('private payload\n'); });
  assert.equal(await result(client), 'confirmed\n');
  assert.equal(received, 'private payload\n');
  assert.equal(connects, 1);
});

test('wrong PSK or identity never reaches application handler', async t => {
  const endpoint = { host: '127.0.0.1', port: 0 }, key = crypto.randomBytes(32);
  let accepted = 0;
  await start(t, endpoint, key, 'identity', socket => { accepted++; socket.end(); });
  for (const [candidateKey, identity] of [[crypto.randomBytes(32), 'identity'], [key, 'wrong-identity']]) {
    const client = connectAuthenticated(endpoint, candidateKey, identity);
    let connected = false;
    client.on('connect', () => { connected = true; });
    await assert.rejects(result(client));
    assert.equal(connected, false);
  }
  assert.equal(accepted, 0);
});

test('plaintext requests cannot reach the TLS server application', async t => {
  const endpoint = { host: '127.0.0.1', port: 0 }, key = crypto.randomBytes(32);
  let accepted = 0;
  await start(t, endpoint, key, 'identity', socket => { accepted++; socket.end(); });
  const client = net.createConnection(endpoint);
  client.on('error', () => {});
  client.write('{"cmd":"status"}\n');
  await once(client, 'close');
  assert.equal(accepted, 0);
});

test('TLS over test loopback protects payload confidentiality from a forwarding pipe squatter', async t => {
  const real = { host: '127.0.0.1', port: 0 }, proxy = { host: '127.0.0.1', port: 0 };
  const key = crypto.randomBytes(32), payload = 'UNIQUE-PRIVATE-APPLICATION-DATA';
  await start(t, real, key, 'identity', socket => socket.on('data', data => socket.end(data)));
  const wire = [];
  const relay = net.createServer(incoming => {
    const outgoing = net.createConnection(real);
    incoming.on('data', data => wire.push(data));
    outgoing.on('data', data => wire.push(data));
    incoming.pipe(outgoing).pipe(incoming);
    incoming.on('error', () => outgoing.destroy());
    outgoing.on('error', () => incoming.destroy());
  });
  relay.listen(proxy); await once(relay, 'listening'); proxy.port = relay.address().port; t.after(() => relay.close());
  const client = connectAuthenticated(proxy, key, 'identity');
  client.on('connect', () => client.write(payload));
  assert.equal(await result(client), payload);
  assert.equal(Buffer.concat(wire).includes(Buffer.from(payload)), false);
});

test('non-authenticating fake server times out without a connect event', async t => {
  const endpoint = { host: '127.0.0.1', port: 0 };
  let raw;
  const fake = net.createServer(socket => { raw = socket; socket.on('data', () => {}); });
  fake.listen(endpoint); await once(fake, 'listening'); endpoint.port = fake.address().port;
  t.after(() => { raw?.destroy(); fake.close(); });
  const client = connectAuthenticated(endpoint, crypto.randomBytes(32), 'identity', { handshakeMs: 100 });
  let connected = false; client.on('connect', () => { connected = true; });
  await assert.rejects(result(client), /handshake timed out/);
  assert.equal(connected, false);
});

test('Unix local adapters retain raw socket behavior', async t => {
  if (process.platform === 'win32') return t.skip('POSIX adapter');
  const endpoint = path.join(temp(t), 'unix.sock');
  const server = createLocalServer(endpoint, socket => socket.on('data', data => socket.end(data)));
  server.listen(endpoint);
  try { await once(server, 'listening'); } catch (error) {
    if (error.code === 'EPERM') return t.skip('Execution sandbox blocks Unix domain sockets; not a protocol pass');
    throw error;
  }
  t.after(() => server.close());
  const client = connectLocal(endpoint); client.on('connect', () => client.write('legacy'));
  assert.equal(await result(client), 'legacy');
});

// Runs only on actual Windows; mocks above do not count as native ACL proof.
test('native Windows ACL guard refuses profile root and outside-profile storage', { skip: process.platform !== 'win32' && 'Requires Windows PowerShell 5.1 and NTFS' }, () => {
  assert.throws(() => ensurePrivateDirectory(os.homedir()), /profile directory itself/);
  assert.throws(() => ensurePrivateDirectory(path.parse(os.homedir()).root), /current Windows user profile/);
  assert.throws(() => ensurePrivateDirectory(os.homedir() + '-other\\private'), /current Windows user profile/);
});

test('native Windows private storage and named-pipe TLS round-trip', { skip: process.platform !== 'win32' && 'Requires native Windows named pipes and NTFS ACLs' }, async t => {
  const dir = path.join(os.homedir(), `.scripture-platform-test-é测试-${crypto.randomBytes(8).toString('hex')}`);
  ensurePrivateDirectory(dir);
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  assertPrivateDirectory(dir);
  const endpoint = path.join(dir, 'vaultd.sock');
  const server = createLocalServer(endpoint, socket => socket.on('data', data => socket.end(data)));
  server.listen(endpoint); await once(server, 'listening');
  t.after(() => server.close());
  assertPrivateFile(path.join(dir, '.scripture-ipc.key'));
  const client = connectLocal(endpoint);
  client.on('connect', () => client.write('native-private-roundtrip'));
  assert.equal(await result(client), 'native-private-roundtrip');
  assert.equal(fs.existsSync(endpoint), false, 'named pipe must not become a filesystem endpoint');
});

 test('Windows ACL script decodes redirected UTF-8 JSON consistently', () => {
   assert.match(WINDOWS_ACL_SCRIPT, /\[Console\]::InputEncoding = New-Object System.Text.UTF8Encoding/);
   assert.match(WINDOWS_ACL_SCRIPT, /\[Console\]::OutputEncoding = New-Object System.Text.UTF8Encoding/);
 });

test('Windows ACL script refuses shared intermediate directories without changing their ACLs', () => {
  assert.match(WINDOWS_ACL_SCRIPT, /Assert-Private \$ancestor.FullName \$true/);
});
