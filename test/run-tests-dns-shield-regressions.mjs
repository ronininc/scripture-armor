#!/usr/bin/env node
// Offline regressions for DNS Shield startup, listener recovery, and log privacy.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import dgram from 'node:dgram';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DnsShield, Filter, QueryLog, createResolver, buildQuery, buildRcodeResponse, limitUdpResponse, verifyLog } from '../dns-shield.mjs';

const SOURCE = fileURLToPath(new URL('../dns-shield.mjs', import.meta.url));
const temp = (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dns-shield-regression-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const close = (listener) => new Promise((resolve) => {
  try { listener.close(() => resolve()); } catch { resolve(); }
});
const listen = (server, port = 0) => new Promise((resolve, reject) => {
  server.once('error', reject);
  server.listen(port, '127.0.0.1', () => { server.off('error', reject); resolve(); });
});
const bind = (socket, port = 0) => new Promise((resolve, reject) => {
  socket.once('error', reject);
  socket.bind(port, '127.0.0.1', () => { socket.off('error', reject); resolve(); });
});

function runEntry(t, variant) {
  const dir = temp(t);
  const preload = path.join(dir, 'network-stub.mjs');
  // Stop at the first list request: prove main ran without contacting upstreams,
  // writing system paths, changing DNS settings, or starting a privileged server.
  fs.writeFileSync(preload, "import https from 'node:https';\nhttps.get = () => { console.log('DNS_MAIN_REACHED'); process.exit(0); };\n");
  let entry = SOURCE;
  if (variant === 'symlink') {
    entry = path.join(dir, 'scripture-dns-shield');
    fs.symlinkSync(SOURCE, entry);
  } else if (variant === 'encoded-path') {
    const spaced = path.join(dir, 'directory with spaces # marker');
    fs.mkdirSync(spaced);
    entry = path.join(spaced, 'dns-shield.mjs');
    fs.copyFileSync(SOURCE, entry);
  } else if (variant === 'import') {
    entry = path.join(dir, 'importer.mjs');
    fs.writeFileSync(entry, `import ${JSON.stringify(pathToFileURL(SOURCE).href)};\nconsole.log('IMPORTED_WITHOUT_STARTING');\n`);
  }
  const child = spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, entry, 'serve'], { encoding: 'utf8', timeout: 5000 });
  assert.ifError(child.error);
  assert.equal(child.status, 0, child.stderr);
  return child.stdout;
}

for (const variant of ['direct', 'symlink', 'encoded-path']) {
  test(`CLI starts through ${variant}`, (t) => {
    assert.match(runEntry(t, variant), /DNS_MAIN_REACHED/);
  });
}
test('importing the module does not start the CLI', (t) => {
  const output = runEntry(t, 'import');
  assert.match(output, /IMPORTED_WITHOUT_STARTING/);
  assert.doesNotMatch(output, /DNS_MAIN_REACHED/);
});

test('TCP bind failure releases UDP and a subsequent sync recovers', async (t) => {
  const tcpOwner = net.createServer();
  await listen(tcpOwner);
  t.after(() => close(tcpOwner));
  const port = tcpOwner.address().port;
  const sockets = [];
  const original = dgram.createSocket;
  dgram.createSocket = (...args) => { const s = original(...args); sockets.push(s); return s; };
  const shield = new DnsShield({ port, addrs: ['127.0.0.1'], resolve: async (q) => buildRcodeResponse(q, 3), say: () => {} });
  t.after(async () => {
    dgram.createSocket = original;
    shield.stop();
    await Promise.all(sockets.map(close));
  });
  await assert.rejects(shield.bindOne('127.0.0.1'), { code: 'EADDRINUSE' });
  assert.equal(shield.bound.size, 0);
  await close(tcpOwner);
  await shield.sync();
  assert.equal(shield.bound.size, 1, 'failed TCP bind must not strand a UDP socket');
  const client = original('udp4');
  t.after(() => close(client));
  const reply = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('loopback DNS reply timed out')), 1500);
    client.once('error', (err) => { clearTimeout(timer); reject(err); });
    client.once('message', (msg) => { clearTimeout(timer); resolve(msg); });
    client.send(buildQuery('blocked.example'), port, '127.0.0.1');
  });
  assert.equal(reply.readUInt16BE(0), 0x1234);
  assert.equal(reply.readUInt16BE(2) & 15, 3);
});

test('UDP bind failure also permits recovery after the port is released', async (t) => {
  const owner = dgram.createSocket('udp4');
  await bind(owner);
  t.after(() => close(owner));
  const shield = new DnsShield({ port: owner.address().port, addrs: ['127.0.0.1'], resolve: async () => null, say: () => {} });
  t.after(() => shield.stop());
  await assert.rejects(shield.bindOne('127.0.0.1'), { code: 'EADDRINUSE' });
  await close(owner);
  await shield.sync();
  assert.equal(shield.bound.size, 1);
});

test('blocks-only suppresses both pass and allow without breaking the log chain', async (t) => {
  const file = path.join(temp(t), 'decisions.jsonl');
  const filter = new Filter();
  filter.setAllowlist(['allowed.example']);
  filter.addBlocklist('test-blocks', ['blocked.example']);
  const log = new QueryLog(file, { logPass: false });
  const resolver = createResolver({ filter, log, upstream: async (q) => buildRcodeResponse(q, 0) });
  await resolver(buildQuery('sub.allowed.example'), '127.0.0.1');
  await resolver(buildQuery('ordinary.example'), '127.0.0.1');
  assert.equal(fs.existsSync(file), false, 'allowed activity must not be logged');
  assert.equal(log.prev, '0'.repeat(64), 'omitted queries must not advance the chain');
  await resolver(buildQuery('blocked.example'), '127.0.0.1');
  const failed = createResolver({ filter, log, upstream: async () => { throw new Error('fixture unavailable'); } });
  await failed(buildQuery('allowed.example'), '127.0.0.1');
  const text = fs.readFileSync(file, 'utf8');
  assert.deepEqual(text.trim().split('\n').map((line) => JSON.parse(line).action), ['block', 'servfail']);
  assert.deepEqual(verifyLog(text), []);
});

test('default logging retains allowed and ordinary query records', (t) => {
  const file = path.join(temp(t), 'default.jsonl');
  const log = new QueryLog(file);
  assert.ok(log.write({ action: 'allow', qname: 'allowed.example' }));
  assert.ok(log.write({ action: 'pass', qname: 'ordinary.example' }));
  assert.deepEqual(verifyLog(fs.readFileSync(file, 'utf8')), []);
});

test('restart resumes the hash chain and preserves prior records', (t) => {
  const file = path.join(temp(t), 'restart.jsonl');
  const first = new QueryLog(file);
  first.write({ action: 'block', qname: 'first.example' });
  const before = fs.readFileSync(file, 'utf8');
  const resumed = new QueryLog(file);
  assert.equal(resumed.prev, first.prev);
  resumed.write({ action: 'block', qname: 'second.example' });
  const after = fs.readFileSync(file, 'utf8');
  assert.ok(after.startsWith(before));
  assert.deepEqual(verifyLog(after), []);
});

test('restart reads only a bounded tail, not the complete log', (t) => {
  const dir = temp(t);
  const seedFile = path.join(dir, 'seed.jsonl');
  const seed = new QueryLog(seedFile);
  seed.write({ action: 'block', qname: 'last.example' });
  const record = fs.readFileSync(seedFile);
  const file = path.join(dir, 'large.jsonl');
  // A sparse prefix exercises the size boundary without allocating the history.
  // This is a tail-reader fixture, not a claim that the prefix is a valid chain.
  const fd = fs.openSync(file, 'w');
  fs.ftruncateSync(fd, 600 * 1024 * 1024);
  fs.writeSync(fd, Buffer.concat([Buffer.from('\n'), record]), 0, record.length + 1, 600 * 1024 * 1024);
  fs.closeSync(fd);
  const originalReadFile = fs.readFileSync;
  const originalRead = fs.readSync;
  let bytesRequested = 0;
  fs.readFileSync = (target, ...args) => {
    assert.notEqual(target, file, 'must not decode the full query history');
    return originalReadFile(target, ...args);
  };
  fs.readSync = (handle, buffer, offset, length, position) => {
    bytesRequested += length;
    assert.ok(length <= 64 * 1024, 'tail read must remain bounded');
    return originalRead(handle, buffer, offset, length, position);
  };
  try {
    assert.equal(new QueryLog(file).prev, seed.prev);
    assert.ok(bytesRequested > 0 && bytesRequested <= 64 * 1024);
  } finally {
    fs.readFileSync = originalReadFile;
    fs.readSync = originalRead;
  }
});

test('corrupt or incomplete final records fail closed without altering evidence', (t) => {
  const dir = temp(t);
  const file = path.join(dir, 'damaged.jsonl');
  for (const text of ['{"h":"not-a-valid-hash"}\n', '{"unfinished":', '{"h":"' + 'a'.repeat(64) + '","prev":"' + '0'.repeat(64) + '","action":"block"}\n']) {
    fs.writeFileSync(file, text);
    assert.throws(() => new QueryLog(file), /DNS log/i);
    assert.equal(fs.readFileSync(file, 'utf8'), text);
  }
});

test('oversized UDP answers carry TC and the original question', () => {
  const query = buildQuery('large.example', 16);
  const answer = Buffer.concat([buildRcodeResponse(query, 0), Buffer.alloc(600)]);
  const wire = limitUdpResponse(query, answer);
  assert.equal(wire.readUInt16BE(2) & 0x0200, 0x0200);
  assert.deepEqual(wire.subarray(12), query.subarray(12));
  assert.equal(wire.readUInt16BE(6), 0);
  assert(wire.length <= 512);
});
