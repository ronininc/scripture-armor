#!/usr/bin/env node
// run-tests-dns-shield.mjs — DNS Shield: listen policy, wire format,
// filtering, allowlist, hash-chained log, live UDP+TCP serving against a
// mock upstream, installer render, plist + mobileconfig validity.
// Set DNS_SHIELD_LIVE=1 to also hit the real Quad9 DoH upstream.
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import * as S from '../dns-shield.mjs';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
let pass = 0, fail = 0;
async function t(name, fn) {
  try { await fn(); pass++; console.log(`PASS ${name}`); }
  catch (e) { fail++; console.log(`FAIL ${name}: ${e.message}`); }
}
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dns-shield-'));

await t('tailnet range is exactly 100.64.0.0/10', () => {
  for (const ip of ['100.64.0.1', '100.100.100.100', '100.127.255.254']) assert.ok(S.isTailnetV4(ip), ip);
  for (const ip of ['100.63.255.255', '100.128.0.1', '192.168.1.5', '10.0.0.2', '0.0.0.0', '172.16.0.1']) assert.ok(!S.isTailnetV4(ip), ip);
});
await t('pickListenAddrs: loopback + tailnet only, never LAN or wildcard', () => {
  const ifaces = { lo0: [{ address: '127.0.0.1', family: 'IPv4' }], en0: [{ address: '192.168.1.20', family: 'IPv4' }, { address: 'fe80::1', family: 'IPv6' }],
    utun4: [{ address: '100.64.0.7', family: 'IPv4' }, { address: 'fd7a:115c:a1e0::7', family: 'IPv6' }] };
  assert.deepEqual(S.pickListenAddrs(ifaces), ['127.0.0.1', '100.64.0.7']);
  assert.deepEqual(S.pickListenAddrs(ifaces, { ipv6: true }).sort(), ['100.64.0.7', '127.0.0.1', '::1', 'fd7a:115c:a1e0::7'].sort());
  assert.deepEqual(S.pickListenAddrs({ en0: [{ address: '192.168.1.20', family: 'IPv4' }] }), ['127.0.0.1']);
});
await t('bindOne refuses LAN and wildcard addresses', async () => {
  const s = new S.DnsShield({ resolve: async () => null, port: 0, addrs: [], say: () => {} });
  for (const a of ['0.0.0.0', '192.168.1.20', '::']) await assert.rejects(() => s.bindOne(a), /refusing/);
});
await t('wire: parse query, build NXDOMAIN keeps id/question/RD', () => {
  const q = S.buildQuery('Evil.Example.COM', 28, 0xbeef);
  const p = S.parseQuestion(q);
  assert.equal(p.name, 'evil.example.com'); assert.equal(p.qtype, 28); assert.equal(p.id, 0xbeef);
  const r = S.buildRcodeResponse(q, 3);
  assert.equal(r.readUInt16BE(0), 0xbeef); assert.equal(S.rcodeOf(r), 3);
  assert.ok(r.readUInt16BE(2) & 0x8000, 'QR'); assert.ok(r.readUInt16BE(2) & 0x0100, 'RD');
  assert.deepEqual(r.subarray(12), q.subarray(12));
  assert.throws(() => S.parseQuestion(Buffer.alloc(5)));
});
await t('blocklist parsing: hagezi wildcard + hosts formats, comments dropped', () => {
  assert.deepEqual(S.parseDomainList('# Title: x\nbad.com\n*.c2.net\n0.0.0.0 track.io\n\nnot a domain\nok.org # note\n'), ['bad.com', 'c2.net', 'track.io', 'ok.org']);
});
const filter = new S.Filter();
filter.addBlocklist('hagezi-tif-medium', ['malware.test', 'phish.example']);
filter.addBlocklist('hagezi-pro-mini', ['tracker.example', 'cdn.allowed.example']);
filter.setAllowlist(['allowed.example']);
await t('filter: exact + subdomain block, allowlist wins, parent not blocked', () => {
  assert.deepEqual(filter.check('malware.test'), { action: 'block', list: 'hagezi-tif-medium' });
  assert.equal(filter.check('a.b.malware.test').action, 'block');
  assert.equal(filter.check('x.tracker.example.').list, 'hagezi-pro-mini');
  assert.equal(filter.check('cdn.allowed.example').action, 'allow');
  assert.equal(filter.check('test').action, 'pass');
  assert.equal(filter.check('example').action, 'pass');
  assert.equal(filter.check('notmalware.test').action, 'pass');
});
await t('loadFilter: falls back to on-disk cache when download fails', async () => {
  const lists = [{ name: 'l1', url: 'x' }];
  await S.loadFilter({ lists, cacheDir: tmp, fetcher: async () => 'cached.bad\n' });
  const f = await S.loadFilter({ lists, cacheDir: tmp, fetcher: async () => { throw new Error('offline'); } });
  assert.equal(f.check('cached.bad').action, 'block');
});
const logFile = path.join(tmp, 'q.jsonl');
const qlog = new S.QueryLog(logFile);
let upstreamCalls = 0;
const fakeUpstream = async (q) => { upstreamCalls++; const r = Buffer.from(q); r.writeUInt16BE(0x8180, 2); return r; };
const resolve = S.createResolver({ filter, log: qlog, upstream: fakeUpstream });
const shield = new S.DnsShield({ resolve, port: 0, addrs: ['127.0.0.1'], say: () => {} });
await shield.start();
const udpAsk = (name) => new Promise((res, rej) => {
  const c = dgram.createSocket('udp4'); const to = setTimeout(() => { c.close(); rej(new Error('timeout')); }, 3000);
  c.on('message', (m) => { clearTimeout(to); c.close(); res(m); });
  c.send(S.buildQuery(name), shield.port, '127.0.0.1');
});
const tcpAsk = (name) => new Promise((res, rej) => {
  const q = S.buildQuery(name); const l = Buffer.alloc(2); l.writeUInt16BE(q.length);
  const s = net.connect(shield.port, '127.0.0.1', () => s.write(Buffer.concat([l, q])));
  let buf = Buffer.alloc(0);
  s.on('data', (d) => { buf = Buffer.concat([buf, d]); if (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) { s.end(); res(buf.subarray(2)); } });
  s.on('error', rej);
});
await t('serve UDP: blocked name -> NXDOMAIN without touching upstream', async () => {
  const before = upstreamCalls; const r = await udpAsk('www.phish.example');
  assert.equal(S.rcodeOf(r), 3); assert.equal(upstreamCalls, before);
});
await t('serve UDP: clean name -> forwarded upstream', async () => {
  const before = upstreamCalls; const r = await udpAsk('example.org');
  assert.equal(S.rcodeOf(r), 0); assert.equal(upstreamCalls, before + 1);
});
await t('serve TCP: blocked and allowlisted', async () => {
  assert.equal(S.rcodeOf(await tcpAsk('malware.test')), 3);
  assert.equal(S.rcodeOf(await tcpAsk('cdn.allowed.example')), 0);
});
await t('upstream failure -> SERVFAIL, logged', async () => {
  const r2 = S.createResolver({ filter, log: qlog, upstream: async () => { throw new Error('down'); } });
  assert.equal(S.rcodeOf(await r2(S.buildQuery('example.net'), '127.0.0.1')), 2);
});
shield.stop();
await t('log: every decision recorded with citeable id, hash chain verifies', () => {
  const text = fs.readFileSync(logFile, 'utf8'); const rows = text.trim().split('\n').map((l) => JSON.parse(l));
  const blocks = rows.filter((r) => r.action === 'block');
  assert.equal(blocks.length, 2); assert.match(blocks[0].id, /^dns-[0-9a-f]{12}$/);
  assert.equal(blocks[0].list, 'hagezi-tif-medium'); assert.equal(blocks[0].client, '127.0.0.1');
  assert.ok(rows.some((r) => r.action === 'allow') && rows.some((r) => r.action === 'pass') && rows.some((r) => r.action === 'servfail'));
  assert.deepEqual(S.verifyLog(text), []);
  const tampered = text.replace('www.phish.example', 'www.fine.example');
  assert.ok(S.verifyLog(tampered).length > 0, 'tamper detected');
});
await t('log: chain continues across restart', () => {
  new S.QueryLog(logFile).write({ action: 'block', qname: 'after.restart' });
  assert.deepEqual(S.verifyLog(fs.readFileSync(logFile, 'utf8')), []);
});
await t('installer --render-only: valid plist, service account, RunAtLoad+KeepAlive, port 53', () => {
  const out = execFileSync('bash', [path.join(ROOT, 'mac/install-dns-shield.sh'), '--render-only', '--node-bin', process.execPath], { encoding: 'utf8' });
  assert.ok(!out.includes('__'), 'no unrendered placeholders');
  const f = path.join(tmp, 'p.plist'); fs.writeFileSync(f, out);
  const j = JSON.parse(execFileSync('python3', ['-c', 'import plistlib,json,sys;print(json.dumps(plistlib.load(open(sys.argv[1],"rb"))))', f], { encoding: 'utf8' }));
  assert.equal(j.UserName, '_scripturearmor'); assert.equal(j.RunAtLoad, true); assert.equal(j.KeepAlive, true);
  assert.ok(j.ProgramArguments.includes('serve')); assert.equal(j.ProgramArguments.at(-1), '53');
});
await t('mobileconfig template: valid plist, DoH to Cloudflare Worker w/ token placeholder, unsigned, unique UUIDs', () => {
  const f = path.join(ROOT, 'dns-profiles/dns-shield.mobileconfig.template');
  const j = JSON.parse(execFileSync('python3', ['-c', 'import plistlib,json,sys;print(json.dumps(plistlib.load(open(sys.argv[1],"rb"))))', f], { encoding: 'utf8' }));
  const p = j.PayloadContent[0];
  assert.equal(j.PayloadType, 'Configuration'); assert.equal(p.PayloadType, 'com.apple.dnsSettings.managed');
  assert.equal(p.DNSSettings.DNSProtocol, 'HTTPS'); assert.equal(p.DNSSettings.ServerURL, 'https://scripture-dns-shield.robbiebrown2026.workers.dev/dns-query/__DOH_TOKEN__');
  assert.notEqual(p.PayloadUUID, j.PayloadUUID);
  assert.ok(!fs.readFileSync(f, 'utf8').includes('PKCS7'));
});
await t('worker: allowlist beats blocklist, subdomain blocking, compact set', async () => {
  const W = await import(path.join(ROOT, 'cloudflare/dns-shield/src/worker.js'));
  const set = W.buildSet(['# c\nevil.example\n*.track.example\n']);
  assert.equal(set.length, 2);
  assert.equal(W.decide('a.b.evil.example', set), 'block'); assert.equal(W.decide('x.track.example.', set), 'block');
  assert.equal(W.decide('good.example', set), 'pass'); assert.equal(W.decide('headscale.ronininc.org', W.buildSet(['ronininc.org'])), 'allow');
});
if (process.env.DNS_SHIELD_LIVE === '1') {
  await t('LIVE: Quad9 DoH answers example.com via pinned bootstrap IP', async () => {
    const r = await S.dohQuery(S.buildQuery('example.com'));
    assert.equal(S.rcodeOf(r), 0); assert.ok(r.readUInt16BE(6) > 0, 'has answers');
  });
}
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\ndns-shield: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
