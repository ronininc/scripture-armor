#!/usr/bin/env node
// dns-shield.mjs — Scripture Armor DNS Shield.
//
// A small filtering DNS resolver for the owner's Mac that serves the
// owner's other devices (e.g. an iPhone) over the Headscale tailnet.
//
// WHAT IT IS: DNS filtering. Each lookup is checked against maintained
// threat/tracker blocklists (HaGeZi) plus a local allowlist; blocked
// names get NXDOMAIN, everything else is forwarded upstream over
// DNS-over-HTTPS (Quad9 first, Cloudflare second). Every decision is
// written to a hash-chained JSONL log the vault beacon log can cite by
// entry id.
//
// WHAT IT IS NOT: file encryption. Sealed-file protection (armor/vaultd)
// still only applies on the Mac. DNS Shield does not seal, inspect, or
// wrap the phone's traffic — only its name lookups.
//
// LISTEN POLICY: loopback + the Mac's tailnet address (100.64.0.0/10,
// discovered at runtime and re-checked every 30s). Never a LAN or
// wildcard address. If the tailnet is down it serves loopback only.
//
// Zero dependencies; Node >= 22.

import dgram from 'node:dgram';
import net from 'node:net';
import https from 'node:https';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------- config
export const DEFAULT_UPSTREAMS = [
  // Bootstrap IPs are pinned so the resolver never needs DNS to find its
  // own upstream (no loop when this Mac's DNS points at itself). TLS is
  // still verified against the hostname.
  { url: 'https://dns.quad9.net/dns-query', ips: ['9.9.9.9', '149.112.112.112'] },
  { url: 'https://cloudflare-dns.com/dns-query', ips: ['1.1.1.1', '1.0.0.1'] },
];
const HZ = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard';
export const DEFAULT_LISTS = [
  // Threat Intelligence Feeds (medium): malware, phishing, scam, C2, cryptojacking.
  { name: 'hagezi-tif-medium', url: `${HZ}/tif.medium-onlydomains.txt` },
  // Pro mini: ads, trackers, telemetry — small and low false-positive.
  { name: 'hagezi-pro-mini', url: `${HZ}/pro.mini-onlydomains.txt` },
];
const REFRESH_MS = 8 * 60 * 60 * 1000; // HaGeZi lists declare "Expires: 8 hours"
const IFACE_POLL_MS = 30 * 1000;

// ------------------------------------------------------------ addresses
// Tailnet CGNAT range 100.64.0.0/10 (Headscale default prefixes.v4).
export function isTailnetV4(ip) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (!m) return false;
  const a = +m[1], b = +m[2];
  return a === 100 && b >= 64 && b <= 127;
}
// Tailscale/Headscale ULA range fd7a:115c:a1e0::/48.
export function isTailnetV6(ip) {
  return /^fd7a:115c:a1e0:/i.test(ip);
}
// Returns the exact addresses to bind: loopback + tailnet only.
export function pickListenAddrs(ifaces = os.networkInterfaces(), { ipv6 = false } = {}) {
  const out = new Set(['127.0.0.1']);
  if (ipv6) out.add('::1');
  for (const list of Object.values(ifaces)) {
    for (const a of list || []) {
      if (a.family === 'IPv4' || a.family === 4) { if (isTailnetV4(a.address)) out.add(a.address); }
      else if (ipv6 && isTailnetV6(a.address)) out.add(a.address);
    }
  }
  return [...out];
}
export function isAllowedBind(ip) {
  return ip === '127.0.0.1' || ip === '::1' || isTailnetV4(ip) || isTailnetV6(ip);
}

// ------------------------------------------------------------- dns wire
export function parseQuestion(msg) {
  if (!Buffer.isBuffer(msg) || msg.length < 12) throw new Error('short message');
  const qd = msg.readUInt16BE(4);
  if (qd !== 1) throw new Error('expected exactly one question');
  let off = 12; const labels = [];
  for (;;) {
    if (off >= msg.length) throw new Error('truncated qname');
    const len = msg[off];
    if (len === 0) { off += 1; break; }
    if (len & 0xc0) throw new Error('compressed qname in question');
    if (off + 1 + len > msg.length) throw new Error('truncated label');
    labels.push(msg.subarray(off + 1, off + 1 + len).toString('latin1'));
    off += 1 + len;
  }
  if (off + 4 > msg.length) throw new Error('truncated question');
  return {
    id: msg.readUInt16BE(0),
    flags: msg.readUInt16BE(2),
    name: labels.join('.').toLowerCase(),
    qtype: msg.readUInt16BE(off),
    qclass: msg.readUInt16BE(off + 2),
    end: off + 4,
  };
}
export function buildQuery(name, qtype = 1, id = 0x1234) {
  const parts = [Buffer.from([id >> 8, id & 255, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])];
  for (const l of name.split('.').filter(Boolean)) parts.push(Buffer.from([l.length]), Buffer.from(l, 'latin1'));
  parts.push(Buffer.from([0, qtype >> 8, qtype & 255, 0, 1]));
  return Buffer.concat(parts);
}
// Response carrying only the question, with the given rcode
// (3 = NXDOMAIN for blocked names, 2 = SERVFAIL when upstream fails).
export function buildRcodeResponse(query, rcode) {
  const q = parseQuestion(query);
  const head = Buffer.alloc(12);
  head.writeUInt16BE(q.id, 0);
  const opcode = q.flags & 0x7800, rd = q.flags & 0x0100;
  head.writeUInt16BE(0x8000 | opcode | rd | 0x0080 | (rcode & 0xf), 2);
  head.writeUInt16BE(1, 4);
  return Buffer.concat([head, query.subarray(12, q.end)]);
}
// Use the classic UDP ceiling even with EDNS; larger answers remain available over TCP.
export function limitUdpResponse(query, answer) {
  if (answer.length <= 512) return answer;
  const truncated = buildRcodeResponse(query, answer.readUInt16BE(2) & 0xf);
  truncated.writeUInt16BE(truncated.readUInt16BE(2) | 0x0200, 2);
  return truncated.length <= 512 ? truncated : null;
}
export const rcodeOf = (msg) => msg.readUInt16BE(2) & 0xf;
const QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS' };

// ------------------------------------------------------------ blocklists
export function parseDomainList(text) {
  const out = [];
  for (let line of text.split('\n')) {
    line = line.replace(/#.*/, '').trim().toLowerCase();
    if (!line) continue;
    line = line.replace(/^\*\./, '').replace(/^0\.0\.0\.0\s+|^127\.0\.0\.1\s+/, '').replace(/\.$/, '');
    if (/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(line)) out.push(line);
  }
  return out;
}
export class Filter {
  constructor() { this.block = new Map(); this.allow = new Set(); }
  addBlocklist(name, domains) { for (const d of domains) if (!this.block.has(d)) this.block.set(d, name); }
  setAllowlist(domains) { this.allow = new Set(domains); }
  get size() { return this.block.size; }
  // Suffix match: a listed domain blocks its subdomains (wildcard lists).
  // Allowlist wins over every blocklist, also by suffix.
  check(name) {
    const n = name.toLowerCase().replace(/\.$/, '');
    const labels = n.split('.');
    for (let i = 0; i < labels.length; i++) if (this.allow.has(labels.slice(i).join('.'))) return { action: 'allow', list: 'allowlist' };
    for (let i = 0; i < labels.length - 1; i++) {
      const list = this.block.get(labels.slice(i).join('.'));
      if (list) return { action: 'block', list };
    }
    return { action: 'pass', list: null };
  }
}
function download(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { timeout: 30000 }, (res) => {
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`${url}: HTTP ${res.statusCode}`)); }
      const chunks = []; res.on('data', (c) => chunks.push(c)); res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    }).on('error', reject).on('timeout', function () { this.destroy(new Error('timeout')); });
  });
}
// Loads lists, preferring a fresh download and falling back to the
// on-disk cache, so a reboot without network still filters.
export async function loadFilter({ lists = DEFAULT_LISTS, cacheDir, allowlistFile, fetcher = download, log = () => {} }) {
  const f = new Filter();
  for (const l of lists) {
    const cache = cacheDir && path.join(cacheDir, `${l.name}.txt`);
    let text = null;
    try { text = await fetcher(l.url); if (cache) { fs.mkdirSync(cacheDir, { recursive: true }); fs.writeFileSync(cache + '.tmp', text); fs.renameSync(cache + '.tmp', cache); } }
    catch (e) { log(`list ${l.name}: download failed (${e.message}); using cache`); if (cache && fs.existsSync(cache)) text = fs.readFileSync(cache, 'utf8'); }
    if (text) f.addBlocklist(l.name, parseDomainList(text));
    else log(`list ${l.name}: NO DATA (not filtering on this list)`);
  }
  if (allowlistFile && fs.existsSync(allowlistFile)) f.setAllowlist(parseDomainList(fs.readFileSync(allowlistFile, 'utf8')));
  return f;
}

// --------------------------------------------------------------- upstream
const agents = new Map();
export function dohQuery(query, upstreams = DEFAULT_UPSTREAMS, timeoutMs = 4000) {
  const tryOne = (u, ip) => new Promise((resolve, reject) => {
    const url = new URL(u.url);
    let agent = agents.get(u.url + ip);
    if (!agent) { agent = new https.Agent({ keepAlive: true, maxSockets: 16, lookup: (_h, opts, cb) => opts && opts.all ? cb(null, [{ address: ip, family: 4 }]) : cb(null, ip, 4) }); agents.set(u.url + ip, agent); }
    const req = https.request({ host: url.hostname, servername: url.hostname, path: url.pathname, method: 'POST', agent, timeout: timeoutMs,
      headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message', 'content-length': query.length } }, (res) => {
      const chunks = []; res.on('data', (c) => chunks.push(c));
      res.on('end', () => res.statusCode === 200 ? resolve(Buffer.concat(chunks)) : reject(new Error(`${u.url} HTTP ${res.statusCode}`)));
    });
    req.on('error', reject); req.on('timeout', () => req.destroy(new Error('upstream timeout')));
    req.end(query);
  });
  return (async () => {
    let last;
    for (const u of upstreams) for (const ip of (u.ips || [null])) {
      try { return await tryOne(u, ip); } catch (e) { last = e; }
    }
    throw last || new Error('no upstream');
  })();
}

// -------------------------------------------------------------------- log
// JSONL, one decision per line, hash-chained: h = sha256(prev_h + body).
// Each line carries id "dns-<12 hex>" so a beacon.log entry can cite it.
const LOG_TAIL_BYTES = 64 * 1024;
// Recover only the final record. This verifies that record, not the whole
// history; verifyLog remains the full-chain verifier. Never silently reset a
// damaged chain or truncate evidence after an interrupted write.
function readLogTailHash(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    if (size === 0) return '0'.repeat(64);
    const start = Math.max(0, size - LOG_TAIL_BYTES);
    const tail = Buffer.alloc(size - start);
    let count = 0;
    while (count < tail.length) {
      const n = fs.readSync(fd, tail, count, tail.length - count, start + count);
      if (n === 0) throw new Error('DNS log changed while reading its tail');
      count += n;
    }
    if (tail.at(-1) !== 10) throw new Error('DNS log has an incomplete final record; preserve and repair it before restarting');
    let end = tail.length;
    while (end > 0 && (tail[end - 1] === 10 || tail[end - 1] === 13)) end--;
    if (end === 0) {
      if (start === 0) return '0'.repeat(64);
      throw new Error('DNS log has no final record inside the bounded tail');
    }
    const boundary = tail.lastIndexOf(10, end - 1);
    if (boundary < 0 && start > 0) throw new Error('DNS log final record exceeds the bounded tail');
    let record;
    try { record = JSON.parse(tail.subarray(boundary + 1, end).toString('utf8')); }
    catch { throw new Error('DNS log has an invalid final record'); }
    if (!record || typeof record !== 'object' || Array.isArray(record)) throw new Error('DNS log has an invalid final record');
    const { prev, h, ...body } = record;
    if (typeof prev !== 'string' || typeof h !== 'string' || !/^[0-9a-f]{64}$/.test(prev) || !/^[0-9a-f]{64}$/.test(h)) {
      throw new Error('DNS log has an invalid final record hash');
    }
    const expected = crypto.createHash('sha256').update(prev + JSON.stringify(body)).digest('hex');
    if (h !== expected) throw new Error('DNS log final record hash does not match');
    return h;
  } finally {
    fs.closeSync(fd);
  }
}

export class QueryLog {
  constructor(file, { logPass = true } = {}) {
    this.file = file; this.logPass = logPass; this.prev = '0'.repeat(64);
    if (file) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      if (fs.existsSync(file)) this.prev = readLogTailHash(file);
    }
  }
  write(rec) {
    if (!this.logPass && (rec.action === 'pass' || rec.action === 'allow')) return null;
    const body = { ts: new Date().toISOString(), id: 'dns-' + crypto.randomBytes(6).toString('hex'), ...rec };
    const h = crypto.createHash('sha256').update(this.prev + JSON.stringify(body)).digest('hex');
    const line = JSON.stringify({ ...body, prev: this.prev, h });
    this.prev = h;
    if (this.file) fs.appendFileSync(this.file, line + '\n', { mode: 0o640 });
    return body.id;
  }
}
export function verifyLog(text) {
  let prev = '0'.repeat(64); const breaks = [];
  text.trim().split('\n').filter(Boolean).forEach((line, i) => {
    const { prev: p, h, ...body } = JSON.parse(line);
    const want = crypto.createHash('sha256').update(prev + JSON.stringify(body)).digest('hex');
    if (p !== prev || h !== want) breaks.push(`line ${i + 1}`);
    prev = h;
  });
  return breaks;
}

// ----------------------------------------------------------------- server
export function createResolver({ filter, log, upstream = (q) => dohQuery(q) }) {
  return async function resolve(msg, client) {
    let q;
    try { q = parseQuestion(msg); } catch { return null; } // drop garbage silently
    const verdict = filter.check(q.name);
    const base = { client, qname: q.name, qtype: QTYPES[q.qtype] || q.qtype };
    if (verdict.action === 'block') {
      log.write({ ...base, action: 'block', list: verdict.list, rcode: 'NXDOMAIN' });
      return buildRcodeResponse(msg, 3);
    }
    try {
      const resp = await upstream(msg);
      log.write({ ...base, action: verdict.action === 'allow' ? 'allow' : 'pass', rcode: rcodeOf(resp) });
      return resp;
    } catch (e) {
      log.write({ ...base, action: 'servfail', error: String(e.message || e) });
      return buildRcodeResponse(msg, 2);
    }
  };
}

export class DnsShield {
  constructor({ resolve, port = 53, addrs = null, ipv6 = false, say = console.log }) {
    Object.assign(this, { resolve, port, fixedAddrs: addrs, ipv6, say });
    this.bound = new Map(); // addr -> { udp, tcp }
  }
  async bindOne(addr) {
    if (!isAllowedBind(addr)) throw new Error(`refusing to bind non-loopback/non-tailnet address ${addr}`);
    const type = addr.includes(':') ? 'udp6' : 'udp4';
    const udp = dgram.createSocket({ type, reuseAddr: false });
    let tcp;
    try {
      udp.on('message', async (m, r) => { const out = await this.resolve(m, r.address); const wire = out && limitUdpResponse(m, out); if (wire) udp.send(wire, r.port, r.address); });
      await new Promise((res, rej) => { udp.once('error', rej); udp.bind(this.port, addr, () => { udp.off('error', rej); res(); }); });
      udp.on('error', (e) => this.say(`udp ${addr}: ${e.message}`));
      const port = this.port || udp.address().port; // tests: TCP shares UDP's random port
      tcp = net.createServer((sock) => {
        let buf = Buffer.alloc(0);
        sock.setTimeout(10000, () => sock.destroy());
        sock.on('data', async (d) => {
          buf = Buffer.concat([buf, d]);
          while (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
            const len = buf.readUInt16BE(0); const m = buf.subarray(2, 2 + len); buf = buf.subarray(2 + len);
            const out = await this.resolve(m, sock.remoteAddress);
            if (out && !sock.destroyed) { const l = Buffer.alloc(2); l.writeUInt16BE(out.length); sock.write(Buffer.concat([l, out])); }
          }
        });
        sock.on('error', () => {});
      });
      await new Promise((res, rej) => { tcp.once('error', rej); tcp.listen(port, addr, () => { tcp.off('error', rej); res(); }); });
      tcp.on('error', (e) => this.say(`tcp ${addr}: ${e.message}`));
      this.port = port;
    } catch (err) {
      // A failed TCP bind must not leave an untracked UDP listener behind.
      // Await closure so the caller can retry the same port immediately.
      await Promise.all([udp, tcp].filter(Boolean).map((listener) => new Promise((done) => {
        try { listener.close(() => done()); } catch { done(); }
      })));
      throw err;
    }
    this.bound.set(addr, { udp, tcp });
    this.say(`listening ${addr}:${this.port} (udp+tcp)`);
  }
  async sync() {
    const want = new Set(this.fixedAddrs || pickListenAddrs(undefined, { ipv6: this.ipv6 }));
    for (const [a, s] of this.bound) if (!want.has(a)) { s.udp.close(); s.tcp.close(); this.bound.delete(a); this.say(`stopped ${a} (address gone)`); }
    for (const a of want) if (!this.bound.has(a)) { try { await this.bindOne(a); } catch (e) { this.say(`bind ${a}:${this.port} failed: ${e.message}`); } }
  }
  async start() { await this.sync(); if (!this.fixedAddrs) this.timer = setInterval(() => this.sync(), IFACE_POLL_MS); return this; }
  stop() { clearInterval(this.timer); for (const s of this.bound.values()) { s.udp.close(); s.tcp.close(); } this.bound.clear(); }
}

// -------------------------------------------------------------------- cli
function argv(name, dflt) { const i = process.argv.indexOf(`--${name}`); return i > 0 ? process.argv[i + 1] : dflt; }
async function main() {
  const stateDir = argv('state-dir', '/var/db/scripture-armor/dns-shield');
  const logFile = argv('log', '/var/log/scripture-armor/dns-shield.jsonl');
  const allowlistFile = argv('allowlist', path.join(path.dirname(fileURLToPath(import.meta.url)), 'dns-shield', 'allowlist.txt'));
  const port = Number(argv('port', '53'));
  const logPass = !process.argv.includes('--blocks-only');
  const say = (m) => console.log(`[dns-shield ${new Date().toISOString()}] ${m}`);
  let filter = await loadFilter({ cacheDir: path.join(stateDir, 'lists'), allowlistFile, log: say });
  say(`filter loaded: ${filter.size} blocked domains, ${filter.allow.size} allowlisted`);
  const log = new QueryLog(logFile, { logPass });
  const ref = { filter };
  const resolve = createResolver({ filter: { check: (n) => ref.filter.check(n) }, log });
  const shield = await new DnsShield({ resolve, port, ipv6: process.argv.includes('--ipv6'), say }).start();
  setInterval(async () => { try { ref.filter = await loadFilter({ cacheDir: path.join(stateDir, 'lists'), allowlistFile, log: say }); say(`lists refreshed: ${ref.filter.size}`); } catch (e) { say(`refresh failed: ${e.message}`); } }, REFRESH_MS);
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { shield.stop(); process.exit(0); });
}
function isMainModule() {
  if (!process.argv[1]) return false;
  try { return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url)); }
  catch { return false; }
}
if (isMainModule() && process.argv[2] === 'serve') main().catch((e) => { console.error(e); process.exit(1); });
