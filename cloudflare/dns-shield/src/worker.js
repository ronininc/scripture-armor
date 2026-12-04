// Scripture Armor DNS Shield — Cloudflare Worker DoH filter (RFC 8484).
// Ported from dns-shield.mjs (PR #7): same upstreams, lists, allowlist and
// suffix-matching semantics, but always-on (no dependency on the Mac).
//
// Endpoint: /dns-query/<TOKEN>   GET ?dns=<base64url>  or  POST application/dns-message
// Anything without the right token gets 404 — this is not an open resolver.

const UPSTREAMS = ['https://dns.quad9.net/dns-query', 'https://cloudflare-dns.com/dns-query'];
const HZ = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard';
const LISTS = [`${HZ}/tif.medium-onlydomains.txt`, `${HZ}/pro.mini-onlydomains.txt`];
const ALLOW = ['headscale.ronininc.org', 'ronininc.org', 'push.apple.com', 'apple.com',
  'icloud.com', 'icloud-content.com', 'apple-dns.net', 'mzstatic.com', 'cdn-apple.com'];
const CHUNK = 48 * 1024;            // 48 KiB BLOB rows (keeps each SQL statement under D1 100 KB limit)
const CT = 'application/dns-message';

// ---- compact set: 64-bit hash (two FNV-1a variants) in a sorted BigUint64Array ----
function h64(s) {
  let a = 0x811c9dc5, b = 0x01000193 ^ 0x5bd1e995;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    a = Math.imul(a ^ c, 0x01000193);
    b = Math.imul(b ^ c, 0x5bd1e995); b ^= b >>> 15;
  }
  return (BigInt(a >>> 0) << 32n) | BigInt(b >>> 0);
}
function has(arr, h) {
  let lo = 0, hi = arr.length - 1;
  while (lo <= hi) { const m = (lo + hi) >>> 1, v = arr[m];
    if (v === h) return true; if (v < h) lo = m + 1; else hi = m - 1; }
  return false;
}
export function buildSet(texts) {
  const out = [];
  for (const t of texts) for (let line of t.split('\n')) {
    line = line.trim().toLowerCase(); if (!line || line[0] === '#') continue;
    if (line.startsWith('*.')) line = line.slice(2);
    out.push(h64(line.replace(/\.$/, '')));
  }
  const arr = BigUint64Array.from(out).sort();
  let n = 0; for (let i = 0; i < arr.length; i++) if (i === 0 || arr[i] !== arr[n - 1]) arr[n++] = arr[i];
  return arr.slice(0, n);
}
// name and every parent suffix (subdomain blocking / allowing)
function suffixes(name) { const p = name.split('.'), r = []; for (let i = 0; i < p.length - 1; i++) r.push(p.slice(i).join('.')); return r; }
export function decide(name, set) {
  name = name.toLowerCase().replace(/\.$/, '');
  const sfx = suffixes(name);
  if (sfx.some((s) => ALLOW.includes(s)) || ALLOW.includes(name)) return 'allow';
  if (set && sfx.some((s) => has(set, h64(s)))) return 'block';
  return 'pass';
}

let SET = null, SET_AT = 0;
async function getSet(env) {
  if (SET && Date.now() - SET_AT < 3600e3) return SET;
  const { results } = await env.LOG.prepare('SELECT data FROM blocklist_chunks ORDER BY idx').all();
  if (results.length) {
    const parts = results.map((r) => new Uint8Array(r.data)), n = parts.reduce((a, p) => a + p.length, 0);
    const buf = new Uint8Array(n); let o = 0; for (const p of parts) { buf.set(p, o); o += p.length; }
    SET = new BigUint64Array(buf.buffer); SET_AT = Date.now();
  }
  return SET;
}

// ---- minimal DNS wire parsing ----
function parseQ(m) {
  if (m.length < 12) throw new Error('short');
  if (((m[4] << 8) | m[5]) < 1) throw new Error('noq');
  let o = 12; const labels = [];
  while (true) { const l = m[o++]; if (l === undefined || l > 63) throw new Error('bad name');
    if (l === 0) break; labels.push(String.fromCharCode(...m.subarray(o, o + l))); o += l; }
  return { name: labels.join('.'), qtype: (m[o] << 8) | m[o + 1], end: o + 4 };
}
function nxdomain(m, end) {
  // header + question only; QR=1, RD copied, RA=1, RCODE=3; zero AN/NS/AR
  const r = new Uint8Array(m.subarray(0, end));
  r[2] = 0x80 | (m[2] & 0x01); r[3] = 0x80 | 0x03;
  r[4] = 0; r[5] = 1; r.fill(0, 6, 12);
  return r;
}
function b64urlDecode(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }
function tokenOk(a, b) { if (!a || !b || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }

async function forward(msg) {
  for (const u of UPSTREAMS) {
    try {
      const r = await fetch(u, { method: 'POST', headers: { 'content-type': CT, accept: CT }, body: msg,
        signal: AbortSignal.timeout(2500) });
      if (r.ok) return new Uint8Array(await r.arrayBuffer());
    } catch (_) {}
  }
  return null;
}

// ---- hash-chained block log (D1). Client IP truncated to /24 (v4) or /48 (v6). ----
function truncIp(ip = '') {
  if (ip.includes(':')) return ip.split(':').slice(0, 3).join(':') + '::/48';
  const p = ip.split('.'); return p.length === 4 ? `${p[0]}.${p[1]}.${p[2]}.0/24` : 'unknown';
}
async function sha256hex(s) { const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join(''); }
async function logBlock(env, qname, qtype, ip, reason) {
  for (let i = 0; i < 4; i++) {
    const last = await env.LOG.prepare('SELECT id, hash FROM block_log ORDER BY id DESC LIMIT 1').first();
    const prevId = last ? last.id : 0, prevHash = last ? last.hash : '0'.repeat(64);
    const ts = new Date().toISOString(), net = truncIp(ip);
    const hash = await sha256hex([prevHash, ts, qname, qtype, net, reason].join('|'));
    try {
      await env.LOG.prepare('INSERT INTO block_log (id, prev_id, ts, qname, qtype, client_net, reason, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?)')
        .bind(prevId + 1, prevId, ts, qname, qtype, net, reason, prevHash, hash).run();
      return;
    } catch (_) { /* lost race on prev_id UNIQUE: retry on new tip */ }
  }
}

export async function refresh(env) {
  const texts = [];
  for (const u of LISTS) { const r = await fetch(u); if (!r.ok) throw new Error(`${u} ${r.status}`); texts.push(await r.text()); }
  const set = buildSet(texts);
  if (set.length < 1000) throw new Error('list suspiciously small; keeping old one');
  const bytes = new Uint8Array(set.buffer), stmts = [env.LOG.prepare('DELETE FROM blocklist_chunks')];
  for (let i = 0, k = 0; i < bytes.length; i += CHUNK, k++)
    stmts.push(env.LOG.prepare('INSERT INTO blocklist_chunks (idx, data) VALUES (?, ?)').bind(k, bytes.slice(i, i + CHUNK).buffer));
  stmts.push(env.LOG.prepare("INSERT OR REPLACE INTO meta (k, v) VALUES ('blocklist', ?)").bind(JSON.stringify({ count: set.length, at: new Date().toISOString() })));
  await env.LOG.batch(stmts);   // atomic swap
  return set.length;
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const m = url.pathname.match(/^\/dns-query\/([^/]+)$/);
    if (!m || !tokenOk(m[1], env.TOKEN)) return new Response('not found', { status: 404 });
    let msg;
    try {
      if (req.method === 'GET') { const d = url.searchParams.get('dns'); if (!d) throw 0; msg = b64urlDecode(d); }
      else if (req.method === 'POST') { if (!(req.headers.get('content-type') || '').startsWith(CT)) return new Response('unsupported media type', { status: 415 });
        msg = new Uint8Array(await req.arrayBuffer()); }
      else return new Response('method not allowed', { status: 405 });
      if (msg.length > 4096) throw 0;
    } catch (_) { return new Response('bad request', { status: 400 }); }
    let q; try { q = parseQ(msg); } catch (_) { return new Response('bad dns message', { status: 400 }); }
    const verdict = decide(q.name, await getSet(env));
    const hdr = { 'content-type': CT, 'cache-control': 'max-age=60' };
    if (verdict === 'block') {
      ctx.waitUntil(logBlock(env, q.name.toLowerCase(), q.qtype, req.headers.get('cf-connecting-ip'), 'hagezi').catch(() => {}));
      return new Response(nxdomain(msg, q.end), { headers: { ...hdr, 'x-shield': 'blocked' } });
    }
    const ans = await forward(msg);
    if (!ans) return new Response('upstream failure', { status: 502 });
    return new Response(ans, { headers: { ...hdr, 'x-shield': verdict } });
  },
  async scheduled(_e, env, ctx) { ctx.waitUntil(refresh(env)); },
};
