// Armor on the owner's phone, served by this computer. It answers the Scripture Armor
// Android companion by itself: no other Ronin app has to be running.
//
// It is off until the owner turns it on, on the PHONES page. Only the home network and the
// private mesh can connect. A phone pairs with a one-time code shown on this computer.
//
// Everything kept here (paired phones, photos, the certificate's keys, on or off) is sealed
// to this computer's own Armor identity. There is no plain copy and no setting to allow one.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile, execFileSync } from 'node:child_process';
import { armorDecode, commitFor, loadIdentity, openSealedFile, parseScriptureFile, sealPlaintext, unsealFileKey, verifyFrameSignature } from './armor.mjs';

export const PHONE_PORT = 3091;
const CODE_MS = 10 * 60_000, LOCK_MS = 15 * 60_000, MISSES = 5, MAX_PHOTO = 25 * 1024 * 1024, MAX_PHOTOS = 500;
const HERE = path.dirname(fileURLToPath(import.meta.url));
const DAY = 86_400_000;

// ---- who may connect: private networks and the Headscale/Tailscale mesh ----
const near = new net.BlockList();
for (const [a, n] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['169.254.0.0', 16], ['100.64.0.0', 10], ['127.0.0.0', 8]]) near.addSubnet(a, n);
for (const [a, n] of [['fe80::', 10], ['fd7a:115c:a1e0::', 48], ['::1', 128]]) near.addSubnet(a, n, 'ipv6');
export function phoneMayConnect(address) {
  const a = String(address ?? '').replace(/^::ffff:(?=\d+\.)/i, '').replace(/%.*$/, ''), v = net.isIP(a);
  return v !== 0 && near.check(a, v === 6 ? 'ipv6' : 'ipv4');
}

// ---- sealed records ----
export function sealedStore(identityDir) {
  const dir = path.join(identityDir, 'phone');
  const file = (name) => { if (!/^[a-z0-9][a-z0-9._-]{0,120}$/i.test(name) || name.includes('..')) throw new Error('bad record name'); return path.join(dir, name + '.scripture'); };
  const identity = () => { const me = loadIdentity(identityDir); if (!me) throw new Error('Activate Scripture Armor first.'); return me; };
  return {
    write(name, bytes) {
      const target = file(name), me = identity(), plain = Buffer.concat([Buffer.from(name + '\n'), Buffer.from(bytes)]);   // the name is sealed in, so records cannot be swapped
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const tmp = `${target}.${crypto.randomUUID()}.tmp`;
      try { fs.writeFileSync(tmp, sealPlaintext(plain, me, me).text, { mode: 0o600, flag: 'wx' }); fs.renameSync(tmp, target); }
      finally { fs.rmSync(tmp, { force: true }); }
    },
    read(name) {
      let text; try { text = fs.readFileSync(file(name), 'utf8'); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
      const me = identity(), { frame, body } = parseScriptureFile(text);
      if (frame.sender_sign_fp !== me.signFp || !verifyFrameSignature(frame, body)) throw new Error(`${name} was changed outside Armor, so it was not used.`);
      const key = unsealFileKey(me, frame), plain = openSealedFile(key, frame, armorDecode(body, Buffer.from(frame.armor_seed, 'base64')));
      const head = Buffer.from(name + '\n');
      if (commitFor(key, plain) !== frame.commit || !plain.subarray(0, head.length).equals(head)) throw new Error(`${name} was changed outside Armor, so it was not used.`);
      return plain.subarray(head.length);
    },
    remove(name) { fs.rmSync(file(name), { force: true }); },
    names() { try { return fs.readdirSync(dir).filter((n) => n.endsWith('.scripture')).map((n) => n.slice(0, -10)); } catch { return []; } },
  };
}

// ---- the certificate ----
// The phone trusts one private authority, limited by name constraints to private addresses.
const CA_CNF = `[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3\n[dn]\nCN=Ronin Local CA\nO=Ronin Inc\n[v3]\nbasicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nnameConstraints=critical,${[
  ...['.local', 'localhost', '.ts.net'].map((d) => 'permitted;DNS:' + d),
  ...['127.0.0.1/255.255.255.255', '10.0.0.0/255.0.0.0', '172.16.0.0/255.240.0.0', '192.168.0.0/255.255.0.0', '100.64.0.0/255.192.0.0', '169.254.0.0/255.255.0.0', 'fd7a:115c:a1e0::/ffff:ffff:ffff::'].map((i) => 'permitted;IP:' + i)].join(',')}\n`;

/** Keys are made in memory. openssl needs them as files, so they exist for a moment in a private folder that is then removed. */
export function issueCertificate({ store, names, now = Date.now(), openssl = '/usr/bin/openssl' }) {
  let t = null; const saved = store.read('certificate'); if (saved) t = JSON.parse(saved);
  const wanted = names.join(',');
  if (t && t.caUntil > now + 30 * DAY && t.names === wanted && t.until > now + 30 * DAY) return t;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-phone-')), p = (n) => path.join(dir, n);
  const ssl = (...a) => execFileSync(openssl, a, { stdio: ['ignore', 'pipe', 'pipe'], timeout: 30_000 });
  const key = (bits) => crypto.generateKeyPairSync('rsa', { modulusLength: bits, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } }).privateKey;
  const put = (n, s) => fs.writeFileSync(p(n), s, { mode: 0o600 });
  try {
    if (!t || t.caUntil <= now + 30 * DAY) {
      const caKey = key(3072); put('ca.key', caKey); put('ca.cnf', CA_CNF);
      ssl('req', '-x509', '-new', '-key', p('ca.key'), '-sha256', '-days', '730', '-config', p('ca.cnf'), '-out', p('ca.pem'));
      t = { caKey, ca: fs.readFileSync(p('ca.pem'), 'utf8'), caUntil: now + 730 * DAY };
    }
    const serverKey = key(2048);
    put('ca.key', t.caKey); put('ca.pem', t.ca); put('s.key', serverKey);
    put('s.cnf', `[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Scripture Armor\nO=Ronin Inc\n[v3]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${wanted}\n`);
    ssl('req', '-new', '-key', p('s.key'), '-config', p('s.cnf'), '-out', p('s.csr'));
    const days = Math.min(700, Math.floor((t.caUntil - now) / DAY) - 1);
    ssl('x509', '-req', '-in', p('s.csr'), '-CA', p('ca.pem'), '-CAkey', p('ca.key'), '-set_serial', '0x' + crypto.randomBytes(12).toString('hex').replace(/^./, '1'), '-days', String(days), '-sha256', '-extfile', p('s.cnf'), '-extensions', 'v3', '-out', p('s.pem'));
    t = { ...t, key: serverKey, cert: fs.readFileSync(p('s.pem'), 'utf8'), names: wanted, until: now + days * DAY };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  store.write('certificate', JSON.stringify(t));
  return t;
}

// ---- this computer's own addresses ----
const TAILSCALE = ['/Applications/Tailscale.app/Contents/MacOS/Tailscale', '/opt/homebrew/bin/tailscale', '/usr/local/bin/tailscale'];
async function meshName() {
  for (const cli of TAILSCALE) {
    if (!fs.existsSync(cli)) continue;
    const out = await new Promise((done) => execFile(cli, ['status', '--json'], { timeout: 4000 }, (e, s) => done(e ? '' : s)));
    try { const s = JSON.parse(out); const name = String(s.Self?.DNSName ?? '').replace(/\.$/, ''); return s.BackendState === 'Running' && /^[a-z0-9.-]+\.ts\.net$/i.test(name) ? name : null; } catch { /* the next one */ }
  }
  return null;
}
export async function computerAddresses() {
  const ips = Object.values(os.networkInterfaces()).flat().filter((i) => i && !i.internal && i.family === 'IPv4' && phoneMayConnect(i.address)).map((i) => i.address);
  const rank = (a) => (a.startsWith('192.168.') ? 0 : a.startsWith('10.') ? 1 : a.startsWith('172.') ? 2 : a.startsWith('100.') ? 3 : 4);
  const mesh = await meshName(), host = os.hostname().toLowerCase();
  return [...ips.sort((a, b) => rank(a) - rank(b)), ...(mesh ? [mesh] : []), ...(/^[a-z0-9-]+\.local$/.test(host) ? [host] : [])];
}

const hash = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(hash(a)), Buffer.from(hash(b)));
export const caFingerprint = (pem) => crypto.createHash('sha256').update(pem).digest('hex').toUpperCase().match(/../g).join(':');

export function createPhoneNode({ identityDir, feed = () => {}, port = PHONE_PORT, setupPort = port ? port - 1 : 0, bind = '0.0.0.0', name = os.hostname().replace(/\.local$/i, ''), addresses = computerAddresses, runTools, openssl, now = Date.now } = {}) {
  const store = sealedStore(identityDir);
  const registry = () => JSON.parse(fs.readFileSync(path.join(HERE, 'tool-registry.json'), 'utf8')).tools.filter((t) => t.boxed === true);
  const run = runTools ?? (async (tools, humanGate) => {
    const { runArsenalPass } = await import('./arsenal-runner.mjs'), records = [];
    const result = await runArsenalPass({ tools, target: { kind: 'selftest' }, armorRoot: HERE, humanGate, record: (id, stage, state, status) => records.push({ id, stage, state, status }) });
    return { ...result, records, boxedOnly: true, network: 'none' };
  });
  let app = null, setup = null, tls = null, at = [], timer = null, ports = null, error = null, starting = null;
  let code = '', token = '', codeAt = -Infinity, misses = 0, lockedUntil = 0, running = 0;

  const phones = () => JSON.parse(store.read('phones') ?? '[]');
  const savePhones = (list) => store.write('phones', JSON.stringify(list));
  const freshCode = () => { code = String(crypto.randomInt(0, 1e6)).padStart(6, '0'); token = crypto.randomBytes(16).toString('hex'); codeAt = now(); };
  const wanted = () => { const s = store.read('settings'); return s ? JSON.parse(s).on === true : false; };

  function admit(req, given, expected) {
    if (now() < lockedUntil) return { status: 429, error: 'Too many wrong codes. Try again in 15 minutes.' };
    if (now() - codeAt > CODE_MS) return { status: 403, error: 'That code has expired. Get a new one on the computer.' };
    if (!expected || !same(given, expected)) {
      if (++misses >= MISSES) { lockedUntil = now() + LOCK_MS; misses = 0; codeAt = -Infinity; feed('phone', 'Phone pairing is locked for 15 minutes after five wrong codes.'); }
      return { status: 403, error: 'That code is not right.' };
    }
    misses = 0; codeAt = -Infinity; code = token = '';   // one use
    const cookie = crypto.randomBytes(24).toString('hex'), ua = String(req.headers['user-agent'] ?? '');
    const phone = { id: crypto.randomUUID(), name: /Android/i.test(ua) ? 'Android phone' : /iPhone|iPad/.test(ua) ? 'iPhone or iPad' : 'Phone', kind: /Android/i.test(ua) ? 'android' : 'phone', cookie: hash(cookie), pairedAt: new Date(now()).toISOString() };
    savePhones([...phones(), phone]);
    feed('phone', `${phone.name} was paired with this computer.`);
    return { status: 200, cookie: `km=${cookie}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=2592000` };
  }

  const send = (res, status, body, type = 'application/json', headers = {}) => { res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers }); res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body)); };
  const read = (req, max) => new Promise((ok, no) => {
    const parts = []; let size = 0;
    req.on('data', (d) => { size += d.length; if (size > max) { parts.length = 0; no(Object.assign(new Error('That is too large.'), { status: 413 })); } else parts.push(d); });
    req.on('end', () => ok(Buffer.concat(parts))); req.on('error', no); req.on('close', () => { if (!req.complete) no(new Error('The connection was cut off.')); });
  });
  const input = async (req) => { let v; try { v = JSON.parse((await read(req, 16_000)).toString('utf8') || '{}'); } catch (e) { if (e.status) throw e; } if (!v || typeof v !== 'object' || Array.isArray(v)) throw Object.assign(new Error('That request could not be read.'), { status: 400 }); return v; };
  const guarded = (handler) => async (req, res) => {
    try {
      if (!phoneMayConnect(req.socket.remoteAddress)) return send(res, 403, { ok: false, error: 'Private networks only.' });
      await handler(req, res, new URL(req.url, 'https://phone.local'));
    } catch (e) { if (!res.headersSent) send(res, e.status ?? 500, { ok: false, error: e.status ? e.message : 'That did not work on the computer.' }, undefined, { connection: 'close' }); }
  };

  async function phoneApi(req, res, url) {
    const route = `${req.method} ${url.pathname}`;
    if (route === 'GET /ping') return send(res, 200, { ok: true });
    if (route === 'POST /pair-code' || (route === 'GET /' && url.searchParams.has('pair'))) {
      const byCode = req.method === 'POST', given = byCode ? String((await input(req)).code ?? '') : url.searchParams.get('pair');
      const r = admit(req, given, byCode ? code : token);
      return send(res, r.status, { ok: r.status === 200, ...(r.error ? { error: r.error } : {}) }, undefined, r.cookie ? { 'set-cookie': r.cookie } : {});
    }
    const cookie = /(?:^|;\s*)km=([a-f0-9]{48})(?:;|$)/.exec(req.headers.cookie ?? '')?.[1];
    const me = cookie && phones().find((p) => p.cookie === hash(cookie) && now() - Date.parse(p.pairedAt) < 30 * DAY);
    if (!me) return send(res, 401, { ok: false, error: 'This phone is not paired.' });
    const mac = { id: 'mac-local', name, host: 'local', local: true, kind: 'mac' };
    switch (route) {
      case 'GET /family': return send(res, 200, { ok: true, family: { schema: 'ronin.device-family/1', macs: [mac], devices: [] }, me: { id: me.id, kind: me.kind, pairedMacIds: [mac.id] } });
      case 'POST /family/pair-macs': return (await input(req)).macIds?.every?.((id) => id === mac.id) ? send(res, 200, { ok: true }) : send(res, 400, { ok: false, error: 'Only this computer can be chosen here.' });
      case 'POST /unpair': savePhones(phones().filter((p) => p.id !== me.id)); feed('phone', `${me.name} was unpaired.`); return send(res, 200, { ok: true });
      case 'GET /arsenal/boxed': return send(res, 200, { ok: true, tools: registry().map((t) => ({ id: t.id, name: t.displayName, boxed: true })) });
      case 'GET /arsenal/mobile-tools.json': case 'GET /arsenal/mobile-tools.js': {
        const file = path.basename(url.pathname); return send(res, 200, fs.readFileSync(path.join(HERE, 'mobile', file)), file.endsWith('.json') ? 'application/json' : 'text/javascript; charset=utf-8');
      }
      case 'POST /arsenal/run': {
        const b = await input(req);
        if (b.confirmed !== true || b.arsenalConfirm !== 'RUN_ARSENAL_PASS' || b.humanIntake !== 'manual' || b.intakeSource !== 'mobile-manual') return send(res, 403, { ok: false, error: 'Confirm this run on the phone first.' });
        const ids = new Set(Array.isArray(b.toolIds) ? b.toolIds.map(String) : []), tools = registry().filter((t) => ids.has(t.id));
        if (!tools.length || tools.length !== ids.size) return send(res, 400, { ok: false, error: 'Choose tools from this computer’s list.' });
        if (running) return send(res, 409, { ok: false, error: 'A run is already going.' });
        running = 1;
        try { return send(res, 200, { ok: true, results: [{ macId: mac.id, ok: true, result: await run(tools, { confirmed: true, token: 'RUN_ARSENAL_PASS', intake: 'manual', source: 'mobile-manual' }) }] }); } finally { running = 0; }
      }
      case 'POST /field/upload': {
        if (photos().length >= MAX_PHOTOS) return send(res, 507, { ok: false, error: `This computer already holds ${MAX_PHOTOS} photos. Remove some first.` });
        const bytes = await read(req, MAX_PHOTO);
        if (bytes.length < 4 || bytes.readUIntBE(0, 3) !== 0xffd8ff) return send(res, 415, { ok: false, error: 'Only JPEG photos are accepted.' });
        const id = `photo-${now()}-${crypto.randomBytes(4).toString('hex')}`; store.write(id, bytes);
        feed('phone', `A photo from ${me.name} was sealed.`);
        return send(res, 200, { ok: true, saved: id });
      }
      default: return send(res, 404, { ok: false, error: 'Not found.' });
    }
  }
  // Plain HTTP serves one thing: the public certificate the phone needs before it can use HTTPS.
  function setupApi(req, res, url) {
    if (req.method === 'GET' && url.pathname === '/ronin-ca.pem') return send(res, 200, tls.ca, 'application/x-pem-file');
    return send(res, 404, 'Open Scripture Armor Companion on your phone and pair from there.', 'text/plain; charset=utf-8');
  }

  const photos = () => store.names().filter((n) => n.startsWith('photo-')).sort().reverse();
  const certNames = () => ['DNS:localhost', 'IP:127.0.0.1', ...at.map((a) => (net.isIP(a) ? 'IP:' : 'DNS:') + a)];
  const listen = (server, p) => new Promise((ok, no) => { server.once('error', no); server.listen(p, bind, () => { server.off('error', no); ok(server.address().port); }); });
  const close = (server) => new Promise((ok) => { if (!server?.listening) return ok(); server.close(() => ok()); server.closeAllConnections(); });

  async function start() {
    if (ports) return; if (starting) return starting;
    starting = (async () => {
      error = null; at = await addresses(); tls = issueCertificate({ store, names: certNames(), ...(openssl ? { openssl } : {}) });
      app = https.createServer({ key: tls.key, cert: tls.cert, minVersion: 'TLSv1.2' }, guarded(phoneApi)); setup = http.createServer(guarded(setupApi));
      app.requestTimeout = setup.requestTimeout = 120_000;
      try { const a = await listen(app, port), s = await listen(setup, setupPort); ports = { app: a, setup: s }; }
      catch (e) { await close(app); await close(setup); app = setup = null; error = e.code === 'EADDRINUSE' ? 'Another Ronin app on this computer is already answering phones. Pair from that app, or close it and turn this on again.' : 'Phones could not be turned on.'; throw new Error(error); }
      timer = setInterval(() => void refresh().catch(() => {}), 60_000); timer.unref();   // a new Wi-Fi address needs a new certificate
    })();
    try { await starting; } finally { starting = null; }
  }
  async function refresh() {
    if (!ports) return; const next = await addresses(); if (!ports || next.join() === at.join()) return;
    at = next; tls = issueCertificate({ store, names: certNames(), ...(openssl ? { openssl } : {}) }); app.setSecureContext({ key: tls.key, cert: tls.cert });
  }
  async function stop() { if (starting) await starting.catch(() => {}); clearInterval(timer); timer = null; ports = null; code = token = ''; codeAt = -Infinity; await Promise.all([close(app), close(setup)]); app = setup = null; }

  const view = () => ({
    on: ports !== null, error, name, addresses: ports ? at : [], fingerprint: ports ? caFingerprint(tls.ca) : null,
    code: ports && now() - codeAt <= CODE_MS ? { code, until: new Date(codeAt + CODE_MS).toISOString() } : null, locked: now() < lockedUntil,
    phones: phones().map(({ id, name: n, pairedAt }) => ({ id, name: n, pairedAt })), photos: photos().map((id) => ({ id, at: new Date(Number(id.split('-')[1])).toISOString() })),
  });
  // The page's buttons.
  async function act({ action, id, on } = {}) {
    if (action === 'switch') { if (on === true) { await start(); store.write('settings', '{"on":true}'); feed('phone', 'Phones can now pair with this computer.'); } else { store.write('settings', '{"on":false}'); await stop(); feed('phone', 'Phones are turned off.'); } }
    else if (action === 'code') { if (!ports) throw new Error('Turn phones on first.'); if (now() < lockedUntil) throw new Error('Pairing is locked for 15 minutes after too many wrong codes.'); freshCode(); }
    else if (action === 'unpair') savePhones(phones().filter((p) => p.id !== id));
    else if (action === 'photo') { if (!photos().includes(id)) throw new Error('That photo is gone.'); return { photo: store.read(id).toString('base64') }; }
    else if (action === 'remove-photo') { if (!photos().includes(id)) throw new Error('That photo is gone.'); store.remove(id); }
    else if (action !== 'list') throw new Error('Unknown action.');
    return view();
  }
  /** At launch: on again only if the owner left it on. */
  async function resume() { try { if (wanted()) await start(); } catch (e) { error ??= e.message; } }
  return Object.freeze({ act, start, stop, resume, refresh, view, ports: () => ports, pairLink: () => (ports && at[0] ? `http://${at[0]}:${ports.setup}/setup#pair=${token}` : null) });
}
