// Armor's own phone server, driven with the same requests the Android companion sends.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { createIdentity } from '../armor.mjs';
import { caFingerprint, createPhoneNode, issueCertificate, phoneMayConnect, sealedStore } from '../phone-node.mjs';

const UA = 'ScriptureArmorCompanion/1.0 (Linux; Android 15; Pixel)';
const JPEG = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.from('a private field photo')]);
const RUN = { macIds: ['mac-local'], confirmed: true, arsenalConfirm: 'RUN_ARSENAL_PASS', humanIntake: 'manual', intakeSource: 'mobile-manual', source: 'ronin-os-android-companion' };

async function setup(t, extra = {}) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-phone-test-'))), identityDir = path.join(dir, 'id');
  createIdentity(identityDir, 'test');
  const clock = { t: Date.now() }, events = [], runs = [];
  const make = () => createPhoneNode({ identityDir, port: 0, setupPort: 0, bind: '127.0.0.1', name: 'Studio', addresses: async () => extra.at?.slice() ?? ['192.168.1.20', 'studio.local'], now: () => clock.t, feed: (_, m) => events.push(m), runTools: async (tools, gate) => { runs.push({ tools: tools.map((x) => x.id), gate }); return { ran: tools.length }; }, ...extra.options });
  const node = make(); t.after(async () => { await node.stop(); fs.rmSync(dir, { recursive: true, force: true }); });
  let ca = null;
  const ask = (route, { cookie, json, body, plain, headers = {} } = {}) => new Promise((ok, no) => {
    const [method, p] = route.split(' '), data = json ? JSON.stringify(json) : body, mod = plain ? http : https;
    const r = mod.request({ host: '127.0.0.1', port: plain ? node.ports().setup : node.ports().app, path: p, method, ca, headers: { 'user-agent': UA, ...(cookie ? { cookie } : {}), ...headers } }, (s) => { const c = []; s.on('data', (d) => c.push(d)); s.on('end', () => { const b = Buffer.concat(c); let j = null; try { j = JSON.parse(b); } catch {} ok({ status: s.statusCode, bytes: b, json: j, cookie: String(s.headers['set-cookie'] ?? '').split(';')[0] }); }); });
    r.on('error', no); r.end(data);
  });
  const turnOn = async () => { const v = await node.act({ action: 'switch', on: true }); ca = (await ask('GET /ronin-ca.pem', { plain: true })).bytes.toString(); return v; };
  const pair = async () => (await ask('POST /pair-code', { json: { code: (await node.act({ action: 'code' })).code.code } })).cookie;
  return { dir, identityDir, node, make, ask, turnOn, pair, clock, events, runs, getCa: () => ca };
}

test('only private networks and the mesh may connect', () => {
  for (const a of ['192.168.1.4', '10.1.2.3', '172.16.0.1', '100.64.1.9', '169.254.1.1', '127.0.0.1', '::1', '::ffff:192.168.1.4', 'fe80::1%en0', 'fd7a:115c:a1e0::7']) assert.equal(phoneMayConnect(a), true, a);
  for (const a of ['8.8.8.8', '172.32.0.1', '100.128.0.1', '::ffff:8.8.8.8', '2001:4860:4860::8888', 'fd00::1', '', undefined, 'studio.local']) assert.equal(phoneMayConnect(a), false, String(a));
});

test('a phone pairs with Armor alone and can use everything the companion asks for', async (t) => {
  const s = await setup(t);
  assert.equal(s.node.view().on, false, 'off until the owner turns it on'); assert.equal(s.node.ports(), null);
  const v = await s.turnOn();
  assert.equal(v.fingerprint, caFingerprint(s.getCa()), 'the page shows the same number as the phone');
  assert.deepEqual(v.addresses, ['192.168.1.20', 'studio.local']);
  assert.equal((await s.ask('GET /ping')).status, 200);
  for (const r of ['GET /family', 'GET /arsenal/boxed', 'GET /arsenal/mobile-tools.js', 'POST /arsenal/run', 'POST /field/upload', 'POST /unpair']) assert.equal((await s.ask(r, { json: r.startsWith('POST') ? {} : undefined })).status, 401, r);

  const cookie = await s.pair(); assert.match(cookie, /^km=[a-f0-9]{48}$/);
  const family = (await s.ask('GET /family', { cookie })).json;
  assert.deepEqual(family.family.macs, [{ id: 'mac-local', name: 'Studio', host: 'local', local: true, kind: 'mac' }]);
  assert.equal((await s.ask('POST /family/pair-macs', { cookie, json: { macIds: ['mac-local'] } })).status, 200);
  const list = (await s.ask('GET /arsenal/mobile-tools.json', { cookie })).json, script = (await s.ask('GET /arsenal/mobile-tools.js', { cookie })).bytes;
  assert.equal(crypto.createHash('sha256').update(script).digest('hex'), list.sha256);
  const tools = (await s.ask('GET /arsenal/boxed', { cookie })).json.tools; assert.equal(tools.length > 0 && tools.every((x) => x.boxed && x.id && x.name), true);

  assert.equal((await s.ask('POST /arsenal/run', { cookie, json: { toolIds: [tools[0].id] } })).status, 403, 'nothing runs without the phone owner’s yes');
  assert.equal((await s.ask('POST /arsenal/run', { cookie, json: { ...RUN, toolIds: ['made-up'] } })).status, 400);
  assert.equal(s.runs.length, 0);
  assert.equal((await s.ask('POST /arsenal/run', { cookie, json: { ...RUN, toolIds: [tools[0].id] } })).json.results[0].result.ran, 1);
  assert.deepEqual(s.runs[0].tools, [tools[0].id]);

  assert.equal((await s.ask('POST /field/upload?name=../../x.jpg', { cookie, body: 'not a photo' })).status, 415);
  const saved = (await s.ask('POST /field/upload?name=../../x.jpg', { cookie, body: JPEG })).json; assert.equal(saved.ok, true);
  assert.deepEqual(Buffer.from((await s.node.act({ action: 'photo', id: saved.saved })).photo, 'base64'), JPEG);
  await assert.rejects(s.node.act({ action: 'photo', id: 'certificate' }), /gone/);
  assert.equal((await s.node.act({ action: 'remove-photo', id: saved.saved })).photos.length, 0);
  assert.equal((await s.ask('POST /unpair', { cookie, json: {} })).status, 200);
  assert.equal((await s.ask('GET /family', { cookie })).status, 401);
});

test('everything it keeps is sealed, and an altered or swapped record is refused', async (t) => {
  const s = await setup(t); await s.turnOn(); const cookie = await s.pair(); await s.ask('POST /field/upload', { cookie, body: JPEG });
  const dir = path.join(s.identityDir, 'phone'), files = fs.readdirSync(dir);
  assert.deepEqual(files.filter((f) => !f.endsWith('.scripture')), []); assert.equal(files.length, 4);
  for (const f of files) {
    const raw = fs.readFileSync(path.join(dir, f), 'utf8'); assert.match(raw, /^SCRIPTURE-ARMOR v4\n/);
    for (const secret of ['PRIVATE KEY', 'private field photo', cookie.slice(3), 'Android phone', '"on"']) assert.equal(raw.includes(secret), false, `${f} shows ${secret}`);
    if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, f)).mode & 0o077, 0);
  }
  assert.deepEqual(fs.readdirSync(os.tmpdir()).filter((f) => /^armor-phone-(?!test-)/.test(f)), [], 'the working keys are gone');
  const store = sealedStore(s.identityDir), phones = path.join(dir, 'phones.scripture'), good = fs.readFileSync(phones);
  fs.copyFileSync(path.join(dir, 'settings.scripture'), phones); assert.throws(() => store.read('phones'), /changed outside Armor/);
  fs.writeFileSync(phones, good.toString().replace('"created":"2', '"created":"3')); assert.throws(() => store.read('phones'), /changed outside Armor/);
  assert.notEqual((await s.ask('GET /family', { cookie })).status, 200, 'a damaged list lets nobody in');
  assert.throws(() => store.write('../x', 'x'), /bad record/);
});

test('a code works once, expires, and locks after five wrong tries', async (t) => {
  const s = await setup(t); await s.turnOn();
  const code = async () => (await s.node.act({ action: 'code' })).code.code, use = (c) => s.ask('POST /pair-code', { json: { code: c } });
  assert.equal((await use('')).status, 403, 'no code has been asked for yet');
  const one = await code(); assert.equal((await use(one)).status, 200); assert.equal((await use(one)).status, 403);
  const two = await code(); s.clock.t += 10 * 60_000 + 1; assert.equal((await use(two)).status, 403);
  await code(); const token = new URL(s.node.pairLink()).hash.slice(6); assert.match(token, /^[a-f0-9]{32}$/);
  assert.match((await s.ask('GET /?pair=' + token)).cookie, /^km=/); assert.equal((await s.ask('GET /?pair=' + token)).status, 403);
  const three = await code(), wrong = three === '000000' ? '000001' : '000000';
  for (let i = 0; i < 5; i++) assert.equal((await use(wrong)).status, 403);
  assert.equal((await use(three)).status, 429); await assert.rejects(s.node.act({ action: 'code' }), /locked/);
  s.clock.t += 15 * 60_000 + 1; assert.equal((await use(await code())).status, 200);
});

test('it comes back on after a restart only if it was left on, and a new address gets a new certificate', async (t) => {
  const at = ['192.168.1.20'], s = await setup(t, { at }); await s.turnOn(); const cookie = await s.pair(), ca = s.getCa();
  const names = () => new Promise((ok, no) => { const c = tls.connect({ host: '127.0.0.1', port: s.node.ports().app, ca }, () => { ok(c.getPeerCertificate().subjectaltname); c.destroy(); }); c.on('error', no); });
  assert.match(await names(), /192\.168\.1\.20/);
  at[0] = '10.0.0.8'; await s.node.refresh(); assert.match(await names(), /10\.0\.0\.8/);
  const again = await setup(t); assert.equal(again.node.view().on, false); await again.node.resume(); assert.equal(again.node.view().on, false, 'never turned on, so it stays off');
  await s.node.stop(); await s.node.resume(); assert.equal(s.node.view().on, true); assert.match(await names(), /10\.0\.0\.8/);
  assert.equal((await s.ask('GET /family', { cookie })).status, 200, 'the phone stays paired and still trusts this computer');
  await s.node.act({ action: 'switch', on: false }); await s.node.resume(); assert.equal(s.node.view().on, false);
});

test('a taken port is said plainly', async (t) => {
  const busy = http.createServer(); await new Promise((ok) => busy.listen(0, '127.0.0.1', ok)); t.after(() => busy.close());
  const s = await setup(t, { options: { port: busy.address().port, setupPort: 0 } });
  await assert.rejects(s.node.act({ action: 'switch', on: true }), /Another Ronin app/); assert.equal(s.node.view().on, false);
});

test('reading the phone list never holds up a button, even while the account service is slow', async () => {
  const { createArmorDashboard } = await import('../dashboard.mjs');
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-phone-list-')), now = Math.floor(Date.now() / 1000);
  const json = (d, headers = {}) => new Response(JSON.stringify(d), { status: d.reserved ? 201 : d.emailCodeRequired ? 202 : 200, headers: { 'content-type': 'application/json', ...headers } });
  const quota = { quotaReservationOnly: true, deviceAdmissionGranted: false }, member = { email: 'fixture@example.test', mfa_verified_at: now };
  let slow = null, waiting = 0;
  const server = createArmorDashboard({ identityDir: path.join(temp, 'vault'), fetchImpl: async (url, o) => {
    const action = new URL(url).pathname.split('/').pop(), sent = o.body ? JSON.parse(o.body) : {};
    if (action === 'login') return json({ ok: true, emailCodeRequired: true, email: member.email, purpose: 'login', challengeId: 'fixture', expiresAt: now + 300 });
    if (action === 'verify') return json({ ok: true, mfaVerified: true, member }, { 'set-cookie': `ronin_armor=${'d'.repeat(64)};HttpOnly;Secure;Path=/;SameSite=Strict` });
    if (action === 'me') return json({ ok: true, mfaVerified: true, member });
    if (action === 'reserve') return json({ installationId: sent.installationId, reserved: true, ...quota });
    if (action === 'check') { if (slow && !waiting++) await slow; return json({ ok: true, installationId: sent.installationId, active: true, ...quota }); }
    throw new Error('unexpected ' + action);
  } });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  let release = () => {};
  try {
    const origin = 'http://127.0.0.1:' + server.address().port, token = JSON.parse(/const TOKEN=("[^"]+")/.exec(await (await fetch(origin)).text())[1]);
    const ask = (route, body) => fetch(origin + route, { method: body ? 'POST' : 'GET', headers: { 'x-scripture-armor-token': token, ...(body && { origin, 'content-type': 'application/json' }) }, ...(body && { body: JSON.stringify(body) }) });
    assert.equal((await ask('/api/phones')).status, 403);   // not signed in
    assert.equal((await fetch(origin + '/api/phones')).status, 403);   // no page token
    await ask('/api/account/login', { email: member.email, password: 'synthetic-password' }); await ask('/api/account/verify', { code: '12345678' });
    assert.equal((await ask('/api/activate', { acceptTerms: true, confirmMigration: true })).status, 200);
    slow = new Promise((r) => { release = r; });
    const list = ask('/api/phones');
    while (!waiting) await new Promise((r) => setTimeout(r, 5));
    const off = await ask('/api/phones', { action: 'switch', on: false }); assert.equal(off.status, 200, await off.text());
    release(); assert.deepEqual([(await list).status, (await (await ask('/api/phones')).json()).on], [200, false]);
  } finally { release(); await new Promise((r) => server.close(r)); fs.rmSync(temp, { recursive: true, force: true }); }
});

test('a slow list never paints over what the owner just did', async () => {
  const { attachPhones } = await import('../phone-controls.mjs');
  const node = () => ({ append() {}, replaceChildren() {}, removeAttribute() {} }), found = {}, q = (s) => (found[s] ??= node());
  const view = (on) => ({ on, addresses: [], phones: [], photos: [] }); let finish; const calls = [];
  const page = attachPhones({ q, document: { createElement: node }, call: (url, o) => { calls.push(o?.method ?? 'GET'); return o ? Promise.resolve(view(false)) : new Promise((r) => { finish = () => r(view(true)); }); } });
  try {
    page.show(true); const first = finish; first(); await new Promise((r) => setImmediate(r)); assert.equal(q('#phSwitch').textContent, 'TURN OFF');
    page.show(true); await q('#phSwitch').onclick(); finish(); await new Promise((r) => setImmediate(r));
    assert.equal(q('#phSwitch').textContent, 'TURN ON'); assert.deepEqual(calls, ['GET', 'GET', 'POST']);
  } finally { page.show(false); }
});
