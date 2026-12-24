// Armor is free: a verified email account activates it. No payment is asked for
// or checked. What still locks: no sign-in, an ended session, a revoked device.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createArmorDashboard } from '../dashboard.mjs';
import { renderArmorDashboard } from '../dashboard-view.mjs';
import { createArmorAccountSession } from '../account-session.mjs';

const EMAIL = 'new-person@example.test', NOW = () => Math.floor(Date.now() / 1000);
const COOKIE = `ronin_armor=${'e'.repeat(64)}`;
const json = (body, status = 200, headers = {}) => Response.json(body, { status, headers });

function service() {
  const seen = []; let revoked = false, ended = false, full = false;
  const fetchImpl = async (url, options) => {
    const action = new URL(url).pathname.split('/').pop(); seen.push(action);
    const sent = options.body ? JSON.parse(options.body) : {};
    const lease = { ok: true, active: true, reserved: true, installationId: sent.installationId, quotaReservationOnly: true, deviceAdmissionGranted: false };
    if (action === 'register') return json({ ok: true, emailCodeRequired: true, email: EMAIL, purpose: 'register', challengeId: 'c1', expiresAt: NOW() + 600 }, 202);
    if (action === 'verify') return json({ ok: true, mfaVerified: true, member: { email: EMAIL, paid: false } }, 200, { 'set-cookie': `${COOKIE}; HttpOnly; Secure` });
    if (action === 'me') return ended ? json({ ok: false }, 401) : json({ ok: true, mfaVerified: true, member: { email: EMAIL, paid: false, mfa_verified_at: NOW() } });
    if (action === 'reserve') return full ? json({ ok: false }, 409) : json(lease, 201);
    if (action === 'check') return revoked ? json({ ok: false, error: 'revoked' }, 403) : json(lease);
    if (action === 'entitlement') return json({ ok: false }, 403); // the server says: never paid
    throw new Error('unexpected ' + action);
  };
  return { seen, fetchImpl, revoke: () => { revoked = true; }, end: () => { ended = true; }, fill: () => { full = true; } };
}

async function panel(t, s) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-free-')), identityDir = path.join(root, 'vault');
  const server = createArmorDashboard({ identityDir, fetchImpl: s.fetchImpl, sessionStore: null });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(async () => { await new Promise((r) => server.close(r)); fs.rmSync(root, { recursive: true, force: true }); });
  const origin = `http://127.0.0.1:${server.address().port}`;
  const token = JSON.parse(/const TOKEN=("[^"]+")/.exec(await (await fetch(origin)).text())[1]);
  return { identityDir, post: (route, body) => fetch(origin + route, { method: 'POST', headers: { origin, 'content-type': 'application/json', 'x-scripture-armor-token': token }, body: JSON.stringify(body) }) };
}
const signUp = async (p) => {
  assert.equal((await p.post('/api/account/register', { name: 'New', email: EMAIL, password: 'synthetic-password' })).status, 200);
  assert.equal((await p.post('/api/account/verify', { code: '12345678' })).status, 200);
};
const consent = { acceptTerms: true, confirmMigration: true };

test('a brand-new email that never paid activates, and payment is never asked about', async (t) => {
  const s = service(), p = await panel(t, s);
  assert.equal((await p.post('/api/activate', consent)).status, 401, 'no sign-in, no activation');
  assert.equal(fs.existsSync(path.join(p.identityDir, 'identity.json')), false);
  await signUp(p);
  const done = await p.post('/api/activate', consent), body = await done.json();
  assert.equal(done.status, 200, JSON.stringify(body)); assert.equal(body.activated, true);
  assert.equal(s.seen.includes('entitlement'), false);
  assert.ok(s.seen.includes('check'), 'the revocation check still runs');
});

test('a revoked device and a full account still cannot activate', async (t) => {
  for (const [stop, status] of [['revoke', 403], ['fill', 409]]) {
    const s = service(), p = await panel(t, s); await signUp(p); s[stop]();
    assert.equal((await p.post('/api/activate', consent)).status, status);
    assert.equal(fs.existsSync(path.join(p.identityDir, 'identity.json')), false);
  }
});

test('access lasts no longer than the verified session and ends with it', async () => {
  const s = service();
  const a = createArmorAccountSession({ fetchImpl: s.fetchImpl, installationProvider: () => ({ installationId: 'a'.repeat(64), installationEvidenceRef: 'local-metadata-sha256:' + 'b'.repeat(64) }) });
  await assert.rejects(a.verifyAccess(), /Sign in/);
  await a.register({ name: 'New', email: EMAIL, password: 'synthetic-password' }); await a.verify({ code: '12345678' });
  const access = await a.verifyAccess();
  assert.ok(access.term.endsAt > NOW() && access.term.endsAt <= NOW() + 43200);
  assert.doesNotMatch(JSON.stringify(access), /paid|entitled|ronin_armor=/);
  s.end(); await assert.rejects(a.verifyAccess()); assert.equal(a.state().authenticated, false);
});

test('the panel does not ask anyone to pay', () => {
  const html = renderArmorDashboard({ token: 't', logo: '', reportLogo: '', emblemMasks: null, termsText: '', version: '1' });
  assert.doesNotMatch(html, /paid entitlement|GET PAID DOWNLOAD|PAID DOWNLOADS|paying or not|purpose=download|billing metadata/i);
  assert.match(html, /Armor is free/);
});
