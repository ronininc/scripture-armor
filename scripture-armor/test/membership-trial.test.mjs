// membership-trial.test.mjs — the in-app free-trial view and cancel (membership-trial.mjs + the dashboard's Membership
// panel). Synthetic members; a scripted fetch stands in for the Ronin site. sessionStore is null (no Keychain).
// Run: NODE_OPTIONS=--import=<armor>/scripture-armor/test/release/lib/keychain-tripwire.mjs node --test test/membership-trial.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createTrialClient, sanitizeTrialPayload, trialCredentials, trialPanelText, trialServiceOrigin,
  TRIAL_CANCEL_CONFIRM, TRIAL_CANCEL_NOTICE,
} from '../membership-trial.mjs';
import { createArmorDashboard } from '../dashboard.mjs';
import { renderArmorDashboard } from '../dashboard-view.mjs';
import { redeemDashboardSession, sessionHeaders } from './dashboard-session.mjs';

const EXACT_NOTICE = 'Cancelling ends your free trial now. You will not be charged. No payment or repayment will be requested — not now and not later. Your trial membership access ends immediately when you confirm.';
const now = Math.floor(Date.now() / 1000);
const trialBody = (over = {}) => ({ ok: true, code: 'SA-SYNTH001', name: 'Synthetic', state: 'trial', trial: { status: 'active', live: true, lengthDays: 7, startsAt: now, endsAt: now + 7 * 86400, daysLeft: 7, cancelledAt: null, chargedCents: 0, autoCharge: false, paymentRequest: 'none', cancellable: true, cancelNotice: '<b>x</b>' }, pay: { cashTag: 'irrelevant' }, ...over });
const cancelledBody = (already = false) => ({ ok: true, cancelled: true, alreadyCancelled: already, chargedCents: 0, paymentRequested: false, code: 'SA-SYNTH001', state: 'trial_cancelled', trial: { status: 'cancelled', live: false, lengthDays: 7, startsAt: now, endsAt: now + 10, daysLeft: 0, cancelledAt: now + 10, chargedCents: 0, autoCharge: false, paymentRequest: 'closed', cancellable: false } });
const res = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

test('the cancel-point wording is exactly the owner-facing statement', () => {
  assert.equal(TRIAL_CANCEL_NOTICE, EXACT_NOTICE);
  assert.equal(TRIAL_CANCEL_CONFIRM, 'CANCEL_FREE_TRIAL');
});

test('origin is pinned: the Ronin site, or loopback http for local staging only', () => {
  assert.equal(trialServiceOrigin(), 'https://www.ronininc.org');
  assert.equal(trialServiceOrigin('http://127.0.0.1:8787'), 'http://127.0.0.1:8787');
  for (const bad of ['https://evil.example', 'http://www.ronininc.org', 'https://www.ronininc.org.evil.example', 'http://10.0.0.5:8787', 'javascript:alert(1)', 'https://www.ronininc.org/path']) {
    assert.throws(() => trialServiceOrigin(bad), /origin/i, bad);
  }
});

test('credentials are the funnel pair, normalized and validated', () => {
  assert.deepEqual(trialCredentials({ email: ' Ana@Example.Test ', code: 'sa-abc12345' }), { email: 'ana@example.test', code: 'SA-ABC12345' });
  assert.throws(() => trialCredentials({ email: 'nope', code: 'SA-1' }));
  assert.throws(() => trialCredentials({ email: 'a@b.c', code: '<script>' }));
});

test('payload sanitizing keeps only allow-listed fields; panel text never overclaims', () => {
  const v = sanitizeTrialPayload(trialBody());
  assert.equal(v.state, 'trial'); assert.equal(v.trial.daysLeft, 7); assert.equal(v.trial.cancellable, true);
  assert.equal(v.trial.cancelNotice, undefined); assert.equal(v.pay, undefined); assert.equal(v.code, undefined);
  assert.match(trialPanelText(v), /7 days left/);
  assert.match(trialPanelText(v), /Nothing is charged automatically/);
  const c = sanitizeTrialPayload(cancelledBody());
  assert.equal(c.trial.cancellable, false);
  assert.match(trialPanelText(c), /cancelled.*not charged.*no payment or repayment will be requested/);
  assert.match(trialPanelText(sanitizeTrialPayload({ state: 'active' })), /paid membership, not a free trial/);
  assert.equal(sanitizeTrialPayload({ state: '<img>' }).state, 'unknown');
  // A cancelled state can never be presented as cancellable, whatever the server says.
  assert.equal(sanitizeTrialPayload({ ...cancelledBody(), trial: { ...cancelledBody().trial, cancellable: true } }).trial.cancellable, false);
});

test('client: exact endpoints, bodies and headers; confirm required; refusals mapped; redirects and oversize refused', async () => {
  const calls = [];
  let next = () => res(trialBody());
  const client = createTrialClient({ origin: 'http://127.0.0.1:9', fetchImpl: async (url, init) => { calls.push({ url, init, body: JSON.parse(init.body) }); return next(); } });
  await client.status({ email: 'ana@example.test', code: 'SA-SYNTH001' });
  assert.equal(calls[0].url, 'http://127.0.0.1:9/api/armor/trial/status');
  assert.equal(calls[0].init.redirect, 'manual'); assert.equal(calls[0].init.headers.origin, 'http://127.0.0.1:9');
  assert.deepEqual(calls[0].body, { email: 'ana@example.test', code: 'SA-SYNTH001' });
  await assert.rejects(client.cancel({ email: 'ana@example.test', code: 'SA-SYNTH001' }), /Confirm the cancellation/);
  assert.equal(calls.length, 1, 'no network call without the confirm step');
  next = () => res(cancelledBody());
  const v = await client.cancel({ email: 'ana@example.test', code: 'SA-SYNTH001', confirm: TRIAL_CANCEL_CONFIRM });
  assert.equal(calls[1].url, 'http://127.0.0.1:9/api/armor/trial/cancel');
  assert.deepEqual(calls[1].body, { email: 'ana@example.test', code: 'SA-SYNTH001', confirm: 'CANCEL_FREE_TRIAL' });
  assert.equal(v.state, 'trial_cancelled');
  next = () => res({ ok: false, error: 'This is a paid membership, not a free trial. ...' }, 409);
  await assert.rejects(client.cancel({ email: 'ana@example.test', code: 'SA-SYNTH001', confirm: TRIAL_CANCEL_CONFIRM }), /paid membership/);
  next = () => res({ ok: false, error: '<script>x</script>' }, 404);
  await assert.rejects(client.status({ email: 'ana@example.test', code: 'SA-SYNTH001' }), /^Error: No application matches that email and code\.$/);
  next = () => new Response(null, { status: 302, headers: { location: 'https://evil.example' } });
  await assert.rejects(client.status({ email: 'ana@example.test', code: 'SA-SYNTH001' }), /redirects are refused/);
  next = () => res({ ok: true, pad: 'x'.repeat(40 * 1024) });
  await assert.rejects(client.status({ email: 'ana@example.test', code: 'SA-SYNTH001' }), /too large/);
});

test('dashboard view: Membership panel, Cancel free trial action, confirm step with the exact no-charge statement', () => {
  const html = renderArmorDashboard({ logo: '', termsText: 't', checkout: {}, trialCancelNotice: TRIAL_CANCEL_NOTICE });
  assert.match(html, /<h3>MEMBERSHIP<\/h3>/);
  assert.match(html, /id="trialCancel" class="hidden">CANCEL FREE TRIAL</);
  assert.match(html, /id="trialConfirm" class="hidden"/);
  assert.match(html, /YES, CANCEL MY FREE TRIAL NOW/);
  assert.ok(html.includes(`id="trialCancelNotice">${TRIAL_CANCEL_NOTICE}</p>`));
  assert.match(html, /'\/api\/membership\/trial','\/api\/membership\/trial\/cancel'/);
  const hostile = renderArmorDashboard({ logo: '', termsText: 't', checkout: {}, trialCancelNotice: '<img src=x>' });
  assert.ok(hostile.includes('&lt;img src=x&gt;'));
});

test('dashboard API: check → cancel (confirm required) → status reflects the end; no credentials leak; feed records it', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-trial-dash-'));
  const remote = [];
  let cancelled = false;
  const server = createArmorDashboard({
    identityDir: path.join(temp, 'identity'), sessionStore: null, membershipOrigin: 'http://127.0.0.1:9',
    fetchImpl: async (url, init) => {
      const u = new URL(url); remote.push({ path: u.pathname, body: init.body ? JSON.parse(init.body) : null });
      if (u.pathname === '/api/armor/trial/status') return res(cancelled ? cancelledBody(true) : trialBody());
      if (u.pathname === '/api/armor/trial/cancel') { const already = cancelled; cancelled = true; return res(cancelledBody(already)); }
      return res({ ok: false, error: 'not in fixture' }, 503);
    },
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  try {
    const cookie = await redeemDashboardSession(server, origin);
    const post = (p, b) => fetch(origin + p, { method: 'POST', headers: sessionHeaders(cookie, origin), body: JSON.stringify(b) });
    // no dashboard session → refused before anything leaves the device
    assert.equal((await fetch(origin + '/api/membership/trial/cancel', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ confirm: 'CANCEL_FREE_TRIAL' }) })).status, 403);
    assert.equal((await post('/api/membership/trial/cancel', { confirm: 'CANCEL_FREE_TRIAL' })).status, 409, 'check first');
    const check = await (await post('/api/membership/trial', { email: 'ana@example.test', code: 'SA-SYNTH001' })).json();
    assert.equal(check.trial.state, 'trial'); assert.match(check.trial.text, /7 days left/);
    assert.equal((await post('/api/membership/trial/cancel', {})).status, 400, 'confirm step required');
    assert.equal(remote.filter((r) => r.path.endsWith('/cancel')).length, 0);
    const c = await (await post('/api/membership/trial/cancel', { confirm: 'CANCEL_FREE_TRIAL' })).json();
    assert.equal(c.trial.state, 'trial_cancelled'); assert.match(c.trial.text, /not charged/);
    const st = await (await fetch(origin + '/api/status', { headers: { cookie } })).json();
    assert.equal(st.trial.state, 'trial_cancelled'); assert.equal(st.trial.trial.cancellable, false);
    assert.doesNotMatch(JSON.stringify(st), /SA-SYNTH001|ana@example\.test/, 'credentials stay in process memory');
    assert.ok(st.feed.some((e) => e.type === 'membership' && /Not charged/.test(e.message)));
    const again = await (await post('/api/membership/trial/cancel', { confirm: 'CANCEL_FREE_TRIAL' })).json();
    assert.equal(again.trial.state, 'trial_cancelled'); assert.equal(again.trial.alreadyCancelled, true);
    const st2 = await (await fetch(origin + '/api/status', { headers: { cookie } })).json();
    assert.equal(st2.feed.filter((e) => e.type === 'membership').length, 1, 'idempotent: one feed entry');
    assert.deepEqual(remote.find((r) => r.path.endsWith('/cancel')).body, { email: 'ana@example.test', code: 'SA-SYNTH001', confirm: 'CANCEL_FREE_TRIAL' });
    // the trial view is display state only: membership (signed receipt) stays unverified
    assert.equal(st.membership.verified, false);
  } finally { await new Promise((r) => server.close(r)); fs.rmSync(temp, { recursive: true, force: true }); }
});
