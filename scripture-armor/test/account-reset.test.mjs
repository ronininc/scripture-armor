import test from 'node:test';
import assert from 'node:assert/strict';
import { createArmorResetClient } from '../account-reset.mjs';

// Minimal Response-like with a streaming body, matching what the client reads.
function resp(status, obj, { cookie = null, contentType = 'application/json' } = {}) {
  const payload = Buffer.from(JSON.stringify(obj ?? {}), 'utf8');
  const headers = new Map([['content-type', contentType], ['content-length', String(payload.length)]]);
  if (cookie) headers.set('set-cookie', cookie);
  let sent = false;
  return {
    status,
    headers: { get: (k) => headers.get(k.toLowerCase()) ?? null, getSetCookie: () => (cookie ? [cookie] : []) },
    body: { getReader: () => ({ read: async () => (sent ? { done: true } : (sent = true, { value: payload, done: false })), cancel: async () => {} }) },
  };
}
// Fake worker: mirrors armor-auth.ts reset endpoints.
function fakeWorker({ account = 'owner@ex.com', code = '12345678', tooMany = false } = {}) {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    const u = String(url); const body = JSON.parse(opts.body);
    calls.push({ url: u, body });
    assert.equal(opts.headers.origin, 'https://www.ronininc.org');
    assert.equal(opts.redirect, 'manual');
    if (tooMany) return resp(429, { error: 'rate' });
    if (u.endsWith('/reset/request')) return resp(202, { ok: true, message: 'If an account matches, a reset code is on its way' });
    if (u.endsWith('/reset/verify')) {
      if (body.email === account && body.code === code && typeof body.newPassword === 'string' && body.newPassword.length >= 8) return resp(200, { ok: true, passwordReset: true });
      return resp(403, { error: 'codeDead' });
    }
    return resp(404, {});
  };
  return { fetchImpl, calls };
}

test('requestCode: 202 identical for a real account', async () => {
  const w = fakeWorker(); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  assert.deepEqual(await c.requestCode({ email: 'owner@ex.com' }), { ok: true });
  assert.equal(w.calls[0].url, 'https://www.ronininc.org/api/armor/auth/reset/request');
});
test('requestCode: 202 identical for an unknown account (no leak)', async () => {
  const w = fakeWorker(); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  assert.deepEqual(await c.requestCode({ email: 'nobody@ex.com' }), { ok: true });
});
test('requestCode: bad email refused before any network', async () => {
  const w = fakeWorker(); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  await assert.rejects(() => c.requestCode({ email: 'not-an-email' }), /valid account email/);
  assert.equal(w.calls.length, 0);
});
test('resetPassword: correct code + password -> passwordReset', async () => {
  const w = fakeWorker(); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  assert.deepEqual(await c.resetPassword({ email: 'owner@ex.com', code: '12345678', newPassword: 'brand-new-pass' }), { ok: true, passwordReset: true });
});
test('resetPassword: wrong code -> uniform codeDead', async () => {
  const w = fakeWorker(); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  await assert.rejects(() => c.resetPassword({ email: 'owner@ex.com', code: '00000000', newPassword: 'brand-new-pass' }), /expired, incorrect, replaced or already used/);
});
test('resetPassword: short password refused before network', async () => {
  const w = fakeWorker(); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  await assert.rejects(() => c.resetPassword({ email: 'owner@ex.com', code: '12345678', newPassword: 'short' }), /8 to 256 characters/);
  assert.equal(w.calls.length, 0);
});
test('resetPassword: non-numeric code refused before network', async () => {
  const w = fakeWorker(); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  await assert.rejects(() => c.resetPassword({ email: 'owner@ex.com', code: 'abcd', newPassword: 'brand-new-pass' }), /eight-digit/);
  assert.equal(w.calls.length, 0);
});
test('429 surfaces as a wait message on both paths', async () => {
  const w = fakeWorker({ tooMany: true }); const c = createArmorResetClient({ fetchImpl: w.fetchImpl });
  await assert.rejects(() => c.requestCode({ email: 'owner@ex.com' }), /Too many reset requests/);
  await assert.rejects(() => c.resetPassword({ email: 'owner@ex.com', code: '12345678', newPassword: 'brand-new-pass' }), /Too many attempts/);
});
test('a reset endpoint handing back a session cookie is refused', async () => {
  const fetchImpl = async () => resp(200, { ok: true, passwordReset: true }, { cookie: 'ronin_armor=' + 'a'.repeat(64) + '; HttpOnly; Secure' });
  const c = createArmorResetClient({ fetchImpl });
  await assert.rejects(() => c.resetPassword({ email: 'owner@ex.com', code: '12345678', newPassword: 'brand-new-pass' }), /unexpected session|unavailable/);
});
