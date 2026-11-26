import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import fs from 'node:fs';
import { createArmorAccountSession } from '../account-session.mjs';
import { renderArmorDashboard } from '../dashboard-view.mjs';

const now = 1_800_000_000;
const member = { email: 'synthetic@example.test', mfa_verified_at: now };
const receipt = { ok: true, accountDeactivated: true, futureBillingStopped: true, localProtectionUnchanged: true };
const respond = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

function setup({ continuity = false, capability = true, result = receipt } = {}) {
  const seen = [];
  let time = now;
  const session = createArmorAccountSession({
    now: () => time,
    localProtectionContinuityReady: continuity,
    fetchImpl: async (url, opts) => {
      const endpoint = new URL(url).pathname.split('/auth/')[1];
      assert.equal(new URL(url).origin, 'https://www.ronininc.org');
      assert.equal(opts.redirect, 'manual');
      const body = opts.body ? JSON.parse(opts.body) : undefined;
      seen.push({ endpoint, body });
      if (endpoint === 'login') return respond({ ok: true, emailCodeRequired: true, challengeId: 'login-fixture', email: member.email, purpose: 'login', expiresAt: now + 300 }, 202);
      if (endpoint === 'verify') return respond({ ok: true, mfaVerified: true, member }, 200, { 'set-cookie': 'ronin_armor=' + 'a'.repeat(64) + '; Secure; HttpOnly' });
      assert.match(opts.headers.cookie, /^ronin_armor=/);
      if (endpoint === 'me') return respond({ ok: true, mfaVerified: true, member, accountDeletionAvailable: capability });
      if (endpoint === 'delete/request') return respond({ ok: true, deletionCodeRequired: true, challengeId: 'delete-fixture', expiresAt: now + 300 }, 202);
      if (endpoint === 'delete/confirm') return body.code === '98765432' ? respond(result) : respond({ ok: false, error: 'synthetic private detail' }, 403);
      assert.fail('unexpected route: ' + endpoint);
    },
  });
  return { session, seen, advance: () => { time += 301; }, login: async () => {
    await session.login({ email: member.email, password: 'synthetic-passphrase' });
    return session.verify({ code: '12345678' });
  } };
}

test('both installed continuity and backend capability are required; signed out cannot start', async () => {
  for (const opts of [{}, { continuity: true, capability: false }]) {
    const f = setup(opts);
    await assert.rejects(f.session.requestDeletion(), /Sign in/);
    assert.equal(f.seen.length, 0);
    assert.notEqual((await f.login()).accountDeletionAvailable, true);
    await assert.rejects(f.session.requestDeletion(), /not available/);
    assert.equal(f.seen.some(x => x.endpoint.startsWith('delete/')), false);
  }
});
test('purpose-specific OTP, explicit phrase and complete receipt required; clears login only on success', async () => {
  const f = setup({ continuity: true });
  assert.equal((await f.login()).accountDeletionAvailable, true);
  await assert.rejects(f.session.confirmDeletion({ code: '98765432', confirm: 'DELETE ACCOUNT' }), /Request a new/);
  assert.deepEqual(await f.session.requestDeletion(), { deletionCodeRequired: true });
  await assert.rejects(f.session.confirmDeletion({ code: '98765432' }), /confirm account deletion/);
  await assert.rejects(f.session.confirmDeletion({ code: '00000000', confirm: 'DELETE ACCOUNT' }), e => !e.message.includes('synthetic private detail'));
  assert.equal(f.session.state().authenticated, true);
  assert.deepEqual(await f.session.confirmDeletion({ code: '98765432', confirm: 'DELETE ACCOUNT', email: 'elsewhere@example.test' }), {
    accountDeactivated: true, futureBillingStopped: true, localProtectionUnchanged: true,
  });
  assert.deepEqual(f.seen.at(-1).body, { code: '98765432', challengeId: 'delete-fixture', confirm: 'DELETE ACCOUNT' });
  assert.equal(f.session.state().authenticated, false);
  assert.equal(f.seen.some(x => /logout|revoke/.test(x.endpoint)), false);
});
test('expiry and incomplete billing receipt cannot report deletion', async () => {
  const bad = setup({ continuity: true, result: { ...receipt, futureBillingStopped: false } });
  await bad.login();
  await bad.session.requestDeletion();
  await assert.rejects(bad.session.confirmDeletion({ code: '98765432', confirm: 'DELETE ACCOUNT' }), /not been confirmed/);
  assert.equal(bad.session.state().authenticated, true);
  bad.advance();
  await assert.rejects(bad.session.confirmDeletion({ code: '98765432', confirm: 'DELETE ACCOUNT' }), /Request a new/);
  assert.equal(bad.seen.filter(x => x.endpoint === 'delete/confirm').length, 1);
});
test('the prompt is gated in the dashboard and the embedded script compiles', () => {
  const html = renderArmorDashboard({ token: 'fixture-token', logo: '', reportLogo: '', emblemMasks: {}, termsText: '', checkout: {} });
  assert.match(html, /<dialog id="accountDeleteDialog" aria-labelledby="accountDeleteTitle"/);
  assert.match(html, /stop[s]? future Scripture Armor billing/);
  assert.match(html, /s\.account\.accountDeletionAvailable!==true/);
  assert.match(html, /we don’t want to/);
  new vm.Script(/<script>([\s\S]*)<\/script>/.exec(html)[1]);
  const runtime = fs.readFileSync(new URL('../dashboard.mjs', import.meta.url), 'utf8');
  const start = runtime.indexOf("if (req.method === 'POST' && ['/api/account/delete-request'");
  const end = runtime.indexOf("if (req.method === 'POST'", start + 1);
  assert.ok(start > 0 && end > start);
  assert.doesNotMatch(runtime.slice(start,end), /device\?\.stop|revokeInstallation|remove|unlink/);
});
