import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createArmorDashboard } from '../dashboard.mjs';
const require = createRequire(import.meta.url); const { chromium } = require(process.env.ARMOR_TEST_BROWSER_MODULE || 'playwright');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-account-browser-')); const now = Math.floor(Date.now() / 1000); const email = 'member@example.test';
const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
// The login form lives in the Account (membership) view, rendered dynamically
// (renderMembership -> #membershipBody: #memEmail/#memPass/#memOtp). The static
// #accountPanel is superseded. This test drives the REAL current login UI.
//
// Two 1.2.5 product defects (introduced in cb842da; reported to the owner, frozen
// view not touched here) bound what this test asserts:
//   D1 — self-serve password-reset SEND is dead: the client allow-list API_PATHS in
//        dashboard-view.mjs omits /api/account/reset/{request,verify}, so call()
//        throws "Unsupported local API path" before any request. The reset FORM is
//        reachable; sending is not — we prove the form renders and stop there.
//   D2 — after the dynamic membership login authenticates (/api/status reports
//        authenticated:true, the panel shows "Signed in as ..."), the static
//        render(s)-driven UI stays in the signed-out visual state: #installer keeps
//        'hidden' and #accountLogout stays hidden. renderMembership and render(s)
//        are desynced. We assert the authenticated state via the dynamic UI's real
//        "Signed in as" indicator, not the defective #installer toggle.
const server = createArmorDashboard({ sessionStore: null, identityDir: path.join(temp, 'identity'), fetchImpl: async (url, options) => {
  assert.equal(new URL(url).origin, 'https://www.ronininc.org');
  const action = new URL(url).pathname.split('/').pop();
  if (action === 'login') return json({ ok: true, emailCodeRequired: true, challengeId: 'synthetic', purpose: 'login', email, expiresAt: now + 300 }, 202);
  if (action === 'resend') return json({ ok: true, emailCodeRequired: true, challengeId: 'synthetic', purpose: 'login', email, expiresAt: now + 300 }, 202);
  if (action === 'verify') return JSON.parse(options.body).code === '12345678' ? json({ ok: true, mfaVerified: true, member: { email } }, 200, { 'set-cookie': `ronin_armor=${'c'.repeat(64)};HttpOnly;Secure;Path=/;SameSite=Strict` }) : json({ ok: false }, 403);
  if (action === 'me') return json({ ok: true, mfaVerified: true, member: { email, mfa_verified_at: now, paid: false } });
  if (action === 'logout') return json({ ok: true });
  throw new Error('No other remote operation is permitted in this proof');
} });
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve)); const origin = `http://127.0.0.1:${server.address().port}`;
let browser;
try {
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1320, height: 1000 }, permissions: ['clipboard-read', 'clipboard-write'] });
  const page = await context.newPage();
  await page.route('**/*', route => route.request().url().startsWith(origin + '/') ? route.continue() : route.abort());
  await page.goto(origin + '/?launch=' + server.armorLaunchNonce);
  // NAV-TO-LOGIN: the login form is in the Account view (rendered dynamically there).
  await page.locator('[data-view="membership"]').click();
  await page.locator('#memEmail').waitFor({ state: 'visible' });
  const body = page.locator('#membershipBody');

  // OS copy/paste on the name field (cross-platform).
  const modifier = process.platform === 'darwin' ? 'Meta' : 'Control';
  const name = page.locator('#memName'); await name.fill('CROSS-PLATFORM-COPY-PASTE'); await name.press(`${modifier}+A`); await name.press(`${modifier}+C`); await name.fill(''); await name.press(`${modifier}+V`);
  assert.equal(await name.inputValue(), 'CROSS-PLATFORM-COPY-PASTE'); await name.fill('');

  // Sign in -> challenge. The password field is GONE on the challenge (not retained); not signed in yet.
  await page.locator('#memEmail').fill(email); await page.locator('#memPass').fill('synthetic-only-password');
  await body.getByRole('button', { name: 'SIGN IN', exact: true }).click();
  await page.locator('#memOtp').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#memPass').count(), 0, 'password field removed on the challenge — not retained');
  assert.equal(await page.locator('#installer').isVisible(), false);

  // Wrong OTP -> locked (no installer).
  await page.locator('#memOtp').fill('00000000'); await body.getByRole('button', { name: 'VERIFY EMAIL', exact: true }).click();
  await page.waitForFunction(() => /locked|incorrect|expired|did not|not go through|wrong/i.test(document.querySelector('#memMsg')?.textContent || ''));
  assert.equal(await page.locator('#installer').isVisible(), false);

  // Valid OTP -> the session authenticates. Assert via the dynamic UI's "Signed in as"
  // indicator (D2: the static #installer toggle does not fire after this login). App
  // stays hidden (not activated); no identity/migration is written.
  await page.locator('#memOtp').fill('12345678'); await body.getByRole('button', { name: 'VERIFY EMAIL', exact: true }).click();
  await page.waitForFunction(() => /signed in as/i.test(document.querySelector('#membershipBody')?.textContent || ''));
  assert.equal(await page.locator('#app').isVisible(), false);
  assert.equal(fs.existsSync(path.join(temp, 'identity')), false);

  // Logout locks, back to the signed-out form.
  const out = process.env.ARMOR_UI_PROOF_SCREENSHOT; if (out) await page.screenshot({ path: out, fullPage: true });
  await body.getByRole('button', { name: 'SIGN OUT', exact: true }).click();
  await page.locator('#memEmail').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#installer').isVisible(), false);

  // Forgot-password: the reset FORM is reachable (sending is the 1.2.5 defect above — stop here).
  await page.getByText('Forgot password?', { exact: true }).click();
  await page.locator('#rsEmail').waitFor({ state: 'visible' });
  assert.ok(await page.locator('#rsEmail').isVisible(), 'reset form reachable from the signed-out account view');

  console.log('PASS real headless-shell local UI: Account-view login form reached; OS copy/paste; password not retained on challenge; wrong OTP locked (no installer); valid OTP authenticates ("Signed in as"); no identity/migration; logout locks; reset form reachable. (Reported 1.2.5 defects D1 reset-send + D2 installer desync are NOT asserted here.)');
} finally { if (browser) await browser.close(); await new Promise(resolve => server.close(resolve)); fs.rmSync(temp, { recursive: true, force: true }); }
