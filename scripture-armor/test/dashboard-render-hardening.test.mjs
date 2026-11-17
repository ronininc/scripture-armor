import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { createArmorDashboard, dashboardContentSecurityPolicy } from '../dashboard.mjs';
import { renderArmorDashboard, escapeHtml } from '../dashboard-view.mjs';
test('escapeHtml neutralizes all HTML-significant characters', () => {
  assert.equal(escapeHtml(`<img src=x onerror="a('b')">&`), '&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt;&amp;');
});
test('render escapes terms, refuses non-https hrefs and non-base64 logo, never takes the token', () => {
  const html = renderArmorDashboard({ token: 'synthetic-token', logo: '"><script>x()</script>', termsText: '<script>alert(1)</script>"\'', checkout: { download: 'javascript:alert(1)', discordMembership: 'https://www.ronininc.org/armor/checkout?purpose=discord-membership' } });
  assert.doesNotMatch(html, /synthetic-token|<script>alert|<script>x\(\)|javascript:alert/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;&quot;&#39;/);
  assert.equal((html.match(/<script>/g) || []).length, 1);
  assert.doesNotMatch(html, /\sstyle="/, 'inline style attributes would need unsafe-inline');
  assert.doesNotMatch(html, /\.innerHTML\s*=/, 'feed and all dynamic values must be assigned as text');
});
test('page CSP is hash-pinned with no unsafe-inline/eval or nonce, and hashes match the shipped inline blocks', () => {
  const html = renderArmorDashboard({ logo: '', termsText: 't', checkout: {} });
  const csp = dashboardContentSecurityPolicy(html);
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|nonce-/);
  assert.match(csp, /frame-ancestors 'none'/); assert.match(csp, /default-src 'none'/); assert.match(csp, /object-src 'none'/);
  const script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
  assert(csp.includes(`'sha256-${crypto.createHash('sha256').update(script).digest('base64')}'`));
});
test('every response carries nosniff, DENY framing and a CSP; launch redeem keeps native flag; cookie HttpOnly and out of the page', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-render-hardening-'));
  const server = createArmorDashboard({ identityDir: path.join(temp, 'identity') });
  try {
    await new Promise(r => server.listen(0, '127.0.0.1', r)); const origin = 'http://127.0.0.1:' + server.address().port;
    const redeem = await fetch(origin + '/?native=1&launch=' + server.armorLaunchNonce, { redirect: 'manual' });
    assert.equal(redeem.status, 302); assert.equal(redeem.headers.get('location'), '/?native=1'); assert.match(redeem.headers.get('set-cookie'), /HttpOnly; Path=\/; SameSite=Strict/);
    assert.equal(redeem.headers.get('x-frame-options'), 'DENY');
    const cookie = redeem.headers.get('set-cookie').split(';')[0];
    const page = await fetch(origin + '/?native=1', { headers: { cookie } }); const html = await page.text();
    assert(!html.includes(server.armorApiToken)); assert(!html.includes(cookie.split('=')[1]));
    for (const r of [page, await fetch(origin + '/api/status'), await fetch(origin + '/missing'), await fetch(origin + '/api/status', { headers: { cookie } })]) {
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff'); assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.match(r.headers.get('content-security-policy') || '', /frame-ancestors 'none'/); assert(r.headers.get('content-type'));
    }
    assert.equal((await fetch(origin + '/api/status', { headers: { cookie } })).status, 200);
  } finally { await new Promise(r => server.close(r)); fs.rmSync(temp, { recursive: true, force: true }); }
});
test('account auth endpoints are throttled per install + address + email binding, with a coarser per-address bucket', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-rate-limit-'));
  const fetchImpl = async () => new Response(JSON.stringify({ ok: false, error: 'synthetic: rejected' }), { status: 401, headers: { 'content-type': 'application/json' } });
  const server = createArmorDashboard({ identityDir: path.join(temp, 'identity'), fetchImpl, authRateLimit: { windowMs: 60_000, perEmail: 3, perAddress: 5 } });
  try {
    await new Promise(r => server.listen(0, '127.0.0.1', r)); const origin = 'http://127.0.0.1:' + server.address().port;
    const post = (email) => fetch(origin + '/api/account/login', { method: 'POST', headers: { origin, 'content-type': 'application/json', 'x-scripture-armor-token': server.armorApiToken }, body: JSON.stringify({ email, password: 'synthetic-wrong' }) });
    const statuses = []; for (let i = 0; i < 4; i++) statuses.push((await post('a@example.test')).status);
    assert.deepEqual(statuses.slice(0, 3).every(s => s !== 429), true); assert.equal(statuses[3], 429);
    const r = await post('a@example.test'); assert.equal(r.status, 429); assert(Number(r.headers.get('retry-after')) > 0); assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    const other = []; for (let i = 0; i < 3; i++) other.push((await post(`b${i}@example.test`)).status);
    assert.equal(other[0] !== 429 && other[1] !== 429, true, 'a different email has its own bucket'); assert.equal(other[2], 429, 'rotating emails hits the per-address bucket');
  } finally { await new Promise(r => server.close(r)); fs.rmSync(temp, { recursive: true, force: true }); }
});
test('every /api/* request and launch redeem is rate limited by caller class (anon vs session), 429 + Retry-After', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-api-rate-'));
  const server = createArmorDashboard({ identityDir: path.join(temp, 'identity'), apiRateLimit: { windowMs: 60_000, anon: 4, authed: 8 } });
  try {
    await new Promise(r => server.listen(0, '127.0.0.1', r)); const origin = 'http://127.0.0.1:' + server.address().port;
    const anon = []; for (let i = 0; i < 5; i++) anon.push((await fetch(origin + '/api/status')).status);
    assert.deepEqual(anon, [403, 403, 403, 403, 429], 'unauthenticated floods hit 429');
    const forged = await fetch(origin + '/api/status', { headers: { 'x-armor-native-review-token': 'a'.repeat(64) } });
    assert.equal(forged.status, 429, 'a forged native header stays in the anon bucket');
    const launch = await fetch(origin + '/?launch=guess', { redirect: 'manual' });
    assert.equal(launch.status, 429, 'launch-nonce guessing shares the anon bucket');
    const headers = { 'x-scripture-armor-token': server.armorApiToken };
    const authed = []; for (let i = 0; i < 9; i++) authed.push((await fetch(origin + '/api/status', { headers })).status);
    assert(authed.slice(0, 8).every(s => s === 200), 'a valid session has its own, larger bucket: ' + authed);
    const r = await fetch(origin + '/api/status', { headers });
    assert.equal(r.status, 429); assert(Number(r.headers.get('retry-after')) > 0); assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal((await fetch(origin + '/missing')).status, 404, 'non-API paths are not throttled');
  } finally { await new Promise(r => server.close(r)); fs.rmSync(temp, { recursive: true, force: true }); }
});
test('default API limit leaves headroom for the 3 s status poll', async () => {
  const { API_RATE_LIMIT } = await import('../dashboard.mjs');
  assert(API_RATE_LIMIT.authed >= 10 * (API_RATE_LIMIT.windowMs / 3000));
});
test('F02: with a native proof set, a replayed session cookie alone is refused; cookie + proof is accepted; the proof is never in the page', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-native-proof-'));
  const proof = crypto.randomBytes(32).toString('hex');
  const server = createArmorDashboard({ identityDir: path.join(temp, 'identity'), nativeProof: proof });
  try {
    await new Promise(r => server.listen(0, '127.0.0.1', r)); const origin = 'http://127.0.0.1:' + server.address().port;
    const redeem = await fetch(origin + '/?native=1&launch=' + server.armorLaunchNonce, { redirect: 'manual' });
    const cookie = redeem.headers.get('set-cookie').split(';')[0];
    const html = await (await fetch(origin + '/?native=1', { headers: { cookie } })).text();
    assert(!html.includes(proof), 'proof not in HTML'); assert.match(html, /x-armor-native-proof/);
    assert.equal((await fetch(origin + '/api/status', { headers: { cookie } })).status, 403, 'replayed cookie alone');
    assert.equal((await fetch(origin + '/api/status', { headers: { cookie, 'x-armor-native-proof': 'f'.repeat(64) } })).status, 403, 'wrong proof');
    assert.equal((await fetch(origin + '/api/status', { headers: { cookie, 'x-armor-native-proof': proof } })).status, 200, 'cookie + proof');
    assert.equal((await fetch(origin + '/api/status', { headers: { 'x-armor-native-proof': proof } })).status, 403, 'proof alone');
    // the cookie's value IS the API token: replaying it as the token header must not skip the proof (F02 bypass)
    const value = cookie.split('=').slice(1).join('=');
    assert.equal((await fetch(origin + '/api/status', { headers: { 'x-scripture-armor-token': value } })).status, 403, 'cookie value replayed as the token header');
    assert.equal((await fetch(origin + '/api/status', { headers: { 'x-scripture-armor-token': value, 'x-armor-native-proof': 'f'.repeat(64) } })).status, 403, 'token header + wrong proof');
    assert.equal((await fetch(origin + '/api/status', { headers: { 'x-scripture-armor-token': value, 'x-armor-native-proof': proof } })).status, 200, 'token header + proof');
  } finally { await new Promise(r => server.close(r)); fs.rmSync(temp, { recursive: true, force: true }); }
});
test('without a native proof (browser/dev mode) behavior is unchanged', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-no-proof-'));
  const server = createArmorDashboard({ identityDir: path.join(temp, 'identity'), nativeProof: 'not-hex' });
  try {
    await new Promise(r => server.listen(0, '127.0.0.1', r)); const origin = 'http://127.0.0.1:' + server.address().port;
    const cookie = (await fetch(origin + '/?launch=' + server.armorLaunchNonce, { redirect: 'manual' })).headers.get('set-cookie').split(';')[0];
    assert.equal((await fetch(origin + '/api/status', { headers: { cookie } })).status, 200);
  } finally { await new Promise(r => server.close(r)); fs.rmSync(temp, { recursive: true, force: true }); }
});
test('F02 residual: a packaged dashboard refuses to start without the native proof; source/dev launches are unaffected', async () => {
  const { packagedLaunchRefusal } = await import('../dashboard.mjs');
  assert.match(packagedLaunchRefusal({ bundled: true, nativeProof: null }), /Refusing to start/);
  assert.match(packagedLaunchRefusal({ bundled: true, nativeProof: 'abc' }), /Refusing to start/);
  assert.equal(packagedLaunchRefusal({ bundled: true, nativeProof: 'a'.repeat(64) }), null);
  assert.equal(packagedLaunchRefusal({ bundled: false, nativeProof: null }), null);
});
test('installer version label matches package.json (was a stale hard-coded V1.2.2)', () => {
  const { version } = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const html = renderArmorDashboard({ logo: '', termsText: 't', checkout: {} });
  const labels = html.match(/INSTALLER V[0-9][0-9.]*/g) || [];
  assert.deepEqual(labels, [`INSTALLER V${version}`]);
});
