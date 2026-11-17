// entitlement-client: every entitlement decision rests on a SIGNED, install-bound receipt verified by
// firewall/trust.mjs verifyReceipt against the pinned anchor (lb-trust-anchor.mjs).
//
// TEST KEYS ONLY: this process swaps lb-trust-anchor.mjs for a TEST anchor (test/lb-test-trust.mjs, key ids
// TEST-ONLY-*, label "MOCK ISSUER - NOT PRODUCTION"). The production-anchor cases run in child processes that do
// NOT install that hook.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { issuedReceipt, setupTestIssuer } from './lb-test-trust.mjs';

const issuer = setupTestIssuer();
const { armorEntitlementEndpoint, verifyArmorEntitlement, storedArmorEntitlement, membershipView, ENTITLEMENT_RESPONSE_SCHEMA, VERIFIED_ENTITLEMENT_SCHEMA, ARMOR_ENTITLEMENT_SKU } = await import('../entitlement-client.mjs');
const { checkLbEntitlement } = await import('../lb-entitlement.mjs');
const { ensureDeviceKey } = await import('../firewall/enrollment.mjs');
const { loadReceipt, readDeviceIdentity } = await import('../firewall/trust.mjs');
const { entitlementFromReceipt, entitlementPermissions } = await import('../firewall/entitlement.mjs');
const { createMockIssuer } = await import('../firewall/test/mock-issuer.mjs');

const HERE = path.dirname(fileURLToPath(import.meta.url));
const COOKIE = 'ronin_armor=' + 'c'.repeat(64);
const nowS = () => Math.floor(Date.now() / 1000);
const profile = () => fs.mkdtempSync(path.join(os.tmpdir(), 'armor-ent-client-'));
const response = (body, init = {}) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json', ...init.headers }, ...init });
const signedBody = (signedReceipt, extra = {}) => ({ schema: ENTITLEMENT_RESPONSE_SCHEMA, signedReceipt, ...extra });
const fingerprintOf = (dir) => ensureDeviceKey(dir).fingerprint;
/** A fake CRM that answers with a receipt minted for the fingerprint the client sent. */
const crm = (mint, extra) => {
  const seen = [];
  return { seen, fetchImpl: async (url, init) => { const body = JSON.parse(init.body); seen.push({ url, init, body }); return response(signedBody(mint(body.deviceFingerprint), typeof extra === 'function' ? extra() : extra)); } };
};
const verify = (dir, fetchImpl, options = {}) => verifyArmorEntitlement({}, { requestCookie: COOKIE, fetchImpl, profileDir: dir, ...options });

test('positive: a TEST-signed, install-bound receipt for the Armor SKU verifies, is stored, and every reader agrees', async () => {
  const dir = profile();
  const server = crm((fp) => issuer.receipt({ deviceFingerprint: fp }));
  const result = await verify(dir, server.fetchImpl);
  assert.equal(server.seen.length, 1);
  assert.equal(server.seen[0].url, armorEntitlementEndpoint);
  assert.equal(server.seen[0].init.redirect, 'manual');
  assert.equal(server.seen[0].init.headers.cookie, COOKIE);
  assert.deepEqual(server.seen[0].body, { deviceFingerprint: readDeviceIdentity(dir).fingerprint }, 'only the install fingerprint is sent with the cookie');
  assert.equal(result.schema, VERIFIED_ENTITLEMENT_SCHEMA);
  assert.equal(result.verified, true);
  assert.equal(result.state, 'valid');
  assert.equal(result.sku, ARMOR_ENTITLEMENT_SKU);
  assert.equal(result.deviceFingerprint, readDeviceIdentity(dir).fingerprint);
  assert.ok(result.term.endsAt > nowS());
  assert.match(result.trustAnchor, /TEST ANCHOR/);
  assert.ok(Object.isFrozen(result));
  // Same receipt state for the dashboard, the firewall offline path and Little Brother.
  assert.ok(loadReceipt(dir), 'verified receipt stored in the install profile');
  const stored = storedArmorEntitlement({ profileDir: dir });
  assert.equal(stored.state, 'valid');
  assert.equal(entitlementFromReceipt(stored), 'offline-receipt-valid');
  assert.equal(checkLbEntitlement({ profileDir: dir }).allowed, true);
  const view = membershipView(stored);
  assert.equal(view.verified, true);
  assert.match(view.text, /^Membership verified: signed receipt for scripture-armor/);
});

test('legacy email/code credentials still carry the install fingerprint', async () => {
  const dir = profile();
  const server = crm((fp) => issuer.receipt({ deviceFingerprint: fp }));
  await verifyArmorEntitlement({ email: ' Member@Example.com ', code: ' ab-12 ' }, { requireAccountSession: false, fetchImpl: server.fetchImpl, profileDir: dir });
  assert.deepEqual(server.seen[0].body, { email: 'member@example.com', code: 'AB-12', deviceFingerprint: fingerprintOf(dir) });
});

const refused = async (dir, fetchImpl, code, reason) => {
  await assert.rejects(() => verify(dir, fetchImpl), (error) => {
    assert.equal(error.code, code, error.message);
    if (reason) assert.match(error.reason, reason);
    return true;
  });
};

test('negative: the unsigned ronin.armor-entitlement/v1 answer is refused', async () => {
  const dir = profile();
  const v1 = { schema: 'ronin.armor-entitlement/v1', product: 'scripture-armor', entitled: true, verifiedAt: nowS(), term: { startsAt: nowS() - 10, endsAt: nowS() + 3600 }, discordAccess: 'separate_verified_admission_required' };
  await refused(dir, async () => response(v1), 'invalid', /unsigned/);
  await refused(dir, async () => response({ ...v1, signedReceipt: 'x' }), 'invalid', /unsigned/);
  assert.equal(loadReceipt(dir), null);
  assert.equal(membershipView(storedArmorEntitlement({ profileDir: dir })).verified, false);
});

test('negative: forged (unpinned key) and tampered receipts are refused and never stored', async () => {
  const dir = profile();
  const fp = fingerprintOf(dir);
  const body = { product: 'scripture-armor', account: 'x', deviceFingerprint: fp, plan: ARMOR_ENTITLEMENT_SKU, issuedAt: nowS(), notBefore: nowS() - 60, expiresAt: nowS() + 86400, receiptId: 'TEST-forged', issuerKeyId: issuer.keyId, revocationEpoch: 1 };
  await refused(dir, async () => response(signedBody(issuer.rogueSign('entitlement-receipt', body))), 'invalid', /tampered/);
  const good = issuer.receipt({ deviceFingerprint: fp });
  const decoded = JSON.parse(Buffer.from(good.payload, 'base64').toString('utf8'));
  decoded.body.expiresAt += 365 * 86400;
  const tampered = { ...good, payload: Buffer.from(JSON.stringify(decoded)).toString('base64') };
  await refused(dir, async () => response(signedBody(tampered)), 'invalid', /tampered|non-canonical/);
  // A different TEST issuer nobody pinned.
  const stranger = createMockIssuer({ keyId: 'TEST-ONLY-stranger' });
  await refused(dir, async () => response(signedBody(stranger.receipt({ deviceFingerprint: fp }))), 'invalid', /unknown-issuer-key/);
  assert.equal(loadReceipt(dir), null);
});

test('negative: wrong install, wrong SKU and not-yet-valid receipts are refused', async () => {
  const dir = profile(), other = profile();
  await refused(dir, async () => response(signedBody(issuer.receipt({ deviceFingerprint: fingerprintOf(other) }))), 'invalid', /wrong-device/);
  await refused(dir, crm((fp) => issuer.receipt({ deviceFingerprint: fp, plan: 'library.methods' })).fetchImpl, 'invalid', /wrong-sku/);
  await refused(dir, crm((fp) => issuer.receipt({ deviceFingerprint: fp, plan: 'scripture-armor-monthly' })).fetchImpl, 'invalid', /wrong-sku/);
  await refused(dir, crm((fp) => issuer.receipt({ deviceFingerprint: fp, notBefore: nowS() + 3600, expiresAt: nowS() + 7200 })).fetchImpl, 'invalid', /not-yet-valid/);
  assert.equal(loadReceipt(dir), null);
});

test('validity window: within the 5-minute skew is accepted, beyond it is lapsed', async () => {
  const dir = profile();
  await verify(dir, crm((fp) => issuedReceipt(issuer, { deviceFingerprint: fp, notBefore: nowS() - 7200, expiresAt: nowS() - 120 })).fetchImpl);
  const lapsedDir = profile();
  await refused(lapsedDir, crm((fp) => issuedReceipt(issuer, { deviceFingerprint: fp, notBefore: nowS() - 7200, expiresAt: nowS() - 600 })).fetchImpl, 'lapsed', /receipt-expired/);
});

test('lapse vs revoke: distinct codes, and LB/dashboard read the same verified state; running protection is untouched', async () => {
  // Lapsed: signature-valid, install-bound, expired.
  const lapsedDir = profile();
  await assert.rejects(() => verify(lapsedDir, crm((fp) => issuedReceipt(issuer, { deviceFingerprint: fp, notBefore: nowS() - 40 * 86400, expiresAt: nowS() - 86400 })).fetchImpl),
    (e) => e.code === 'lapsed' && /expired entitlement/.test(e.message) && /running protection is unaffected/.test(e.message));
  const lapsed = storedArmorEntitlement({ profileDir: lapsedDir });
  assert.equal(lapsed.state, 'lapsed');
  assert.equal(entitlementFromReceipt(lapsed), 'lapsed');
  const lbLapsed = checkLbEntitlement({ profileDir: lapsedDir });
  assert.equal(lbLapsed.state, 'lapsed'); assert.equal(lbLapsed.kind, 'lapse'); assert.equal(lbLapsed.protectionUnaffected, true);
  assert.equal(membershipView(lapsed).kind, 'lapse'); assert.equal(membershipView(lapsed).verified, false);
  const pLapsed = entitlementPermissions('lapsed');
  assert.equal(pLapsed.mayActivate, false); assert.equal(pLapsed.keepLastKnownGood, true); assert.equal(pLapsed.mayBlockAllForBilling, false); assert.equal(pLapsed.alert, null);

  // Revoked: a signed revocation list delivered with the receipt names it.
  const revokedDir = profile();
  const id = 'TEST-rcpt-revoked-1';
  issuer.state.revokedReceipts.add(id);
  try {
    await assert.rejects(() => verify(revokedDir, crm((fp) => issuer.receipt({ deviceFingerprint: fp, receiptId: id }), () => ({ revocationList: issuer.revocationList() })).fetchImpl),
      (e) => e.code === 'revoked' && /revoked/.test(e.message) && !/expired/.test(e.message));
  } finally { issuer.state.revokedReceipts.delete(id); }
  const revoked = storedArmorEntitlement({ profileDir: revokedDir });
  assert.equal(revoked.state, 'revoked');
  assert.equal(entitlementFromReceipt(revoked), 'revoked');
  const lbRevoked = checkLbEntitlement({ profileDir: revokedDir });
  assert.equal(lbRevoked.kind, 'security-revocation'); assert.equal(lbRevoked.allowed, false); assert.equal(lbRevoked.protectionUnaffected, true);
  assert.equal(membershipView(revoked).kind, 'security-revocation');
  const pRevoked = entitlementPermissions('revoked');
  assert.equal(pRevoked.keepLastKnownGood, true); assert.equal(pRevoked.alert, 'security-revocation');
});

test('revocation lists must verify; a forged list is refused, an older one is not applied', async () => {
  const dir = profile();
  const forged = issuer.rogueSign('revocation-list', { product: 'scripture-armor', epoch: 99, issuedAt: nowS(), minimumReceiptEpoch: 0, revokedReceipts: [], revokedDevices: [], revokedEnrollments: [], revokedPolicies: [] });
  await refused(dir, crm((fp) => issuer.receipt({ deviceFingerprint: fp }), { revocationList: forged }).fetchImpl, 'invalid', /revocation-list-bad-signature/);
  const newer = issuer.revocationList(), older = issuer.revocationList({ epoch: 1 });
  await verify(dir, crm((fp) => issuer.receipt({ deviceFingerprint: fp }), { revocationList: newer }).fetchImpl);
  const r = await verify(dir, crm((fp) => issuer.receipt({ deviceFingerprint: fp }), { revocationList: older }).fetchImpl);
  assert.equal(r.verified, true);
});

test('offline: no network means no new verification, but the stored signed receipt keeps its verified state', async () => {
  const dir = profile();
  await verify(dir, crm((fp) => issuer.receipt({ deviceFingerprint: fp })).fetchImpl);
  await assert.rejects(() => verify(dir, async () => { throw new Error('getaddrinfo ENOTFOUND'); }), /unavailable/);
  await assert.rejects(() => verify(dir, async (_u, init) => new Response(new ReadableStream({ start(c) { init.signal.addEventListener('abort', () => c.error(new Error('aborted')), { once: true }); } }), { status: 200, headers: { 'content-type': 'application/json' } }), { timeoutMs: 25 }), /unavailable/);
  const stored = storedArmorEntitlement({ profileDir: dir });
  assert.equal(stored.state, 'valid');
  assert.equal(entitlementFromReceipt(stored), 'offline-receipt-valid');
  assert.equal(checkLbEntitlement({ profileDir: dir }).allowed, true);
  // An older (but valid) receipt replayed later never replaces the newer stored one.
  const before = JSON.stringify(loadReceipt(dir));
  const old = issuedReceipt(issuer, { deviceFingerprint: readDeviceIdentity(dir).fingerprint, notBefore: nowS() - 3600, expiresAt: nowS() + 86400 });
  await verify(dir, async () => response(signedBody(old)));
  assert.equal(JSON.stringify(loadReceipt(dir)), before);
});

test('transport failures, denial, redirects and oversized bodies fail closed', async () => {
  const dir = profile();
  const cases = [
    [async () => new Response('', { status: 302, headers: { location: 'https://example.invalid/' } }), /unavailable/],
    [async () => new Response('{}', { status: 403, headers: { 'content-type': 'application/json' } }), /current paid/],
    [async () => response('x'.repeat(33 * 1024)), /too large/],
    [async () => new Response('{}', { status: 200, headers: { 'content-type': 'text/html' } }), /invalid response/],
    [async () => response('{not json'), /invalid response/],
    [async () => response(signedBody(issuer.receipt({ deviceFingerprint: fingerprintOf(dir) }), { extra: true })), /invalid entitlement/],
  ];
  for (const [fetchImpl, message] of cases) await assert.rejects(() => verify(dir, fetchImpl), message);
});

test('no install profile -> fail closed before any network call; caller options cannot swap trust', async () => {
  let calls = 0;
  const fetchImpl = async () => { calls++; throw new Error('must not call'); };
  await assert.rejects(() => verifyArmorEntitlement({}, { requestCookie: COOKIE, fetchImpl }), /unavailable/);
  await assert.rejects(() => verifyArmorEntitlement({}, { requestCookie: COOKIE, fetchImpl, profileDir: 'relative/dir' }), /unavailable/);
  assert.equal(calls, 0);
  // Unknown options (a key set, a mode, a skip flag) are ignored: a receipt from an unpinned issuer stays refused.
  const dir = profile();
  const stranger = createMockIssuer({ keyId: 'TEST-ONLY-stranger-2' });
  await assert.rejects(() => verifyArmorEntitlement({}, { requestCookie: COOKIE, profileDir: dir, keyset: stranger.keyset(), mode: 'test', skipVerification: true, verify: false, trusted: true,
    fetchImpl: async () => response(signedBody(stranger.receipt({ deviceFingerprint: fingerprintOf(dir) }))) }), (e) => e.code === 'invalid');
});

// ---- production anchor (child processes, no test hook) ----
const CLIENT_URL = pathToFileURL(path.join(HERE, '..', 'entitlement-client.mjs')).href;
const runChild = (script, env = {}) => {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: os.tmpdir(), ...env }, timeout: 20000 });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout.trim().split('\n').pop());
};

test('production anchor: no issuer key provisioned -> issuer-key-not-provisioned, no network call, env cannot change it', () => {
  const dir = profile();
  const script = `const m = await import(${JSON.stringify(CLIENT_URL)}); let calls = 0;
const out = {};
try { await m.verifyArmorEntitlement({}, { requestCookie: 'ronin_armor=${'c'.repeat(64)}', profileDir: ${JSON.stringify(dir)}, fetchImpl: async () => { calls++; throw new Error('x'); } }); out.ok = true; } catch (e) { out.code = e.code; out.message = e.message; }
out.calls = calls; out.stored = m.storedArmorEntitlement({ profileDir: ${JSON.stringify(dir)} }).state; out.view = m.membershipView(m.storedArmorEntitlement({ profileDir: ${JSON.stringify(dir)} }));
console.log(JSON.stringify(out));`;
  for (const env of [{}, { ARMOR_SKIP_ENTITLEMENT: '1', ARMOR_VERIFY_MODE: 'test', LB_VERIFY_MODE: 'test', NODE_ENV: 'test' }]) {
    const out = runChild(script, env);
    assert.equal(out.ok, undefined);
    assert.equal(out.code, 'issuer-key-not-provisioned');
    assert.match(out.message, /issuer-key-not-provisioned/);
    assert.equal(out.calls, 0);
    assert.equal(out.view.verified, false);
  }
});

test('production mode refuses TEST keys even when a test key set is pinned', () => {
  const dir = profile();
  const keysetJson = issuer.keysetJson();
  const fp = fingerprintOf(dir);
  const receipt = issuer.receipt({ deviceFingerprint: fp });
  // A hook that pins the TEST key set but keeps mode 'production' (as a mis-built release would).
  const anchorUrl = pathToFileURL(path.join(HERE, '..', 'lb-trust-anchor.mjs')).href;
  const signingUrl = pathToFileURL(path.join(HERE, '..', 'firewall', 'signing.mjs')).href;
  const trustUrl = pathToFileURL(path.join(HERE, '..', 'firewall', 'trust.mjs')).href;
  const script = `import { registerHooks } from 'node:module';
const source = ${JSON.stringify(`import { createKeyset } from ${JSON.stringify(signingUrl)};
export const LB_ISSUER_KEYSET = createKeyset(${JSON.stringify(keysetJson)});
export const LB_VERIFY_MODE = 'production';
export const LB_LAPSE_POLICY = 'refuse-new-assessments';
export const LB_TRUST_ANCHOR_LABEL = 'TEST KEYSET IN PRODUCTION MODE - NOT PRODUCTION';`)};
registerHooks({ load(url, ctx, next) { return url.split('?')[0] === ${JSON.stringify(anchorUrl)} ? { format: 'module', source, shortCircuit: true } : next(url, ctx); } });
const m = await import(${JSON.stringify(CLIENT_URL)}); const t = await import(${JSON.stringify(trustUrl)});
let calls = 0; const out = {};
try { await m.verifyArmorEntitlement({}, { requestCookie: 'ronin_armor=${'c'.repeat(64)}', profileDir: ${JSON.stringify(dir)}, fetchImpl: async () => { calls++; return new Response(JSON.stringify({ schema: m.ENTITLEMENT_RESPONSE_SCHEMA, signedReceipt: ${JSON.stringify(receipt)} }), { status: 200, headers: { 'content-type': 'application/json' } }); } }); out.ok = true; } catch (e) { out.code = e.code; out.reason = e.reason; }
t.storeReceipt(${JSON.stringify(dir)}, ${JSON.stringify(receipt)});
out.calls = calls; out.stored = m.storedArmorEntitlement({ profileDir: ${JSON.stringify(dir)} });
console.log(JSON.stringify(out));`;
  const out = runChild(script);
  assert.equal(out.ok, undefined);
  assert.equal(out.code, 'invalid');
  assert.equal(out.reason, 'test-keyset-refused-in-production');
  assert.equal(out.calls, 0);
  assert.equal(out.stored.state, 'invalid');
  assert.equal(out.stored.reason, 'test-keyset-refused-in-production');
});
