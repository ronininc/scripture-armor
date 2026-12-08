// Coverage reporting, enrollment-vs-billing, production (honest) ports, persistence, provenance.
// The "Ronin server" below is an in-process fake fetch: no socket is opened.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
// TEST KEYS ONLY: swap lb-trust-anchor.mjs for the TEST anchor (mock issuer, NOT PRODUCTION) before Armor modules load.
import { issuedReceipt, setupTestIssuer } from '../../test/lb-test-trust.mjs';
const issuer = setupTestIssuer();
const { adapterRegistry, coverageReport, PLATFORMS, DIRECTIONS, TRAFFIC_CLASSES } = await import('../coverage.mjs');
const { adapters: foundationAdapters } = await import('../foundation/firewall-core.mjs');
const { createFirstInstallCoordinator } = await import('../first-install.mjs');
const { productionPorts, unimplementedFirewallPort, REQUIRED_CONSENTS } = await import('../ports.mjs');
const { createArmorAccountSession } = await import('../../account-session.mjs');
const { installationMetadata } = await import('../../installation-metadata.mjs');
const { createWorld, simCoordinator, tempProfile } = await import('./fakes.mjs');

const here = path.dirname(fileURLToPath(import.meta.url));

test('registry reuses Dot outbound declarations and adds inbound declarations for every platform', () => {
  for (const platform of PLATFORMS) {
    const reg = adapterRegistry(platform);
    const dot = foundationAdapters.find((a) => a.platform === platform);
    assert.equal(reg.adapterId, dot.id);
    // Linux now has an implemented adapter (tested in a netns bench, not on a user device).
    const expected = platform === 'linux' ? /^implemented \(iptables-restore, netns-bench tested\)$/ : /^unimplemented$/;
    assert.match(reg.implementation.outbound, expected);
    assert.match(reg.implementation.inbound, expected);
    for (const dir of DIRECTIONS) for (const cls of TRAFFIC_CLASSES) assert.ok(reg.declarations[dir][cls].reason, `${platform}/${dir}/${cls}`);
  }
  assert.equal(adapterRegistry('plan9').supported, false);
});

test('no class is ever verified without attachment and probes; per-direction exclusions are explicit', () => {
  for (const platform of PLATFORMS) {
    const r = coverageReport({ platform });
    for (const dir of DIRECTIONS) {
      assert.equal(r.directions[dir].verified, 0);
      assert.equal(r.directions[dir].complete, false);
      assert.equal(r.directions[dir].excluded.length + r.directions[dir].unimplemented.length + r.directions[dir].unverified.length, TRAFFIC_CLASSES.length);
    }
  }
  const mac = coverageReport({ platform: 'darwin' });
  assert.deepEqual([...mac.directions.inbound.excluded].sort(), ['containers-vms', 'forwarded']);
  assert.ok(mac.directions.inbound.unimplemented.includes('ipv4-tcp'));
  assert.ok(mac.directions.outbound.unimplemented.includes('loopback'));
  assert.ok(mac.directions.outbound.unimplemented.includes('icmp'));
  assert.equal(coverageReport({ platform: 'android' }).directions.inbound.excluded.length, TRAFFIC_CLASSES.length);
  assert.equal(coverageReport({ platform: 'ios' }).directions.outbound.excluded.length, TRAFFIC_CLASSES.length);
  assert.ok(coverageReport({ platform: 'win32' }).directions.inbound.unimplemented.includes('ipv4-tcp'));
  assert.ok(coverageReport({ platform: 'linux' }).directions.outbound.excluded.includes('containers-vms'));
});

test('a "native" attachment without probes stays unverified; a non-native attachment is marked simulated', () => {
  const native = coverageReport({ platform: 'win32', attachment: { attached: true, kind: 'native', directions: ['outbound'] } });
  assert.equal(native.simulated, false);
  assert.equal(native.directions.outbound.verified, 0);
  assert.ok(native.directions.outbound.unverified.includes('ipv4-tcp'));
  assert.equal(native.directions.inbound.attached, false);
  // Even if every candidate class passed a native probe, unimplemented classes keep a direction incomplete.
  const allPass = { outbound: Object.fromEntries(TRAFFIC_CLASSES.map((c) => [c, 'pass'])) };
  const nearly = coverageReport({ platform: 'win32', attachment: { attached: true, kind: 'native', directions: ['outbound'] }, probes: allPass });
  assert.equal(nearly.directions.outbound.verified, nearly.directions.outbound.required);
  assert.equal(nearly.directions.outbound.complete, false);
  const sim = coverageReport({ platform: 'win32', attachment: { attached: true, kind: 'simulation', directions: ['outbound'] } });
  assert.equal(sim.simulated, true);
});

test('enrollment is not billing: a successful reservation does not enroll the device', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ enrollmentAvailable: false });
  const { status, record } = await simCoordinator(dir, world).run();
  assert.equal(record.stages['account-link'].status, 'done');
  assert.equal(record.stages['account-link'].evidence.deviceAdmissionGranted, false);
  assert.equal(record.stages.enrollment.status, 'deferred');
  assert.ok(!record.stages.enrollment.evidence, 'no enrollment evidence from billing');
  assert.ok(status.reasons.includes('enrollment-unavailable'));
  assert.match(status.text, /Billing capacity alone does not enroll a device/);
  // local-first: the bundled baseline is attached without enrollment; vendor policy is not fetched
  assert.equal(world.count('firewall.attach'), 1);
  assert.equal(world.count('policy.load'), 0);
});

test('an installations response that claims device admission is refused', async (t) => {
  const dir = tempProfile(t);
  const world = createWorld({ reserveResponse: { reserved: true, quotaReservationOnly: true, deviceAdmissionGranted: true } });
  const { status, record } = await simCoordinator(dir, world).run();
  assert.equal(record.stages['account-link'].status, 'failed');
  assert.equal(status.state, 'blocked');
});

// ---- in-process fake Ronin server for the REAL account-session + entitlement-client path ----
function fakeRonin({ entitled = true, installationRevoked = false } = {}) {
  const now = () => Math.floor(Date.now() / 1000);
  const token = 'c'.repeat(64);
  const calls = [];
  const json = (status, body, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
  const fetchImpl = async (url, init) => {
    const u = new URL(url); calls.push(u.pathname);
    assert.equal(u.origin, 'https://www.ronininc.org');
    const body = init.body ? JSON.parse(init.body) : {};
    const authed = init.headers.cookie === `ronin_armor=${token}`;
    switch (u.pathname) {
      case '/api/armor/auth/login': return json(202, { ok: true, emailCodeRequired: true, email: body.email, purpose: 'login', challengeId: 'chal-1', expiresAt: now() + 600 });
      case '/api/armor/auth/verify': return json(200, { ok: true, mfaVerified: true, member: { email: body.email } }, { 'set-cookie': `ronin_armor=${token}; Path=/; HttpOnly; Secure; SameSite=Lax` });
      case '/api/armor/auth/me': return authed ? json(200, { ok: true, mfaVerified: true, member: { email: 'member@example.test', mfa_verified_at: now() - 5 }, sessionExpiresAt: now() + 3600 }) : json(401, { error: 'no' });
      case '/api/armor/license/installations/reserve': return json(201, { installationId: body.installationId, reserved: true, quotaReservationOnly: true, deviceAdmissionGranted: false });
      case '/api/armor/license/installations/check': return installationRevoked ? json(403, { error: 'revoked' }) : json(200, { ok: true, active: true, installationId: body.installationId, quotaReservationOnly: true, deviceAdmissionGranted: false });
      case '/api/armor/entitlement': {
        if (entitled === false) return json(403, { error: 'membership required' });
        // The pre-2026-11-17 unsigned answer: must be refused now.
        if (entitled === 'unsigned') return json(200, { schema: 'ronin.armor-entitlement/v1', product: 'scripture-armor', entitled: true, discordAccess: 'separate_verified_admission_required', term: { startsAt: now() - 86400, endsAt: now() + 20 * 86400 }, verifiedAt: now() });
        const fp = body.deviceFingerprint;
        if (entitled === 'expired') return json(200, { schema: 'ronin.armor-entitlement/v2', signedReceipt: issuedReceipt(issuer, { deviceFingerprint: fp, notBefore: now() - 40 * 86400, expiresAt: now() - 86400 }) });
        if (entitled === 'revoked') {
          const receiptId = `TEST-rcpt-revoked-${calls.length}`;
          issuer.state.revokedReceipts.add(receiptId);
          try { return json(200, { schema: 'ronin.armor-entitlement/v2', signedReceipt: issuer.receipt({ deviceFingerprint: fp, receiptId }), revocationList: issuer.revocationList() }); }
          finally { issuer.state.revokedReceipts.delete(receiptId); }
        }
        return json(200, { schema: 'ronin.armor-entitlement/v2', signedReceipt: issuer.receipt({ deviceFingerprint: fp, expiresAt: now() + 20 * 86400 }) });
      }
      default: return json(404, {});
    }
  };
  return { fetchImpl, calls };
}

async function signedInSession(identityDir, server) {
  const account = createArmorAccountSession({ fetchImpl: server.fetchImpl, installationProvider: () => installationMetadata(identityDir), entitlementProfile: path.join(identityDir, 'firewall') });
  await account.login({ email: 'member@example.test', password: 'not-a-real-password' });
  await account.verify({ code: '12345678' });
  return account;
}

test('PRODUCTION ports via the real account-session/entitlement path end honestly blocked (enrollment unavailable)', async (t) => {
  const dir = tempProfile(t); const identityDir = path.join(dir, 'identity');
  const server = fakeRonin();
  const account = await signedInSession(identityDir, server);
  const c = createFirstInstallCoordinator({ profileDir: dir, platform: 'darwin', ports: productionPorts({ identityDir, platform: 'darwin', account }) });
  const { status, record } = await c.run();
  assert.ok(server.calls.includes('/api/armor/license/installations/check'), 'entitlement goes through the installation check');
  assert.ok(server.calls.includes('/api/armor/entitlement'));
  assert.equal(record.stages.entitlement.evidence.state, 'active');
  assert.equal(record.stages['account-link'].evidence.deviceAdmissionGranted, false);
  assert.equal(status.state, 'blocked');
  assert.ok(status.reasons.includes('enrollment-unavailable'));
  assert.equal(status.deviceProtected, false);
  assert.equal(status.simulated, false);
});

test('PRODUCTION consent/firewall ports never grant or attach (even with a hypothetical enrollment)', async (t) => {
  const dir = tempProfile(t); const identityDir = path.join(dir, 'identity');
  const account = await signedInSession(identityDir, fakeRonin());
  const ports = { ...productionPorts({ identityDir, platform: 'darwin', account }),
    enrollment: { status: async () => ({ enrolled: true, deviceBinding: 'hypothetical-device' }), enroll: async () => ({ enrolled: true, deviceBinding: 'hypothetical-device' }) } };
  const { status } = await createFirstInstallCoordinator({ profileDir: dir, platform: 'darwin', ports }).run();
  assert.equal(status.state, 'blocked');
  for (const name of REQUIRED_CONSENTS.darwin) assert.ok(status.reasons.includes(`os-consent-unavailable:${name}`));
  const fw = unimplementedFirewallPort('darwin');
  assert.deepEqual(await fw.attach({}), { attached: false, reason: 'native-adapter-unimplemented' });
  assert.equal((await fw.status()).attached, false);
});

test('real path: membership refused by server -> lapsed; installation revoked -> revoked + signed out', async (t) => {
  for (const [server, expected] of [[fakeRonin({ entitled: false }), 'entitlement-lapsed'], [fakeRonin({ installationRevoked: true }), 'entitlement-revoked']]) {
    const dir = tempProfile(t); const identityDir = path.join(dir, 'identity');
    const account = await signedInSession(identityDir, server);
    const { status } = await createFirstInstallCoordinator({ profileDir: dir, platform: 'darwin', ports: productionPorts({ identityDir, platform: 'darwin', account }) }).run();
    assert.equal(status.state, expected === 'entitlement-revoked' ? 'revoked' : 'blocked');
    assert.equal(status.deviceProtected, false);
    assert.ok(status.reasons.includes(expected), `${expected} in ${status.reasons}`);
  }
});

test('real path: signed-but-expired receipt -> lapsed; signed revocation -> revoked; unsigned v1 answer -> invalid', async (t) => {
  for (const [entitled, expected, state] of [['expired', 'entitlement-lapsed', 'blocked'], ['revoked', 'entitlement-revoked', 'revoked'], ['unsigned', 'entitlement-invalid', 'blocked']]) {
    const dir = tempProfile(t); const identityDir = path.join(dir, 'identity');
    const account = await signedInSession(identityDir, fakeRonin({ entitled }));
    const { status } = await createFirstInstallCoordinator({ profileDir: dir, platform: 'darwin', ports: productionPorts({ identityDir, platform: 'darwin', account }) }).run();
    assert.equal(status.state, state, `${entitled}: ${status.state}`);
    assert.equal(status.deviceProtected, false);
    assert.ok(status.reasons.includes(expected), `${expected} in ${status.reasons}`);
    // A refused membership never signs the user out (only server-side session/installation revocation does).
    assert.equal(account.state().authenticated, true);
  }
});

test('not signed in: incomplete with sign-in reason; fresh profile status is inactive', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ authenticated: false });
  const c = simCoordinator(dir, world);
  const before = await c.status();
  assert.equal(before.status.state, 'inactive');
  assert.match(before.status.text, /Protection is OFF/);
  const { status } = await c.run();
  assert.equal(status.state, 'incomplete');
  assert.ok(status.reasons.includes('sign-in-required'));
});

test('persisted state is private, secret-free, and an unreadable file is set aside, not overwritten', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  await simCoordinator(dir, world).run();
  const file = path.join(dir, 'first-install-state.json');
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  const text = fs.readFileSync(file, 'utf8');
  assert.doesNotMatch(text, /ronin_armor=|password|cookie/i);
  fs.writeFileSync(file, '{not json');
  await simCoordinator(dir, createWorld()).run();
  assert.ok(fs.readdirSync(dir).some((f) => f.startsWith('first-install-state.json.unreadable-')));
});

test('provenance: foundation files match PROVENANCE.sha256 and the foundation entitlement client is the live module (one verifier)', () => {
  const root = path.join(here, '..');
  const lines = fs.readFileSync(path.join(root, 'PROVENANCE.sha256'), 'utf8').trim().split('\n');
  assert.ok(lines.length >= 30);
  for (const line of lines) {
    const [sum, rel] = line.split(/\s+/);
    assert.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(root, rel))).digest('hex'), sum, rel);
  }
  // The original snapshot (unsigned v1 verifier) is retired: the foundation path re-exports the live client.
  assert.match(fs.readFileSync(path.join(root, 'foundation/entitlement-client.mjs'), 'utf8'), /^export \* from '\.\.\/\.\.\/entitlement-client\.mjs';$/m);
  assert.doesNotMatch(fs.readFileSync(path.join(root, 'foundation/entitlement-client.mjs'), 'utf8'), /ronin\.armor-entitlement\/v1'\s*\n?\s*\|\|/);
});

test('Linux adapter is implemented, but coverage is never "verified" without probes on THIS device', () => {
  const none = coverageReport({ platform: 'linux', attachment: { attached: true, kind: 'native', directions: ['inbound', 'outbound'] } });
  for (const dir of DIRECTIONS) { assert.equal(none.directions[dir].verified, 0); assert.equal(none.directions[dir].complete, false); }
  assert.deepEqual(none.directions.outbound.excluded, ['containers-vms']);
  assert.equal(none.directions.outbound.unimplemented.length, 0);
});
