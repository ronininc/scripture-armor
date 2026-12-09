// Entitlement + lapse doctrine. Isolated: fake account port and fake clock, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createWorld, simCoordinator, tempProfile } from './fakes.mjs';
import { createFirewallEntitlement, entitlementPermissions } from '../entitlement.mjs';

const HOUR = 3600_000;

test('active entitlement permits activation and updates', async (t) => {
  const world = createWorld();
  const e = createFirewallEntitlement({ account: world.ports().account, clock: world.ports().clock });
  assert.equal(e.status(), 'unverified');
  assert.equal((await e.refresh()).state, 'active');
  assert.deepEqual({ ...entitlementPermissions('active') }.mayActivate, true);
});

test('OWNER RULING local-first: lapsed at install (after account link) still gets the bundled baseline; no enrollment, no vendor policy', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ membership: 'lapsed' });
  const { status, record } = await simCoordinator(dir, world).run();
  assert.equal(status.state, 'protected'); assert.equal(status.label, 'lapsed-protected'); assert.equal(status.simulated, true);
  assert.ok(status.reasons.includes('entitlement-lapsed'));
  assert.equal(world.count('firewall.attach'), 1);
  assert.equal(world.count('enrollment.enroll'), 0, 'lapse never enrolls (improvements only)');
  assert.equal(world.count('policy.load'), 0, 'no vendor policy fetched while lapsed');
  assert.equal(record.stages['firewall-attach'].evidence.policySource, 'bundled-baseline');
});

test('lapse after install with VERIFIED enforcement (owner decision 1): protected + "improvements/updates paused" notice, no detach', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  const c = simCoordinator(dir, world); await c.run();
  world.w.membership = 'lapsed';
  const { status } = await c.run();
  assert.equal(world.w.attached, true, 'billing state never detaches the firewall');
  assert.equal(world.count('firewall.attach'), 1);
  assert.equal(status.state, 'protected');
  assert.equal(status.label, 'lapsed-protected');
  assert.equal(status.enforcementVerified, true);
  assert.equal(status.deviceProtected, false, 'still a SIMULATION');
  assert.equal(status.lastKnownGoodKept, true);
  assert.equal(status.updatesPaused, true);
  assert.match(status.text, /improvements\/updates paused/);
  assert.equal(entitlementPermissions('lapsed').mayBlockAllForBilling, false);
});

test('lapse WITHOUT verified enforcement is not protected', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ probeFail: { inbound: ['icmp'], outbound: [] } });
  const c = simCoordinator(dir, world); await c.run();
  world.w.membership = 'lapsed';
  const { status } = await c.run();
  assert.equal(status.state, 'degraded');
  assert.equal(status.enforcementVerified, false);
  assert.match(status.text, /improvements\/updates paused/);
});

test('term end reached locally (no server contact) is treated as lapsed', async (t) => {
  const world = createWorld();
  world.w.termEndsAt = Math.floor(world.w.wall / 1000) + 3600;
  const e = createFirewallEntitlement({ account: world.ports().account, clock: world.ports().clock });
  await e.refresh();
  world.w.wall += 2 * HOUR; world.w.mono += 2 * HOUR;
  assert.equal(e.status(), 'lapsed');
});

test('revoked (server ended the session/installation): revoked + not protected before install; keeps rules after install', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ membership: 'revoked' });
  // Session is still authenticated at login, then verifyEntitlement ends it (as account-session does on revoke).
  let { status } = await simCoordinator(dir, world).run();
  assert.equal(status.state, 'revoked');
  assert.equal(status.deviceProtected, false);
  assert.match(status.text, /No firewall policy is enforcing/);
  assert.equal(world.count('enrollment.enroll'), 0, 'revoked credential never enrolls');
  assert.equal(world.count('firewall.attach'), 0);
  assert.ok(status.reasons.includes('entitlement-revoked'));

  const dir2 = tempProfile(t); const w2 = createWorld();
  const c = simCoordinator(dir2, w2); await c.run();
  w2.w.membership = 'revoked';
  ({ status } = await c.run());
  // owner decision 2: security revocation is a distinct state with an alert; enforcement kept.
  assert.equal(status.state, 'revoked');
  assert.equal(status.alert, 'security-revocation');
  assert.ok(status.reasons.includes('entitlement-revoked'));
  assert.match(status.text, /last verified safe policy is still enforcing/);
  assert.ok(status.recoveryActions.some((a) => /re-enroll/.test(a)));
  assert.equal(w2.w.attached, true);
});

test('explicit revoke() expires the lease immediately', async () => {
  const world = createWorld();
  const e = createFirewallEntitlement({ account: world.ports().account, clock: world.ports().clock });
  await e.refresh(); e.revoke();
  assert.equal(e.status(), 'revoked');
  assert.equal(entitlementPermissions(e.status()).mayReceiveUpdates, false);
});

test('offline within lease keeps protection; beyond the 24h lease degrades (never blocks-all)', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  const c = simCoordinator(dir, world); await c.run();
  world.w.membership = 'offline';
  world.w.wall += 2 * HOUR; world.w.mono += 2 * HOUR;
  let { status } = await c.run();
  assert.equal(status.entitlement, 'offline-within-lease');
  assert.equal(status.state, 'protected'); assert.equal(status.simulated, true);
  world.w.wall += 23 * HOUR; world.w.mono += 23 * HOUR;
  ({ status } = await c.run());
  assert.equal(status.entitlement, 'offline-lease-expired');
  // OWNER RULING local-first: an unreachable server never weakens protection; updates pause.
  assert.equal(status.state, 'protected'); assert.equal(status.updatesPaused, true);
  assert.match(status.text, /updates paused/);
  assert.equal(world.w.attached, true);
});

test('OWNER RULING local-first: offline after account link still installs the bundled baseline; restart offline keeps it, never inherits a lease', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ membership: 'offline' });
  let { status } = await simCoordinator(dir, world).run();
  assert.equal(status.state, 'protected'); assert.equal(status.updatesPaused, true);
  assert.equal(world.count('firewall.attach'), 1);
  assert.equal(world.count('enrollment.enroll'), 0);
  // installed + attached, then process restarts offline
  const dir2 = tempProfile(t); const w2 = createWorld();
  await simCoordinator(dir2, w2).run();
  w2.w.membership = 'offline';
  w2.w.authenticated = false; // signed out too: still no server needed after the first link
  ({ status } = await simCoordinator(dir2, w2).run());
  assert.equal(status.entitlement, 'offline-lease-expired');
  assert.equal(status.state, 'protected'); assert.equal(status.updatesPaused, true);
  assert.equal(w2.count('firewall.attach'), 1, 'not re-attached');
});

test('clock skew >5 min between receipt and device is refused for updates (local baseline still applied)', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ membership: 'skew' });
  const { status } = await simCoordinator(dir, world).run();
  assert.equal(status.entitlement, 'clock-skew'); assert.equal(status.updatesPaused, true);
  assert.equal(world.count('enrollment.enroll'), 0);
  assert.ok(status.reasons.includes('entitlement-clock-skew'));
});

test('clock moved backwards discards the lease', async () => {
  const world = createWorld();
  const e = createFirewallEntitlement({ account: world.ports().account, clock: world.ports().clock });
  await e.refresh();
  world.w.wall -= 60_000;
  assert.equal(e.status(), 'clock-invalid');
});

test('no caller paid=true and no local paid-activation marker can activate', async (t) => {
  // revoked: the only entitlement state that stops a new install; paid flags must not override it
  const dir = tempProfile(t); const world = createWorld({ membership: 'revoked' });
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'paid-activation.json'), JSON.stringify({ schema: 'ronin.scripture-armor-paid-activation/v1', product: 'scripture-armor' }));
  const { status } = await simCoordinator(dir, world).run({ paid: true, entitled: true });
  assert.equal(status.state, 'revoked');
  assert.equal(world.count('firewall.attach'), 0);
  assert.throws(() => createFirewallEntitlement({ account: { paid: true }, clock: world.ports().clock }));
});

test('signed-receipt refusals: lapsed and revoked stay distinct; no issuer key is its own state; running protection is never removed', async (t) => {
  for (const [membership, state, kind] of [['lapsed-signed', 'lapsed', 'lapse'], ['revoked-signed', 'revoked', 'security-revocation'], ['issuer-key-not-provisioned', 'receipt-issuer-not-provisioned', 'unverifiable']]) {
    const world = createWorld({ membership });
    const e = createFirewallEntitlement({ account: world.ports().account, clock: world.ports().clock });
    assert.equal((await e.refresh()).state, state, membership);
    const p = entitlementPermissions(state);
    assert.equal(p.kind, kind);
    assert.equal(p.mayActivate, false); assert.equal(p.mayReceiveUpdates, false);
    assert.equal(p.keepLastKnownGood, true, 'existing protection is never removed by billing or revocation');
    assert.equal(p.mayBlockAllForBilling, false);
  }
  // Lapse after a verified install keeps the firewall attached (lapsed-protected), exactly as the unsigned-era lapse did.
  const dir = tempProfile(t); const world = createWorld();
  await simCoordinator(dir, world).run();
  world.w.membership = 'lapsed-signed'; world.w.wall += 25 * HOUR; world.w.mono += 25 * HOUR;
  const { status } = await simCoordinator(dir, world).run();
  assert.equal(status.state, 'protected'); assert.equal(status.label, 'lapsed-protected');
  assert.ok(status.reasons.includes('entitlement-lapsed'));
});
