// Isolated tests: temp profiles, fake ports, no network, no OS changes.
// Any "protected" state reached here is a SIMULATION (simulated:true, deviceProtected:false).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createWorld, simCoordinator, tempProfile } from './fakes.mjs';
import { createFirstInstallCoordinator } from '../first-install.mjs';


test('SIMULATION happy path: all stages done with separate evidence; labelled simulation, never deviceProtected', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  const { status, record } = await simCoordinator(dir, world).run();
  assert.equal(status.state, 'protected');
  assert.equal(status.simulated, true);
  assert.equal(status.deviceProtected, false);
  assert.equal(status.wholeDeviceCoverageVerified, false);
  assert.match(status.text, /^SIMULATION ONLY/);
  assert.match(status.text, /excluded \(OS does not provide \/ out of scope\): .*forwarded/);
  for (const s of ['login', 'account-link', 'entitlement', 'enrollment', 'os-consent', 'firewall-attach', 'probes']) assert.equal(record.stages[s].status, 'done', s);
  assert.deepEqual(record.stages['account-link'].evidence.deviceAdmissionGranted, false);
  assert.equal(record.stages.enrollment.evidence.deviceBinding, 'device-sim-1');
  assert.equal(record.stages.entitlement.evidence.persistedAsAuthority, false);
  assert.deepEqual(Object.keys(record.consents).sort(), ['network-filter-configuration', 'system-extension-approval']);
  assert.equal(record.probes.kind, 'simulation');
});

test('idempotent: repeated runs do not re-reserve, re-enroll or re-attach', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  const c = simCoordinator(dir, world);
  await c.run(); await c.run(); await Promise.all([c.run(), c.run()]);
  assert.equal(world.count('account.reserve'), 1);
  assert.equal(world.count('enrollment.enroll'), 1);
  assert.equal(world.count('firewall.attach'), 1);
});

test('resume after restart mid-flow (crash in enrollment) continues without a second reservation', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ crash: { 'enrollment.status': 1 } });
  void simCoordinator(dir, world).run(); // this "process" dies inside enrollment.status
  assert.equal(await world.died(), 'enrollment.status');
  const persisted = JSON.parse(fs.readFileSync(path.join(dir, 'first-install-state.json'), 'utf8'));
  assert.equal(persisted.stages['account-link'].status, 'done');
  assert.equal(persisted.stages.enrollment.status, 'pending');
  const { status } = await simCoordinator(dir, world).run(); // fresh process: new in-memory entitlement lease
  assert.equal(status.state, 'protected'); assert.equal(status.simulated, true);
  assert.equal(world.count('account.reserve'), 1);
  assert.equal(world.count('account.verifyEntitlement'), 2, 'lease is not persisted: restart re-verifies');
});

test('crash during reservation resumes the seat instead of reserving twice', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ crash: { 'account.reserve': 1 } });
  void simCoordinator(dir, world).run();
  assert.equal(await world.died(), 'account.reserve');
  await simCoordinator(dir, world).run();
  assert.equal(world.count('account.reserve'), 1);
  assert.equal(world.count('account.resume'), 1);
});

test('crash after the native attach landed does not attach a second time', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ crash: { 'firewall.attach.after': 1 } });
  void simCoordinator(dir, world).run();
  assert.equal(await world.died(), 'firewall.attach.after');
  assert.equal(world.w.attached, true, 'the OS-side attach landed before the death');
  const { status } = await simCoordinator(dir, world).run();
  assert.equal(world.count('firewall.attach'), 1);
  assert.equal(status.state, 'protected'); assert.equal(status.deviceProtected, false);
});

for (const denied of ['system-extension-approval', 'network-filter-configuration']) {
  test(`user denies OS consent "${denied}": blocked, no attach, no re-prompt until retry`, async (t) => {
    const dir = tempProfile(t);
    const world = createWorld();
    world.w.consentDecisions[denied] = 'denied';
    const c = simCoordinator(dir, world);
    let { status, record } = await c.run();
    assert.equal(status.state, 'blocked');
    assert.ok(status.reasons.includes(`os-consent-denied:${denied}`));
    assert.match(status.text, /declined a required operating-system permission/);
    assert.equal(record.consents[denied].status, 'denied');
    assert.equal(world.count('firewall.attach'), 0);
    ({ status } = await c.run());
    assert.equal(world.count(`consent.request:${denied}`), 1, 'denial is respected; no nagging re-prompt');
    world.w.consentDecisions[denied] = 'granted';
    ({ status } = await c.run({ retryConsent: true }));
    assert.equal(status.state, 'protected'); assert.equal(status.simulated, true);
  });
}

test('consent still awaiting the user = incomplete, not blocked', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  world.w.consentDecisions['system-extension-approval'] = 'not-determined';
  const { status } = await simCoordinator(dir, world).run();
  assert.equal(status.state, 'incomplete');
  assert.ok(status.reasons.includes('os-consent-pending:system-extension-approval'));
});

test('consent turned off after setup degrades protection', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  const c = simCoordinator(dir, world); await c.run();
  world.w.consentState['network-filter-configuration'] = 'denied';
  const { status } = await c.status();
  assert.equal(status.state, 'degraded');
  assert.ok(status.reasons.includes('os-consent-revoked:network-filter-configuration'));
});

test('adapter attach failure is blocked, then recovers after the fault is fixed', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ attachFails: true });
  const c = simCoordinator(dir, world);
  let { status, record } = await c.run();
  assert.equal(status.state, 'blocked');
  assert.ok(status.reasons.includes('attach-failed'));
  assert.equal(record.stages['firewall-attach'].status, 'failed');
  world.w.attachFails = false;
  ({ status, record } = await c.run());
  assert.equal(status.state, 'protected'); assert.equal(status.simulated, true);
  assert.equal(record.stages['firewall-attach'].evidence.kind, 'simulation');
});

test('probe failure / partial coverage never shows protected; recovery after probes pass', async (t) => {
  const dir = tempProfile(t); const world = createWorld({ probeFail: { inbound: [], outbound: ['quic'] } });
  const c = simCoordinator(dir, world);
  let { status, coverage } = await c.run();
  assert.equal(status.state, 'degraded');
  assert.ok(status.reasons.includes('probe-failed:outbound:quic'));
  assert.ok(status.reasons.includes('outbound-coverage-incomplete'));
  assert.equal(coverage.directions.outbound.classes.quic.status, 'failed');
  assert.equal(coverage.directions.inbound.complete, true);
  world.w.probesThrow = true;
  ({ status } = await c.run());
  assert.equal(status.state, 'degraded'); assert.ok(status.reasons.includes('probes-unavailable'));
  world.w.probesThrow = false; world.w.probeFail = { inbound: [], outbound: [] };
  ({ status } = await c.run());
  assert.equal(status.state, 'protected');
});

test('real macOS declarations (inbound unimplemented) cannot reach protected even with all probes passing', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  const c = createFirstInstallCoordinator({ profileDir: dir, platform: 'darwin', ports: world.ports() });
  const { status, coverage } = await c.run();
  assert.equal(status.state, 'degraded');
  assert.ok(status.reasons.includes('inbound-coverage-incomplete'));
  assert.equal(coverage.directions.inbound.required, 0);
  assert.ok(coverage.directions.outbound.unimplemented.includes('loopback'));
  assert.ok(coverage.directions.outbound.excluded.includes('forwarded'));
  assert.equal(coverage.directions.outbound.complete, false, 'unimplemented icmp/raw-ip/loopback keep outbound incomplete');
  assert.ok(status.reasons.includes('outbound-coverage-incomplete'));
  assert.equal(status.deviceProtected, false);
});

test('unhealthy attached firewall is degraded', async (t) => {
  const dir = tempProfile(t); const world = createWorld();
  const c = simCoordinator(dir, world); await c.run();
  world.w.healthy = false;
  const { status } = await c.status();
  assert.equal(status.state, 'degraded'); assert.ok(status.reasons.includes('firewall-unhealthy'));
});
