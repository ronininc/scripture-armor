// SIMULATION fakes for isolated tests. Nothing here touches the network, the OS firewall,
// system extensions, credentials or any real account. A run that uses these fakes is a
// SIMULATION and must never be reported as device protection.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { adapterRegistry, TRAFFIC_CLASSES } from '../coverage.mjs';
import { createFirstInstallCoordinator } from '../first-install.mjs';

/**
 * Simulated process death: the port call never returns (the old coordinator is abandoned,
 * exactly as if the process had been killed), so the coordinator cannot catch it.
 * Wait for it with `await world.died()`, then start a new coordinator on the same profile.
 */

export function tempProfile(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-first-install-test-'));
  t?.after?.(() => fs.rmSync(dir, { recursive: true, force: true }));
  return path.join(dir, 'profile');
}

/** Simulated future macOS adapter (inbound + outbound, packet provider). Pure fiction for tests. */
export function simulatedDeclarations() {
  // Every class the real macOS declaration does not mark OS-excluded becomes a SIMULATED candidate.
  const real = adapterRegistry('darwin').declarations;
  const sim = (decl) => Object.fromEntries(Object.entries(decl).map(([c, d]) => [c, d.declared === 'excluded' ? d : { declared: 'candidate', reason: `SIMULATION: hypothetical adapter covering ${c}` }]));
  return { inbound: sim(real.inbound), outbound: sim(real.outbound) };
}

const T0 = 1_800_000_000_000;

/**
 * A fake world whose "server-side" facts (reservations, enrollments, attached firewall) survive
 * across coordinator instances, like a real server/kernel would across an app restart.
 */
export function createWorld(overrides = {}) {
  const w = {
    wall: T0, mono: 1000,
    authenticated: true,
    membership: 'active', // active | lapsed | offline | revoked | skew
    termEndsAt: Math.floor(T0 / 1000) + 30 * 86400,
    enrollmentAvailable: true, enrolled: false,
    consentDecisions: { 'system-extension-approval': 'granted', 'network-filter-configuration': 'granted' },
    consentState: {},
    attachFails: false, attached: false, healthy: true,
    probeFail: { inbound: [], outbound: [] }, probesThrow: false,
    crash: {}, // e.g. { 'enrollment.status': 1 } -> simulated process death once
    calls: [],
    reserveResponse: null,
    ...overrides,
  };
  const call = (name) => {
    w.calls.push(name);
    if (w.crash[name] > 0) { w.crash[name] -= 1; w.deadAt = name; return new Promise(() => {}); }
    return undefined;
  };
  const died = async () => { for (let i = 0; i < 1000 && !w.deadAt; i += 1) await new Promise((r) => setImmediate(r)); if (!w.deadAt) throw Error('simulated death never reached'); const at = w.deadAt; w.deadAt = null; return at; };
  const count = (name) => w.calls.filter((c) => c === name).length;

  const ports = () => ({
    clock: { wallNow: () => w.wall, monotonicNow: () => w.mono },
    account: {
      state: () => ({ authenticated: w.authenticated }),
      async ensureAuthenticated() { await call('account.ensureAuthenticated'); if (!w.authenticated) throw Error('Sign in and verify the email code first.'); return { authenticated: true }; },
      async reserveInstallation() { await call('account.reserve'); return w.reserveResponse || { reserved: true, quotaReservationOnly: true, deviceAdmissionGranted: false }; },
      async resumeInstallation() { await call('account.resume'); return { reserved: true, quotaReservationOnly: true, deviceAdmissionGranted: false, installationId: 'a'.repeat(64) }; },
      async verifyEntitlement() {
        await call('account.verifyEntitlement');
        const at = Math.floor(w.wall / 1000);
        if (w.membership === 'offline') throw Error('Membership verification is unavailable. Access remains locked.');
        if (w.membership === 'lapsed') throw Error('A current paid Scripture Armor membership is required.');
        if (w.membership === 'lapsed-signed') throw Object.assign(Error('Membership verification returned an expired entitlement (receipt-expired).'), { code: 'lapsed' });
        if (w.membership === 'revoked-signed') throw Object.assign(Error("This installation's entitlement was revoked (receipt-revoked)."), { code: 'revoked' });
        if (w.membership === 'issuer-key-not-provisioned') throw Object.assign(Error('Membership could not be verified (issuer-key-not-provisioned).'), { code: 'issuer-key-not-provisioned' });
        if (w.membership === 'revoked') { w.authenticated = false; throw Error('Account verification failed or the session expired. Access remains locked.'); }
        const verifiedAt = w.membership === 'skew' ? at + 900 : at;
        // Shape of entitlement-client's result AFTER verifyReceipt accepted a signed receipt (this port is a unit-test fake;
        // the signed path itself is exercised by test/entitlement-client.test.mjs and coverage-and-production's real path).
        return { schema: 'scripture-armor.verified-entitlement/1', product: 'scripture-armor', verified: true, state: 'valid', sku: 'scripture-armor', receiptId: 'TEST-fake-receipt', verifiedAt, term: { startsAt: at - 86400, endsAt: w.termEndsAt } };
      },
    },
    installation: { metadata: () => ({ installationId: 'a'.repeat(64), installationEvidenceRef: 'local-metadata-sha256:' + 'b'.repeat(64) }) },
    enrollment: {
      async status() { await call('enrollment.status'); return w.enrolled ? { enrolled: true, deviceBinding: 'device-sim-1', evidenceRef: 'sim-enrollment', method: 'simulation' } : { enrolled: false }; },
      async enroll() { await call('enrollment.enroll'); if (!w.enrollmentAvailable) return { enrolled: false, reason: 'enrollment-unavailable' }; w.enrolled = true; return { enrolled: true, deviceBinding: 'device-sim-1', evidenceRef: 'sim-enrollment', method: 'simulation' }; },
    },
    consent: {
      required: async () => Object.keys(w.consentDecisions),
      async status(name) { return w.consentState[name] || 'not-determined'; },
      async request(name) { await call(`consent.request:${name}`); const d = w.consentDecisions[name]; w.consentState[name] = d; return d; },
    },
    // null -> coordinator uses the bundled baseline (local-first); vendor bundles are tested in policy-and-store.
    policy: { async load() { await call('policy.load'); return null; } },
    firewall: {
      async status() { return { attached: w.attached, healthy: w.healthy, kind: 'simulation', adapterId: 'simulated-adapter', directions: w.attached ? ['inbound', 'outbound'] : [], policyRevision: w.attached ? 3 : null }; },
      async attach({ directions, policy, source }) {
        await call('firewall.attach');
        if (w.attachFails) throw Error('simulated provider failed to start');
        w.attached = true; // side effect lands before any crash below
        await call('firewall.attach.after');
        return { attached: true, healthy: true, kind: 'simulation', adapterId: 'simulated-adapter', directions, policyRevision: policy?.policy?.revision ?? null, policySource: source };
      },
    },
    probes: {
      async run({ classes }) {
        await call('probes.run');
        if (w.probesThrow) throw Error('probe harness unavailable');
        const results = {};
        for (const dir of ['inbound', 'outbound']) results[dir] = Object.fromEntries(classes[dir].map((c) => [c, w.probeFail[dir]?.includes(c) ? 'fail' : 'pass']));
        return { kind: 'simulation', results };
      },
    },
  });
  return { w, ports, count, died };
}

export function simCoordinator(profileDir, world, extra = {}) {
  return createFirstInstallCoordinator({ profileDir, platform: 'darwin', ports: world.ports(), declarationsOverride: simulatedDeclarations(), ...extra });
}

export { TRAFFIC_CLASSES };
