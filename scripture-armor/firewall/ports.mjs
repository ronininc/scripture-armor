// Production port wiring. Everything that does not exist yet is an honest "unavailable"
// port, so a real run ends in a blocked, non-protected state. No port here performs an OS
// change, privilege request, network call of its own, or reads credentials.
import path from 'node:path';
import { createArmorAccountSession } from '../account-session.mjs';
import { installationMetadata } from '../installation-metadata.mjs';
import { adapterRegistry } from './coverage.mjs';

// Permissions each platform's native adapter will need. Names are stable ids for UI + state.
export const REQUIRED_CONSENTS = Object.freeze({
  darwin: Object.freeze(['system-extension-approval', 'network-filter-configuration']),
  win32: Object.freeze(['administrator-service-install']),
  linux: Object.freeze(['root-net-admin']),
  android: Object.freeze(['vpn-consent']),
  ios: Object.freeze(['supervised-device-mdm-profile']),
});

/** Trusted-device enrollment does not exist server-side yet (the installations API is billing capacity only). */
export function unavailableEnrollmentPort() {
  return Object.freeze({
    async status() { return { enrolled: false, reason: 'enrollment-unavailable' }; },
    async enroll() { return { enrolled: false, reason: 'enrollment-unavailable' }; },
  });
}

/** OS consent flows are not implemented: report 'unavailable', never 'granted'. */
export function unimplementedConsentPort(platform) {
  const names = REQUIRED_CONSENTS[platform] || [];
  return Object.freeze({
    required: async () => [...names],
    status: async () => 'unavailable',
    request: async () => 'unavailable',
  });
}

/** No native adapter is built or loadable. attach() refuses; status() is never attached. */
export function unimplementedFirewallPort(platform) {
  const reg = adapterRegistry(platform);
  return Object.freeze({
    async status() { return { attached: false, kind: 'native', adapterId: reg.adapterId || null, directions: [], healthy: false }; },
    async attach() { return { attached: false, reason: 'native-adapter-unimplemented' }; },
  });
}

export function unavailableProbeRunner() {
  return Object.freeze({ async run() { throw Error('probe runner not implemented'); } });
}

/** Signed policy issuance (foundation/policy-issuer.mjs) is not deployed; no policy is fabricated. */
export function unavailablePolicyPort() {
  return Object.freeze({ async load() { return null; } });
}

export const systemClock = Object.freeze({ wallNow: () => Date.now(), monotonicNow: () => performance.now() });

/**
 * Real wiring for the existing account path. `account` defaults to a fresh account session
 * (no network call until the user signs in). identityDir is the profile's identity directory.
 */
export function productionPorts({ identityDir, platform = process.platform, account = null, sessionStore = null }) {
  const acct = account || createArmorAccountSession({ installationProvider: () => installationMetadata(identityDir), sessionStore, entitlementProfile: () => path.join(identityDir, 'firewall') });
  return Object.freeze({
    account: acct,
    installation: Object.freeze({ metadata: () => installationMetadata(identityDir) }),
    enrollment: unavailableEnrollmentPort(),
    consent: unimplementedConsentPort(platform),
    policy: unavailablePolicyPort(),
    firewall: unimplementedFirewallPort(platform),
    probes: unavailableProbeRunner(),
    clock: systemClock,
  });
}
