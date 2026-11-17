// Protection status model + user-facing text. Pure function of persisted evidence and live facts.
// "protected" requires: native enforcement attached + healthy, BOTH directions' candidate
// classes verified by probes, current entitlement, granted consents, trusted enrollment.
// Anything simulated is labelled and never sets deviceProtected.
import { entitlementPermissions } from './entitlement.mjs';

export const PROTECTION_STATES = Object.freeze(['inactive', 'incomplete', 'blocked', 'degraded', 'protected']);
export const STAGES = Object.freeze(['login', 'account-link', 'entitlement', 'enrollment', 'os-consent', 'firewall-attach', 'probes']);

const REASON_TEXT = {
  'sign-in-required': 'Sign in to your Scripture Armor account.',
  'account-link-pending': 'This installation is not yet linked to your account.',
  'installation-limit': 'Your account has no free installation capacity. Book an enterprise appointment for additional capacity.',
  'account-link-unavailable': 'Could not link this installation to your account. Retry when online.',
  'entitlement-unverified': 'Your membership has not been verified yet.',
  'entitlement-lapsed': 'Your membership has lapsed.',
  'entitlement-revoked': 'Your membership or this installation was revoked, or you were signed out.',
  'entitlement-offline-lease-expired': 'Membership could not be verified (offline) and the offline allowance has ended.',
  'entitlement-clock-skew': 'Your device clock differs from the membership service by more than 5 minutes.',
  'entitlement-clock-invalid': 'Your device clock moved backwards; membership must be re-verified.',
  'entitlement-invalid': 'The membership service returned an invalid response.',
  'enrollment-unavailable': 'Trusted-device enrollment is not available yet. Billing capacity alone does not enroll a device.',
  'enrollment-pending': 'This device is not enrolled as a trusted device.',
  'os-consent-pending': 'An operating-system permission is waiting for your approval.',
  'os-consent-denied': 'You declined a required operating-system permission.',
  'os-consent-unavailable': 'This platform\'s permission flow is not implemented yet.',
  'os-consent-revoked': 'A required operating-system permission was turned off after setup.',
  'signed-policy-unavailable': 'No signed firewall policy is available for this device.',
  'native-adapter-unimplemented': 'The native firewall for this operating system is not built yet.',
  'attach-failed': 'The firewall could not be attached to the operating system.',
  'firewall-not-attached': 'The firewall is not attached.',
  'firewall-unhealthy': 'The firewall reports it is unhealthy.',
  'probes-unavailable': 'Coverage tests could not run.',
  'inbound-coverage-incomplete': 'Inbound traffic is not fully covered.',
  'outbound-coverage-incomplete': 'Outbound traffic is not fully covered.',
  'probe-failed': 'A coverage test failed: some traffic was not handled by the firewall.',
};
export const reasonText = (code) => REASON_TEXT[code.split(':')[0]] || code;

const HEADLINE = {
  inactive: 'Protection is OFF. Setup has not started.',
  incomplete: 'Protection is NOT active yet. Setup needs your action.',
  blocked: 'Protection is NOT active. Setup is blocked.',
  degraded: 'Protection is running but INCOMPLETE or limited.',
  protected: 'Protected: native firewall attached and inbound + outbound coverage verified by tests (exclusions listed).',
};

function describeDirection(name, d) {
  if (!d) return `${name}: no adapter for this platform.`;
  const parts = [`${name}: ${d.verified}/${d.required} required classes verified`];
  if (!d.attached) parts.push('not attached');
  if (d.failed.length) parts.push(`FAILED: ${d.failed.join(', ')}`);
  if (d.unverified.length) parts.push(`unverified: ${d.unverified.join(', ')}`);
  if (d.unimplemented.length) parts.push(`not implemented: ${d.unimplemented.join(', ')}`);
  if (d.excluded.length) parts.push(`excluded (OS does not provide / out of scope): ${d.excluded.join(', ')}`);
  return parts.join('; ') + '.';
}

export function computeStatus({ record, entitlementState, attachment, coverage, consentLive = {} }) {
  const stages = record?.stages || {};
  const reasons = [];
  const started = STAGES.some((s) => stages[s] && stages[s].status !== 'pending');
  const attached = Boolean(attachment?.attached);
  const healthy = attached && attachment.healthy !== false;
  const perms = entitlementPermissions(entitlementState || 'unverified');
  const simulated = Boolean(coverage?.simulated) || (attached && attachment.kind !== 'native') || record?.probes?.kind === 'simulation';

  let state;
  if (!attached) {
    for (const s of STAGES) {
      const st = stages[s];
      if (st && ['blocked', 'denied', 'failed', 'needs-user'].includes(st.status)) reasons.push(...(st.reasons || [st.reason || s]));
    }
    const hard = STAGES.some((s) => ['blocked', 'denied', 'failed'].includes(stages[s]?.status));
    state = !started ? 'inactive' : hard ? 'blocked' : 'incomplete';
    if (!reasons.length) reasons.push('firewall-not-attached');
  } else {
    if (!healthy) reasons.push('firewall-unhealthy');
    if (!perms.mayReceiveUpdates) reasons.push(`entitlement-${entitlementState || 'unverified'}`);
    for (const [name, live] of Object.entries(consentLive)) if (live !== 'granted') reasons.push(`os-consent-revoked:${name}`);
    if (stages.enrollment?.status !== 'done') reasons.push('enrollment-pending');
    if (!record?.probes) reasons.push('probes-unavailable');
    for (const dir of ['inbound', 'outbound']) {
      const d = coverage?.directions?.[dir];
      if (d?.failed?.length) reasons.push(`probe-failed:${dir}:${d.failed.join(',')}`);
      if (!d?.complete) reasons.push(`${dir}-coverage-incomplete`);
    }
    state = reasons.length ? 'degraded' : 'protected';
  }

  const uniq = [...new Set(reasons)];
  const lines = [];
  if (simulated) lines.push('SIMULATION ONLY: fake adapter and/or fake probes. This device is NOT protected by this result.');
  lines.push(HEADLINE[state]);
  for (const r of uniq) lines.push(`- ${reasonText(r)}${r.includes(':') ? ` (${r.split(':').slice(1).join(':')})` : ''}`);
  if (perms.notice && (attached || entitlementState && entitlementState !== 'unverified')) lines.push(perms.notice);
  if (coverage?.directions) for (const dir of ['inbound', 'outbound']) lines.push(describeDirection(dir[0].toUpperCase() + dir.slice(1), coverage.directions[dir]));

  return Object.freeze({
    state, simulated,
    deviceProtected: state === 'protected' && !simulated,
    wholeDeviceCoverageVerified: state === 'protected' && !simulated,
    reasons: Object.freeze(uniq),
    entitlement: entitlementState || 'unverified',
    lastKnownGoodKept: attached && !perms.mayReceiveUpdates,
    updatesPaused: !perms.mayReceiveUpdates,
    text: lines.join('\n'),
  });
}
