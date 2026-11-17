// Protection status model + user-facing text. Pure function of persisted evidence and live facts.
//
// States: inactive | incomplete | blocked | degraded | protected | revoked
// Labels: the state, plus 'lapsed-protected' (state 'protected' during a membership lapse).
//
// "protected" requires VERIFIED enforcement: native enforcement attached + healthy, BOTH
// directions' candidate classes verified by probes ON THIS DEVICE, and granted consents.
// Owner rulings: a lapse with verified enforcement stays protected ("improvements/updates
// paused"); protection is local-first, so an unreachable server, a missing/expired receipt or a
// missing enrollment only pauses vendor updates and is reported, never "unprotected".
// A lapse WITHOUT verified enforcement is not protected.
// A security revocation (owner decision 2) is always the distinct state 'revoked' with an alert;
// whatever verified policy is enforcing keeps enforcing, and that is reported, never hidden.
// Anything simulated is labelled and never sets deviceProtected.
import { entitlementPermissions } from './entitlement.mjs';

export const PROTECTION_STATES = Object.freeze(['inactive', 'incomplete', 'blocked', 'degraded', 'protected', 'revoked']);
export const STATUS_LABELS = Object.freeze([...PROTECTION_STATES, 'lapsed-protected']);
export const STAGES = Object.freeze(['login', 'account-link', 'entitlement', 'enrollment', 'os-consent', 'firewall-attach', 'probes']);

const REASON_TEXT = {
  'sign-in-required': 'Sign in to your Scripture Armor account.',
  'account-link-pending': 'This installation is not yet linked to your account.',
  'installation-limit': 'Your account has no free installation capacity. Book an enterprise appointment for additional capacity.',
  'account-link-unavailable': 'Could not link this installation to your account. Retry when online.',
  'entitlement-unverified': 'Your membership has not been verified yet.',
  'entitlement-lapsed': 'Your membership has lapsed: improvements/updates are paused.',
  'entitlement-revoked': 'SECURITY: this account credential or installation was revoked.',
  'entitlement-offline-lease-expired': 'Membership could not be verified (offline) and the offline allowance has ended.',
  'entitlement-receipt-issuer-not-provisioned': 'Membership receipts cannot be verified in this build (issuer key not provisioned).',
  'entitlement-clock-skew': 'Your device clock differs from the membership service by more than 5 minutes.',
  'entitlement-clock-invalid': 'Your device clock moved backwards; membership must be re-verified.',
  'entitlement-invalid': 'The membership proof did not verify for this device.',
  'enrollment-unavailable': 'Trusted-device enrollment is not available yet (vendor updates need it; local protection does not). Billing capacity alone does not enroll a device.',
  'enrollment-pending': 'This device is not enrolled as a trusted device (vendor updates need it; local protection does not).',
  'enrollment-deferred-updates-paused': 'Trusted-device enrollment waits until the membership is current (vendor updates only).',
  'enrollment-revoked': 'SECURITY: this device\'s trusted enrollment was revoked.',
  'enrollment-expired': 'This device\'s trusted enrollment expired; updates are paused until it is renewed.',
  'enrollment-issuer-key-not-provisioned': 'Trusted-device enrollment cannot be verified: no production issuer key is provisioned.',
  'policy-revoked': 'SECURITY: the active firewall policy was revoked by the issuer.',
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

const RECOVERY_ACTIONS = {
  'sign-in-required': 'Sign in with your password and the emailed code.',
  'installation-limit': 'Revoke an old installation or book an enterprise appointment.',
  'account-link-unavailable': 'Retry when online.',
  'entitlement-lapsed': 'Renew the membership to resume improvements/updates.',
  'entitlement-revoked': 'Sign in again, then re-enroll this device. If it was lost or compromised, contact Ronin Inc support first.',
  'enrollment-revoked': 'Re-authenticate, then re-enroll this device through support (owner/support path). Do not reuse the old device key.',
  'policy-revoked': 'Reconnect so a new signed policy can be issued; the previous verified policy stays in force meanwhile.',
  'entitlement-offline-lease-expired': 'Reconnect to the internet to verify the membership.',
  'entitlement-receipt-issuer-not-provisioned': 'Wait for a release with a provisioned entitlement issuer key (no receipt can be verified in this build).',
  'entitlement-clock-skew': 'Correct the device date and time.',
  'entitlement-clock-invalid': 'Correct the device date and time.',
  'entitlement-invalid': 'Retry verification online; contact support if it repeats.',
  'enrollment-expired': 'Reconnect to renew the trusted-device enrollment.',
  'enrollment-unavailable': 'Wait for the trusted-device enrollment service (not yet available).',
  'enrollment-issuer-key-not-provisioned': 'Wait for a release with a provisioned issuer key.',
  'os-consent-denied': 'Choose "Retry permissions" and approve the request.',
  'os-consent-pending': 'Approve the pending operating-system request.',
  'os-consent-revoked': 'Turn the permission back on (see the platform guidance).',
  'attach-failed': 'Retry setup; if it repeats, reboot and retry, or contact support.',
  'firewall-unhealthy': 'Retry; Armor will restore the last verified policy.',
  'probes-unavailable': 'Retry the coverage tests.',
  'probe-failed': 'Retry; if it repeats, another firewall or VPN may be overriding Armor (see details).',
};
export const recoveryAction = (code) => RECOVERY_ACTIONS[code.split(':')[0]] || null;

const HEADLINE = {
  inactive: 'Protection is OFF. Setup has not started.',
  incomplete: 'Protection is NOT active yet. Setup needs your action.',
  blocked: 'Protection is NOT active. Setup is blocked.',
  degraded: 'Protection is running but INCOMPLETE, limited or unverified.',
  protected: 'Protected: native firewall attached; inbound and outbound coverage verified by probes on this device for the classes listed below (exclusions listed).',
  'lapsed-protected': 'Protected (membership lapsed): the firewall keeps enforcing its last verified rules. Improvements/updates are paused.',
  revoked: 'SECURITY ALERT: access was revoked. No new enrollment, policy or updates are accepted.',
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

/**
 * enrollmentState: optional live enrollment verification ('enrolled'|'revoked'|'expired'|...).
 * policyState: optional {revoked:bool} for the policy currently enforcing.
 */
export function computeStatus({ record, entitlementState, attachment, coverage, consentLive = {}, enrollmentState = null, policyState = null }) {
  const stages = record?.stages || {};
  const reasons = [];
  const started = STAGES.some((s) => stages[s] && stages[s].status !== 'pending');
  const attached = Boolean(attachment?.attached);
  const healthy = attached && attachment.healthy !== false;
  const ent = entitlementState || 'unverified';
  const perms = entitlementPermissions(ent);
  const simulated = Boolean(coverage?.simulated) || (attached && attachment.kind !== 'native') || record?.probes?.kind === 'simulation';
  const revoked = ent === 'revoked' || enrollmentState === 'revoked' || Boolean(policyState?.revoked)
    || (stages.enrollment?.reasons || []).includes('enrollment-revoked');
  if (ent === 'revoked') reasons.push('entitlement-revoked');
  if (enrollmentState === 'revoked' || (stages.enrollment?.reasons || []).includes('enrollment-revoked')) reasons.push('enrollment-revoked');
  if (policyState?.revoked) reasons.push('policy-revoked');

  let state; let enforcementVerified = false;
  if (!attached) {
    for (const s of STAGES) {
      const st = stages[s];
      if (st && ['blocked', 'denied', 'failed', 'needs-user', 'deferred', 'limited'].includes(st.status)) reasons.push(...(st.reasons || [st.reason || s]));
    }
    const hard = STAGES.some((s) => ['blocked', 'denied', 'failed'].includes(stages[s]?.status));
    state = revoked ? 'revoked' : !started ? 'inactive' : hard ? 'blocked' : 'incomplete';
    if (!reasons.length) reasons.push('firewall-not-attached');
  } else {
    const enforcementIssues = [];
    if (!healthy) enforcementIssues.push('firewall-unhealthy');
    for (const [name, live] of Object.entries(consentLive)) if (live !== 'granted') enforcementIssues.push(`os-consent-revoked:${name}`);
    if (!record?.probes) enforcementIssues.push('probes-unavailable');
    for (const dir of ['inbound', 'outbound']) {
      const d = coverage?.directions?.[dir];
      if (d?.failed?.length) enforcementIssues.push(`probe-failed:${dir}:${d.failed.join(',')}`);
      if (!d?.complete) enforcementIssues.push(`${dir}-coverage-incomplete`);
    }
    enforcementVerified = enforcementIssues.length === 0;
    reasons.push(...enforcementIssues);
    // Enrollment and entitlement gate vendor updates only (owner ruling: local-first). They are
    // reported, but never make verified local enforcement "unprotected". Revocation is separate.
    const enrolledOk = stages.enrollment?.status === 'done' && (!enrollmentState || enrollmentState === 'enrolled');
    if (!enrolledOk && !revoked) reasons.push(enrollmentState && enrollmentState !== 'enrolled' ? `enrollment-${enrollmentState}` : (stages.enrollment?.reasons?.[0] || 'enrollment-pending'));
    if (revoked) state = 'revoked';
    else {
      if (!perms.mayReceiveUpdates) reasons.push(`entitlement-${ent}`);
      state = enforcementVerified ? 'protected' : 'degraded';
    }
  }

  const label = state === 'protected' && perms.kind === 'lapse' ? 'lapsed-protected' : state;
  const uniq = [...new Set(reasons)];
  const lines = [];
  if (simulated) lines.push('SIMULATION ONLY: fake adapter and/or fake probes. This device is NOT protected by this result.');
  lines.push(HEADLINE[label]);
  if (state === 'revoked') lines.push(attached
    ? `The last verified safe policy is still enforcing on this device (${enforcementVerified ? 'coverage verified by probes' : 'coverage NOT fully verified'}). Protection was not disabled.`
    : 'No firewall policy is enforcing on this device.');
  for (const r of uniq) lines.push(`- ${reasonText(r)}${r.includes(':') ? ` (${r.split(':').slice(1).join(':')})` : ''}`);
  if (perms.notice && (attached || ent !== 'unverified')) lines.push(perms.notice);
  if (coverage?.directions) for (const dir of ['inbound', 'outbound']) lines.push(describeDirection(dir[0].toUpperCase() + dir.slice(1), coverage.directions[dir]));
  const actions = [...new Set(uniq.map(recoveryAction).filter(Boolean))];

  return Object.freeze({
    state, label, simulated,
    deviceProtected: state === 'protected' && !simulated,
    // Never "all packets": only the classes listed as verified, on this device.
    wholeDeviceCoverageVerified: state === 'protected' && !simulated,
    enforcementVerified,
    alert: state === 'revoked' ? 'security-revocation' : null,
    notice: perms.notice,
    reasons: Object.freeze(uniq),
    recoveryActions: Object.freeze(actions),
    entitlement: ent,
    lastKnownGoodKept: attached && (!perms.mayReceiveUpdates || state === 'revoked'),
    updatesPaused: !perms.mayReceiveUpdates || state === 'revoked',
    text: lines.join('\n'),
  });
}
