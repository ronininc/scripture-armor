// Firewall entitlement = Dot's bounded in-memory membership lease (foundation/firewall-core.mjs
// createMembershipGate) fed ONLY by the existing authenticated account path
// (account-session.mjs verifyEntitlement -> installation check -> entitlement-client.mjs, which accepts only a
// signed, install-bound entitlement receipt verified by trust.mjs verifyReceipt against the pinned anchor).
// Refusals carry error.code: 'lapsed' | 'revoked' | 'issuer-key-not-provisioned' | 'clock-invalid' | 'invalid'.
//
// There is no `paid=true` input and no read of paid-activation.json: hasPaidActivation()
// checks a device self-signature, not term expiry, and must never activate the firewall.
import { createMembershipGate } from './foundation/firewall-core.mjs';

export const ENTITLEMENT_STATES = Object.freeze([
  'unverified',            // never verified in this process
  'active',                // verified online, lease current
  'offline-within-lease',  // last refresh could not reach the service; prior bounded lease still current
  'offline-lease-expired', // could not reach the service and no current lease (or restarted offline)
  'lapsed',                // service says no current paid membership / term ended
  'revoked',               // explicit revocation, or the account session/installation was ended server-side
  'clock-skew',            // receipt verifiedAt differs from local clock by >300s
  'clock-invalid',         // local clock moved backward; lease discarded
  'invalid',               // malformed receipt / receipt that does not verify for this device
  'offline-receipt-valid', // offline, but a server-signed device-bound receipt verifies (trust.mjs)
  'receipt-issuer-not-provisioned', // no production issuer key: no receipt (online or offline) can be trusted
]);

const SKEW_SECONDS = 300;

function classify(error) {
  const m = String(error?.message || '');
  if (error?.code === 'revoked') return 'revoked';
  if (error?.code === 'lapsed') return 'lapsed';
  if (error?.code === 'issuer-key-not-provisioned') return 'issuer-key-not-provisioned';
  if (error?.code === 'clock-invalid') return 'clock-invalid';
  if (error?.code === 'invalid' || error?.code === 'no-install-key') return 'invalid';
  if (/current paid .*membership is required|expired entitlement/i.test(m)) return 'lapsed';
  if (/unavailable|timed out|Access remains locked\.$/i.test(m) && !/verification failed|session expired|sign in/i.test(m)) return 'offline';
  if (/verification failed|session expired|sign in|cannot sign in|account changed/i.test(m)) return 'session-ended';
  return 'invalid';
}

/**
 * account: an object with verifyEntitlement() (account-session.mjs) and state().
 * clock: { wallNow():ms, monotonicNow():ms }
 */
export function createFirewallEntitlement({ account, clock, maxOfflineMs = 24 * 60 * 60 * 1000, offlineReceipt = null }) {
  if (typeof account?.verifyEntitlement !== 'function') throw Error('authenticated account port required');
  if (typeof clock?.wallNow !== 'function' || typeof clock?.monotonicNow !== 'function') throw Error('clock port required');
  let lastReceipt = null;
  // The gate validates schema/product/term/skew and bounds the lease by min(term, 24h).
  const gate = createMembershipGate({
    verify: async () => { lastReceipt = null; const r = await account.verifyEntitlement(); lastReceipt = r; return r; },
    wallNow: clock.wallNow, monotonicNow: clock.monotonicNow, maxOfflineMs,
  });
  let lastOutcome = 'unverified', lastError = null, lastVerifiedAt = null, termEndsAt = null, everCurrent = false;

  function status() {
    const g = gate.status();
    if (g === 'clock-invalid') return 'clock-invalid';
    if (g === 'revoked' || lastOutcome === 'revoked') return 'revoked';
    if (lastOutcome === 'lapsed' || lastOutcome === 'clock-skew' || lastOutcome === 'invalid' || lastOutcome === 'clock-invalid') return lastOutcome;
    if (lastOutcome === 'issuer-key-not-provisioned') return 'receipt-issuer-not-provisioned';
    if (g === 'current') return lastOutcome === 'offline' ? 'offline-within-lease' : 'active';
    if (lastOutcome === 'offline') {
      // Restart/offline: only a server-signed, device-bound receipt can stand in (never unsigned).
      if (typeof offlineReceipt === 'function') { try { return entitlementFromReceipt(offlineReceipt()); } catch { return 'invalid'; } }
      return 'offline-lease-expired';
    }
    if (lastOutcome === 'active' && termEndsAt !== null && clock.wallNow() >= termEndsAt * 1000) return 'lapsed';
    return everCurrent ? 'offline-lease-expired' : 'unverified';
  }

  async function refresh() {
    try {
      await gate.refresh();
      lastOutcome = 'active'; lastError = null; everCurrent = true;
      lastVerifiedAt = lastReceipt.verifiedAt; termEndsAt = lastReceipt.term.endsAt;
    } catch (error) {
      lastError = String(error?.message || error).slice(0, 200);
      if (lastReceipt) {
        // verify() succeeded but the gate refused the receipt.
        const skew = Math.abs(lastReceipt.verifiedAt * 1000 - clock.wallNow()) / 1000;
        lastOutcome = skew > SKEW_SECONDS ? 'clock-skew' : (lastReceipt.term?.endsAt * 1000 <= clock.wallNow() ? 'lapsed' : 'invalid');
      } else {
        const kind = classify(error);
        if (kind === 'offline') lastOutcome = 'offline';
        else if (kind === 'lapsed') lastOutcome = 'lapsed';
        else if (kind === 'issuer-key-not-provisioned') lastOutcome = 'issuer-key-not-provisioned';
        else if (kind === 'clock-invalid') lastOutcome = 'clock-invalid';
        else if (kind === 'revoked') { gate.revoke(); lastOutcome = 'revoked'; }
        else if (kind === 'invalid') lastOutcome = 'invalid';
        else if (kind === 'session-ended') {
          // account-session clears its login on 401/403 and on an installation 'revoked' body.
          // We cannot tell which from the message, so the firewall treats it as revoked authority.
          if (account.state?.().authenticated === false) { gate.revoke(); lastOutcome = 'revoked'; }
          else lastOutcome = 'invalid';
        } else lastOutcome = 'invalid';
      }
    }
    return snapshot();
  }

  function snapshot() {
    return Object.freeze({ state: status(), verifiedAt: lastVerifiedAt, termEndsAt, lastError });
  }

  return Object.freeze({
    refresh, status, snapshot,
    revoke() { gate.revoke(); lastOutcome = 'revoked'; },
  });
}

/**
 * Map an offline receipt verification (trust.mjs verifyReceipt) to an entitlement state.
 * Used on restart/offline when the membership service cannot be reached.
 */
export function entitlementFromReceipt(result) {
  switch (result?.state) {
    case 'valid': return 'offline-receipt-valid';
    case 'lapsed': return 'lapsed';
    case 'revoked': return 'revoked';
    case 'clock-back': return 'clock-invalid';
    case 'issuer-key-not-provisioned': return 'receipt-issuer-not-provisioned';
    case 'none': return 'offline-lease-expired';
    default: return 'invalid'; // tampered, wrong-device, unknown key, malformed, not-yet-valid
  }
}

export const RECOVERY = Object.freeze({
  lapsed: 'Renew the Scripture Armor membership. Protection keeps running on the current verified rules meanwhile.',
  revoked: 'Sign in again (password + email code), then re-enroll this device. If the device was revoked because it was lost or compromised, contact Ronin Inc support (owner/support path) before re-enrolling.',
  'offline-lease-expired': 'Reconnect to the internet so the membership can be verified.',
  'receipt-issuer-not-provisioned': 'This build has no production entitlement issuer key, so no membership receipt can be verified (online or offline). A release with the provisioned issuer key is required.',
  'clock-invalid': 'Fix the device date and time, then retry verification.',
  'clock-skew': 'Fix the device date and time, then retry verification.',
  invalid: 'Retry verification online. If this repeats, contact support: the stored receipt did not verify for this device.',
  unverified: 'Sign in and verify the membership.',
});

/**
 * Doctrine-driven lifecycle (product.json licenceRule "A lapse locks improvements only, never
 * the service.") and the owner's 2026-11-16 decisions:
 *  1. Lapse (nonpayment/term end): enforcement keeps running; updates/improvements paused with
 *     an explicit notice. With VERIFIED enforcement the status stays "protected" (status.mjs).
 *  2. Security revocation (credential/device/policy revoked) is NOT nonpayment: no new
 *     enrollment, policy or update; the last VERIFIED safe policy keeps enforcing; the user
 *     gets a distinct alert and recovery steps. Protection is never silently disabled.
 */
export function entitlementPermissions(state) {
  const current = state === 'active' || state === 'offline-within-lease' || state === 'offline-receipt-valid';
  const kind = current ? 'current' : state === 'lapsed' ? 'lapse' : state === 'revoked' ? 'security-revocation' : 'unverifiable';
  return Object.freeze({
    kind, reason: state,
    // New activation / first attach requires a current, verified entitlement.
    mayActivate: current,
    // Trusted-device enrollment: never while revoked (recovery = re-auth + re-enroll / support).
    mayEnroll: current,
    // Paid improvements: new signed policies, rule updates, management changes.
    mayReceiveUpdates: current,
    // Existing last-known-good native rules are NEVER silently removed by billing or revocation.
    keepLastKnownGood: true,
    // Never lock the user offline because of billing state.
    mayBlockAllForBilling: false,
    alert: state === 'revoked' ? 'security-revocation' : null,
    recovery: current ? null : (RECOVERY[state] || RECOVERY.invalid),
    notice: current ? null
      : state === 'lapsed' ? 'Membership lapsed: improvements/updates paused. Existing protection keeps running on its last verified rules until renewal.'
        : state === 'revoked' ? 'SECURITY ALERT: this device, its credential or its policy was revoked. No new enrollment, policy or updates are accepted. The last verified safe policy keeps enforcing. Re-authenticate and re-enroll, or contact support.'
          : state === 'offline-lease-expired' ? 'Cannot reach the membership service and the offline allowance has ended: existing rules keep running; updates paused until verification succeeds.'
            : state === 'receipt-issuer-not-provisioned' ? 'Entitlement receipts cannot be verified in this build (issuer key not provisioned): existing rules keep running; updates paused.'
              : state === 'clock-skew' || state === 'clock-invalid' ? 'Device clock is wrong: membership cannot be verified; existing rules keep running; updates paused.'
                : state === 'invalid' ? 'The membership proof did not verify: existing rules keep running; updates paused.'
                  : 'Membership not verified yet.',
  });
}
