// Firewall entitlement = Dot's bounded in-memory membership lease (foundation/firewall-core.mjs
// createMembershipGate) fed ONLY by the existing authenticated account path
// (account-session.mjs verifyEntitlement -> installation check -> entitlement-client.mjs).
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
  'invalid',               // malformed receipt
]);

const SKEW_SECONDS = 300;

function classify(error) {
  const m = String(error?.message || '');
  if (error?.code === 'revoked') return 'revoked';
  if (/current paid .*membership is required|expired entitlement/i.test(m)) return 'lapsed';
  if (/unavailable|timed out|Access remains locked\.$/i.test(m) && !/verification failed|session expired|sign in/i.test(m)) return 'offline';
  if (/verification failed|session expired|sign in|cannot sign in|account changed/i.test(m)) return 'session-ended';
  return 'invalid';
}

/**
 * account: an object with verifyEntitlement() (account-session.mjs) and state().
 * clock: { wallNow():ms, monotonicNow():ms }
 */
export function createFirewallEntitlement({ account, clock, maxOfflineMs = 24 * 60 * 60 * 1000 }) {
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
    if (lastOutcome === 'lapsed' || lastOutcome === 'clock-skew' || lastOutcome === 'invalid') return lastOutcome;
    if (g === 'current') return lastOutcome === 'offline' ? 'offline-within-lease' : 'active';
    if (lastOutcome === 'offline') return 'offline-lease-expired';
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
        else if (kind === 'revoked') { gate.revoke(); lastOutcome = 'revoked'; }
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
 * Doctrine-driven lifecycle (see FIRST-INSTALL-REPORT.md "Lapse doctrine"):
 * product.json licenceRule "A lapse locks improvements only, never the service."
 * Returns what the firewall may do under an entitlement state.
 */
export function entitlementPermissions(state) {
  const current = state === 'active' || state === 'offline-within-lease';
  return Object.freeze({
    // New activation / first attach requires a current, verified entitlement.
    mayActivate: current,
    // Paid improvements: new signed policies, rule updates, management changes.
    mayReceiveUpdates: current,
    // Existing last-known-good native rules are NEVER silently removed by billing state.
    keepLastKnownGood: true,
    // Never lock the user offline because of billing state.
    mayBlockAllForBilling: false,
    notice: current ? null
      : state === 'lapsed' ? 'Membership lapsed: existing protection keeps running on its last-known-good rules; rule updates and management are paused until renewal.'
        : state === 'revoked' ? 'Membership or this installation was revoked/signed out: existing rules keep running unchanged; updates and management are disabled. (Owner decision pending on revoked-device behaviour.)'
          : state === 'offline-lease-expired' ? 'Cannot reach the membership service and the offline allowance has ended: existing rules keep running; updates paused until verification succeeds.'
            : state === 'clock-skew' || state === 'clock-invalid' ? 'Device clock is wrong: membership cannot be verified; existing rules keep running; updates paused.'
              : 'Membership not verified yet.',
  });
}
