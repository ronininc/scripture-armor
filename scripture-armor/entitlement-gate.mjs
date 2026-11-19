// Scripture Armor — ownership/extension paywall (Addendum 2026-11-19 00:12).
//
// Ruling: the paywall locks EXTENSION, never what exists.
//   MAINTAIN — never gated, never checks entitlement. Standing seals keep enforcing; protection
//     status / what's-protected views; the seal verifying itself; the vault daemon's own operation.
//     Must work offline, lapsed, unpaid, forever.
//   EXTEND — checks entitlement at action start. Any new scan, cleanse, or shield; protecting a new
//     surface or device; applying improvements or updates. Allowed states: trial active, membership
//     active, owner.
//
// The gate NEVER errors and NEVER touches standing protection. An EXTEND attempt in a lapsed/unpaid
// state routes the user to the membership page (URL is a single config value, same pattern as the
// validation endpoint).

// ---- single-config membership URL (same pattern as resolveEntitlementUrl) ------------------------
const DEFAULT_MEMBERSHIP_URL = 'https://www.ronininc.org/membership';
export function resolveMembershipUrl() {
  const raw = (typeof process !== 'undefined' && process.env && process.env.SCRIPTURE_ARMOR_MEMBERSHIP_URL || '').trim();
  if (!raw) return DEFAULT_MEMBERSHIP_URL;
  try { const u = new URL(raw); return u.protocol === 'https:' ? u.toString() : DEFAULT_MEMBERSHIP_URL; }
  catch { return DEFAULT_MEMBERSHIP_URL; }
}

// ---- the two-class action table: EVERY user-facing action, classified. No unclassified actions. ---
export const ACTION_CLASS = Object.freeze({
  // MAINTAIN — standing protection, status, the seal verifying itself, the daemon's own operation.
  'view-dashboard': 'MAINTAIN',
  'view-protection-status': 'MAINTAIN',
  'view-whats-protected': 'MAINTAIN',
  'view-findings-existing': 'MAINTAIN',
  'view-reports-existing': 'MAINTAIN',
  'view-vault-contents': 'MAINTAIN',
  'view-membership': 'MAINTAIN',
  'open-settings': 'MAINTAIN',
  'change-theme': 'MAINTAIN',
  'account-sign-in': 'MAINTAIN',
  'account-sign-out': 'MAINTAIN',
  'account-create': 'MAINTAIN',
  'first-run-tutorial': 'MAINTAIN',
  'f4-notice-acknowledge': 'MAINTAIN',
  'seal-self-verify': 'MAINTAIN',            // the seal verifying itself
  'standing-seal-enforce': 'MAINTAIN',       // existing seals keep enforcing
  'firewall-anchor-enforce': 'MAINTAIN',     // the device firewall anchor stays live
  'vault-daemon-operate': 'MAINTAIN',        // the vault daemon's own operation
  'export-existing-report': 'MAINTAIN',      // exporting a report that already exists
  'share-existing-report': 'MAINTAIN',

  // EXTEND — any NEW scan/cleanse/shield, protecting a new surface/device, applying improvements.
  'run-security-test': 'EXTEND',
  'run-external-engagement': 'EXTEND',
  'run-device-inspection': 'EXTEND',         // a NEW scan of the device
  're-test-finding': 'EXTEND',               // a new scan to verify a fix
  'run-cleanse': 'EXTEND',                   // the clean/quarantine lane
  'run-auto-shield': 'EXTEND',               // purge-then-seal
  'protect-new-surface': 'EXTEND',
  'protect-new-device': 'EXTEND',
  'apply-improvement-update': 'EXTEND',
  'apply-advisory-hardening': 'EXTEND',
  'import-new-secret-to-vault': 'EXTEND',    // sealing a NEW surface into the vault
});

export const ENTITLED_STATES = Object.freeze(new Set(['trial-active', 'membership-active', 'owner']));

export function classifyAction(action) { return ACTION_CLASS[action] || null; }
export function unclassifiedActions(allActions) { return allActions.filter((a) => !ACTION_CLASS[a]); }

// The gate. Returns a decision; never throws, never mutates standing protection.
export function gateAction(action, entitlementState) {
  const cls = ACTION_CLASS[action];
  if (!cls) return { action, allow: false, error: 'UNCLASSIFIED_ACTION', touchedProtection: false };
  if (cls === 'MAINTAIN') {
    return { action, class: cls, allow: true, checkedEntitlement: false, touchedProtection: false };
  }
  // EXTEND
  const entitled = ENTITLED_STATES.has(entitlementState);
  if (entitled) return { action, class: cls, allow: true, checkedEntitlement: true, touchedProtection: false };
  return {
    action, class: cls, allow: false, checkedEntitlement: true, touchedProtection: false,
    route: resolveMembershipUrl(),
    reason: 'Extension is locked in state "' + String(entitlementState) + '". Standing protection is unaffected; routing to the membership page.',
  };
}

// Convenience: the table as rows, for the receipt.
export function actionTable() {
  return Object.entries(ACTION_CLASS).map(([action, cls]) => ({ action, class: cls }));
}
