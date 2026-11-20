// Scripture Armor — client view (engagement-layer order 10, 2026-11-19).
//
// The customer sees their OWN engagements: reports, finding states, retest
// history, evidence bundles, alerts — READ-ONLY, scoped to their engagements
// only. It renders what orders 1-9 produce through the existing two-layer
// records; there is NO new data path here, just composition + a scope gate.

import { engagementRecord } from './engagement.mjs';
import { findingRecord } from './finding-lifecycle.mjs';
import { exportJson } from './export-report.mjs';
import { evidenceBundleRecord } from './evidence-bundle.mjs';
import { alertRecord } from './critical-alert.mjs';

export const CLIENT_VIEW_SCHEMA = 'scripture-armor.client-view/1';

function ownsEngagement(engagement, clientId) { return Boolean(engagement) && String(engagement.client) === String(clientId); }
const rec = (r) => (r && typeof r.record === 'function' ? r.record() : (r && r.record ? r.record : r));

/**
 * A read-only, client-scoped view over the engagement stack.
 *   registry                 engagement registry (order 1)
 *   findingsByEngagement      { [id]: finding[] } (order 2 objects)
 *   evidenceByEngagement      { [id]: evidenceBundle[] } (order 4)
 *   retestByEngagement        { [id]: driftReport[] } (order 6)
 *   alertsByEngagement        { [id]: alert[] } (order 7)
 *   credsVault                order-8 vault (receipts only — never secrets)
 *   runSafetyByEngagement     { [id]: runSafety controller|record } (order 9)
 * No setters are exposed — the view cannot mutate anything.
 */
export function createClientView({ registry, findingsByEngagement = {}, evidenceByEngagement = {}, retestByEngagement = {}, alertsByEngagement = {}, credsVault = null, runSafetyByEngagement = {} } = {}) {
  if (!registry || typeof registry.list !== 'function') throw new Error('client view refused: an engagement registry is required');
  function assertOwned(clientId, engagementId) {
    const e = registry.get(engagementId);
    if (!ownsEngagement(e, clientId)) throw Object.assign(new Error('client view refused: that engagement is not yours'), { refuse: 'not-owned' });
    return e;
  }
  return Object.freeze({
    /** The client's own engagements, as summary records only. */
    list(clientId) {
      return registry.list().filter((e) => ownsEngagement(e, clientId)).map((e) => engagementRecord(e));
    },
    /** The full read-only assembly for ONE of the client's engagements. */
    view(clientId, engagementId) {
      const e = assertOwned(clientId, engagementId);
      const findings = (findingsByEngagement[engagementId] || []);
      return {
        schema: CLIENT_VIEW_SCHEMA, readOnly: true, engagementId,
        engagement: engagementRecord(e),
        findings: findings.map((f) => findingRecord(f)),
        export: exportJson({ engagement: e, findings }),           // order 3+5 (scores, mappings, states)
        evidence: (evidenceByEngagement[engagementId] || []).map((b) => evidenceBundleRecord(b)), // order 4
        retestDrift: (retestByEngagement[engagementId] || []).map(rec),  // order 6
        alerts: (alertsByEngagement[engagementId] || []).map((a) => alertRecord(a)),      // order 7
        credentialUse: credsVault ? credsVault.receipts(engagementId) : [],              // order 8 (no secrets)
        runSafety: runSafetyByEngagement[engagementId] ? rec(runSafetyByEngagement[engagementId]) : null, // order 9
      };
    },
  });
}
