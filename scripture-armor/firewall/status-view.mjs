// First-install / persistent firewall status VIEW: one view model rendered as terminal text and
// as an escaped HTML fragment, persisted per isolated profile (firewall-status.json, 0600) so
// the dashboard and a restarted process show the same state and resume from it.
import path from 'node:path';
import { readPrivateJson, writePrivateJson } from './profile-store.mjs';
import { STAGES } from './status.mjs';
import { TRAFFIC_CLASSES } from './coverage.mjs';

export const VIEW_SCHEMA = 'scripture-armor.firewall-status-view/1';
export const VIEW_FILE = 'firewall-status.json';

/** Per-platform, per-permission guidance shown next to each OS permission. */
export const PERMISSION_GUIDANCE = Object.freeze({
  'system-extension-approval': 'macOS: System Settings > General > Login Items & Extensions > Network Extensions: allow "Scripture Armor". Requires an administrator.',
  'network-filter-configuration': 'macOS: approve the "Scripture Armor would like to filter network content" prompt (System Settings > Network > Filters).',
  'pf-anchor-helper': 'macOS: approve the privileged helper (administrator password) that loads the Armor pf anchor.',
  'administrator-service-install': 'Windows: approve the User Account Control prompt to install the Scripture Armor firewall service.',
  'root-net-admin': 'Linux: approve the polkit/sudo prompt so the Armor service can manage its own netfilter chains (CAP_NET_ADMIN).',
  'vpn-consent': 'Android: tap OK on the "Connection request" VPN dialog. Only one VPN can be active; another VPN app will be disconnected.',
  'supervised-device-mdm-profile': 'iOS: system-wide filtering is only possible on a supervised device with an MDM-installed profile. Unsupervised iPhones/iPads cannot be covered.',
});

const STATE_TEXT = {
  inactive: 'Inactive', incomplete: 'Setup incomplete', blocked: 'Blocked', degraded: 'Degraded',
  protected: 'Protected', 'lapsed-protected': 'Protected (updates paused: membership lapsed)', revoked: 'Revoked (security alert)',
};

function classTable(dir) {
  const out = { verified: [], unverified: [], failed: [], unimplemented: [], excluded: [] };
  if (!dir) return out;
  for (const cls of TRAFFIC_CLASSES) {
    const c = dir.classes?.[cls]; if (!c) continue;
    const bucket = c.status === 'verified' ? 'verified' : c.status === 'failed' ? 'failed' : c.status === 'unimplemented' ? 'unimplemented' : c.status === 'excluded' ? 'excluded' : 'unverified';
    out[bucket].push({ class: cls, reason: c.reason });
  }
  return out;
}

/** Build the view model from the coordinator output ({status, coverage, record}). */
export function buildStatusView({ status, coverage, record, platform }) {
  const st = record?.stages || {};
  const att = st['firewall-attach']?.evidence || null;
  const view = {
    schema: VIEW_SCHEMA, platform, updatedAt: record?.updatedAt ?? null,
    state: status.state, label: status.label, title: STATE_TEXT[status.label] || status.label,
    simulated: status.simulated, deviceProtected: status.deviceProtected, alert: status.alert, notice: status.notice,
    account: { signedIn: st.login?.status === 'done', linked: st['account-link']?.status === 'done', billingOnly: true },
    entitlement: { state: status.entitlement, updatesPaused: status.updatesPaused },
    enrollment: { status: st.enrollment?.status || 'pending', reasons: st.enrollment?.reasons || [] },
    permissions: Object.entries(record?.consents || {}).map(([name, c]) => ({ name, status: c.status, guidance: PERMISSION_GUIDANCE[name] || '' })),
    attachment: { attached: st['firewall-attach']?.status === 'done', adapterId: att?.adapterId || null, kind: att?.kind || null, policySource: att?.policySource || null, policyRevision: att?.policyRevision ?? null },
    coverage: { inbound: classTable(coverage?.directions?.inbound), outbound: classTable(coverage?.directions?.outbound) },
    stages: Object.fromEntries(STAGES.map((s) => [s, st[s]?.status || 'pending'])),
    reasons: status.reasons, recoveryActions: status.recoveryActions,
    // Truth in labelling: a class is "verified" only by probes on THIS device. Never "all packets".
    scopeNote: 'Verified means probed on this device for the listed classes only. Unverified, not-implemented and excluded classes are NOT protected claims.',
  };
  view.lines = renderStatusText(view).split('\n');
  return view;
}

export function renderStatusText(v) {
  const L = [];
  if (v.simulated) L.push('SIMULATION ONLY - this device is NOT protected by this result.');
  L.push(`Scripture Armor firewall: ${v.title}`);
  if (v.alert === 'security-revocation') L.push('SECURITY ALERT: access was revoked. The last verified policy keeps enforcing; no new enrollment, policy or updates.');
  if (v.notice) L.push(`Notice: ${v.notice}`);
  L.push(`Account: ${v.account.signedIn ? 'signed in' : 'not signed in'}; installation ${v.account.linked ? 'linked (billing capacity only)' : 'not linked'}`);
  L.push(`Membership: ${v.entitlement.state}${v.entitlement.updatesPaused ? ' (updates paused)' : ''}`);
  L.push(`Trusted-device enrollment: ${v.enrollment.status}${v.enrollment.reasons.length ? ` (${v.enrollment.reasons.join(', ')})` : ''}`);
  for (const p of v.permissions) L.push(`Permission ${p.name}: ${p.status}${p.status !== 'granted' && p.guidance ? ` - ${p.guidance}` : ''}`);
  L.push(`Native firewall: ${v.attachment.attached ? `attached (${v.attachment.adapterId}, ${v.attachment.kind}, policy ${v.attachment.policySource || 'unknown'} r${v.attachment.policyRevision ?? '?'})` : 'not attached'}`);
  for (const dir of ['inbound', 'outbound']) {
    const c = v.coverage[dir];
    const fmt = (k) => (c[k].length ? c[k].map((x) => x.class).join(', ') : 'none');
    L.push(`${dir[0].toUpperCase()}${dir.slice(1)} verified on this device: ${fmt('verified')}`);
    L.push(`  unverified: ${fmt('unverified')}; failed: ${fmt('failed')}; not implemented: ${fmt('unimplemented')}; excluded: ${fmt('excluded')}`);
  }
  for (const a of v.recoveryActions) L.push(`Action: ${a}`);
  L.push(v.scopeNote);
  return L.join('\n');
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export function renderStatusHtml(v) {
  return `<section class="armor-firewall-status" data-state="${esc(v.state)}" data-label="${esc(v.label)}"><h3>${esc(`DEVICE FIREWALL: ${v.title}`)}</h3><ul>${v.lines.map((l) => `<li>${esc(l)}</li>`).join('')}</ul></section>`;
}

export function saveStatusView(profileDir, view) { writePrivateJson(path.join(profileDir, VIEW_FILE), view); }

/** Resume after restart: the last persisted view, or an honest "inactive" placeholder. */
export function readStatusView(profileDir, platform = process.platform) {
  let v = null;
  try { v = readPrivateJson(path.join(profileDir, VIEW_FILE)); } catch { v = null; }
  if (v && !v.corrupt && v.schema === VIEW_SCHEMA && Array.isArray(v.lines)) return v;
  const status = { state: 'inactive', label: 'inactive', simulated: false, deviceProtected: false, alert: null, notice: null, entitlement: 'unverified', updatesPaused: true, reasons: [], recoveryActions: ['Start setup from Scripture Armor to install the device firewall.'] };
  return buildStatusView({ status, coverage: null, record: null, platform });
}
