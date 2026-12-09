// Compliance report — plain English, mapped to the highest-level
// baseline first (owner order, 2026-11-22). One page test can never
// certify a company; this report says what the watched run means
// against named control frameworks, in plain words, and names the
// baseline version it used. When the frameworks update, update the
// mappings here and raise BASELINE_VERSION — old reports keep the
// version they were written under.
//
// Baseline (strictest common denominator, applied in this order):
// NIST SP 800-53 Rev. 5 (High baseline) + NIST CSF 2.0, ISO/IEC
// 27001:2022 Annex A, SOC 2 Trust Services Criteria, PCI DSS v4.0
// where payment or card data is in scope, CIS Controls v8, and
// OWASP ASVS 4.0 Level 3 for web behavior.
export const COMPLIANCE_BASELINE_VERSION = '2026-11-22.high.1';
export const COMPLIANCE_FRAMEWORKS = [
  'NIST SP 800-53 Rev. 5 (High baseline)', 'NIST Cybersecurity Framework 2.0',
  'ISO/IEC 27001:2022 Annex A', 'SOC 2 Trust Services Criteria',
  'PCI DSS v4.0 (where payment data is in scope)', 'CIS Controls v8', 'OWASP ASVS 4.0 Level 3',
];

const AREAS = {
  'network-boundary': {
    title: 'Network boundary and server-side request safety',
    controls: ['NIST 800-53 SC-7, SI-10', 'ISO 27001 A.8.20, A.8.22', 'SOC 2 CC6.6', 'PCI DSS Requirement 1', 'CIS Control 13'],
    plain: 'A public page must not reach into the visitor’s own network or internal systems.',
    fix: 'Remove the local-network call. If a device on the local network must be reached, use an explicit, authenticated pairing flow — never a silent call from a web page.',
  },
  'data-protection': {
    title: 'Where data goes, and who receives it',
    controls: ['NIST 800-53 SC-8, AC-3, SI-12', 'ISO 27001 A.8.10, A.8.13, A.5.34', 'SOC 2 CC6.1, CC7.2, Privacy criteria', 'PCI DSS Requirements 3, 4, 6', 'CIS Control 3'],
    plain: 'Information a person gives a page — or that the page collects about them — must go only where the page says it goes.',
    fix: 'Point the form or send at the page’s own service, or disclose the real recipient before anything is typed or sent.',
  },
  'script-integrity': {
    title: 'Script integrity and third-party code',
    controls: ['NIST 800-53 SI-7, CM-14, SA-12', 'ISO 27001 A.8.9, A.8.28, A.5.19', 'SOC 2 CC7.1, CC8.1', 'PCI DSS 6.3.3, 11.6.1 (payment-page script inventory and tamper detection)', 'CIS Controls 2, 16'],
    plain: 'Code from other companies runs with the page’s full power. Every outside script is a door someone else holds a key to.',
    fix: 'Keep an inventory of every outside script and why it is there, pin or monitor the ones that can change, and remove any that are not required.',
  },
  'malware-downloads': {
    title: 'Downloads and malware prevention',
    controls: ['NIST 800-53 SI-3, SC-18', 'ISO 27001 A.8.7', 'SOC 2 CC6.8', 'CIS Control 10'],
    plain: 'A page must not start a download the visitor did not ask for.',
    fix: 'Remove the automatic download. Files should move only after a clear click on a clearly labeled control.',
  },
  'privacy-permissions': {
    title: 'Permissions and least functionality',
    controls: ['NIST 800-53 AC-3, CM-7', 'ISO 27001 A.5.34, A.8.9', 'SOC 2 Privacy criteria', 'CIS Control 4'],
    plain: 'A page should ask only for the powers it genuinely needs, and only when the visitor expects the ask.',
    fix: 'Ask for the permission only inside the feature that needs it, after the visitor chooses that feature.',
  },
  'communications': {
    title: 'Communications integrity',
    controls: ['NIST 800-53 SC-8, SI-10', 'ISO 27001 A.8.20', 'SOC 2 CC6.6', 'PCI DSS Requirement 4', 'CIS Control 3'],
    plain: 'Live connections and redirects must go where the page claims they go.',
    fix: 'Keep live connections and redirects on the page’s own service, or disclose the destination before the connection opens.',
  },
  'runtime-code': {
    title: 'Code built and run at runtime',
    controls: ['NIST 800-53 SI-7, CM-14', 'ISO 27001 A.8.28 (secure coding)', 'SOC 2 CC7.1', 'PCI DSS 6.2.4, 11.6.1', 'CIS Control 16'],
    plain: 'Code assembled while the page runs is code no reviewer ever saw.',
    fix: 'Ship the code as reviewable files. Remove runtime code-building unless it is strictly required and separately reviewed.',
  },
};

const RULE_AREA = {
  'web-local-network-attempt': 'network-boundary',
  'web-request-blocked': 'network-boundary',
  'web-data-sent-offsite': 'data-protection',
  'web-form-sends-offsite': 'data-protection',
  'web-third-party-scripts': 'script-integrity',
  'web-script-injected-at-runtime': 'script-integrity',
  'web-download-triggered': 'malware-downloads',
  'web-permission-requested': 'privacy-permissions',
  'web-websocket-offsite': 'communications',
  'web-script-redirect-offsite': 'communications',
  'web-code-built-at-runtime': 'runtime-code',
};

const SEVERITY_RANK = { info: 0, low: 1, moderate: 2, high: 3, critical: 4 };

export function buildComplianceReport({ target, findings = [], coverage = {}, durationMs = null } = {}) {
  const byArea = new Map();
  for (const finding of findings) {
    const areaId = RULE_AREA[finding.rule];
    if (!areaId) continue;
    if (!byArea.has(areaId)) byArea.set(areaId, []);
    byArea.get(areaId).push(finding);
  }
  const sections = [];
  const remediation = [];
  for (const [areaId, area] of Object.entries(AREAS)) {
    const hits = byArea.get(areaId) || [];
    const graded = hits.filter((f) => f.severity !== 'info');
    const worst = graded.reduce((max, f) => Math.max(max, SEVERITY_RANK[f.severity] ?? 0), 0);
    const status = graded.length === 0 ? 'no-observed-issue' : worst >= 4 ? 'fails-baseline' : worst >= 3 ? 'fails-baseline' : 'needs-attention';
    const plainEnglish = graded.length === 0
      ? (hits.length
        ? `${area.plain} In this run, nothing broke that rule — but the run did record ${hits.length} related inventor${hits.length === 1 ? 'y item' : 'y items'} to keep an eye on.`
        : `${area.plain} Nothing in this run raised this issue.`)
      : `${area.plain} This run broke that rule ${graded.length} time${graded.length === 1 ? '' : 's'} (${graded.map((f) => f.title.toLowerCase()).join('; ')}).`;
    sections.push({ area: areaId, title: area.title, status, plainEnglish, controls: area.controls, findings: hits.map((f) => ({ rule: f.rule, severity: f.severity, basis: f.basis, location: f.location })) });
    if (graded.length) remediation.push({ area: areaId, title: area.title, severity: graded.reduce((a, b) => (SEVERITY_RANK[a.severity] >= SEVERITY_RANK[b.severity] ? a : b)).severity, fix: area.fix });
  }
  remediation.sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));
  const failing = sections.filter((s) => s.status === 'fails-baseline');
  const attention = sections.filter((s) => s.status === 'needs-attention');
  const plainEnglish = failing.length
    ? `Against the highest-level baseline, this page fails in ${failing.length} area${failing.length === 1 ? '' : 's'}: ${failing.map((s) => s.title.toLowerCase()).join(', ')}. The fixes below are in the order they should be done.`
    : attention.length
      ? `Nothing in this run failed the highest-level baseline outright, but ${attention.length} area${attention.length === 1 ? '' : 's'} need${attention.length === 1 ? 's' : ''} attention: ${attention.map((s) => s.title.toLowerCase()).join(', ')}.`
      : 'In this watched run, nothing broke the highest-level baseline. That is a statement about this run only — it is not a certification, and it does not cover pages, systems, or behavior outside the run.';
  return {
    schema: 'scripture-armor.compliance-report/1',
    baseline: { level: 'highest', version: COMPLIANCE_BASELINE_VERSION, frameworks: COMPLIANCE_FRAMEWORKS, updatePolicy: 'Mappings are reviewed when any named framework publishes a revision; each report names the baseline version it was written under.' },
    target: target || null,
    scope: 'One watched page run in the sealed test cell, plus the static review of the same page. Behavior outside the run — other pages, signed-in areas, servers, people, and processes — is not covered.',
    notCertification: 'This report maps observed behavior to control frameworks. It is not a certification, an audit opinion, or a claim of compliance with any framework.',
    coverage: { timedOut: coverage.timedOut === true, requestCapHit: coverage.requestCapHit === true, durationMs },
    overall: { status: failing.length ? 'fails-baseline' : attention.length ? 'needs-attention' : 'no-observed-issue', plainEnglish },
    sections,
    remediation,
  };
}
