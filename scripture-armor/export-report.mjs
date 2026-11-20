// Scripture Armor — structured export (engagement-layer order 5, 2026-11-19).
//
// Findings export as machine-readable data (JSON + SARIF 2.1.0) ALONGSIDE the
// PDF: engagement, findings, CVSS scores, compliance mappings, lifecycle states,
// and evidence-bundle references. Same content as the report, in the shape a
// client's own systems (SIEM, GRC, GitHub code-scanning) can ingest.
//
// Findings speak PROVEN / SHIELDED / SURFACE. A SURFACE is not a finding: it is
// counted in the JSON summary and listed under `surfaces`, but never emitted as
// a SARIF result (SARIF results are findings).

import { scoreAndMap } from './compliance.mjs';

export const EXPORT_SCHEMA = 'scripture-armor.report-export/1';
const FINDING_OUTCOMES = new Set(['PROVEN', 'SHIELDED']);

function enrich(f) {
  const scored = (f.cvss && f.compliance) ? { cvss: f.cvss, compliance: f.compliance, plain: f.plainScore || '' } : scoreAndMap(f);
  const evidence = f.evidence ? { bundleId: f.evidence.bundleId || f.evidence.manifest?.bundleId || null, seal: f.evidence.seal || null } : null;
  return { ...f, cvss: scored.cvss, compliance: scored.compliance, evidence };
}

function engagementBlock(e) {
  if (!e) return null;
  return { id: e.id, client: e.client, type: e.type, standing: e.authorization?.standing || null,
    window: e.window, targets: e.targets, exclusions: e.exclusions, authorizationRef: e.authorization?.ref || null };
}

/** The canonical structured JSON export. */
export function exportJson({ engagement = null, findings = [], generatedAt = Math.floor(Date.now() / 1000) } = {}) {
  const enriched = findings.map(enrich);
  const summary = { total: enriched.length, byOutcome: {}, bySeverity: {}, byArea: {}, byState: {} };
  for (const f of enriched) {
    summary.byOutcome[f.outcome] = (summary.byOutcome[f.outcome] || 0) + 1;
    summary.bySeverity[f.severity] = (summary.bySeverity[f.severity] || 0) + 1;
    if (f.area) summary.byArea[f.area] = (summary.byArea[f.area] || 0) + 1;
    if (f.state) summary.byState[f.state] = (summary.byState[f.state] || 0) + 1;
  }
  const mapFinding = (f) => ({
    id: f.id, title: f.title, outcome: f.outcome, severity: f.severity, area: f.area || null, class: f.class || f.cat || null,
    state: f.state || null, cvss: f.cvss, compliance: f.compliance,
    receipt: f.receipt || null, control: f.control || null, fix: f.fix || null,
    evidence: f.evidence, stateHistory: f.stateHistory || null, riskAcceptance: f.riskAcceptance || null,
  });
  return {
    schema: EXPORT_SCHEMA, generatedAt,
    engagement: engagementBlock(engagement),
    findings: enriched.filter((f) => FINDING_OUTCOMES.has(f.outcome)).map(mapFinding),
    surfaces: enriched.filter((f) => !FINDING_OUTCOMES.has(f.outcome)).map(mapFinding),
    summary,
  };
}

// SARIF level from outcome + CVSS rating.
function sarifLevel(f) {
  if (f.outcome === 'SHIELDED') return 'note';
  const r = f.cvss?.rating;
  if (r === 'Critical' || r === 'High') return 'error';
  if (r === 'Medium') return 'warning';
  return 'note';
}

/** SARIF 2.1.0 export (findings only — PROVEN/SHIELDED). */
export function exportSarif({ engagement = null, findings = [] } = {}) {
  const enriched = findings.map(enrich).filter((f) => FINDING_OUTCOMES.has(f.outcome));
  const rules = new Map();
  const results = enriched.map((f) => {
    const ruleId = String(f.class || f.cat || f.id);
    if (!rules.has(ruleId)) rules.set(ruleId, { id: ruleId, name: ruleId, shortDescription: { text: ruleId + ' finding' },
      properties: { 'security-severity': String(f.cvss?.score ?? 0) } });
    return {
      ruleId, level: sarifLevel(f),
      message: { text: '[' + f.outcome + '] ' + f.title + ' — CVSS ' + (f.cvss?.score ?? 0) + ' (' + (f.cvss?.rating || '') + '). ' + (f.outcome === 'PROVEN' ? ('Extracted: ' + (f.receipt || 'n/a')) : ('Stopped by: ' + (f.control || 'control'))) },
      partialFingerprints: { findingId: f.id },
      properties: {
        outcome: f.outcome, state: f.state || null, severity: f.severity,
        cvssVector: f.cvss?.vector || null, cvssScore: f.cvss?.score ?? null,
        compliance: f.compliance, area: f.area || null,
        evidenceBundle: f.evidence?.bundleId || null, evidenceSeal: f.evidence?.seal || null,
      },
    };
  });
  return {
    version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: { name: 'Scripture Armor', informationUri: 'https://www.ronininc.org/scripture-armor/', rules: [...rules.values()] } },
      automationDetails: engagement ? { id: 'engagement/' + engagement.id } : undefined,
      results,
    }],
  };
}

/** Both structured exports at once (the PDF is produced separately). */
export function exportAll(input) { return { json: exportJson(input), sarif: exportSarif(input) }; }

/** Two-layer record describing the export (the export itself is the technical payload). */
export function exportRecord(input) {
  const j = exportJson(input);
  return {
    plain: j.summary.total + ' result(s) exported — ' + (j.findings.length) + ' finding(s), ' + j.surfaces.length + ' surface(s) — as JSON and SARIF 2.1.0 a client system can ingest.',
    technical: { schema: EXPORT_SCHEMA, counts: j.summary, engagement: j.engagement?.id || null, formats: ['json', 'sarif-2.1.0'] },
  };
}
