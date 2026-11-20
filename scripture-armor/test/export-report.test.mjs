import test from 'node:test';
import assert from 'node:assert/strict';
import { OUTCOME } from '../active-proof.mjs';
import { createEngagement, STANDING } from '../engagement.mjs';
import { createFinding, applyPlug, recordRetest } from '../finding-lifecycle.mjs';
import { exportJson, exportSarif, exportAll, exportRecord, EXPORT_SCHEMA } from '../export-report.mjs';

const NOW = 1_800_000_000;
function fixture() {
  const engagement = createEngagement({ client: 'Acme', authorization: { standing: STANDING.WRITTEN, ref: 'MSA-7', signatory: 'CISO', signedAt: 1 }, window: { start: NOW - 1, end: NOW + 1000 }, targets: ['app.acme.com'] });
  const f1 = createFinding({ engagementId: engagement.id, outcome: OUTCOME.PROVEN, severity: 'high', cat: 'injection', title: 'php-shell:upload-progress', receipt: 'marker echoed', fix: 'enabled=0', createdAt: NOW });
  f1.evidence = { bundleId: 'ev-1', seal: { alg: 'sha256', digest: 'deadbeef' } };
  const f2 = createFinding({ engagementId: engagement.id, outcome: OUTCOME.SHIELDED, control: 'session.upload_progress.enabled=0', cat: 'injection', title: 'php-shell mitigated', createdAt: NOW });
  const surface = { id: 'surf-1', outcome: 'SURFACE', severity: 'info', cat: 'exposure', class: 'exposure', title: 'java4shell version-range', area: 'website surface' };
  return { engagement, findings: [f1, f2, surface] };
}

test('JSON export: structure, findings/surfaces split, enrichment, summary', () => {
  const j = exportJson(fixture());
  assert.equal(j.schema, EXPORT_SCHEMA);
  assert.equal(j.engagement.client, 'Acme');
  assert.equal(j.findings.length, 2);   // PROVEN + SHIELDED
  assert.equal(j.surfaces.length, 1);   // SURFACE not a finding
  const proven = j.findings.find((f) => f.outcome === 'PROVEN');
  assert.equal(proven.cvss.score, 9.8); assert.equal(proven.cvss.rating, 'Critical');
  assert.ok(proven.compliance['PCI DSS'].length);
  assert.equal(proven.evidence.bundleId, 'ev-1');
  assert.equal(proven.state, 'open');
  assert.equal(j.summary.total, 3);
  assert.equal(j.summary.byOutcome.PROVEN, 1); assert.equal(j.summary.byOutcome.SURFACE, 1);
});
test('JSON export: lifecycle state + history carried', () => {
  const fx = fixture(); const f = fx.findings[0];
  applyPlug(f, { purged: ['x'] }, { at: NOW + 10 }); recordRetest(f, { outcome: OUTCOME.SHIELDED, control: 'enabled=0' }, { at: NOW + 20 });
  const j = exportJson(fx);
  const pf = j.findings.find((x) => x.id === f.id);
  assert.equal(pf.state, 'verified-closed');
  assert.equal(pf.stateHistory.length, 4);
});
test('SARIF 2.1.0: version, driver, results are findings only', () => {
  const s = exportSarif(fixture());
  assert.equal(s.version, '2.1.0');
  assert.equal(s.runs[0].tool.driver.name, 'Scripture Armor');
  assert.equal(s.runs[0].results.length, 2); // SURFACE excluded
  assert.equal(s.runs[0].automationDetails.id.startsWith('engagement/'), true);
});
test('SARIF: levels map from outcome + CVSS; properties carry cvss/compliance/evidence', () => {
  const s = exportSarif(fixture());
  const proven = s.runs[0].results.find((r) => r.properties.outcome === 'PROVEN');
  const shielded = s.runs[0].results.find((r) => r.properties.outcome === 'SHIELDED');
  assert.equal(proven.level, 'error');     // PROVEN + Critical/High -> error
  assert.equal(shielded.level, 'note');    // SHIELDED -> note
  assert.equal(proven.properties.cvssScore, 9.8);
  assert.ok(proven.properties.compliance['NIST 800-53'].includes('SI-10'));
  assert.equal(proven.properties.evidenceBundle, 'ev-1');
  assert.equal(proven.partialFingerprints.findingId.startsWith('find-'), true);
  // rule dedupe: both injection findings share one rule
  assert.equal(s.runs[0].tool.driver.rules.length, 1);
});
test('exportAll + exportRecord', () => {
  const both = exportAll(fixture());
  assert.ok(both.json && both.sarif);
  const r = exportRecord(fixture());
  assert.match(r.plain, /2 finding\(s\)/); assert.match(r.plain, /1 surface/);
  assert.deepEqual(r.technical.formats, ['json', 'sarif-2.1.0']);
});
