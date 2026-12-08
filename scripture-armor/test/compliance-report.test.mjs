import test from 'node:test';
import assert from 'node:assert/strict';
import { buildComplianceReport, COMPLIANCE_BASELINE_VERSION } from '../compliance-report.mjs';

test('bad run: plain-English failure names the areas and orders the fixes', () => {
  const report = buildComplianceReport({ target: 'https://practice.test/', durationMs: 4200, findings: [
    { rule: 'web-local-network-attempt', severity: 'critical', basis: 'shielded', location: 'http://192.168.1.1/admin', title: 'Page tried to reach the local network' },
    { rule: 'web-form-sends-offsite', severity: 'critical', basis: 'observed', location: 'https://collect.evil.test/harvest', title: 'A form on the page sends to another host' },
    { rule: 'web-third-party-scripts', severity: 'info', basis: 'observed', location: 'https://practice.test/', title: 'Page loads scripts from other hosts' },
  ] });
  assert.equal(report.schema, 'scripture-armor.compliance-report/1');
  assert.equal(report.baseline.version, COMPLIANCE_BASELINE_VERSION);
  assert.equal(report.baseline.level, 'highest');
  assert.equal(report.overall.status, 'fails-baseline');
  assert.match(report.overall.plainEnglish, /fails in 2 areas/);
  assert.match(report.notCertification, /not a certification/);
  const boundary = report.sections.find((s) => s.area === 'network-boundary');
  assert.equal(boundary.status, 'fails-baseline');
  assert.ok(boundary.controls.some((c) => c.includes('SC-7')));
  const integrity = report.sections.find((s) => s.area === 'script-integrity');
  assert.equal(integrity.status, 'no-observed-issue');
  assert.match(integrity.plainEnglish, /inventory/);
  assert.equal(report.remediation[0].area, 'network-boundary');
  assert.ok(report.remediation.length >= 2);
});

test('clean run: no failure claimed, and no certification implied', () => {
  const report = buildComplianceReport({ target: 'https://practice.test/', findings: [] });
  assert.equal(report.overall.status, 'no-observed-issue');
  assert.match(report.overall.plainEnglish, /not a certification/);
  assert.deepEqual(report.remediation, []);
  assert.ok(report.sections.every((s) => s.status === 'no-observed-issue'));
});
