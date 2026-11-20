import test from 'node:test';
import assert from 'node:assert/strict';
import { assessPhpShell, phpShellSelfTest, parsePhpVersion, isExposedPhpVersion, MITIGATION } from '../php-shell-module.mjs';

// Build a captured-surface object the way security-test.mjs would pass one in.
const surf = (map, body = '') => ({ status: 200, map, body });

test('version-range self-test: 11/11 (feature-present >=5.4 exposed; pre-5.4 not)', () => {
  const r = phpShellSelfTest();
  assert.equal(r.pass, r.total);
  assert.equal(r.total, 11);
});
test('parse + boundary at 5.4', () => {
  assert.equal(isExposedPhpVersion(parsePhpVersion('5.4.0')).exposed, true);
  assert.equal(isExposedPhpVersion(parsePhpVersion('5.3.29')).exposed, false);
  assert.equal(isExposedPhpVersion(null).exposed, null);
});
test('PHP + version -> high confirmed exposure, fix LEADS with mitigation', async () => {
  const { findings } = await assessPhpShell('http://x/', surf({ 'x-powered-by': 'PHP/8.3.12', 'set-cookie': 'PHPSESSID=a; path=/' }, '<!-- wp-content -->'));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'high');
  assert.equal(findings[0].label, 'confirmed');
  assert.match(findings[0].id, /^php-shell:upload-progress-exposed/);
  assert.ok(findings[0].fix.startsWith('Interim mitigation now: set ' + MITIGATION));
  assert.match(findings[0].proof, /8\.3\.12/);
  assert.match(findings[0].proof, /NOT proven here/); // never claims the LFI chain
});
test('PHP detected, no version -> candidate, unproven', async () => {
  const { findings } = await assessPhpShell('http://x/', surf({ 'set-cookie': 'PHPSESSID=a' }, ''));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].label, 'unproven');
  assert.match(findings[0].id, /upload-progress-candidate/);
});
test('pre-5.4 PHP -> not exposed (feature absent)', async () => {
  const { findings } = await assessPhpShell('http://x/', surf({ 'x-powered-by': 'PHP/5.3.29' }, ''));
  assert.equal(findings[0].label, 'confirmed');
  assert.match(findings[0].id, /not-exposed/);
});
test('non-PHP target -> no finding', async () => {
  const { findings, note } = await assessPhpShell('http://x/', surf({ server: 'nginx' }, '<html>static</html>'));
  assert.equal(findings.length, 0);
  assert.match(note, /no PHP service/);
});
test('unreachable -> no finding, honest note', async () => {
  const { findings, note } = await assessPhpShell('http://x/', null);
  assert.equal(findings.length, 0);
  assert.match(note, /unreachable/);
});
