import test from 'node:test';
import assert from 'node:assert/strict';
import { OUTCOME } from '../active-proof.mjs';
import { createEngagementRegistry, createEngagement, STANDING } from '../engagement.mjs';
import { createFinding } from '../finding-lifecycle.mjs';
import { buildEvidenceBundle } from '../evidence-bundle.mjs';
import { buildAlert } from '../critical-alert.mjs';
import { createEngagementCredentialVault } from '../engagement-credentials.mjs';
import { createClientView, CLIENT_VIEW_SCHEMA } from '../client-view.mjs';

const NOW = 1_800_000_000;
function setup() {
  const reg = createEngagementRegistry();
  const acme = reg.add(createEngagement({ id: 'eng-acme', client: 'Acme', authorization: { standing: STANDING.OWN }, window: { start: NOW - 1, end: NOW + 1000 }, targets: ['acme.com'], contacts: ['soc@acme.com'] }));
  const other = reg.add(createEngagement({ id: 'eng-other', client: 'Globex', authorization: { standing: STANDING.OWN }, window: { start: NOW - 1, end: NOW + 1000 }, targets: ['globex.com'] }));
  const f = createFinding({ engagementId: 'eng-acme', outcome: OUTCOME.PROVEN, severity: 'high', cat: 'injection', title: 'php-shell', receipt: 'marker', createdAt: NOW });
  const ev = buildEvidenceBundle({ engagementId: 'eng-acme', findingId: f.id, artifacts: [{ name: 'p.txt', kind: 'extraction-proof', content: 'marker', at: NOW }], createdAt: NOW });
  const alert = buildAlert(f, acme, { at: NOW });
  const creds = createEngagementCredentialVault();
  const ref = creds.store({ engagementId: 'eng-acme', name: 'admin', secret: 'TOP-SECRET-xyz' });
  creds.use(ref, { engagementId: 'eng-acme', at: NOW });
  const cv = createClientView({ registry: reg, findingsByEngagement: { 'eng-acme': [f] }, evidenceByEngagement: { 'eng-acme': [ev] }, alertsByEngagement: { 'eng-acme': [alert] }, credsVault: creds });
  return { cv, acme, other };
}

test('list: only the client own engagements', () => {
  const { cv } = setup();
  const l = cv.list('Acme');
  assert.equal(l.length, 1); assert.equal(l[0].technical.id, 'eng-acme');
  assert.equal(cv.list('Globex').length, 1);
});
test('view: assembles orders 1-8 through two-layer records', () => {
  const { cv } = setup();
  const v = cv.view('Acme', 'eng-acme');
  assert.equal(v.schema, CLIENT_VIEW_SCHEMA); assert.equal(v.readOnly, true);
  assert.ok(v.engagement.plain && v.engagement.technical);
  assert.equal(v.findings.length, 1); assert.ok(v.findings[0].plain);
  assert.equal(v.export.findings[0].cvss.score, 9.8);       // order 3 score present
  assert.equal(v.evidence.length, 1); assert.match(v.evidence[0].plain, /SHA-256 alone/);
  assert.equal(v.alerts.length, 1); assert.match(v.alerts[0].plain, /Critical alert/);
  assert.equal(v.credentialUse.length, 1);                   // order 8 use receipt
});
test('scope: cross-client access refuses fail-closed', () => {
  const { cv } = setup();
  assert.throws(() => cv.view('Acme', 'eng-other'), /not yours/);
  assert.throws(() => cv.view('Globex', 'eng-acme'), /not yours/);
});
test('no secret anywhere in the assembled view', () => {
  const { cv } = setup();
  const v = cv.view('Acme', 'eng-acme');
  assert.equal(JSON.stringify(v).indexOf('TOP-SECRET-xyz'), -1);
});
test('read-only: no mutators exposed', () => {
  const { cv } = setup();
  assert.deepEqual(Object.keys(cv).sort(), ['list', 'view']);
});
