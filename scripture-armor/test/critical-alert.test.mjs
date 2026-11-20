import test from 'node:test';
import assert from 'node:assert/strict';
import { isCriticalFinding, buildAlert, createAlertQueue, alertRecord, ALERT_SCHEMA } from '../critical-alert.mjs';

const eng = { id: 'eng-1', contacts: ['soc@acme.com'] };
const provenInjection = { id: 'f1', outcome: 'PROVEN', severity: 'high', class: 'injection', title: 'php-shell:upload-progress', receipt: 'marker echoed' }; // CVSS 9.8 Critical
const provenExposure = { id: 'f2', outcome: 'PROVEN', severity: 'medium', class: 'exposure', title: 'info disclosure' }; // CVSS 7.5 High
const shielded = { id: 'f3', outcome: 'SHIELDED', class: 'injection', title: 'mitigated' };

test('isCriticalFinding: PROVEN + CVSS Critical only', () => {
  assert.equal(isCriticalFinding(provenInjection), true);  // 9.8 Critical
  assert.equal(isCriticalFinding(provenExposure), false);  // 7.5 High, not critical
  assert.equal(isCriticalFinding(shielded), false);
  assert.equal(isCriticalFinding({ outcome: 'SURFACE', class: 'injection' }), false);
});
test('buildAlert: receipted record with contacts + channel, status queued', () => {
  const a = buildAlert(provenInjection, eng, { at: 1000 });
  assert.equal(a.schema, ALERT_SCHEMA); assert.equal(a.channel, 'email');
  assert.deepEqual(a.contacts, ['soc@acme.com']);
  assert.equal(a.cvss.rating, 'Critical'); assert.equal(a.status, 'queued');
  assert.match(a.receipt, /^[a-f0-9]{64}$/);
});
test('queue.consider: critical enqueues, non-critical returns null', () => {
  const q = createAlertQueue();
  assert.ok(q.consider(provenInjection, eng, { at: 1 }));
  assert.equal(q.consider(provenExposure, eng, { at: 1 }), null);
  assert.equal(q.pending().length, 1);
});
test('dispatch: default notifier does NOT send (not-sent, honest detail)', async () => {
  const q = createAlertQueue();
  q.consider(provenInjection, eng, { at: 1 });
  const sent = await q.dispatch(2000);
  assert.equal(sent[0].status, 'not-sent');
  assert.equal(sent[0].delivery.delivered, false);
  assert.match(sent[0].delivery.detail, /no email notifier configured/);
});
test('dispatch: injected app notifier sends under the engagement contacts', async () => {
  const seen = [];
  const q = createAlertQueue({ notifier: async (a) => { seen.push(a.contacts); return { delivered: true, to: a.contacts }; } });
  q.consider(provenInjection, eng, { at: 1 });
  const sent = await q.dispatch(2000);
  assert.equal(sent[0].status, 'sent'); assert.equal(sent[0].delivery.delivered, true);
  assert.deepEqual(seen[0], ['soc@acme.com']);
});
test('alertRecord two-layer', () => {
  const a = buildAlert(provenInjection, eng, { at: 1000 });
  const r = alertRecord(a);
  assert.match(r.plain, /Critical alert/); assert.equal(r.technical.schema, ALERT_SCHEMA);
});
