import test from 'node:test';
import assert from 'node:assert/strict';
import { OUTCOME } from '../active-proof.mjs';
import { createFinding, applyPlug, recordRetest, acceptRisk, refreshExpiry, findingRecord, FINDING_STATE, AREA, areaOf, isClosed, isOpen } from '../finding-lifecycle.mjs';

const proven = (over = {}) => createFinding({ engagementId: 'eng-1', outcome: OUTCOME.PROVEN, severity: 'high', cat: 'injection', title: 'php-shell:upload-progress', receipt: 'marker echoed', fix: 'set enabled=0', createdAt: 1000, ...over });

test('SURFACE is never a tracked finding', () => {
  assert.throws(() => createFinding({ outcome: OUTCOME.SURFACE }), /only PROVEN or SHIELDED/);
});
test('PROVEN starts open; SHIELDED starts verified-closed (withstood)', () => {
  assert.equal(proven().state, FINDING_STATE.OPEN);
  const s = createFinding({ outcome: OUTCOME.SHIELDED, control: 'enabled=0', cat: 'injection', createdAt: 1 });
  assert.equal(s.state, FINDING_STATE.VERIFIED_CLOSED);
});
test('happy path: open -> plugged -> retested -> verified-closed', () => {
  const f = proven();
  applyPlug(f, { purged: ['poisoned-session'], sealed: ['config'] }, { at: 1100 });
  assert.equal(f.state, FINDING_STATE.PLUGGED);
  recordRetest(f, { outcome: OUTCOME.SHIELDED, control: 'enabled=0' }, { at: 1200 });
  assert.equal(f.state, FINDING_STATE.VERIFIED_CLOSED);
  assert.equal(isClosed(f), true);
  assert.deepEqual(f.stateHistory.map((h) => h.to), ['open', 'plugged', 'retested', 'verified-closed']);
});
test('plug fails: retest still PROVEN -> back to open, flagged plug-failed, not a fix', () => {
  const f = proven();
  applyPlug(f, {}, { at: 1100 });
  recordRetest(f, { outcome: OUTCOME.PROVEN }, { at: 1200 });
  assert.equal(f.state, FINDING_STATE.OPEN);
  assert.equal(f.plugFailed, true);
  assert.match(f.stateHistory[f.stateHistory.length - 1].note, /plug FAILED/);
});
test('retest inconclusive (SURFACE) -> back to open (plug unproven)', () => {
  const f = proven(); applyPlug(f, {}, { at: 1100 }); recordRetest(f, { outcome: OUTCOME.SURFACE }, { at: 1200 });
  assert.equal(f.state, FINDING_STATE.OPEN);
});
test('illegal transitions refuse', () => {
  const f = proven();
  assert.throws(() => recordRetest(f, { outcome: OUTCOME.SHIELDED }), /not plugged/); // can't retest before plug
  applyPlug(f, {}, { at: 1100 });
  assert.throws(() => applyPlug(f, {}), /not open/);
});
test('risk acceptance + auto-reopen on expiry', () => {
  const f = proven();
  assert.throws(() => acceptRisk(f, { reason: 'x', signatory: 'y', expiry: 500 }), /future expiry/); // past expiry
  acceptRisk(f, { reason: 'compensating control X', signatory: 'CISO', expiry: 2000, at: 1000 });
  assert.equal(f.state, FINDING_STATE.RISK_ACCEPTED);
  assert.equal(refreshExpiry(f, 1500), false); // not yet expired
  assert.equal(f.state, FINDING_STATE.RISK_ACCEPTED);
  assert.equal(refreshExpiry(f, 2500), true); // expired -> reopened
  assert.equal(f.state, FINDING_STATE.OPEN);
  assert.equal(f.riskAcceptance.expired, true);
});
test('area classification buckets', () => {
  assert.equal(areaOf({ cat: 'injection', id: 'xss' }), AREA.WEB);
  assert.equal(areaOf({ cat: 'auth', id: 'jwt:none' }), AREA.ACCOUNTS);
  assert.equal(areaOf({ cat: 'tls', id: 'weak-cipher' }), AREA.NETWORK);
  assert.equal(areaOf({ cat: 'exposure', id: 'php-shell:lfi' }), AREA.DATA);
  assert.equal(areaOf({ cat: 'device', id: 'host-scan' }), AREA.DEVICE);
});
test('two-layer record: plain + technical with state history', () => {
  const f = proven(); applyPlug(f, { purged: ['x'] }, { at: 1100 }); recordRetest(f, { outcome: OUTCOME.SHIELDED, control: 'enabled=0' }, { at: 1200 });
  const r = findingRecord(f);
  assert.match(r.plain, /website surface/); assert.match(r.plain, /Closed/);
  assert.equal(r.technical.schema, 'scripture-armor.finding/1');
  assert.equal(r.technical.stateHistory.length, 4);
  assert.equal(r.technical.plug.purged[0], 'x');
});
