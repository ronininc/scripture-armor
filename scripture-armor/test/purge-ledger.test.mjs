import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyEvidenceBundle } from '../evidence-bundle.mjs';
import { createPurgeLedger, isCleared, reCheckDue, STATUS } from '../purge-ledger.mjs';

const T = 1_800_000_000;
function open(l) { return l.open({ brokerId: 'spokeo', identifierId: 'idf-1', customerId: 'c1', deadlineDays: 30, at: T }); }

test('CLEARED only on confirmation or verified absence — never submission', () => {
  const l = createPurgeLedger(); open(l);
  l.submit('spokeo', 'idf-1', { at: T + 10 });
  assert.equal(isCleared(l.entry('spokeo', 'idf-1')), false); // submitted != cleared
  l.confirm('spokeo', 'idf-1', { at: T + 20 });
  assert.equal(isCleared(l.entry('spokeo', 'idf-1')), true);  // confirmed = cleared
  const l2 = createPurgeLedger(); l2.open({ brokerId: 'b', identifierId: 'i', at: T }); l2.submit('b', 'i', { at: T });
  l2.verifyAbsent('b', 'i', { at: T + 100 });
  assert.equal(isCleared(l2.entry('b', 'i')), true);          // verified absent = cleared
});
test('refuse / no-response are findings (not cleared) for the ladder', () => {
  const l = createPurgeLedger(); open(l); l.submit('spokeo', 'idf-1', { at: T });
  l.refuse('spokeo', 'idf-1', { at: T + 5 });
  assert.equal(isCleared(l.entry('spokeo', 'idf-1')), false);
  assert.equal(l.entry('spokeo', 'idf-1').status, STATUS.REFUSED);
});
test('re-listing reopens + bumps reListCount', () => {
  const l = createPurgeLedger(); open(l); l.submit('spokeo', 'idf-1', { at: T }); l.confirm('spokeo', 'idf-1', { at: T + 1 });
  assert.equal(isCleared(l.entry('spokeo', 'idf-1')), true);
  l.reList('spokeo', 'idf-1', { at: T + 100 });
  const e = l.entry('spokeo', 'idf-1');
  assert.equal(e.status, STATUS.RELISTED); assert.equal(e.reListCount, 1); assert.equal(isCleared(e), false);
});
test('60-day re-check scheduling + dueReChecks', () => {
  const l = createPurgeLedger(); open(l);
  const e = l.entry('spokeo', 'idf-1');
  assert.equal(e.nextCheckAt, T + 60 * 86400);
  assert.equal(reCheckDue(e, T + 59 * 86400), false);
  assert.equal(reCheckDue(e, T + 60 * 86400), true);
  assert.equal(l.dueReChecks(T + 61 * 86400).length, 1);
});
test('counts for the dashboard box', () => {
  const l = createPurgeLedger();
  l.open({ brokerId: 'a', identifierId: 'i', at: T }); l.submit('a', 'i', { at: T }); l.confirm('a', 'i', { at: T });
  l.open({ brokerId: 'b', identifierId: 'i', at: T }); l.submit('b', 'i', { at: T }); l.refuse('b', 'i', { at: T });
  l.open({ brokerId: 'c', identifierId: 'i', at: T }); l.submit('c', 'i', { at: T });
  const c = l.counts();
  assert.equal(c.total, 3); assert.equal(c.cleared, 1); assert.equal(c.refused, 1); assert.equal(c.pending, 1);
});
test('sealEvidence builds a verifiable bundle of the entry artifacts', () => {
  const l = createPurgeLedger(); open(l);
  l.submit('spokeo', 'idf-1', { at: T, artifact: { name: 'optout-request.txt', kind: 'extraction-proof', content: 'submitted opt-out form' } });
  l.confirm('spokeo', 'idf-1', { at: T + 10, artifact: { name: 'confirmation.eml', kind: 'retest-receipt', content: 'broker: your record has been removed' } });
  const b = l.sealEvidence('spokeo', 'idf-1', { engagementId: 'eng-1' });
  assert.ok(b.manifest.artifacts.length >= 3); // 2 artifacts + ledger-entry.json
  assert.equal(verifyEvidenceBundle(b).ok, true);
});
test('two-layer record', () => {
  const l = createPurgeLedger(); open(l); l.submit('spokeo', 'idf-1', { at: T }); l.confirm('spokeo', 'idf-1', { at: T + 1 });
  const r = l.record('spokeo', 'idf-1');
  assert.match(r.plain, /CLEARED/); assert.equal(r.technical.cleared, true);
});
