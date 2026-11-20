import test from 'node:test';
import assert from 'node:assert/strict';
import { createPurgeLedger } from '../purge-ledger.mjs';
import { createPurgeLadder } from '../purge-ladder.mjs';
import { createPurgeBox, PURGE_BOX_SCHEMA } from '../purge-box.mjs';

const T = 1_800_000_000;
function run() {
  const l = createPurgeLedger();
  // cleared
  l.open({ brokerId: 'spokeo', identifierId: 'i', customerId: 'c', at: T }); l.submit('spokeo', 'i', { at: T }); l.confirm('spokeo', 'i', { at: T + 1 });
  // pending
  l.open({ brokerId: 'intelius', identifierId: 'i', customerId: 'c', at: T }); l.submit('intelius', 'i', { at: T });
  // refused
  l.open({ brokerId: 'radaris', identifierId: 'i', customerId: 'c', at: T }); l.submit('radaris', 'i', { at: T }); l.refuse('radaris', 'i', { at: T + 2 });
  // re-listed
  l.open({ brokerId: 'mylife', identifierId: 'i', customerId: 'c', at: T }); l.submit('mylife', 'i', { at: T }); l.confirm('mylife', 'i', { at: T + 1 }); l.reList('mylife', 'i', { at: T + 100 });
  return l;
}

test('counts split cleared/pending/refused/re-listed', () => {
  const box = createPurgeBox({ ledger: run() });
  const c = box.counts();
  assert.equal(c.total, 4); assert.equal(c.cleared, 1); assert.equal(c.pending, 1); assert.equal(c.refused, 1); assert.equal(c.reListed, 1);
});
test('grouped by the four buckets', () => {
  const g = createPurgeBox({ ledger: run() }).grouped();
  assert.equal(g.cleared.length, 1); assert.equal(g.pending.length, 1); assert.equal(g.refused.length, 1); assert.equal(g['re-listed'].length, 1);
  assert.equal(g.cleared[0].brokerId, 'spokeo');
});
test('each line is a two-layer record; ladder next-step folds in', () => {
  const l = run(); const box = createPurgeBox({ ledger: l, ladder: createPurgeLadder(l) });
  const refused = box.grouped().refused[0];
  assert.ok(refused.record.plain && refused.record.technical);
  assert.match(refused.record.plain, /refused/i);
  assert.ok(refused.record.technical.next && refused.record.technical.next.rung); // ladder next step present
});
test('attention = refused + re-listed, flagged', () => {
  const a = createPurgeBox({ ledger: run() }).attention();
  assert.equal(a.length, 2); assert.ok(a.every((l) => l.critical));
});
test('copy honesty: cleared means proven, not "we asked"', () => {
  const r = createPurgeBox({ ledger: run() }).record();
  assert.match(r.plain, /never just "we asked/); assert.match(r.plain, /out of reach/);
});
test('toRunRecord: same lines, same order, offline from the ledger', () => {
  const box = createPurgeBox({ ledger: run() });
  const rr = box.toRunRecord({ customerId: 'c', at: T + 200 });
  assert.equal(rr.schema, PURGE_BOX_SCHEMA); assert.equal(rr.lines.length, 4); assert.equal(rr.counts.cleared, 1);
});
