import test from 'node:test';
import assert from 'node:assert/strict';
import { createPurgeLedger } from '../purge-ledger.mjs';
import { createPurgeLadder, ladderDecision } from '../purge-ladder.mjs';

const T = 1_800_000_000;
function fresh() { const l = createPurgeLedger(); l.open({ brokerId: 'spokeo', identifierId: 'i', customerId: 'c', deadlineDays: 30, at: T }); return { l, lad: createPurgeLadder(l) }; }

test('R1 when listed; R2 while submitted within deadline', () => {
  const { l, lad } = fresh();
  assert.equal(lad.next('spokeo', 'i', { now: T }).rung, 'R1');
  l.submit('spokeo', 'i', { at: T });
  assert.equal(lad.next('spokeo', 'i', { now: T + 1 }).rung, 'R2');
});
test('deadline blown while submitted -> R3 (gated by proof)', () => {
  const { l, lad } = fresh(); l.submit('spokeo', 'i', { at: T });
  const d = lad.next('spokeo', 'i', { now: T + 31 * 86400 });
  assert.equal(d.rung, 'R3'); assert.equal(d.gatedBy, 'deadline-blown');
});
test('refusal climbs R3 -> R4(tap) -> R5(stop), only after each fires', () => {
  const { l, lad } = fresh(); l.submit('spokeo', 'i', { at: T }); l.refuse('spokeo', 'i', { at: T + 5 });
  assert.equal(lad.next('spokeo', 'i', { now: T + 6 }).rung, 'R3');
  lad.fire('spokeo', 'i', 'R3', { at: T + 7 });
  const r4 = lad.next('spokeo', 'i', { now: T + 8 });
  assert.equal(r4.rung, 'R4'); assert.equal(r4.requiresTap, true); assert.equal(r4.filedOnTap, true);
  lad.fire('spokeo', 'i', 'R4', { at: T + 9 });
  const r5 = lad.next('spokeo', 'i', { now: T + 10 });
  assert.equal(r5.rung, 'R5'); assert.equal(r5.stop, true); assert.match(r5.note, /never files suit/);
});
test('cleared -> ladder done, no rung', () => {
  const { l, lad } = fresh(); l.submit('spokeo', 'i', { at: T }); l.confirm('spokeo', 'i', { at: T + 1 });
  const d = lad.next('spokeo', 'i', { now: T + 2 });
  assert.equal(d.done, true); assert.equal(d.rung, null);
});
test('minor-origin provenance rides into the escalation argument', () => {
  const { l, lad } = fresh(); l.submit('spokeo', 'i', { at: T }); l.refuse('spokeo', 'i', { at: T });
  const d = lad.next('spokeo', 'i', { now: T + 1, provenance: { minorOrigin: true, under13: true } });
  assert.equal(d.rung, 'R3'); assert.match(d.provenanceArg, /voidable/); assert.match(d.provenanceArg, /COPPA/);
});
test('official-source runs the source-first OS ladder', () => {
  const { l, lad } = fresh(); l.submit('spokeo', 'i', { at: T }); l.refuse('spokeo', 'i', { at: T });
  const prov = { officialSource: true };
  let d = lad.next('spokeo', 'i', { now: T, provenance: prov }); assert.equal(d.rung, 'OS1'); assert.match(d.action, /record-sealing/);
  lad.fire('spokeo', 'i', 'OS1', { at: T });
  d = lad.next('spokeo', 'i', { now: T, provenance: prov }); assert.equal(d.rung, 'OS2'); assert.equal(d.requiresTap, true); assert.match(d.action, /agency de-post/);
  lad.fire('spokeo', 'i', 'OS2', { at: T });
  d = lad.next('spokeo', 'i', { now: T, provenance: prov }); assert.equal(d.rung, 'OS3'); assert.match(d.action, /commercial-copy/);
});
test('fire refuses an unknown rung; two-layer record', () => {
  const { lad } = fresh();
  assert.throws(() => lad.fire('spokeo', 'i', 'R9', {}), /unknown rung/);
  const r = lad.record('spokeo', 'i', { now: T });
  assert.match(r.plain, /Next step/); assert.equal(r.technical.schema, 'scripture-armor.purge-ladder/1');
});
