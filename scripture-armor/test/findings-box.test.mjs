import test from 'node:test';
import assert from 'node:assert/strict';
import { createFindingsBox, FINDINGS_BOX_SCHEMA } from '../findings-box.mjs';

const proven = { id: 'f1', outcome: 'PROVEN', severity: 'high', class: 'injection', title: 'php-shell', receipt: 'marker' }; // critical (9.8)
const surface = { id: 's1', outcome: 'SURFACE', severity: 'info', class: 'exposure', title: 'java4shell recon' };
const shielded = { id: 'f2', outcome: 'SHIELDED', severity: 'high', class: 'auth', title: 'login mitigated', control: 'enabled=0' };

test('ingest: counts by area/class/outcome, critical flagged', () => {
  const box = createFindingsBox();
  const l1 = box.ingest(proven, { at: 1 });
  assert.equal(l1.critical, true); assert.equal(l1.area, 'website surface');
  box.ingest(surface, { at: 2 }); box.ingest(shielded, { at: 3 });
  const c = box.counts();
  assert.equal(c.total, 3); assert.equal(c.findings, 2); assert.equal(c.surfaces, 1); assert.equal(c.critical, 1);
  assert.equal(c.byOutcome.PROVEN, 1); assert.equal(c.byOutcome.SURFACE, 1); assert.equal(c.byOutcome.SHIELDED, 1);
  assert.equal(c.byArea['website surface'], 2); assert.equal(c.byArea['login & accounts'], 1); // proven + surface both map to website surface
});
test('grouped: area -> class -> line records', () => {
  const box = createFindingsBox();
  box.ingest(proven); box.ingest(shielded);
  const g = box.grouped();
  assert.ok(g['website surface'].injection.length === 1);
  assert.ok(g['login & accounts'].auth.length === 1);
});
test('line record: SURFACE says not a finding; PROVEN critical flagged', () => {
  const box = createFindingsBox();
  const sl = box.ingest(surface); assert.match(sl.record.plain, /unproven surface, not a finding/);
  const pl = box.ingest(proven); assert.match(pl.record.plain, /CRITICAL/);
});
test('toRunRecord: same list, same order, nothing re-typed', () => {
  const box = createFindingsBox();
  box.ingest(proven, { at: 1 }); box.ingest(surface, { at: 2 }); box.ingest(shielded, { at: 3 });
  const rr = box.toRunRecord({ engagementId: 'eng-1', target: 'app.acme.com', at: 10 });
  assert.equal(rr.schema, FINDINGS_BOX_SCHEMA);
  assert.equal(rr.lines.length, 3);
  assert.deepEqual(rr.lines.map((l) => l.technical.seq), [1, 2, 3]); // order preserved
  assert.equal(rr.counts.total, 3);
});
test('criticalLines', () => {
  const box = createFindingsBox();
  box.ingest(proven); box.ingest(surface);
  assert.equal(box.criticalLines().length, 1);
});
