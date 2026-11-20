import test from 'node:test';
import assert from 'node:assert/strict';
import { renderTemplate, templateMeta, createTemplateSet, TEMPLATE_IDS } from '../purge-templates.mjs';

const fills = { date: '2026-11-20', brokerName: 'Spokeo', customerName: 'Robert Glover', recordRef: 'profile #123', deadlineDate: '2026-12-20', provenanceArg: '', customerState: 'CA', statute: 'CCPA/CPRA', regulator: 'CPPA', evidenceBundleId: 'ev-1', disputedItem: 'address history' };

test('all 5 templates present + meta', () => {
  assert.equal(TEMPLATE_IDS.length, 5);
  for (const id of TEMPLATE_IDS) { const m = templateMeta(id); assert.ok(m && m.title && m.rung && m.slots.length); }
});
test('renderTemplate substitutes ONLY marked slots; flags missing', () => {
  const r = renderTemplate('cease-and-desist', fills);
  assert.match(r.body, /To: Spokeo/); assert.match(r.body, /Robert Glover/); assert.deepEqual(r.missing, []);
  const bare = renderTemplate('cease-and-desist', { date: '2026-11-20' });
  assert.ok(bare.missing.includes('brokerName')); assert.match(bare.body, /\[MISSING: brokerName\]/);
});
test('fixed text is not alterable via fills (no injection of new sections)', () => {
  const r = renderTemplate('statutory-notice', { ...fills, customerName: 'X\n\nEXTRA FORGED CLAUSE' });
  // the forged text lands only inside the customerName slot, not as a new fixed section
  assert.match(r.body, /NOTICE OF INTENT under CCPA\/CPRA/); // fixed text intact
});
test('TEMPLATE_NOT_REVIEWED: DRAFT watermark + not send-ready', () => {
  const ts = createTemplateSet();
  assert.equal(ts.TEMPLATE_NOT_REVIEWED, true);
  const d = ts.generate('cease-and-desist', fills);
  assert.match(d.watermark, /DRAFT/); assert.match(d.body, /NOT FOR SENDING/); assert.equal(d.sendReady, false);
});
test('markReviewed clears DRAFT; a complete doc becomes send-ready', () => {
  const ts = createTemplateSet();
  assert.throws(() => ts.markReviewed({}), /reviewer .by. is required/);
  ts.markReviewed({ by: 'Owner counsel' });
  assert.equal(ts.TEMPLATE_NOT_REVIEWED, false);
  const d = ts.generate('cease-and-desist', fills);
  assert.equal(d.watermark, null); assert.equal(d.sendReady, true);
});
test('reviewed but MISSING slots -> still not send-ready', () => {
  const ts = createTemplateSet(); ts.markReviewed({ by: 'counsel' });
  const d = ts.generate('cease-and-desist', { date: '2026-11-20' });
  assert.equal(d.sendReady, false); assert.ok(d.missing.length > 0);
});
test('two-layer record reflects review state', () => {
  const ts = createTemplateSet();
  assert.match(ts.record().plain, /TEMPLATE_NOT_REVIEWED/);
  ts.markReviewed({ by: 'counsel' });
  assert.match(ts.record().plain, /Reviewed by counsel/);
});
