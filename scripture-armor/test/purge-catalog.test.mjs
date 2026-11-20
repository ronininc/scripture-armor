import test from 'node:test';
import assert from 'node:assert/strict';
import { validateCatalog, loadCatalog, brokersMatching, brokerById, statutoryHook, catalogRecord, DEFAULT_CATALOG, CATALOG_SCHEMA } from '../purge-catalog.mjs';

test('DEFAULT_CATALOG is valid + loads', () => {
  assert.deepEqual(validateCatalog(DEFAULT_CATALOG), []);
  const c = loadCatalog(DEFAULT_CATALOG); assert.equal(c.schema, CATALOG_SCHEMA); assert.ok(c.brokers.length >= 6);
});
test('validateCatalog catches real problems', () => {
  assert.deepEqual(validateCatalog({}), ['not a purge broker catalog']);
  const bad = { schema: CATALOG_SCHEMA, version: 1, brokers: [
    { id: 'x', name: 'X', identifiersMatched: ['ssn'], optOut: { channel: 'form', url: 'u' }, responseDeadlineDays: 30 },
    { id: 'x', name: 'Y', identifiersMatched: ['name'], optOut: { channel: 'email' }, responseDeadlineDays: 0 },
  ] };
  const p = validateCatalog(bad);
  assert.ok(p.some((s) => /identifiersMatched must be non-empty kinds/.test(s)));
  assert.ok(p.some((s) => /duplicate id/.test(s)));
  assert.ok(p.some((s) => /optOut needs a url .* or email/.test(s)));
  assert.ok(p.some((s) => /responseDeadlineDays must be positive/.test(s)));
});
test('loadCatalog throws on invalid', () => {
  assert.throws(() => loadCatalog({ schema: CATALOG_SCHEMA, version: 1, brokers: [{ id: 'a' }] }), /invalid broker catalog/);
});
test('brokersMatching + brokerById', () => {
  const dob = brokersMatching(DEFAULT_CATALOG, ['dob']);
  assert.ok(dob.some((b) => b.id === 'mylife'));
  assert.equal(brokersMatching(DEFAULT_CATALOG, ['email']).length >= 3, true);
  assert.equal(brokerById(DEFAULT_CATALOG, 'spokeo').name, 'Spokeo');
  assert.equal(brokerById(DEFAULT_CATALOG, 'nope'), null);
});
test('statutoryHook: state-matched then default', () => {
  const spokeo = brokerById(DEFAULT_CATALOG, 'spokeo');
  assert.equal(statutoryHook(spokeo, 'CA'), 'ccpa-delete');
  assert.equal(statutoryHook(spokeo, 'TX'), 'opt-out');
  assert.equal(statutoryHook(brokerById(DEFAULT_CATALOG, 'beenverified'), 'CA'), 'opt-out');
});
test('catalogRecord two-layer, copy honesty', () => {
  const r = catalogRecord(DEFAULT_CATALOG);
  assert.match(r.plain, /does not promise/);
  assert.equal(r.technical.schema, CATALOG_SCHEMA);
});
