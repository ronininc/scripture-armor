import test from 'node:test';
import assert from 'node:assert/strict';
import { makeRetention, isExpired, deleteEngagementData, verifyDeletionReceipt, deletionRecord, CLIENT_REQUEST, RETENTION_SCHEMA, DELETION_SCHEMA } from '../retention.mjs';
import { createEngagementCredentialVault } from '../engagement-credentials.mjs';

const NOW = 1_800_000_000;
// A fake store holding engagement data.
function fakeStore(name, seed) { const m = new Map(seed); return { name, size: () => m.size, purge: (id) => { let n = 0; for (const [k, v] of [...m]) if (v === id) { m.delete(k); n++; } return { removed: n }; } }; }

test('makeRetention + isExpired', () => {
  const r = makeRetention({ engagementId: 'eng-1', retainSeconds: 100, from: 1000 });
  assert.equal(r.schema, RETENTION_SCHEMA); assert.equal(r.retainUntil, 1100);
  assert.equal(isExpired(r, 1099), false); assert.equal(isExpired(r, 1100), true);
  assert.throws(() => makeRetention({ engagementId: 'e', retainSeconds: 0 }), /positive/);
});
test('refuses deletion before expiry without a client request (fail-closed)', () => {
  const r = makeRetention({ engagementId: 'eng-1', retainSeconds: 100, from: 1000 });
  const store = fakeStore('findings', [['a', 'eng-1']]);
  assert.throws(() => deleteEngagementData({ engagementId: 'eng-1', retention: r, stores: [store], at: 1050 }), /not expired/);
  assert.equal(store.size(), 1); // nothing deleted
});
test('deletes on expiry; sealed receipt survives, data does not', () => {
  const r = makeRetention({ engagementId: 'eng-1', retainSeconds: 100, from: 1000 });
  const findings = fakeStore('findings', [['a', 'eng-1'], ['b', 'eng-1'], ['c', 'eng-2']]);
  const vault = createEngagementCredentialVault();
  const ref = vault.store({ engagementId: 'eng-1', name: 'x', secret: 'sek' }); vault.use(ref, { engagementId: 'eng-1' });
  const rec = deleteEngagementData({ engagementId: 'eng-1', retention: r, stores: [findings, vault], at: 1200, by: 'system' });
  assert.equal(rec.schema, DELETION_SCHEMA); assert.equal(rec.reason, 'retention-expiry');
  assert.ok(rec.seal && rec.seal.digest);
  // data gone
  assert.equal(findings.size(), 1); // only eng-2 left
  assert.equal(vault.meta(ref), null);
  // receipt carries counts, not content
  const f = rec.deleted.find((d) => d.store === 'findings'); assert.equal(f.counts.removed, 2);
  assert.equal(JSON.stringify(rec).indexOf('sek'), -1);
});
test('client-request deletion before expiry is allowed', () => {
  const r = makeRetention({ engagementId: 'eng-1', retainSeconds: 10000, from: 1000 });
  const store = fakeStore('findings', [['a', 'eng-1']]);
  const rec = deleteEngagementData({ engagementId: 'eng-1', retention: r, stores: [store], reason: CLIENT_REQUEST, at: 1050 });
  assert.equal(rec.reason, CLIENT_REQUEST); assert.equal(store.size(), 0);
});
test('verifyDeletionReceipt: seal holds, tamper caught', () => {
  const r = makeRetention({ engagementId: 'eng-1', retainSeconds: 1, from: 1000 });
  const rec = deleteEngagementData({ engagementId: 'eng-1', retention: r, stores: [fakeStore('x', [])], at: 2000 });
  assert.equal(verifyDeletionReceipt(rec).ok, true);
  const tampered = { ...rec, engagementId: 'eng-SWAPPED' };
  assert.equal(verifyDeletionReceipt(tampered).ok, false);
});
test('deletionRecord two-layer', () => {
  const r = makeRetention({ engagementId: 'eng-1', retainSeconds: 1, from: 1000 });
  const rec = deleteEngagementData({ engagementId: 'eng-1', retention: r, stores: [fakeStore('findings', [['a', 'eng-1']])], at: 2000 });
  const d = deletionRecord(rec);
  assert.match(d.plain, /The data is gone/); assert.equal(d.technical.schema, DELETION_SCHEMA);
});
