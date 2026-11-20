import test from 'node:test';
import assert from 'node:assert/strict';
import { createEngagementCredentialVault, CREDENTIAL_SCHEMA } from '../engagement-credentials.mjs';

const SECRET = 'S3cr3t-P@ss-do-not-leak';

test('store returns a ref; meta/record never carry the secret', () => {
  const v = createEngagementCredentialVault();
  const ref = v.store({ engagementId: 'eng-1', name: 'app-admin', secret: SECRET, at: 1 });
  assert.match(ref, /^cred-/);
  const m = v.meta(ref); assert.equal(m.engagementId, 'eng-1'); assert.equal(m.name, 'app-admin');
  assert.equal(JSON.stringify(m).indexOf(SECRET), -1);
  assert.equal(JSON.stringify(v.record(ref)).indexOf(SECRET), -1);
});
test('store refuses missing fields', () => {
  const v = createEngagementCredentialVault();
  assert.throws(() => v.store({ name: 'x', secret: 's' }), /engagementId and name/);
  assert.throws(() => v.store({ engagementId: 'e', name: 'x', secret: '' }), /non-empty secret/);
});
test('use by the scoped engagement returns the secret + receipts it (no secret in receipt)', () => {
  const v = createEngagementCredentialVault();
  const ref = v.store({ engagementId: 'eng-1', name: 'app-admin', secret: SECRET, at: 1 });
  const got = v.use(ref, { engagementId: 'eng-1', by: 'roster', at: 10 });
  assert.equal(got.secret, SECRET);
  const rs = v.receipts('eng-1'); assert.equal(rs.length, 1);
  assert.equal(rs[0].ref, ref); assert.equal(JSON.stringify(rs[0]).indexOf(SECRET), -1);
});
test('use by a different engagement, or unknown ref, refuses fail-closed', () => {
  const v = createEngagementCredentialVault();
  const ref = v.store({ engagementId: 'eng-1', name: 'x', secret: SECRET });
  assert.throws(() => v.use(ref, { engagementId: 'eng-2' }), /scoped to a different engagement/);
  assert.throws(() => v.use('cred-nope', { engagementId: 'eng-1' }), /unknown ref/);
});
test('assertNoSecretLeak catches a secret in exported data', () => {
  const v = createEngagementCredentialVault();
  v.store({ engagementId: 'eng-1', name: 'x', secret: SECRET });
  assert.throws(() => v.assertNoSecretLeak({ report: 'password is ' + SECRET }), /secret leak refused/);
  assert.equal(v.assertNoSecretLeak({ report: 'all clean, no secrets here' }), true);
});
test('purge removes credentials + receipts for an engagement', () => {
  const v = createEngagementCredentialVault();
  const ref = v.store({ engagementId: 'eng-1', name: 'x', secret: SECRET });
  v.use(ref, { engagementId: 'eng-1' });
  const n = v.purge('eng-1');
  assert.equal(n.credentials, 1); assert.equal(n.receipts, 1);
  assert.equal(v.meta(ref), null); assert.equal(v.receipts('eng-1').length, 0);
});
