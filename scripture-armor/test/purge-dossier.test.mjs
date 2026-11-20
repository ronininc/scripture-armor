import test from 'node:test';
import assert from 'node:assert/strict';
import { createPurgeVault, createPurgeAuthorization, revokeAuthorization, authorizeSubmission, requireAuthorization, authorizationRecord, redact, PERSONA, REFUSE, IDENTIFIER_KINDS } from '../purge-dossier.mjs';

const EMAIL = 'robbie.glover@example.com';
function setup() {
  const v = createPurgeVault();
  const priv = v.addDossier({ customerId: 'cust-1', persona: PERSONA.PRIVATE, identifiers: [
    { kind: 'name', value: 'Robert Dillon Glover' }, { kind: 'email', value: EMAIL }, { kind: 'phone', value: '+1 (602) 555-1234' }, { kind: 'dob', value: '1990-05-11' },
  ] });
  const pub = v.addDossier({ customerId: 'cust-1', persona: PERSONA.PUBLIC, identifiers: [{ kind: 'name', value: 'Sovereign Tech Co' }] });
  const auth = createPurgeAuthorization({ customerId: 'cust-1', dossierId: priv, signatory: 'Robbie Glover', signedAt: 1800000000 });
  return { v, priv, pub, auth };
}

test('redact never reveals the raw value', () => {
  assert.equal(redact('email', EMAIL), 'r***@e***');
  assert.equal(redact('phone', '+1 (602) 555-1234'), '***-***-1234');
  assert.match(redact('name', 'Robert Dillon Glover'), /^R\. D\. G\.$/);
  assert.equal(redact('dob', '1990-05-11'), '1990-**-**');
});
test('dossier meta/record carry only redacted values — never raw', () => {
  const { v, priv } = setup();
  const m = v.meta(priv);
  assert.equal(JSON.stringify(m).indexOf(EMAIL), -1);
  assert.equal(JSON.stringify(v.record(priv)).indexOf(EMAIL), -1);
  assert.equal(m.identifiers.length, 4);
});
test('addDossier refuses bad input', () => {
  const v = createPurgeVault();
  assert.throws(() => v.addDossier({ customerId: 'c', identifiers: [] }), /at least one identifier/);
  assert.throws(() => v.addDossier({ customerId: 'c', identifiers: [{ kind: 'ssn', value: 'x' }] }), /valid kind/);
  assert.throws(() => v.addDossier({ identifiers: [{ kind: 'email', value: 'a@b.c' }] }), /customerId is required/);
});
test('useIdentifier returns the raw value + receipts it WITHOUT the raw value', () => {
  const { v, priv } = setup();
  const idf = v.meta(priv).identifiers.find((i) => i.kind === 'email');
  const got = v.useIdentifier(priv, idf.id, { by: 'engine', purpose: 'opt-out' });
  assert.equal(got.value, EMAIL);
  const rs = v.receipts({ dossierId: priv });
  assert.equal(rs.length, 1); assert.equal(JSON.stringify(rs[0]).indexOf(EMAIL), -1);
  assert.equal(rs[0].redacted, 'r***@e***');
});
test('assertNoDossierLeak catches a raw value in exported data', () => {
  const { v } = setup();
  assert.throws(() => v.assertNoDossierLeak({ report: 'contact ' + EMAIL }), /dossier leak refused/);
  assert.equal(v.assertNoDossierLeak({ report: 'all redacted here' }), true);
});

test('authorizeSubmission: a private-dossier identifier in scope is OK', () => {
  const { v, priv, auth } = setup();
  const idf = v.meta(priv).identifiers[0];
  assert.equal(authorizeSubmission(auth, v.meta(priv), idf).ok, true);
});
test('TWO-IDENTITY RULE: a public-persona identifier is refused unless explicitly opted in', () => {
  const { v, pub } = setup();
  const authPub = createPurgeAuthorization({ customerId: 'cust-1', dossierId: pub, signatory: 'Robbie Glover', signedAt: 1800000000 });
  const idf = v.meta(pub).identifiers[0];
  const d = authorizeSubmission(authPub, v.meta(pub), idf);
  assert.equal(d.ok, false); assert.equal(d.refuse, REFUSE.PUBLIC_EXCLUDED);
  // explicit opt-in allows it
  const authPubIn = createPurgeAuthorization({ customerId: 'cust-1', dossierId: pub, signatory: 'Robbie Glover', signedAt: 1800000000, includePublic: true });
  assert.equal(authorizeSubmission(authPubIn, v.meta(pub), idf).ok, true);
});
test('no auth / revoked / wrong-customer / out-of-scope / not-in-dossier all refuse fail-closed', () => {
  const { v, priv, auth } = setup();
  const idf = v.meta(priv).identifiers[0];
  assert.equal(authorizeSubmission(null, v.meta(priv), idf).refuse, REFUSE.NO_AUTH);
  assert.equal(authorizeSubmission(revokeAuthorization(auth), v.meta(priv), idf).refuse, REFUSE.REVOKED);
  const other = createPurgeAuthorization({ customerId: 'cust-2', dossierId: 'dsr-x', signatory: 's', signedAt: 1 });
  assert.equal(authorizeSubmission(other, v.meta(priv), idf).refuse, REFUSE.WRONG_CUSTOMER);
  const scoped = createPurgeAuthorization({ customerId: 'cust-1', dossierId: priv, signatory: 's', signedAt: 1, scopeKinds: ['phone'] });
  assert.equal(authorizeSubmission(scoped, v.meta(priv), v.meta(priv).identifiers.find((i) => i.kind === 'email')).refuse, REFUSE.OUT_OF_SCOPE);
  assert.equal(authorizeSubmission(auth, v.meta(priv), { id: 'idf-nope' }).refuse, REFUSE.NOT_IN_DOSSIER);
});
test('requireAuthorization throws a stable refuse code', () => {
  const { v, pub } = setup();
  const authPub = createPurgeAuthorization({ customerId: 'cust-1', dossierId: pub, signatory: 's', signedAt: 1 });
  try { requireAuthorization(authPub, v.meta(pub), v.meta(pub).identifiers[0]); assert.fail('should refuse'); }
  catch (e) { assert.equal(e.refuse, REFUSE.PUBLIC_EXCLUDED); assert.match(e.message, /SUBMISSION REFUSED/); }
});
test('authorizationRecord two-layer names the human-only limits', () => {
  const { auth } = setup();
  const r = authorizationRecord(auth);
  assert.match(r.plain, /standing until revoked/);
  assert.match(r.plain, /government filings or identity verification/);
  assert.equal(r.technical.schema, 'scripture-armor.purge-authorization/1');
});
test('purge removes dossiers + receipts for a customer', () => {
  const { v, priv } = setup();
  v.useIdentifier(priv, v.meta(priv).identifiers[0].id, {});
  const n = v.purge('cust-1');
  assert.equal(n.dossiers, 2); assert.ok(n.receipts >= 1);
  assert.equal(v.meta(priv), null);
});
