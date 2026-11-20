import test from 'node:test';
import assert from 'node:assert/strict';
import { createEngagement, authorizeRun, requireEngagementForRun, engagementRecord, createEngagementRegistry, STANDING, ENGAGEMENT_TYPE, REFUSE } from '../engagement.mjs';

const NOW = 1_800_000_000;
const base = (over = {}) => createEngagement({ client: 'Acme', authorization: { standing: STANDING.OWN }, window: { start: NOW - 100, end: NOW + 100 }, targets: ['app.acme.com'], ...over });

test('create: refuses without a valid authorization', () => {
  assert.throws(() => createEngagement({ window: { start: 1, end: 2 }, targets: ['x.com'] }), /authorization is required/);
});
test('create: written standing needs ref+signatory+signedAt', () => {
  assert.throws(() => createEngagement({ authorization: { standing: STANDING.WRITTEN }, window: { start: 1, end: 2 }, targets: ['x.com'] }), /authorization is required/);
  assert.ok(createEngagement({ authorization: { standing: STANDING.WRITTEN, ref: 'MSA-1', signatory: 'CISO', signedAt: 1 }, window: { start: 1, end: 2 }, targets: ['x.com'] }));
});
test('create: refuses a bad window and an empty standard target list', () => {
  assert.throws(() => createEngagement({ authorization: { standing: STANDING.OWN }, window: { start: 5, end: 5 }, targets: ['x'] }), /test window/);
  assert.throws(() => createEngagement({ authorization: { standing: STANDING.OWN }, window: { start: 1, end: 2 }, targets: [] }), /at least one target/);
});

test('authorize: in-scope exact + subdomain host -> ok', () => {
  const e = base();
  assert.equal(authorizeRun(e, 'https://app.acme.com/login', NOW).ok, true);
  assert.equal(authorizeRun(e, 'https://api.app.acme.com', NOW).ok, true); // subdomain under scope
});
test('authorize: no engagement -> fail closed', () => {
  const d = authorizeRun(null, 'https://app.acme.com', NOW); assert.equal(d.ok, false); assert.equal(d.refuse, REFUSE.NO_ENGAGEMENT);
});
test('authorize: window not open / expired -> fail closed', () => {
  const e = base();
  assert.equal(authorizeRun(e, 'https://app.acme.com', NOW - 1000).refuse, REFUSE.NOT_OPEN);
  assert.equal(authorizeRun(e, 'https://app.acme.com', NOW + 1000).refuse, REFUSE.EXPIRED);
});
test('authorize: out-of-scope target -> fail closed', () => {
  assert.equal(authorizeRun(base(), 'https://evil.example.com', NOW).refuse, REFUSE.OUT_OF_SCOPE);
});
test('authorize: excluded target -> fail closed even if under a scoped host', () => {
  const e = base({ targets: ['acme.com'], exclusions: [{ value: 'status.acme.com', reason: 'fragile' }] });
  assert.equal(authorizeRun(e, 'https://www.acme.com', NOW).ok, true);
  assert.equal(authorizeRun(e, 'https://status.acme.com', NOW).refuse, REFUSE.EXCLUDED);
});
test('authorize: malformed target -> fail closed', () => {
  assert.equal(authorizeRun(base(), 'not a url or host', NOW).refuse, REFUSE.MALFORMED);
});
test('bounty: link-in-is-scope accepts a submitted link, still honors exclusions', () => {
  const b = createEngagement({ client: 'Bug Bounty', type: ENGAGEMENT_TYPE.BOUNTY, authorization: { standing: STANDING.WRITTEN, ref: 'PROG', signatory: 'program', signedAt: 1 }, window: { start: NOW - 1, end: NOW + 1 }, exclusions: ['prod-db.target.com'] });
  assert.equal(b.type, 'bounty');
  assert.equal(authorizeRun(b, 'https://anything.target.com/x', NOW).ok, true); // link-in-is-scope
  assert.equal(authorizeRun(b, 'https://prod-db.target.com', NOW).refuse, REFUSE.EXCLUDED);
});
test('requireEngagementForRun: throws with a stable refuse code', () => {
  try { requireEngagementForRun(base(), 'https://evil.com', NOW); assert.fail('should refuse'); }
  catch (e) { assert.equal(e.refuse, REFUSE.OUT_OF_SCOPE); assert.match(e.message, /RUN REFUSED/); }
});
test('two-layer record: plain + technical', () => {
  const r = engagementRecord(base());
  assert.match(r.plain, /Acme/); assert.match(r.plain, /own systems/);
  assert.equal(r.technical.schema, 'scripture-armor.engagement/1');
  assert.equal(r.technical.targets.length, 1);
});
test('registry: add/get/list + authorize by id, fail-closed on miss', () => {
  const reg = createEngagementRegistry();
  const e = reg.add(base()); assert.equal(reg.get(e.id).id, e.id); assert.equal(reg.list().length, 1);
  assert.equal(reg.authorize(e.id, 'https://app.acme.com', NOW).ok, true);
  assert.equal(reg.authorize('missing', 'https://app.acme.com', NOW).refuse, REFUSE.NO_ENGAGEMENT);
});
