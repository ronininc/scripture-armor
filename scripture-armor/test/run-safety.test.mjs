import test from 'node:test';
import assert from 'node:assert/strict';
import { createEngagement, STANDING } from '../engagement.mjs';
import { createRunSafety, RUN_SAFETY_SCHEMA } from '../run-safety.mjs';

const NOW = 1_800_000_000;
const eng = () => createEngagement({ client: 'Acme', authorization: { standing: STANDING.OWN }, window: { start: NOW - 100, end: NOW + 100 }, targets: ['acme.com'], exclusions: [{ value: 'status.acme.com', reason: 'fragile' }] });

test('in-scope target proceeds', () => {
  const s = createRunSafety({ engagement: eng() });
  const g = s.gate({ target: 'https://app.acme.com', now: NOW });
  assert.equal(g.ok, true);
});
test('fragile exclusion honored mid-run: skip, keep running', () => {
  const s = createRunSafety({ engagement: eng() });
  const g = s.gate({ target: 'https://status.acme.com', now: NOW });
  assert.equal(g.ok, false); assert.equal(g.skip, 'excluded');
  assert.equal(s.isStopped(), false); // skip != halt
  assert.ok(s.receipts().some((r) => r.type === 'skip'));
});
test('window enforced mid-run: crossing the end halts + receipts', () => {
  const s = createRunSafety({ engagement: eng() });
  assert.equal(s.gate({ target: 'https://app.acme.com', now: NOW }).ok, true);
  const g = s.gate({ target: 'https://app.acme.com', now: NOW + 1000 }); // past window end
  assert.equal(g.ok, false); assert.equal(g.halt, 'window');
  assert.equal(s.isStopped(), true);
  assert.ok(s.receipts().some((r) => r.type === 'halt' && r.halt === 'window'));
});
test('stop control halts in flight + receipts; subsequent gate halts', () => {
  const s = createRunSafety({ engagement: eng() });
  const r = s.stop({ by: 'user', reason: 'operator pressed stop', at: NOW });
  assert.equal(r.type, 'halt'); assert.equal(r.halt, 'stop-control');
  assert.equal(s.isStopped(), true);
  assert.equal(s.gate({ target: 'https://app.acme.com', now: NOW }).halt, 'stopped');
});
test('throttle: minInterval enforces a wait on back-to-back actions', () => {
  const s = createRunSafety({ engagement: eng(), minIntervalMs: 1000 });
  const g1 = s.gate({ target: 'https://app.acme.com', nowMs: 10_000, now: NOW });
  assert.equal(g1.throttleWaitMs, 0);
  const g2 = s.gate({ target: 'https://app.acme.com', nowMs: 10_200, now: NOW }); // 200ms later
  assert.ok(g2.throttleWaitMs >= 700); // ~800ms to honor the 1000ms interval
});
test('record two-layer', () => {
  const s = createRunSafety({ engagement: eng(), minIntervalMs: 500 });
  s.gate({ target: 'https://status.acme.com', now: NOW });
  const rec = s.record();
  assert.equal(rec.technical.schema, RUN_SAFETY_SCHEMA);
  assert.match(rec.plain, /throttle 500ms/); assert.match(rec.plain, /excluded target/);
});
