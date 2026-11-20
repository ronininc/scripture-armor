import test from 'node:test';
import assert from 'node:assert/strict';
import { OUTCOME } from '../active-proof.mjs';
import { makeCadence, isDue, advanceCadence, diffRuns, runScheduledRetest, driftReport, RETEST_SCHEMA } from '../scheduled-retest.mjs';

const F = (over) => ({ outcome: OUTCOME.PROVEN, state: 'open', class: 'injection', title: 't', ...over });

test('cadence: due + advance', () => {
  const c = makeCadence({ everySeconds: 100, anchorAt: 1000 });
  assert.equal(c.nextAt, 1000);
  assert.equal(isDue(c, 999), false); assert.equal(isDue(c, 1000), true);
  const c2 = advanceCadence(c, 1050);
  assert.equal(c2.lastRunAt, 1050); assert.equal(c2.nextAt, 1150);
  assert.equal(isDue(c2, 1100), false); assert.equal(isDue(c2, 1150), true);
});
test('cadence: refuses a non-positive interval', () => {
  assert.throws(() => makeCadence({ everySeconds: 0 }), /positive/);
});

test('diff: new finding', () => {
  const d = diffRuns([], [F({ title: 'a' })]);
  assert.equal(d.new.length, 1); assert.equal(d.headline, false);
});
test('diff: REGRESSION headline — shielded/closed now extracts', () => {
  const prev = [F({ title: 'a', outcome: OUTCOME.SHIELDED, state: 'verified-closed' })];
  const curr = [F({ title: 'a', outcome: OUTCOME.PROVEN, state: 'open' })];
  const d = diffRuns(prev, curr);
  assert.equal(d.regressions.length, 1); assert.equal(d.headline, true);
  assert.equal(d.regressions[0].was, 'SHIELDED'); assert.equal(d.regressions[0].now, 'PROVEN');
});
test('diff: closed-still-closed', () => {
  const s = F({ title: 'a', outcome: OUTCOME.SHIELDED, state: 'verified-closed' });
  const d = diffRuns([s], [s]);
  assert.equal(d.stillClosed.length, 1); assert.equal(d.regressions.length, 0); assert.equal(d.headline, false);
});
test('diff: resolved (was extracting -> now shielded, and gone)', () => {
  const prevExtract = F({ title: 'a', outcome: OUTCOME.PROVEN, state: 'open' });
  const nowShielded = F({ title: 'a', outcome: OUTCOME.SHIELDED, state: 'verified-closed' });
  assert.equal(diffRuns([prevExtract], [nowShielded]).resolved.length, 1);
  assert.equal(diffRuns([prevExtract], []).resolved.length, 1); // gone -> resolved
});
test('diff: SURFACE is ignored (not a finding)', () => {
  const d = diffRuns([], [{ outcome: 'SURFACE', class: 'exposure', title: 's' }]);
  assert.equal(d.new.length, 0);
});
test('runScheduledRetest: runner result -> drift report, headline on regression', async () => {
  const engagement = { id: 'eng-1' };
  const prev = [F({ title: 'a', outcome: OUTCOME.SHIELDED, state: 'verified-closed' })];
  const runner = async () => [F({ title: 'a', outcome: OUTCOME.PROVEN, state: 'open' })];
  const rep = await runScheduledRetest({ engagement, runner, prevFindings: prev, now: 2000 });
  assert.equal(rep.schema, RETEST_SCHEMA);
  assert.match(rep.headline, /REGRESSION \(headline\)/);
  assert.equal(rep.counts.regressions, 1);
  assert.match(rep.record.plain, /REGRESSION/);
});
test('runScheduledRetest: refuses without a runner', async () => {
  await assert.rejects(() => runScheduledRetest({ engagement: { id: 'x' } }), /runner is required/);
});
