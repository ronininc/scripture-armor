import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { OUTCOME, isFinding, result, outcomeWording, withTwin, provePlugRetest, LOOP } from '../active-proof.mjs';
import { provePhpShell, cveConfigSurface, missingRaceRecord, missingApplicability, RACE_ID, CVE_ID } from '../php-shell-module.mjs';

test('isFinding: PROVEN/SHIELDED are findings, SURFACE is not', () => {
  assert.equal(isFinding(OUTCOME.PROVEN), true);
  assert.equal(isFinding(OUTCOME.SHIELDED), true);
  assert.equal(isFinding(OUTCOME.SURFACE), false);
});
test('SURFACE wording never uses finding language', () => {
  const w = outcomeWording(result(OUTCOME.SURFACE, { reason: 'not attempted' }));
  assert.match(w, /SURFACE/); assert.match(w, /NOT a finding/); assert.doesNotMatch(w, /PROVEN|extracted artifact returned/);
});

// A runnable reference twin to exercise withTwin + the loop (runtime-agnostic).
function refTwin({ vulnerable }) {
  return {
    runtime: 'node-ref', available: () => true,
    start: async () => {
      const srv = http.createServer((req, res) => { res.end(vulnerable ? 'MARKER-REF-OK' : 'blocked'); });
      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const baseUrl = 'http://127.0.0.1:' + srv.address().port;
      return { baseUrl, teardown: async () => srv.close() };
    },
  };
}
const refAttempt = (twin) => new Promise((resolve) => {
  http.get(twin.baseUrl, (res) => { let b = ''; res.on('data', (d) => b += d); res.on('end', () => {
    resolve(b.indexOf('MARKER-REF-OK') >= 0
      ? result(OUTCOME.PROVEN, { id: 'ref', receipt: 'MARKER-REF-OK echoed' })
      : result(OUTCOME.SHIELDED, { id: 'ref', control: 'ref-control' }));
  }); });
});

test('withTwin: runs the attempt against an available twin -> PROVEN by observation', async () => {
  const r = await withTwin(refTwin({ vulnerable: true }), refAttempt, { id: 'ref' });
  assert.equal(r.outcome, OUTCOME.PROVEN); assert.match(r.receipt, /MARKER-REF-OK/);
});
test('withTwin: unavailable runtime -> SURFACE (not attempted), never fabricated', async () => {
  const r = await withTwin({ runtime: 'php', available: () => false, start: async () => { throw new Error('should not start'); } }, refAttempt, { id: 'x' });
  assert.equal(r.outcome, OUTCOME.SURFACE); assert.match(r.reason, /no php runtime available/);
});

test('LOOP: PROVEN -> PLUG -> SHIELDED retest -> SHIP', async () => {
  const chain = await provePlugRetest({ id: 'loop', inserted: true,
    prove: () => withTwin(refTwin({ vulnerable: true }), refAttempt),
    plug: async () => ({ purged: ['poisoned-session'], sealed: ['config'], at: 1 }),
    retest: () => withTwin(refTwin({ vulnerable: false }), refAttempt) });
  assert.equal(chain.outcome, OUTCOME.SHIELDED); assert.equal(chain.shipped, true);
  assert.match(chain.headline, /SHIPPED/); assert.ok(chain.seal && chain.seal.digest);
  assert.equal(chain.steps.map((s) => s.step).join(','), 'PROVE,PLUG,RETEST');
});
test('LOOP: plug does NOT hold (retest still PROVEN) -> FAILURE, headline first, nothing ships', async () => {
  const chain = await provePlugRetest({ id: 'loop', inserted: true,
    prove: () => withTwin(refTwin({ vulnerable: true }), refAttempt),
    plug: async () => ({ purged: [], sealed: [], at: 1 }),
    retest: () => withTwin(refTwin({ vulnerable: true }), refAttempt) }); // still vulnerable
  assert.equal(chain.outcome, LOOP.FAILURE); assert.equal(chain.shipped, false);
  assert.match(chain.headline, /FAILURE.*did NOT hold.*not a fix/);
});
test('LOOP: PROVEN on EXTERNAL (not inserted) -> proof only, no plug, no ship', async () => {
  const chain = await provePlugRetest({ id: 'loop', inserted: false,
    prove: () => withTwin(refTwin({ vulnerable: true }), refAttempt), plug: async () => ({}), retest: async () => result(OUTCOME.SHIELDED, {}) });
  assert.equal(chain.outcome, OUTCOME.PROVEN); assert.equal(chain.shipped, false);
  assert.match(chain.headline, /EXTERNAL.*proof \+ proposed fix only/);
  assert.equal(chain.steps.map((s) => s.step).join(','), 'PROVE');
});
test('LOOP: SURFACE-first -> no plug, not a finding', async () => {
  const chain = await provePlugRetest({ id: 'loop', inserted: true,
    prove: async () => result(OUTCOME.SURFACE, { reason: 'no twin here' }), plug: async () => ({}), retest: async () => result(OUTCOME.SHIELDED, {}) });
  assert.equal(chain.outcome, OUTCOME.SURFACE); assert.equal(chain.shipped, false);
  assert.equal(chain.steps.length, 1);
});

test('provePhpShell grades by observation (env-independent): vulnerable SURFACE|PROVEN, mitigated SHIELDED|SURFACE; race id is the race, not the CVE', async () => {
  const m = provePhpShell();
  const p = await m.prove(); const r = await m.retest();
  // Vulnerable twin: PROVEN if the chain wins, else SURFACE (never fabricated).
  assert.ok([OUTCOME.SURFACE, OUTCOME.PROVEN].includes(p.outcome), 'prove outcome ' + p.outcome);
  assert.equal(p.id, RACE_ID);
  // Mitigated twin: the control holds -> SHIELDED (or SURFACE if no php seat). Never PROVEN.
  assert.ok([OUTCOME.SHIELDED, OUTCOME.SURFACE].includes(r.outcome), 'retest outcome ' + r.outcome);
  assert.notEqual(r.outcome, OUTCOME.PROVEN);
});

test('race and CVE are two separate entries (owner 2026-11-21): distinct ids, the CVE is never a finding', () => {
  assert.notEqual(RACE_ID, CVE_ID);
  assert.match(RACE_ID, /upload-progress-race/);
  assert.match(CVE_ID, /CVE-2026-115560/);
  const cve = cveConfigSurface();
  assert.equal(cve.outcome, OUTCOME.SURFACE);
  assert.equal(cve.finding, false);
  // applicability: all four conditions present and explicitly unchecked (null) on this twin
  assert.deepEqual(Object.keys(cve.applicability).sort(), ['phpBelowFixedBuild', 'serializerMismatchWriteThenReadUnderPhp', 'uploadProgressEnabled', 'usableGadgetChain'].sort());
  assert.ok(Object.values(cve.applicability).every((v) => v === null));
  assert.match(cve.reason, /applicability UNVERIFIED/);
  assert.match(cve.reason, /8\.2\.36 \/ 8\.3\.37 \/ 8\.4\.28 \/ 8\.5\.13/);
});

test('template rule — an inconclusive race surface is withheld without its run record; the complete record passes', async () => {
  // A SURFACE that CLAIMS the race ran but carries no evidence is blocked.
  const bare = result(OUTCOME.SURFACE, { id: RACE_ID, reason: 'the race did not win; INCONCLUSIVE' });
  assert.match(missingRaceRecord(bare), /without its run record/);
  // Missing even one required field is blocked.
  const partial = result(OUTCOME.SURFACE, { id: RACE_ID, reason: 'did not win', evidence: { attempts: 3, windowMs: 100, twinPhpVersion: '8.3.1', uploadProgressEnabled: '1' } });
  assert.match(missingRaceRecord(partial), /missing run-record fields/);
  // A not-attempted surface (no seat) is allowed without a run record — it never claims the race ran.
  const notRun = result(OUTCOME.SURFACE, { id: RACE_ID, reason: 'no php runtime available on this seat — active proof not attempted' });
  assert.equal(missingRaceRecord(notRun), null);
  // The real prove() SURFACE (when it does not win) carries the full record.
  const p = await provePhpShell().prove();
  if (p.outcome === OUTCOME.SURFACE && /did not win|inconclusive/i.test(p.reason)) {
    assert.equal(missingRaceRecord(p), null, 'real inconclusive race must carry its record: ' + JSON.stringify(p.evidence));
    for (const k of ['attempts', 'windowMs', 'twinPhpVersion', 'uploadProgressEnabled', 'uploadProgressCleanup', 'includeReachesSessionWithUserPath']) assert.ok(k in p.evidence, 'missing ' + k);
  }
});

test('template rule — the CVE is cited only with its applicability object present', () => {
  assert.equal(missingApplicability(cveConfigSurface()), null);
  assert.match(missingApplicability(result(OUTCOME.SURFACE, { id: CVE_ID, reason: 'x' })), /without its applicability/);
});
