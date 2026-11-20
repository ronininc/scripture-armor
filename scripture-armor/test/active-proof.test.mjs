import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { OUTCOME, isFinding, result, outcomeWording, withTwin, provePlugRetest, LOOP } from '../active-proof.mjs';
import { provePhpShell } from '../php-shell-module.mjs';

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

test('provePhpShell grades by observation (env-independent): vulnerable SURFACE|PROVEN, mitigated SHIELDED|SURFACE', async () => {
  const m = provePhpShell();
  const p = await m.prove(); const r = await m.retest();
  // Vulnerable twin: PROVEN if the chain wins, else SURFACE (never fabricated).
  assert.ok([OUTCOME.SURFACE, OUTCOME.PROVEN].includes(p.outcome), 'prove outcome ' + p.outcome);
  // Mitigated twin: the control holds -> SHIELDED (or SURFACE if no php seat). Never PROVEN.
  assert.ok([OUTCOME.SHIELDED, OUTCOME.SURFACE].includes(r.outcome), 'retest outcome ' + r.outcome);
  assert.notEqual(r.outcome, OUTCOME.PROVEN);
});
