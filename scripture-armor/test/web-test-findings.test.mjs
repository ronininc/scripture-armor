import test from 'node:test';
import assert from 'node:assert/strict';
import { compileWebTestFindings } from '../web-test-findings.mjs';

const base = { schema: 'scripture-armor.web-probe/1', url: 'https://practice.test/', finalUrl: 'https://practice.test/', durationMs: 4200, coverage: { timedOut: false, requestCapHit: false } };

test('planted bad page: the way in is named, proven and shielded findings land', () => {
  const probe = { ...base,
    requests: [
      { url: 'https://practice.test/', type: 'document', initiator: 'navigation', blocked: false, status: 200 },
      { url: 'https://practice.test/app.js', type: 'script', initiator: 'parser', blocked: false, status: 200 },
      { url: 'https://cdn.evil.test/bad.js', type: 'script', initiator: 'parser', blocked: false, status: 200 },
      { url: 'http://192.168.1.1/admin', type: 'xhr', initiator: 'script:https://cdn.evil.test/bad.js', blocked: true, blockReason: 'local-network', status: null },
    ],
    events: [
      { kind: 'data-send', url: 'https://collect.evil.test/beacon', initiator: 'script:https://cdn.evil.test/bad.js' },
      { kind: 'script-injected', url: 'https://cdn.evil.test/stage2.js', initiator: 'script:https://cdn.evil.test/bad.js' },
      { kind: 'form-submit', url: 'https://collect.evil.test/harvest', initiator: 'script:https://cdn.evil.test/bad.js' },
    ] };
  const { findings, summary } = compileWebTestFindings(probe);
  const byRule = Object.fromEntries(findings.map((f) => [f.rule, f]));
  assert.equal(byRule['web-local-network-attempt'].severity, 'critical');
  assert.equal(byRule['web-local-network-attempt'].basis, 'shielded');
  assert.equal(byRule['web-form-sends-offsite'].severity, 'critical');
  assert.equal(byRule['web-form-sends-offsite'].basis, 'observed');
  assert.equal(byRule['web-data-sent-offsite'].severity, 'high');
  assert.equal(byRule['web-script-injected-at-runtime'].severity, 'high');
  assert.equal(byRule['web-third-party-scripts'].severity, 'info');
  assert.match(byRule['web-third-party-scripts'].detail, /cdn\.evil\.test/);
  assert.deepEqual(summary.thirdPartyHosts, ['cdn.evil.test']);
  assert.deepEqual(summary.scriptsByHost['cdn.evil.test'], ['https://cdn.evil.test/bad.js']);
  assert.equal(summary.blockedCount, 1);
  assert.equal(findings[0].severity, 'critical');
});

test('clean page: own code, own host, no findings at all', () => {
  const probe = { ...base,
    requests: [
      { url: 'https://practice.test/', type: 'document', initiator: 'navigation', blocked: false, status: 200 },
      { url: 'https://practice.test/app.js', type: 'script', initiator: 'parser', blocked: false, status: 200 },
      { url: 'https://practice.test/site.css', type: 'stylesheet', initiator: 'parser', blocked: false, status: 200 },
    ],
    events: [] };
  const { findings, summary } = compileWebTestFindings(probe);
  assert.deepEqual(findings, []);
  assert.deepEqual(summary.thirdPartyHosts, []);
  assert.equal(summary.scriptsTotal, 1);
});

test('invalid probe records are refused, never graded', () => {
  assert.throws(() => compileWebTestFindings(null), /Invalid web probe record/);
  assert.throws(() => compileWebTestFindings({ schema: 'other/1', url: 'https://x.test/', requests: [], events: [] }), /Invalid web probe record/);
  assert.throws(() => compileWebTestFindings({ schema: 'scripture-armor.web-probe/1', url: 'https://x.test/', requests: null, events: [] }), /Invalid web probe record/);
});
