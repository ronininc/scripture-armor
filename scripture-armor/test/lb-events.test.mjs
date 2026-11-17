// Little Brother progress stream (scripture-armor.lb-events/1) from REAL tool runs: /usr/bin/curl and the developer
// machine's nuclei (dev toolkit, labelled NOT packaged) against a 127.0.0.1 fixture only. Checks the envelope, the
// order, that counts are the tools' own (nuclei's JSON stats) and that no percentage is ever invented.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { setupTestIssuer, provisionProfile } from './lb-test-trust.mjs';

const issuer = setupTestIssuer();
const { LB_EVENT_SCHEMA, LB_EVENT_TYPES } = await import('../lb-engine.mjs');
const { runLbAssessment, approveLbScope, runCli, lbProfileDir, LB_HOST_INTERFACE } = await import('../lb-host.mjs');
const { devToolkit } = await import('../lb-toolkit.mjs');

const NUCLEI = '/opt/homebrew/bin/nuclei';
const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-events-')));
const nowS = () => Math.floor(Date.now() / 1000);
const TEMPLATE = `id: fixture-exposed-env\ninfo:\n  name: Exposed .env file (fixture)\n  author: scripture-armor-test\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/.env"\n      - "{{BaseURL}}/slow-a"\n      - "{{BaseURL}}/slow-b"\n    matchers:\n      - type: word\n        words:\n          - "DB_PASSWORD="\n`;

async function fixture() {
  const s = http.createServer((req, res) => setTimeout(() => {
    if (req.url === '/.env') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('DB_PASSWORD=synthetic-fixture-value\n'); }
    res.writeHead(200, { 'x-powered-by': 'FixtureApp/1.0' }); res.end('<h1>fixture</h1>');
  }, req.url.startsWith('/slow') ? 700 : 0));
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${s.address().port}`, close: () => new Promise((r) => { s.closeAllConnections?.(); s.close(r); }) };
}
function identity() {
  const identityDir = tmp(); provisionProfile(lbProfileDir(identityDir), issuer);
  return identityDir;
}
const hasKey = (o, k) => o && typeof o === 'object' && (Object.hasOwn(o, k) || Object.values(o).some((v) => hasKey(v, k)));

function assertEnvelope(events, runId) {
  assert(events.length >= 2);
  events.forEach((e, i) => {
    assert.equal(e.schema, LB_EVENT_SCHEMA); assert.equal(e.runId, runId); assert.equal(e.seq, i + 1);
    assert(LB_EVENT_TYPES.includes(e.type), e.type); assert(!Number.isNaN(Date.parse(e.at)));
    assert.equal(hasKey(e, 'percent'), false, 'no event carries a percentage');
  });
  assert.equal(events.at(-1).type, 'done'); assert.equal(events.filter((e) => e.type === 'done').length, 1);
}

test('real curl + nuclei run: start → step progress / output / findings / tool-stats → done, with the tools\' own counts', { skip: !fs.existsSync(NUCLEI) && 'nuclei not installed on this Mac' }, async () => {
  const fx = await fixture(); const identityDir = identity(); const dir = tmp();
  try {
    fs.writeFileSync(path.join(dir, 'fixture.yaml'), TEMPLATE);
    const { scopeId } = await approveLbScope({ identityDir, targets: [fx.origin], purpose: 'event stream test', approvedBy: 'test owner', expiresAt: nowS() + 600 });
    const events = [];
    const toolkit = devToolkit({ curl: { path: '/usr/bin/curl', version: 'system curl (dev)', licence: 'curl' }, nuclei: { path: NUCLEI, version: 'nuclei 3.11.1 (Homebrew, dev)', licence: 'MIT' } });
    const report = await runLbAssessment({ identityDir, scopeId, toolkit, onEvent: (e) => events.push(e), plan: [
      { adapter: 'http-probe', target: fx.origin },
      { adapter: 'nuclei', target: fx.origin, template: path.join(dir, 'fixture.yaml') },
    ] });
    assert.equal(report.interface, LB_HOST_INTERFACE); assert.equal(report.status, 'completed', JSON.stringify(report.steps.map((s) => [s.status, s.reason])));
    assertEnvelope(events, report.runId);
    const start = events[0];
    assert.equal(start.type, 'start'); assert.equal(start.stepsTotal, 2); assert.equal(start.entitlement.allowed, true); assert.equal(start.scope.scopeId, scopeId);
    assert.equal(start.toolkit.label, 'DEV MODE — NOT packaged');
    const prog = events.filter((e) => e.type === 'progress');
    assert.deepEqual(prog.filter((e) => ['step-start', 'step-end'].includes(e.phase)).map((e) => `${e.phase}:${e.step}:${e.stepsCompleted}`),
      ['step-start:1:0', 'step-end:1:1', 'step-start:2:1', 'step-end:2:2']);
    const stats = prog.filter((e) => e.phase === 'tool-stats');
    assert(stats.length >= 1, 'nuclei reported its own request counts');
    for (const s of stats) { assert.equal(s.tool, 'nuclei'); assert.equal(s.counts.total, 3); assert(Number.isInteger(s.counts.requests) && s.counts.requests <= s.counts.total); }
    assert.equal(stats.at(-1).counts.requests, 3); assert.equal(stats.at(-1).counts.matched, 1);
    const findings = events.filter((e) => e.type === 'finding');
    assert.equal(findings.length, report.findings.length); assert.equal(events.at(-1).findings, report.findings.length);
    assert(findings.some((e) => e.step === 1 && /HTTP 200/.test(e.finding.title)));
    assert(findings.some((e) => e.step === 2 && e.finding.severity === 'high' && /Exposed \.env/.test(e.finding.title)));
    assert(events.some((e) => e.type === 'output' && e.tool === 'curl' && /x-powered-by: FixtureApp/i.test(e.line)));
    const done = events.at(-1); assert.equal(done.status, 'completed'); assert.equal(done.stepsCompleted, 2); assert.equal(done.stepsTotal, 2);
    process.stdout.write(`# events: ${events.length} (${LB_EVENT_TYPES.map((t) => `${t}=${events.filter((e) => e.type === t).length}`).join(' ')}); last nuclei stats ${JSON.stringify(stats.at(-1).counts)}\n`);
  } finally { await fx.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('cancel through AbortSignal: the running tool is killed, the stream ends with done:cancelled', async () => {
  const slow = http.createServer(() => {}); await new Promise((r) => slow.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${slow.address().port}`; const identityDir = identity();
  try {
    const { scopeId } = await approveLbScope({ identityDir, targets: [origin], purpose: 'cancel test', approvedBy: 'test owner', expiresAt: nowS() + 600 });
    const ac = new AbortController(); const events = [];
    const p = runLbAssessment({ identityDir, scopeId, signal: ac.signal, toolkit: devToolkit({ curl: { path: '/usr/bin/curl' } }), onEvent: (e) => { events.push(e); if (e.type === 'progress' && e.phase === 'step-start') setTimeout(() => ac.abort(), 300); },
      plan: [{ adapter: 'http-probe', target: origin }, { adapter: 'http-probe', target: origin }] });
    const r = await p;
    assert.equal(r.status, 'cancelled'); assert.equal(r.steps[1].status, 'cancelled');
    assertEnvelope(events, r.runId); assert.equal(events.at(-1).status, 'cancelled');
  } finally { slow.closeAllConnections?.(); slow.close(); }
});

test('CLI run (in-process runCli): NDJSON lb-events/1 on stdout; packaged toolkit absent in a source tree is reported, not faked', async () => {
  const identityDir = identity(); const dir = tmp();
  const { scopeId } = await approveLbScope({ identityDir, targets: ['http://127.0.0.1:9'], purpose: 'cli test', approvedBy: 'test owner', expiresAt: nowS() + 600 });
  const planFile = path.join(dir, 'plan.json'); fs.writeFileSync(planFile, JSON.stringify({ plan: [{ adapter: 'http-probe', target: 'http://127.0.0.1:9' }] }));
  let out = ''; const stdout = new Writable({ write(c, _e, cb) { out += c; cb(); } });
  const code = await runCli(['run', '--identity-dir', identityDir, '--scope-id', scopeId, '--plan', planFile], { stdout, stderr: stdout, execArgv: [], nodeOptions: '' });
  const events = out.trim().split('\n').map((l) => JSON.parse(l));
  assertEnvelope(events, events[0].runId);
  assert.deepEqual(events.map((e) => e.type), ['start', 'progress', 'progress', 'done']);
  assert.equal(events[2].status, 'unavailable'); assert.match(events[2].reason, /no verified Little Brother toolkit \(refused: BUNDLE.json missing/);
  assert.equal(code, 1);
  // Entitlement view as Kingmaker sees it:
  let acc = ''; const s2 = new Writable({ write(c, _e, cb) { acc += c; cb(); } });
  assert.equal(await runCli(['access', '--identity-dir', identityDir], { stdout: s2, execArgv: [], nodeOptions: '' }), 0);
  assert.equal(JSON.parse(acc).allowed, true);
  fs.rmSync(dir, { recursive: true, force: true });
});
