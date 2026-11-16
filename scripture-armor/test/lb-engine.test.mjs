// Little Brother engine on this Mac, NATIVE (no Docker): curl + nuclei coordinated against an isolated, explicitly
// authorized local fixture. The binaries are the developer machine's (Homebrew/system) and are labelled as such —
// this does NOT prove execution from a packaged Armor, which needs a signed build.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkScope, createLbEngine } from '../lb-engine.mjs';
import { devToolkit } from '../lb-toolkit.mjs';

const NUCLEI = '/opt/homebrew/bin/nuclei';
const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const toolkit = devToolkit({
  curl: { path: '/usr/bin/curl', sha256: sha('/usr/bin/curl'), version: execFileSync('/usr/bin/curl', ['--version'], { encoding: 'utf8' }).split('\n')[0], licence: 'curl' },
  ...(existsSync(NUCLEI) ? { nuclei: { path: NUCLEI, version: 'nuclei 3.11.1', licence: 'MIT' } } : {}),
});
const withTools = (tools) => ({ ...toolkit, tools });

async function fixture({ slow = false } = {}) {
  const server = http.createServer((req, res) => {
    if (slow) return setTimeout(() => res.end('late'), 20000);
    if (req.url === '/.env') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('DB_PASSWORD=synthetic-fixture-value\n'); }
    res.writeHead(200, { 'x-powered-by': 'FixtureApp/1.0', 'content-type': 'text/html' }); res.end('<h1>fixture</h1>');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}
const auth = (origin, over = {}) => ({ schema: 'scripture-armor.lb-authorization/1', targets: [origin], purpose: 'synthetic fixture test', approvedBy: 'test owner', expiresAt: new Date(Date.now() + 600000).toISOString(), ...over });
const TEMPLATE = `id: fixture-exposed-env\ninfo:\n  name: Exposed .env file (fixture)\n  author: scripture-armor-test\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/.env"\n    matchers:\n      - type: word\n        words:\n          - "DB_PASSWORD="\n`;

test('scope: out-of-scope, non-loopback, expired and unsigned-off authorizations are refused before anything runs', () => {
  const a = auth('http://127.0.0.1:9999');
  assert.equal(checkScope(a, 'http://127.0.0.1:9999/x').ok, true);
  assert.match(checkScope(a, 'http://127.0.0.1:8888/').reason, /outside the authorized scope/);
  assert.match(checkScope(auth('http://example.com'), 'http://example.com/').reason, /not loopback/);
  assert.match(checkScope(auth('http://127.0.0.1:9999', { expiresAt: '2020-01-01T00:00:00Z' }), 'http://127.0.0.1:9999/').reason, /expired/);
  assert.match(checkScope({ ...a, approvedBy: '' }, 'http://127.0.0.1:9999/').reason, /who approved/);
});

test('coordinated native run (curl + nuclei) against the authorized fixture: combined findings + per-binary evidence; out-of-scope step refused', { skip: !existsSync(NUCLEI) && 'nuclei not installed' }, async () => {
  const fx = await fixture(); const dir = mkdtempSync(join(tmpdir(), 'lb-engine-'));
  try {
    writeFileSync(join(dir, 'fixture-env.yaml'), TEMPLATE);
    const live = []; const engine = createLbEngine({ toolkit, authorization: auth(fx.origin), onOutput: (t, s, l) => live.push(`${t}:${s}:${l}`) });
    const report = await engine.run([
      { adapter: 'http-probe', target: fx.origin },
      { adapter: 'nuclei', target: fx.origin, template: join(dir, 'fixture-env.yaml'), home: dir },
      { adapter: 'http-probe', target: 'http://127.0.0.1:1' },
    ]);
    writeFileSync(join(dir, 'report.json'), JSON.stringify(report, null, 2));
    assert.equal(report.steps[0].status, 'completed'); assert.match(report.findings[0].detail, /x-powered-by: FixtureApp\/1.0/i);
    assert.equal(report.steps[1].status, 'completed', JSON.stringify(report.steps[1]));
    assert(report.findings.some((f) => f.tool === 'nuclei' && f.severity === 'high' && /Exposed \.env/.test(f.title)), JSON.stringify(report.findings));
    assert.equal(report.steps[2].status, 'refused'); assert.match(report.steps[2].reason, /outside the authorized scope/);
    assert.equal(report.status, 'incomplete', 'a refused step keeps the run from claiming completion');
    for (const s of report.steps.slice(0, 2)) { assert.match(s.evidence.sha256, /^[a-f0-9]{64}$/); assert.match(s.evidence.source, /NOT packaged/); assert.equal(s.evidence.mode, 'dev'); }
    assert.equal(report.toolkit.packaged, false); assert.match(report.toolkit.label, /DEV MODE — NOT packaged/);
    process.stdout.write(`# evidence: ${JSON.stringify(report.steps.slice(0, 2).map((s) => ({ binary: s.evidence.binary, sha256: s.evidence.sha256.slice(0, 16), argv: s.evidence.argv, exit: s.evidence.exitCode, ms: s.evidence.ms })))}\n`);
  } finally { await fx.close(); rmSync(dir, { recursive: true, force: true }); }
});

test('a pin mismatch refuses the tool; cancellation mid-step kills it and marks the run cancelled', async () => {
  const fx = await fixture({ slow: true });
  try {
    const bad = createLbEngine({ toolkit: withTools({ curl: { ...toolkit.tools.curl, sha256: 'f'.repeat(64) } }), authorization: auth(fx.origin) });
    assert.match((await bad.run([{ adapter: 'http-probe', target: fx.origin }])).steps[0].reason, /does not match its pin/);
    const engine = createLbEngine({ toolkit: withTools({ curl: { ...toolkit.tools.curl } }), authorization: auth(fx.origin) });
    const p = engine.run([{ adapter: 'http-probe', target: fx.origin }, { adapter: 'http-probe', target: fx.origin }]);
    setTimeout(() => engine.cancel(), 500);
    const r = await p;
    assert.equal(r.status, 'cancelled'); assert.equal(r.steps[0].status, 'cancelled'); assert.equal(r.steps[1].status, 'cancelled');
    assert(r.steps[0].evidence.ms < 5000, 'killed well before curl\'s own 5 s timeout');
  } finally { await fx.close(); }
});
