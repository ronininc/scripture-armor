// Little Brother scope enforcement: device-signed scope records, refused targets before a process starts, and
// refusals MID-RUN (redirect hops, hosts reported by a tool, scope expiry). Fixtures are 127.0.0.1 only; external
// names are refused by the scope check before any DNS or network use (DNS is an injected stub where exercised).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { setupTestIssuer, provisionProfile } from './lb-test-trust.mjs';

const issuer = setupTestIssuer();
const { approveScope, verifyScope, checkTargetInScope, resolveTargetInScope, storeScope, loadScope } = await import('../lb-scope.mjs');
const { createLbEngine } = await import('../lb-engine.mjs');
const { devToolkit } = await import('../lb-toolkit.mjs');

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-scope-')));
const nowS = () => Math.floor(Date.now() / 1000);
const entitled = () => { const p = tmp(); provisionProfile(p, issuer); return p; };
const approve = (p, targets, over = {}) => approveScope({ profileDir: p, targets, purpose: 'scope test', approvedBy: 'test owner', expiresAt: nowS() + 600, ...over });
const curlToolkit = devToolkit({ curl: { path: '/usr/bin/curl', version: 'system curl (dev)', licence: 'curl' } });
const noDns = async (host) => { throw new Error(`test must not resolve ${host}`); };

async function server(handler) {
  const hits = [];
  const s = http.createServer((req, res) => { hits.push(req.url); handler(req, res); });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${s.address().port}`, hits, close: () => new Promise((r) => { s.closeAllConnections?.(); s.close(r); }) };
}

test('scope records: device-signed, bound to this install, expiring; forged/other-install/expired/unsigned records refused', () => {
  const p = entitled(); const other = entitled();
  const env = approve(p, ['http://127.0.0.1:9999']);
  const v = verifyScope(env, { profileDir: p });
  assert.equal(v.ok, true, v.reason); assert.deepEqual(v.scope.targets, ['http://127.0.0.1:9999']);
  assert.match(verifyScope(env, { profileDir: other }).reason, /does not verify for this install/);
  const tampered = { ...env, payload: Buffer.from(Buffer.from(env.payload, 'base64').toString().replace('127.0.0.1:9999', '127.0.0.1:8888')).toString('base64') };
  assert.match(verifyScope(tampered, { profileDir: p }).reason, /does not verify/);
  assert.match(verifyScope(env, { profileDir: p, now: Date.now() + 3600_000 }).reason, /expired/);
  const legacy = { schema: 'scripture-armor.lb-authorization/1', targets: ['http://127.0.0.1:9999'], purpose: 'x', approvedBy: 'x', expiresAt: new Date(Date.now() + 60000).toISOString() };
  assert.match(verifyScope(legacy, { profileDir: p }).reason, /no signed scope record/);
  assert.throws(() => approve(p, ['http://127.0.0.1:9999/admin']), /bare origin/);
  assert.throws(() => approve(p, ['http://*.example.com']), /wildcard|not a URL/);
  assert.throws(() => approve(p, ['http://127.0.0.1:9999'], { expiresAt: nowS() - 1 }), /future|invalid/);
  assert.throws(() => approve(p, ['http://127.0.0.1:9999'], { approvedBy: '' }), /who approved/);
  assert.throws(() => approveScope({ profileDir: tmp(), targets: ['http://127.0.0.1:1'], purpose: 'x', approvedBy: 'x', expiresAt: nowS() + 60 }), /no-device-key/);
  const id = storeScope(p, env); assert.deepEqual(loadScope(p, id), env); assert.equal(loadScope(p, '../etc'), null);
});

test('target rules: exact origin, loopback unless explicitly listed, every DNS answer must be in scope', async () => {
  const p = entitled();
  const s = verifyScope(approve(p, ['http://127.0.0.1:9999', 'http://fixture.test:9999', 'http://198.51.100.7']), { profileDir: p }).scope;
  assert.equal(checkTargetInScope(s, 'http://127.0.0.1:9999/x?y').ok, true);
  assert.match(checkTargetInScope(s, 'http://127.0.0.1:8888/').reason, /outside the approved scope/);
  assert.match(checkTargetInScope(s, 'https://127.0.0.1:9999/').reason, /outside the approved scope/);
  assert.match(checkTargetInScope(s, 'file:///etc/passwd').reason, /not allowed/);
  assert.match(checkTargetInScope(s, 'http://198.51.100.7/').reason, /not loopback/);
  const wide = verifyScope(approve(p, ['http://198.51.100.7'], { allowNonLoopback: true, addresses: ['198.51.100.7'] }), { profileDir: p }).scope;
  assert.equal(checkTargetInScope(wide, 'http://198.51.100.7/').ok, true, 'explicitly listed non-loopback address (checked only, never contacted)');
  const lookupTo = (...addrs) => async () => addrs.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  assert.equal((await resolveTargetInScope(s, 'http://fixture.test:9999/', { lookup: lookupTo('127.0.0.1') })).address, '127.0.0.1');
  assert.match((await resolveTargetInScope(s, 'http://fixture.test:9999/', { lookup: lookupTo('203.0.113.9') })).reason, /resolves to 203\.0\.113\.9, outside/);
  assert.match((await resolveTargetInScope(s, 'http://fixture.test:9999/', { lookup: lookupTo('127.0.0.1', '203.0.113.9') })).reason, /outside the approved scope/);
  assert.match((await resolveTargetInScope(s, 'http://example.com/', { lookup: noDns })).reason, /outside the approved scope/, 'out-of-scope names are refused before DNS');
});

test('mid-run: in-scope redirects are followed, out-of-scope redirects are refused (the other server sees nothing), out-of-scope step refused before it starts', async () => {
  const b = await server((req, res) => res.end('B'));
  const a = await server((req, res) => {
    if (req.url === '/go-same') { res.writeHead(302, { location: '/landing' }); return res.end(); }
    if (req.url === '/go-other') { res.writeHead(302, { location: `${b.origin}/` }); return res.end(); }
    if (req.url === '/go-external') { res.writeHead(301, { location: 'http://example.com/' }); return res.end(); }
    res.writeHead(200, { server: 'fixture-a' }); res.end('A');
  });
  try {
    const p = entitled(); const events = [];
    const engine = createLbEngine({ toolkit: curlToolkit, profileDir: p, scope: approve(p, [a.origin]), lookup: noDns, onEvent: (e) => events.push(e),
      context: { businessVerification: { verifiedDomains: [b.origin, 'example.com'], note: 'must never widen scope' } } });
    const r = await engine.run([
      { adapter: 'http-probe', target: a.origin, path: '/go-same' },
      { adapter: 'http-probe', target: a.origin, path: '/go-other' },
      { adapter: 'http-probe', target: a.origin, path: '/go-external' },
      { adapter: 'http-probe', target: b.origin },
    ]);
    assert.equal(r.steps[0].status, 'completed', JSON.stringify(r.steps[0]));
    assert.deepEqual(r.steps[0].findings.map((f) => f.title), ['HTTP 302', 'HTTP 200']);
    assert.deepEqual(a.hits.slice(0, 2), ['/go-same', '/landing']);
    assert.equal(r.steps[1].scopeRefusals.length, 1); assert.match(r.steps[1].findings.at(-1).title, /out-of-scope target was not followed/);
    assert.equal(r.steps[2].scopeRefusals.length, 1); assert.match(r.steps[2].scopeRefusals[0].to, /example\.com/);
    assert.equal(r.steps[3].status, 'refused'); assert.match(r.steps[3].reason, /outside the approved scope/);
    assert.equal(b.hits.length, 0, 'the out-of-scope server was never contacted, despite the "business verification"');
    assert.deepEqual(r.context, { businessVerification: { recorded: true, widensScope: false } });
    assert(events.some((e) => e.type === 'progress' && e.phase === 'redirect'));
    assert.equal(events.filter((e) => e.type === 'progress' && e.phase === 'scope-refused').length, 2);
    assert.equal(r.status, 'incomplete');
  } finally { await a.close(); await b.close(); }
});

test('mid-run: a tool reporting a host outside scope is stopped and the run aborted; later steps never start', async () => {
  const dir = tmp(); const marker = path.join(dir, 'second-ran');
  const nucleiStub = path.join(dir, 'nuclei'); fs.writeFileSync(nucleiStub, `#!${process.execPath}\nconsole.log(JSON.stringify({ 'template-id': 'stub', 'matched-at': 'http://10.9.8.7/admin', ip: '10.9.8.7', info: { name: 'stub', severity: 'high' } }));\nsetTimeout(() => {}, 20000);\n`, { mode: 0o755 });
  const curlStub = path.join(dir, 'curl'); fs.writeFileSync(curlStub, `#!${process.execPath}\nrequire('fs').writeFileSync(${JSON.stringify(marker)}, 'x');\n`, { mode: 0o755 });
  const tpl = path.join(dir, 't.yaml'); fs.writeFileSync(tpl, 'id: x\n');
  const p = entitled(); const events = [];
  const t0 = Date.now();
  const r = await createLbEngine({ toolkit: devToolkit({ nuclei: { path: nucleiStub }, curl: { path: curlStub } }), profileDir: p, scope: approve(p, ['http://127.0.0.1:9']), onEvent: (e) => events.push(e) })
    .run([{ adapter: 'nuclei', target: 'http://127.0.0.1:9', template: tpl }, { adapter: 'http-probe', target: 'http://127.0.0.1:9' }]);
  assert(Date.now() - t0 < 10000, 'the tool was killed, not waited out');
  assert.equal(r.status, 'aborted'); assert.equal(r.steps[0].status, 'aborted'); assert.equal(r.steps[0].findings.length, 0, 'the out-of-scope result is not reported as a finding');
  assert.equal(r.steps[1].status, 'cancelled'); assert.equal(fs.existsSync(marker), false);
  const err = events.find((e) => e.type === 'error'); assert.equal(err.stage, 'scope-mid-run'); assert.equal(err.code, 'out-of-scope-mid-run');
  assert.equal(events.at(-1).type, 'done'); assert.equal(events.at(-1).status, 'aborted');
});

test('scope that expires mid-run refuses the remaining steps; an engine without a valid scope refuses before any tool', async () => {
  const a = await server((req, res) => res.end('A'));
  try {
    const p = entitled(); let clock = Date.now();
    const env = approve(p, [a.origin], { expiresAt: nowS() + 120 });
    const engine = createLbEngine({ toolkit: curlToolkit, profileDir: p, scope: env, now: () => clock, onEvent: (e) => { if (e.type === 'progress' && e.phase === 'step-end') clock += 600_000; } });
    const r = await engine.run([{ adapter: 'http-probe', target: a.origin }, { adapter: 'http-probe', target: a.origin }]);
    assert.equal(r.steps[0].status, 'completed'); assert.equal(r.steps[1].status, 'refused'); assert.match(r.steps[1].reason, /expired/);
    assert.equal(a.hits.length, 1);
    const other = entitled();
    const r2 = await createLbEngine({ toolkit: curlToolkit, profileDir: other, scope: env }).run([{ adapter: 'http-probe', target: a.origin }]);
    assert.equal(r2.status, 'refused'); assert.equal(r2.refusal.stage, 'scope'); assert.equal(a.hits.length, 1);
  } finally { await a.close(); }
});
