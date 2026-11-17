// Little Brother execution boundary — unit + wiring tests (no Docker, no external host). The real-packet proofs are
// test/lb-boundary-native.proof.mjs and test/lb-boundary-container.proof.mjs; this file checks the generated policy,
// that boundaryProven() is derived from the evidence (and only from it), and that the engine / container fallback use
// the boundary and refuse real targets without it. Native runs touch only 127.0.0.1 fixtures started here.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setupTestIssuer, provisionProfile } from './lb-test-trust.mjs';

const issuer = setupTestIssuer();
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const B = await import('../lb-exec-boundary.mjs');
const { createLbEngine } = await import('../lb-engine.mjs');
const { approveScope, verifyScope } = await import('../lb-scope.mjs');
const { devToolkit } = await import('../lb-toolkit.mjs');
const { planContainerFallback, runContainerFallback, loadFallbackImages, LB_CONTAINER_FALLBACK_LABEL } = await import('../lb-container-fallback.mjs');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'lb-xb-'));
const nowS = () => Math.floor(Date.now() / 1000);

test('sandbox profile: deny default, egress only to the given localhost ports, no DNS / mach / bind, writes only in the run dir', () => {
  const p = B.sandboxProfile({ allowPorts: [4242], runDir: '/private/tmp/x' });
  assert.match(p, /^\(version 1\)/); assert.match(p, /\(deny default\)/); assert.match(p, /\(deny mach-lookup\)/); assert.match(p, /\(deny network-bind network-inbound\)/);
  assert.match(p, /mDNSResponder/);
  assert.deepEqual(p.match(/\(allow network-outbound[^\n]*/g), ['(allow network-outbound (remote ip "localhost:4242"))']);
  assert.deepEqual(p.match(/\(allow file-write\*[^\n]*/g), ['(allow file-write* (subpath "/private/tmp/x") (literal "/dev/null") (literal "/dev/dtracehelper"))']);
  assert.throws(() => B.sandboxProfile({ allowPorts: [], runDir: '/tmp' }), /ports/);
  assert.throws(() => B.sandboxProfile({ allowPorts: [1], runDir: '/tmp/a"b' }), /not allowed/);
});

test('container egress rules: default DROP v4+v6, Docker DNS and port 53 dropped, only loopback + pins accepted', () => {
  const r = B.containerEgressRules({ pins: [{ address: '10.1.2.3', port: 443 }, { address: 'fd00::5', port: 8443 }] });
  for (const f of [r.v4, r.v6]) {
    for (const c of ['INPUT', 'FORWARD', 'OUTPUT']) assert.match(f, new RegExp(`^:${c} DROP`, 'm'));
    const accepts = f.split('\n').filter((l) => /^-A OUTPUT .*-j ACCEPT/.test(l));
    assert(accepts.every((l) => / -o lo /.test(l) || /--dport (443|8443) /.test(l) || /ipv6-icmp .*--icmpv6-type (133|135|136) .*--hl-eq 255/.test(l)), accepts.join('\n'));
    assert.match(f, /--dport 53 -j DROP/);
  }
  assert.match(r.v4, /-d 127\.0\.0\.11\/32 .* -j DROP/); assert.match(r.v4, /-d 10\.1\.2\.3\/32 -p tcp -m tcp --dport 443 /); assert.doesNotMatch(r.v4, /fd00/);
  assert.match(r.v6, /-d fd00::5\/128 -p tcp -m tcp --dport 8443 /);
  const v4only = B.containerEgressRules({ pins: [{ address: '10.1.2.3', port: 80 }] });
  assert.doesNotMatch(v4only.v6, /icmpv6/, 'no NDP allowance when nothing in scope is IPv6');
  assert.throws(() => B.containerEgressRules({ pins: [{ address: '127.0.0.1', port: 80 }] }), /loopback/);
  assert.throws(() => B.containerEgressRules({ pins: [{ address: '10.0.0.1', port: 53 }] }), /port 53/);
  assert.throws(() => B.containerEgressRules({ pins: [] }), /at least one/);
});

test('container plan: the tool never holds a capability or a mount; only the gate gets NET_ADMIN and one read-only mount', () => {
  const p = B.planContainerBoundary({ runId: 'r1', network: 'n1', gateImage: 'sha256:' + 'a'.repeat(64), toolImage: 'sha256:' + 'b'.repeat(64), rulesDir: '/tmp/g', hostPins: { 'x.test': '10.0.0.2' }, toolEntrypoint: 'nuclei', toolArgs: ['-u', 'http://x.test'], gateSleepS: 60 });
  const t = p.toolArgv;
  assert.equal(t[t.indexOf('--network') + 1], 'container:lbgate-r1');
  for (const f of ['--read-only', 'no-new-privileges', '65534:65534', '--pids-limit', '--memory', '--pull=never']) assert(t.includes(f), f);
  assert.equal(t[t.indexOf('--cap-drop') + 1], 'ALL'); assert(!t.includes('--cap-add')); assert(!t.includes('-v') && !t.includes('--mount') && !t.includes('--privileged'));
  const g = p.gateArgv;
  assert.deepEqual(g.filter((_, i) => g[i - 1] === '--cap-add'), ['NET_ADMIN', 'SETUID', 'SETGID', 'SETPCAP']);
  assert.deepEqual(g.filter((_, i) => g[i - 1] === '-v'), ['/tmp/g:/armor-gate:ro']); assert(g.includes('--read-only')); assert(g.includes('x.test:10.0.0.2'));
  assert.throws(() => B.planContainerBoundary({ runId: 'r1', network: 'n1; rm', gateImage: 'g', toolImage: 't', rulesDir: '/tmp', gateSleepS: 1 }), /simple names/);
});

function evidenceRoot(kind, mutate = (e) => e) {
  const root = tmp();
  for (const f of B.BOUNDARY_SOURCES[kind]) { fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true }); fs.copyFileSync(path.join(ROOT, f), path.join(root, f)); }
  const ev = mutate({ schema: B.LB_BOUNDARY_EVIDENCE_SCHEMA, kind, generatedAt: 'test', host: { platform: 'darwin', release: os.release() }, sourceHashes: B.boundarySourceHashes(kind, root), allPassed: true,
    cases: B.REQUIRED_CASES[kind].map((id) => ({ id, pass: true })) });
  fs.mkdirSync(path.dirname(B.evidencePath(kind, root)), { recursive: true }); fs.writeFileSync(B.evidencePath(kind, root), JSON.stringify(ev));
  return root;
}

test('boundaryProven is derived from the evidence file only: complete + passing + bound to the current source bytes', () => {
  for (const kind of ['native-darwin', 'container-linux']) {
    const ok = evidenceRoot(kind);
    assert.equal(B.boundaryProven(kind, { root: ok, platform: 'darwin' }).proven, true);
    fs.appendFileSync(path.join(ok, B.BOUNDARY_SOURCES[kind].at(-1)), '\n// edited after the proof\n');
    assert.match(B.boundaryProven(kind, { root: ok, platform: 'darwin' }).reason, /source changed since the proof ran/);
    assert.match(B.boundaryProven(kind, { root: evidenceRoot(kind, (e) => ({ ...e, cases: e.cases.slice(1) })), platform: 'darwin' }).reason, /lacks required cases/);
    assert.match(B.boundaryProven(kind, { root: evidenceRoot(kind, (e) => ({ ...e, cases: e.cases.map((c, i) => (i ? c : { ...c, pass: false })) })), platform: 'darwin' }).reason, /failing cases/);
    assert.match(B.boundaryProven(kind, { root: evidenceRoot(kind, (e) => ({ ...e, allPassed: false })), platform: 'darwin' }).reason, /failing|allPassed/);
    assert.match(B.boundaryProven(kind, { root: tmp(), platform: 'darwin' }).reason, /no boundary evidence/);
  }
  assert.match(B.boundaryProven('native-darwin', { root: evidenceRoot('native-darwin'), platform: 'darwin', release: '99.0.0' }).reason, /proven on Darwin/);
  assert.equal(B.boundaryProven('native-darwin', { root: evidenceRoot('native-darwin'), platform: 'linux' }).proven, false);
  assert.match(B.boundaryProven('native-linux').reason, /not built/);
  const live = { native: B.boundaryProven('native-darwin'), container: B.boundaryProven('container-linux') };
  process.stdout.write(`# this tree: native-darwin proven=${live.native.proven} (${live.native.reason}); container-linux proven=${live.container.proven} (${live.container.reason})\n`);
});

async function fixture() {
  const hits = [];
  const s = http.createServer((q, r) => { hits.push(q.url); r.writeHead(200, { server: 'boundary-fixture' }); r.end('IN'); });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${s.address().port}`, port: s.address().port, hits, close: () => new Promise((r) => { s.closeAllConnections?.(); s.close(r); }) };
}

test('engine (macOS): every tool runs under sandbox-exec through the scope proxy; a scope hostname is reached via its run-start pin', { skip: process.platform !== 'darwin' && 'macOS only' }, async () => {
  const fx = await fixture(); const p = tmp(); provisionProfile(p, issuer);
  try {
    const env = approveScope({ profileDir: p, targets: [fx.origin, `http://pinned.lb.test:${fx.port}`], purpose: 'boundary wiring test', approvedBy: 'test', expiresAt: nowS() + 600 });
    let lookups = 0; const lookup = async () => { lookups++; return [{ address: '127.0.0.1', family: 4 }]; };
    const r = await createLbEngine({ toolkit: devToolkit({ curl: { path: '/usr/bin/curl' } }), profileDir: p, scope: env, lookup })
      .run([{ adapter: 'http-probe', target: fx.origin }, { adapter: 'http-probe', target: `http://pinned.lb.test:${fx.port}` }]);
    assert.equal(r.status, 'completed', JSON.stringify(r.steps));
    assert.equal(r.boundary.kind, 'native-darwin'); assert.equal(r.boundary.enforced, true);
    for (const s of r.steps) { assert.equal(s.evidence.boundary.sandbox, 'sandbox-exec'); assert(s.evidence.argv.includes('-x')); assert(!s.evidence.argv.includes('--noproxy')); }
    assert.deepEqual(fx.hits, ['/', '/']); assert(r.boundary.proxyDecisions.every((d) => d.allowed));
    assert(lookups >= 1);
  } finally { await fx.close(); }
});

test('engine: a non-loopback target is refused unless the platform boundary is proven (and here it is restricted, so nothing is contacted)', async () => {
  const p = tmp(); provisionProfile(p, issuer);
  const env = approveScope({ profileDir: p, targets: ['http://198.51.100.7'], addresses: ['198.51.100.7'], allowNonLoopback: true, purpose: 'refusal test (never contacted)', approvedBy: 'test', expiresAt: nowS() + 600 });
  const marker = path.join(tmp(), 'ran'); const stub = path.join(tmp(), 'curl'); fs.writeFileSync(stub, `#!/bin/sh\ntouch ${marker}\n`, { mode: 0o755 });
  const r = await createLbEngine({ toolkit: devToolkit({ curl: { path: stub } }), profileDir: p, scope: env, restrictBoundary: () => 'test: pretend the boundary is not proven' })
    .run([{ adapter: 'http-probe', target: 'http://198.51.100.7' }]);
  assert.equal(r.steps[0].status, 'refused'); assert.match(r.steps[0].reason, /native-egress-boundary-not-proven/); assert.equal(fs.existsSync(marker), false);
  assert.equal(r.boundary.realTargetsAllowed, false);
});

test('container fallback: real targets need entitlement + signed scope + proven boundary; refusals happen before any container runtime call', async () => {
  const images = loadFallbackImages();
  const scope = { schema: 'scripture-armor.lb-scope/1', scopeId: 's', targets: ['http://10.0.0.5:8080'], addresses: ['10.0.0.5'], allowNonLoopback: true, expiresAt: nowS() + 60 };
  assert.match(planContainerFallback({ optIn: true, tool: 'nuclei', images, scope, target: 'http://10.0.0.5:8080', restrictBoundary: () => 'test' }).reason, /container-egress-scoping-not-proven/);
  assert.match(planContainerFallback({ optIn: true, tool: 'nuclei', images, target: 'http://10.0.0.5:8080' }).reason, /verified, device-signed scope/);
  assert.match(planContainerFallback({ optIn: true, tool: 'nuclei', images, scope, target: 'http://10.0.0.9:8080' }).reason, /outside the approved scope/);
  const proven = B.boundaryProven('container-linux');
  const planned = planContainerFallback({ optIn: true, tool: 'nuclei', images, scope, target: 'http://10.0.0.5:8080' });
  assert.equal(planned.ok, proven.proven, planned.reason);
  if (planned.ok) { assert.equal(planned.mode, 'bounded'); assert.equal(planned.label, LB_CONTAINER_FALLBACK_LABEL); assert.equal(planned.native, false); assert.equal(planned.argv, undefined, 'no direct docker argv for a real target'); }
  const calls = []; const exec = async (...a) => { calls.push(a); return { code: 1, stdout: '', stderr: 'not called' }; };
  const p = tmp(); provisionProfile(p, issuer);
  const env = approveScope({ profileDir: p, targets: ['http://10.0.0.5:8080'], addresses: ['10.0.0.5'], allowNonLoopback: true, purpose: 'refusal test (never contacted)', approvedBy: 'test', expiresAt: nowS() + 600 });
  const unentitled = tmp();
  assert.equal((await runContainerFallback({ optIn: true, tool: 'nuclei', profileDir: unentitled, scope: env, target: 'http://10.0.0.5:8080', exec })).stage, 'entitlement');
  assert.equal((await runContainerFallback({ optIn: true, tool: 'nuclei', profileDir: p, scope: { ...env, signature: env.signature.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) }, target: 'http://10.0.0.5:8080', exec })).stage, 'scope');
  assert.equal((await runContainerFallback({ optIn: true, tool: 'nuclei', profileDir: p, scope: env, target: 'http://10.0.0.5:8080', exec, restrictBoundary: () => 'test' })).stage, 'boundary');
  assert.equal((await runContainerFallback({ tool: 'nuclei', profileDir: p, scope: env, target: 'http://10.0.0.5:8080', exec })).stage, 'opt-in');
  assert.equal(calls.length, 0, 'no container runtime command was issued for any refused run');
  assert.equal(verifyScope(env, { profileDir: p }).ok, true);
});
