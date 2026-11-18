// TEST-issuer staging profile (test/staging/lb-staging.mjs), pf parse-only check and the Linux exfil demo wrapper:
// they work, they label everything TEST / STAGING / NOT PRODUCTION, and none of them can reach a production build.
// No Ghidra is configured here, so the user-supplied registration of /usr/bin/curl fails CLOSED (the real scan cannot
// run) — exactly as it must; the demo command (test/staging/demo-states.sh) passes --ghidra-home for the real scan.
import '../test/release/lib/keychain-tripwire.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const { runLbStaging, registerCurl, packagedContextReason, STAGING_LABEL } = await import('./staging/lb-staging.mjs');

test('LB staging: TEST receipt + loopback-only signed scope; out-of-scope / non-loopback refused; production refused; no tool without the gate', async () => {
  const lines = [];
  const r = await runLbStaging({ out: tmp('lb-stg-'), log: (s) => lines.push(s) });
  assert.equal(r.label, STAGING_LABEL);
  assert.ok(lines.length > 10 && lines.every((l) => l.startsWith(`[${STAGING_LABEL}]`)), 'every output line is labelled');
  const failed = r.checks.filter((c) => !c.pass).map((c) => c.id);
  assert.deepEqual(failed, [], JSON.stringify(r.checks.filter((c) => !c.pass)).slice(0, 2000));
  for (const id of ['fresh-identity-refused-no-device-key', 'test-receipt-allows-lb-in-staging', 'receipt-is-device-bound-copy-refused', 'signed-scope-names-only-the-loopback-target',
    'out-of-scope-loopback-refused', 'non-loopback-targets-refused', 'production-access-refused-issuer-key-not-provisioned', 'production-run-refused-at-entitlement', 'module-loading-launch-refused']) assert.ok(r.checks.some((c) => c.id === id && c.pass), id);
  // the user-supplied gate was NOT loosened: without a runnable scan it refuses, and nothing ran
  assert.equal(r.results.userSupplied.status, 'refused');
  assert.equal(r.results.userSupplied.scan.verdict, 'unscanned-engine-error');
  assert.equal(r.results.toolAvailable, false);
  assert.ok(r.results.inScope.steps.every((s) => s.status === 'unavailable'));
  assert.equal(r.results.inScope.fixtureHits.inScope, 0);
  assert.equal(r.results.scope.scope.allowNonLoopback, false);
  assert.match(r.results.scope.scope.targets[0], /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal(r.results.production.access.state, 'issuer-key-not-provisioned');
  const ev = JSON.parse(fs.readFileSync(r.evidenceFile, 'utf8'));
  assert.equal(ev.label, STAGING_LABEL); assert.match(ev.issuer.keyId, /^TEST-ONLY/);
  assert.doesNotMatch(JSON.stringify(ev), /PRIVATE KEY/);
});

test('LB staging: a registration made separately (--register-only, the heavy step) is read back and re-hashed, not trusted', async () => {
  const scan = tmp('lb-stg-reg-');
  const rec = await registerCurl({ out: scan });
  assert.equal(rec.status, 'refused'); // no scan engine configured here -> fail closed
  const reg = path.join(scan, 'user-supplied.json');
  const r = await runLbStaging({ out: tmp('lb-stg-'), userSuppliedRegistry: reg, log: () => {} });
  assert.deepEqual(r.checks.filter((c) => !c.pass).map((c) => c.id), []);
  assert.equal(r.results.userSupplied.status, 'refused'); assert.equal(r.results.toolAvailable, false);
  // tampering the registry to "admitted" does not help: the pin must still match the real bytes
  const j = JSON.parse(fs.readFileSync(reg, 'utf8')); j.tools.curl.status = 'admitted'; j.tools.curl.pinnedSha256 = 'f'.repeat(64); fs.writeFileSync(reg, JSON.stringify(j));
  const t = await runLbStaging({ out: tmp('lb-stg-'), userSuppliedRegistry: reg, log: () => {} });
  assert.equal(t.results.toolAvailable, false); assert.match(t.results.userSupplied.resolve.reason, /changed since registration/);
});

test('LB staging refuses to run from a packaged bundle or an .app', () => {
  const d = tmp('lb-stg-bundle-'); fs.writeFileSync(path.join(d, 'BUNDLE.json'), '{}');
  assert.match(packagedContextReason(d), /packaged Armor bundle/);
  assert.match(packagedContextReason(path.join(d, 'Example.app', 'Contents', 'Resources', 'armor')), /application bundle/);
  assert.equal(packagedContextReason(ROOT), null);
});

test('the staging harness, demo policies and exfil demo never enter a production build', async () => {
  const { packagedTreeFiles, assertNoBundleLeaks } = await import('../build-standalone.mjs');
  const fw = packagedTreeFiles('firewall');
  assert.ok(fw.length > 5 && !fw.some((f) => f.startsWith('netns/')), 'firewall/netns/* is not staged');
  for (const p of ['test/staging/lb-staging.mjs', 'test/staging/pf-parse-check.mjs', 'test/lb-test-trust.mjs']) assert.throws(() => assertNoBundleLeaks(ROOT, [{ path: p, size: 1 }]), /test, fixture or key material would ship/, p);
  // no product module can select a test issuer: none references the harness, the test anchor or its environment
  const product = [...fs.readdirSync(ROOT).filter((f) => f.endsWith('.mjs')), ...fw.map((f) => `firewall/${f}`)];
  for (const f of product) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.doesNotMatch(text, /(?:from|import\(|require\()\s*['"][^'"]*(?:lb-staging|lb-test-trust|mock-issuer|\/test\/)/, `${f} imports a test module`);
    assert.doesNotMatch(text, /(?:LB_TEST_ISSUER_KEYSET|HARNESS_TEST_KEYSET|LB_TEST_LAPSE_POLICY|HARNESS_LAPSE_POLICY)/, `${f} reads a test-issuer variable`);
  }
  const anchor = fs.readFileSync(path.join(ROOT, 'lb-trust-anchor.mjs'), 'utf8');
  assert.match(anchor, /LB_VERIFY_MODE = 'production'/); assert.match(anchor, /LB_ISSUER_KEYSET = PRODUCTION_ISSUER_KEYSET/);
});

test('pf: parse-only argv; the anchor for the baseline and the demo allowlist parses without root (macOS)', { skip: process.platform !== 'darwin' && 'pfctl is macOS-only' }, async () => {
  const { parseOnlyArgv, pfParseCheck } = await import('./staging/pf-parse-check.mjs');
  assert.deepEqual(parseOnlyArgv('/x.conf'), ['-n', '-v', '-f', '/x.conf']);
  const s = await pfParseCheck({ out: tmp('pf-stg-'), log: () => {} });
  assert.match(s.macosFirewall, /NOT ENFORCED/);
  assert.equal(s.results.length, 2);
  for (const r of s.results) { assert.equal(r.status, 'parsed', JSON.stringify(r)); assert.equal(r.loaded, false); assert.match(r.command, /^\/sbin\/pfctl -n -v -f /); }
  assert.match(fs.readFileSync(s.results[1].file, 'utf8'), /block return out quick all # armor:default-outbound/);
});

test('Linux exfil demo refuses to run outside a disposable container', () => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'firewall', 'netns', 'exfil-demo.mjs')], { encoding: 'utf8' });
  assert.equal(r.status, 2); assert.match(r.stderr, /only runs as root inside a disposable container/);
});

test('demo allowlist: default-deny outbound, only the approved sink allowed (policy decision)', async () => {
  const { demoAllowlist } = await import('../firewall/netns/demo-policies.mjs');
  const { bundledBaseline } = await import('../firewall/baseline.mjs');
  const { effectivePolicy, decide } = await import('../firewall/policy-v2.mjs');
  const eff = effectivePolicy(...Object.values((({ policy, feed }) => ({ policy, feed }))(demoAllowlist(bundledBaseline()))));
  const d = (remote, remotePort = 8080) => decide(eff, { direction: 'outbound', family: remote.includes(':') ? 6 : 4, protocol: 6, remote, remotePort, ctState: 'new' }).action;
  assert.equal(d('198.51.100.10'), 'allow'); assert.equal(d('fd00:beef::10'), 'allow');
  assert.equal(d('198.51.100.10', 443), 'block'); assert.equal(d('198.51.100.77'), 'block'); assert.equal(d('203.0.113.66'), 'block'); assert.equal(d('2001:db8::66'), 'block');
});
