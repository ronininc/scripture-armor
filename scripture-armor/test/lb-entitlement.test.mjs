// Little Brother entitlement gate: Armor's signed, device-bound, offline entitlement receipt (firewall/trust.mjs)
// verified against a TEST issuer pinned through the test trust anchor (test/lb-test-trust.mjs; NOT PRODUCTION).
// Proves: entitled → the tool runs; no / forged / expired / other-install / revoked / clock-back receipts → refused
// BEFORE any tool process starts (a stub tool writes a marker file when executed); the lapse switch; that caller
// arguments cannot widen the gate; and that the gate leaves vault/firewall state alone.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { setupTestIssuer, provisionProfile } from './lb-test-trust.mjs';
import { acceptRevocationList, storeReceipt } from '../firewall/trust.mjs';
import { entitlementPermissions } from '../firewall/entitlement.mjs';

const issuer = setupTestIssuer();
const { checkLbEntitlement, lbAccessDecision, LB_LAPSE_POLICY } = await import('../lb-entitlement.mjs');
const { createLbEngine } = await import('../lb-engine.mjs');
const { approveScope } = await import('../lb-scope.mjs');
const { devToolkit } = await import('../lb-toolkit.mjs');

const HERE = path.dirname(fileURLToPath(import.meta.url));
const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-ent-')));
const nowS = () => Math.floor(Date.now() / 1000);

// A stub "curl" that records that it ran, then answers like curl -i would.
function stubCurl(dir) {
  const marker = path.join(dir, 'TOOL-RAN');
  const file = path.join(dir, 'curl-stub');
  fs.writeFileSync(file, `#!${process.execPath}\ntry { require('fs').appendFileSync(${JSON.stringify(marker)}, 'ran\\n'); } catch { /* denied inside the macOS boundary */ }\nprocess.stdout.write('HTTP/1.1 200 OK\\r\\nserver: stub\\r\\n\\r\\nok');\n`, { mode: 0o755 });
  return { marker, toolkit: devToolkit({ curl: { path: file, version: 'stub', licence: 'curl' } }) };
}
async function fixture() {
  const server = http.createServer((req, res) => { res.writeHead(200, { server: 'fixture' }); res.end('ok'); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}
const scopeFor = (profileDir, origin) => approveScope({ profileDir, targets: [origin], purpose: 'entitlement test', approvedBy: 'test owner', expiresAt: nowS() + 600 });

async function runOnce(profileDir, origin, { scope } = {}) {
  const dir = tmp(); const { marker, toolkit } = stubCurl(dir); const events = [];
  const report = await createLbEngine({ toolkit, profileDir, scope: scope ?? (fs.existsSync(path.join(profileDir, 'device-key')) ? scopeFor(profileDir, origin) : null), onEvent: (e) => events.push(e) }).run([{ adapter: 'http-probe', target: origin }]);
  // On macOS the tool runs inside the execution boundary (lb-exec-boundary.mjs), where it cannot write outside its own
  // per-run dir — so the marker file is only written off macOS; the stub's own answer in the report proves it ran.
  return { report, events, ran: fs.existsSync(marker) || (report.findings ?? []).some((f) => /server: stub/.test(f.detail ?? '')) };
}

test('entitled install: the gate allows and the tool runs', async () => {
  const p = tmp(); provisionProfile(p, issuer); const fx = await fixture();
  try {
    const d = checkLbEntitlement({ profileDir: p });
    assert.equal(d.allowed, true); assert.equal(d.state, 'valid'); assert.match(d.trustAnchor, /TEST ANCHOR/);
    const { report, ran, events } = await runOnce(p, fx.origin);
    assert.equal(ran, true); assert.equal(report.status, 'completed', JSON.stringify(report.steps));
    assert.equal(report.entitlement.allowed, true);
    assert.equal(events[0].type, 'start'); assert.equal(events.at(-1).type, 'done');
  } finally { await fx.close(); }
});

test('no receipt, no device key, forged, expired, not-yet-valid, other install, revoked, clock-back: refused before any tool runs', async () => {
  const fx = await fixture();
  const cases = [];
  try {
    { const p = tmp(); provisionProfile(p, issuer, null); cases.push(['no receipt', p, 'none']); }
    { const p = tmp(); cases.push(['no device key', p, 'no-device-key']); }
    { const p = tmp(); const dev = provisionProfile(p, issuer, null);
      storeReceipt(p, issuer.rogueSign('entitlement-receipt', { product: 'scripture-armor', account: 'x', deviceFingerprint: dev.fingerprint, plan: 'scripture-armor', issuedAt: nowS(), notBefore: nowS() - 60, expiresAt: nowS() + 86400, receiptId: 'TEST-forged', issuerKeyId: issuer.keyId, revocationEpoch: 1 }));
      cases.push(['forged (unpinned key)', p, 'invalid']); }
    { const p = tmp(); provisionProfile(p, issuer); const f = path.join(p, 'entitlement-receipt.json'); const env = JSON.parse(fs.readFileSync(f, 'utf8'));
      const body = JSON.parse(Buffer.from(env.payload, 'base64').toString()); body.body.expiresAt += 10 * 365 * 86400; env.payload = Buffer.from(JSON.stringify(body)).toString('base64'); fs.writeFileSync(f, JSON.stringify(env));
      cases.push(['tampered (extended expiry)', p, 'invalid']); }
    { const p = tmp(); provisionProfile(p, issuer, { notBefore: nowS() - 7200, expiresAt: nowS() - 3600 }); cases.push(['expired (lapsed)', p, 'lapsed']); }
    { const p = tmp(); provisionProfile(p, issuer, { notBefore: nowS() + 7200, expiresAt: nowS() + 86400 }); cases.push(['not yet valid', p, 'not-yet-valid']); }
    { const other = tmp(); const otherDev = provisionProfile(other, issuer, null); const p = tmp(); provisionProfile(p, issuer, null);
      storeReceipt(p, issuer.receipt({ deviceFingerprint: otherDev.fingerprint })); cases.push(['receipt of another install', p, 'invalid']); }
    { const p = tmp(); provisionProfile(p, issuer, { receiptId: 'TEST-rcpt-revoked' }); issuer.state.revokedReceipts.add('TEST-rcpt-revoked');
      assert.equal(acceptRevocationList(p, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' }).accepted, true); cases.push(['revoked receipt', p, 'revoked']); }
    { const p = tmp(); provisionProfile(p, issuer); fs.writeFileSync(path.join(p, 'trust-state.json'), JSON.stringify({ highWaterWallMs: Date.now() + 30 * 86400000, revocation: null }), { mode: 0o600 }); cases.push(['clock moved back', p, 'clock-back']); }
    { const p = tmp(); provisionProfile(p, issuer); fs.writeFileSync(path.join(p, 'device-key', 'MOVED-TO-VAULT.json'), '{}'); cases.push(['device key in vault', p, 'device-key-in-vault']); }
    for (const [name, p, state] of cases) {
      const d = checkLbEntitlement({ profileDir: p });
      assert.equal(d.allowed, false, name); assert.equal(d.state, state, `${name}: ${d.reason}`);
      const { report, ran, events } = await runOnce(p, fx.origin, { scope: { not: 'checked yet' } });
      assert.equal(ran, false, `${name}: no tool may run`);
      assert.equal(report.status, 'refused', name); assert.equal(report.refusal.stage, 'entitlement', name);
      assert.deepEqual(events.map((e) => e.type), ['error', 'done'], `${name}: refusal stream`);
      assert.equal(events[0].stage, 'entitlement'); assert.equal(report.steps[0].status, 'not-run');
    }
  } finally { await fx.close(); }
});

test('caller-supplied arguments cannot widen the gate (no key set / mode / lapse policy / skip inputs exist)', async () => {
  const p = tmp(); provisionProfile(p, issuer, { notBefore: nowS() - 7200, expiresAt: nowS() - 3600 });
  const d = checkLbEntitlement({ profileDir: p, lapsePolicy: 'allow-new-assessments', keyset: issuer.keyset(), mode: 'test', skip: true, allowed: true });
  assert.equal(d.allowed, false); assert.equal(d.lapsePolicy, LB_LAPSE_POLICY);
  const fx = await fixture();
  try {
    const dir = tmp(); const { marker, toolkit } = stubCurl(dir);
    const r = await createLbEngine({ toolkit, profileDir: p, scope: null, entitlement: { allowed: true }, skipEntitlement: true }).run([{ adapter: 'http-probe', target: fx.origin }]);
    assert.equal(r.status, 'refused'); assert.equal(fs.existsSync(marker), false);
    // No profile directory at all: refused, nothing created.
    const r2 = await createLbEngine({ toolkit }).run([{ adapter: 'http-probe', target: fx.origin }]);
    assert.equal(r2.status, 'refused'); assert.equal(r2.entitlement.state, 'invalid');
  } finally { await fx.close(); }
});

test('lapse switch: refuse-new-assessments (default) refuses a lapsed receipt; allow-new-assessments admits it; revoked/invalid never', () => {
  assert.equal(LB_LAPSE_POLICY, 'refuse-new-assessments', 'conservative default is the pinned value');
  const lapsed = { state: 'lapsed', reason: 'receipt-expired', receipt: { receiptId: 'r', plan: 'p', notBefore: 1, expiresAt: 2, revocationEpoch: 1 } };
  const refuse = lbAccessDecision(lapsed, { lapsePolicy: 'refuse-new-assessments' });
  assert.equal(refuse.allowed, false); assert.equal(refuse.kind, 'lapse'); assert.match(refuse.notice, /already running keep running/);
  const allow = lbAccessDecision(lapsed, { lapsePolicy: 'allow-new-assessments' });
  assert.equal(allow.allowed, true); assert.equal(allow.kind, 'lapse');
  for (const state of ['revoked', 'invalid', 'none', 'clock-back', 'issuer-key-not-provisioned', 'not-yet-valid']) {
    assert.equal(lbAccessDecision({ state }, { lapsePolicy: 'allow-new-assessments' }).allowed, false, state);
  }
  assert.equal(lbAccessDecision({ state: 'valid' }, { lapsePolicy: 'refuse-new-assessments' }).allowed, true);
  assert.throws(() => lbAccessDecision(lapsed, { lapsePolicy: 'whatever' }), /unknown LB lapse policy/);
});

test('lapse switch set to allow-new-assessments in the pinned anchor: a lapsed receipt is admitted end to end (separate process)', async () => {
  const p = tmp(); provisionProfile(p, issuer, { notBefore: nowS() - 7200, expiresAt: nowS() - 3600 });
  const script = `const m = await import(${JSON.stringify(new URL('../lb-entitlement.mjs', import.meta.url).href)}); console.log(JSON.stringify(m.checkLbEntitlement({ profileDir: ${JSON.stringify(p)} })));`;
  const env = { ...process.env, LB_TEST_ISSUER_KEYSET: JSON.stringify(issuer.keysetJson()) };
  const run = async (policy) => JSON.parse((await promisify(execFile)(process.execPath, ['--import', path.join(HERE, 'lb-test-trust-preload.mjs'), '--input-type=module', '-e', script], { env: { ...env, LB_TEST_LAPSE_POLICY: policy } })).stdout);
  const allowed = await run('allow-new-assessments');
  assert.equal(allowed.state, 'lapsed'); assert.equal(allowed.allowed, true); assert.equal(allowed.lapsePolicy, 'allow-new-assessments');
  const refused = await run('refuse-new-assessments');
  assert.equal(refused.allowed, false);
});

test('a lapse refusal is LB-only: firewall/vault state is untouched and the firewall still keeps its last verified rules', () => {
  const p = tmp(); provisionProfile(p, issuer, { notBefore: nowS() - 7200, expiresAt: nowS() - 3600 });
  fs.writeFileSync(path.join(p, 'firewall-status.json'), '{"schema":"scripture-armor.firewall-status-view/1","label":"protected"}', { mode: 0o600 });
  fs.mkdirSync(path.join(p, 'policy'), { mode: 0o700 }); fs.writeFileSync(path.join(p, 'policy', 'active.json'), '{"rules":[1]}', { mode: 0o600 });
  const snap = () => Object.fromEntries(['firewall-status.json', 'policy/active.json', 'entitlement-receipt.json', 'device-key/device-ed25519.pem'].map((f) => [f, fs.readFileSync(path.join(p, f), 'utf8')]));
  const before = snap();
  const d = checkLbEntitlement({ profileDir: p });
  assert.equal(d.allowed, false); assert.equal(d.protectionUnaffected, true);
  assert.deepEqual(snap(), before, 'the LB gate never rewrites protection state');
  const created = fs.readdirSync(p).sort();
  // F-5 (2026-11-17): the clock high-water mark / revocation state is now held in two copies (trust-state.json +
  // trust-anchor.json) so deleting one cannot reset it; both are the same shared trust state.
  assert.deepEqual(created, ['device-key', 'entitlement-receipt.json', 'firewall-status.json', 'policy', 'trust-anchor.json', 'trust-state.json'], 'only the shared clock high-water mark may be written');
  const fw = entitlementPermissions('lapsed');
  assert.equal(fw.keepLastKnownGood, true); assert.equal(fw.mayBlockAllForBilling, false);
});
