// lb-module.test.mjs — Armor's canonical governed Little Brother module
// (littlebrother/lib/, the Solomon cut; provenance in LB-OWNERSHIP.md) and
// the versioned external entry point in lb-host.mjs.
//
// The module checks are the Solomon-applicable checks of the Kingmaker
// acceptance suite (stack/littlebrother/tests/run-tests.mjs), ported to
// node:test and run against Armor's copy. Kingmaker-mode checks are not
// ported: that method set is deliberately absent here (boundary law), and
// the module must refuse kingmaker mode instead — asserted below.
// FAKE TRANSPORT ONLY: fetch is patched to throw so any network attempt fails.
globalThis.fetch = () => { throw new Error('TEST VIOLATION: network access is forbidden in tests'); };

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { setupTestIssuer, provisionProfile } from './lb-test-trust.mjs';

// lb-host/2: a wired bridge needs a current Armor entitlement (TEST issuer via the test trust anchor — NOT PRODUCTION).
const issuer = setupTestIssuer();
const { armorLbModulePath, createHostLittleBrother, describeLbHost, enrichFindings, LB_HOST_INTERFACE, lbTransportDataPath, lbProfileDir } = await import('../lb-host.mjs');

const HERE = path.dirname(fileURLToPath(import.meta.url));
const LB_DIR = path.join(HERE, '..', 'littlebrother');
const { createLittleBrother } = await import(pathToFileURL(path.join(LB_DIR, 'lib', 'littlebrother.mjs')).href);
const { openAuditLog } = await import(pathToFileURL(path.join(LB_DIR, 'lib', 'audit-log.mjs')).href);

const FULL_IDS = ['phoneLookup', 'personLookup', 'breachQuery'];
const PUBLIC_IDS = ['usernameLookup', 'ipLookup', 'domainLookup', 'webRecon', 'emailFormatCheck'];
const freshAudit = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-lb-audit-')), 'audit.jsonl');
const isIso = (s) => !Number.isNaN(new Date(s).getTime());

function makeFakeTransport() {
  const calls = [];
  const canned = {
    username: ({ target }) => ({ outlet: 'fake-platforms', profiles: [{ platform: 'github', url: `https://github.com/${target}`, exists: true, displayName: 'Fake Name' }] }),
    ip: () => ({ outlet: 'fake-registry', country: 'US', asn: 'AS12345', organization: 'FakeNet' }),
    domain: () => ({ outlet: 'fake-whois', registrar: 'Fake Registrar', created: '2020-01-01' }),
    web: () => ({ outlet: 'fake-web', title: 'Fake Site', text: 'This is what the target publishes about itself.' }),
  };
  const transport = async ({ kind, target, params }) => {
    calls.push({ kind, target, params });
    if (!canned[kind]) throw new Error(`fake-transport: no canned payload for kind '${kind}'`);
    return canned[kind]({ kind, target, params });
  };
  transport.calls = calls;
  return transport;
}
const solomon = (extra = {}) => createLittleBrother({ mode: 'solomon', transport: makeFakeTransport(), auditPath: freshAudit(), ...extra });

test('in-tree copy is the Solomon cut: exactly three lib files, no full-only reference anywhere', () => {
  assert.deepEqual(fs.readdirSync(path.join(LB_DIR, 'lib')).sort(), ['audit-log.mjs', 'littlebrother.mjs', 'methods-public.mjs']);
  const forbidden = ['methods-full', 'phonelookup', 'personlookup', 'breachquery', 'createfullmethods', '__lb_full'];
  for (const name of fs.readdirSync(path.join(LB_DIR, 'lib'))) {
    const text = fs.readFileSync(path.join(LB_DIR, 'lib', name), 'utf8').toLowerCase();
    for (const needle of forbidden) assert.ok(!text.includes(needle), `${name} contains '${needle}'`);
  }
});

test('solomon: full methods absent from the object, public set present, kingmaker mode refused', async () => {
  const lb = await solomon();
  for (const id of FULL_IDS) assert.ok(!(id in lb), `${id} exists on the solomon object — boundary broken`);
  for (const id of PUBLIC_IDS) assert.equal(typeof lb[id], 'function', `${id} missing`);
  assert.equal(lb.methods.length, 5);
  const r = await lb.ipLookup('1.2.3.4');
  assert.ok(r.ok === true && r.verified === true && r.data.country === 'US');
  await assert.rejects(createLittleBrother({ mode: 'kingmaker', auditPath: freshAudit() }), /not present in this build/);
  await assert.rejects(createLittleBrother({ auditPath: freshAudit() }), /not present in this build/, 'default mode is kingmaker and must also be refused');
});

test('Armor change: no audit path means refusal, never a default inside the installed bundle', async () => {
  await assert.rejects(createLittleBrother({ mode: 'solomon', transport: makeFakeTransport() }), /auditPath \(or auditLog\) is required/);
  assert.equal(fs.existsSync(path.join(LB_DIR, 'audit')), false, 'nothing may be written beside the module');
});

test('public method returns an evidence record', async () => {
  const lb = await solomon();
  const r = await lb.usernameLookup('someuser');
  assert.equal(r.ok, true);
  assert.equal(r.source, 'littlebrother/usernameLookup');
  assert.equal(r.outlet, 'fake-platforms');
  assert.ok(isIso(r.date));
  assert.equal(r.data.profiles[0].exists, true);
  assert.equal(r.verified, true);
});

test('audit: lookups and refusals are logged, chain verifies; tampering is detected on open', async () => {
  const auditPath = freshAudit();
  const lb = await createLittleBrother({ mode: 'solomon', auditPath }); // no transport: refusal path
  await lb.webRecon('https://example.com');
  const lb2 = await createLittleBrother({ mode: 'solomon', transport: makeFakeTransport(), auditPath });
  await lb2.usernameLookup('someuser');
  assert.deepEqual(lb2.verifyAudit(), { ok: true });
  const actions = openAuditLog(auditPath).entries.map((e) => e.action);
  assert.equal(actions[0], 'genesis');
  assert.ok(actions.includes('lookup-refused'));
  assert.ok(actions.includes('lookup'));
  fs.appendFileSync(auditPath, JSON.stringify({ seq: 99, ts: 'x', actor: 'x', action: 'x', detail: 'x', meta: {}, prevHash: 'x', hash: 'x' }) + '\n');
  assert.throws(() => openAuditLog(auditPath), /persisted chain failed verification/);
});

test('no network: fake transport serves every network method; email check is local-only', async () => {
  const transport = makeFakeTransport();
  const lb = await createLittleBrother({ mode: 'solomon', transport, auditPath: freshAudit() });
  await lb.usernameLookup('u'); await lb.ipLookup('1.1.1.1'); await lb.domainLookup('example.com'); await lb.webRecon('https://example.com');
  assert.equal(transport.calls.length, 4);
  const r = await lb.emailFormatCheck('someone@mailinator.com');
  assert.ok(r.ok === true && r.data.disposable === true && r.verified === true);
  assert.equal(r.outlet, 'local-patterns');
  assert.equal(transport.calls.length, 4, 'email format check reached the transport');
  assert.equal((await lb.emailFormatCheck('not-an-email')).verified, false);
});

test('csam discipline aborts; no transport fails closed', async () => {
  const lb = await solomon();
  const r = await lb.usernameLookup('lolita video archive');
  assert.ok(r.ok === false && r.aborted === true);
  const closed = await createLittleBrother({ mode: 'solomon', auditPath: freshAudit() });
  const c = await closed.webRecon('https://example.com');
  assert.ok(c.ok === false && c.refused === true);
});

test('lb-host entry point: versioned describe, explicit module option, version on every handed-out object', async () => {
  assert.equal(LB_HOST_INTERFACE, 'scripture-armor.lb-host/2');
  const d = describeLbHost({ env: {} });
  assert.equal(d.interface, LB_HOST_INTERFACE);
  assert.equal(d.integration, 'armor-lb-integration/1');
  assert.equal(d.canonicalModule, armorLbModulePath());
  assert.equal(d.canonicalModulePresent, true);
  assert.equal(d.configuredModule, null);
  assert.deepEqual(d.publicMethods, PUBLIC_IDS);

  const identityDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-lb-host-')));
  provisionProfile(lbProfileDir(identityDir), issuer);
  fs.writeFileSync(lbTransportDataPath(identityDir), JSON.stringify({ ip: { '203.0.113.7': { country: 'Fixtureland' } } }));
  const lb = await createHostLittleBrother({ identityDir, env: {}, lbModulePath: armorLbModulePath() });
  assert.equal(lb.wired, true);
  assert.equal(lb.hostInterface, LB_HOST_INTERFACE);
  assert.ok(Object.isFrozen(lb));
  const enrichment = await enrichFindings(lb, [{ rule: 'embedded-endpoint', detail: 'embedded endpoint string: 203.0.113.7:9001' }]);
  assert.equal(enrichment.hostInterface, LB_HOST_INTERFACE);
  assert.match(enrichment.findings[0].detail, /Fixtureland/);

  const unwired = await createHostLittleBrother({ identityDir: fs.mkdtempSync(path.join(os.tmpdir(), 'armor-lb-host-')), env: {} });
  assert.equal(unwired.wired, false);
  assert.equal(unwired.hostInterface, LB_HOST_INTERFACE);
});

test('lb-host CLI: `describe` prints one JSON line carrying the interface version', async () => {
  const { stdout } = await promisify(execFile)(process.execPath, [path.join(HERE, '..', 'lb-host.mjs'), 'describe'], { env: { PATH: process.env.PATH } });
  const out = JSON.parse(stdout.trim());
  assert.equal(out.interface, LB_HOST_INTERFACE);
  assert.equal(out.canonicalModulePresent, true);
  await assert.rejects(promisify(execFile)(process.execPath, [path.join(HERE, '..', 'lb-host.mjs'), 'bogus']), (e) => e.code === 2);
});
