// lb-host CLI as a separate process with the REAL (production) trust anchor: the pinned production issuer key set is
// not provisioned, so a receipt from a TEST issuer is refused ('issuer-key-not-provisioned') — and no flag, extra
// argument or environment variable changes that. Launching Node with module-loading flags (the way tests swap the
// anchor) is itself refused for every command but `describe`.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createMockIssuer } from '../firewall/test/mock-issuer.mjs';
import { ensureDeviceKey } from '../firewall/enrollment.mjs';
import { storeReceipt } from '../firewall/trust.mjs';
import { approveScope, storeScope } from '../lb-scope.mjs';
import { LB_CLI_EXIT, LB_HOST_BOUNDARY_IDS, lbProfileDir, unsafeNodeLaunch } from '../lb-host.mjs';
import { LB_EVENT_SCHEMA, LB_EVENT_TYPES, LB_REPORT_SCHEMA } from '../lb-engine.mjs';
import { LB_CAPABILITY, LB_ENTITLEMENT_SCHEMA } from '../lb-entitlement.mjs';
import { LB_SCOPE_SCHEMA } from '../lb-scope.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HOST = path.join(HERE, '..', 'lb-host.mjs');
const PRELOAD = path.join(HERE, 'lb-test-trust-preload.mjs');
const issuer = createMockIssuer();
const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-cli-')));

function cli(args, { env = {}, nodeArgs = [], input } = {}) {
  return new Promise((resolve) => {
    const child = execFile(process.execPath, [...nodeArgs, HOST, ...args], { env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env } }, (error, stdout, stderr) =>
      resolve({ code: error ? error.code : 0, stdout, stderr, lines: stdout.trim() ? stdout.trim().split('\n').map((l) => JSON.parse(l)) : [] }));
    if (input !== undefined) child.stdin.end(input); else child.stdin.end();
  });
}
function testIssuedInstall() {
  const identityDir = tmp(); const p = lbProfileDir(identityDir);
  const dev = ensureDeviceKey(p); storeReceipt(p, issuer.receipt({ deviceFingerprint: dev.fingerprint }));
  const scopeId = storeScope(p, approveScope({ profileDir: p, targets: ['http://127.0.0.1:9'], purpose: 'cli test', approvedBy: 'test owner', expiresAt: Math.floor(Date.now() / 1000) + 600 }));
  const planFile = path.join(identityDir, 'plan.json'); fs.writeFileSync(planFile, JSON.stringify([{ adapter: 'http-probe', target: 'http://127.0.0.1:9' }]));
  return { identityDir, scopeId, planFile };
}

test('describe: interface /2 with the event schema, entitlement and scope presentation', async () => {
  const r = await cli(['describe']);
  assert.equal(r.code, 0); const d = r.lines[0];
  assert.equal(d.interface, 'scripture-armor.lb-host/2'); assert.equal(d.run.events, 'scripture-armor.lb-events/1'); assert.equal(d.run.report, 'scripture-armor.lb-report/2');
  assert.match(d.entitlement.lapsePolicySwitch, /LB_LAPSE_POLICY/); assert.equal(d.scope.schema, 'scripture-armor.lb-scope/1');
  assert.deepEqual({ ...LB_HOST_BOUNDARY_IDS, LB_EVENT_TYPES: [...LB_HOST_BOUNDARY_IDS.LB_EVENT_TYPES] }, { LB_CAPABILITY, LB_ENTITLEMENT_SCHEMA, LB_SCOPE_SCHEMA, LB_EVENT_SCHEMA, LB_EVENT_TYPES: [...LB_EVENT_TYPES], LB_REPORT_SCHEMA }, 'describe mirrors the boundary identifiers');
});

test('production anchor: a TEST-issuer receipt is not an entitlement (access exit 3; run refused with error+done, nothing runs)', async () => {
  const { identityDir, scopeId, planFile } = testIssuedInstall();
  const acc = await cli(['access', '--identity-dir', identityDir]);
  assert.equal(acc.code, LB_CLI_EXIT.entitlement); assert.equal(acc.lines[0].allowed, false); assert.equal(acc.lines[0].state, 'issuer-key-not-provisioned');
  assert.match(acc.lines[0].trustAnchor, /^production/); assert.equal(acc.lines[0].lapsePolicy, 'refuse-new-assessments');
  const run = await cli(['run', '--identity-dir', identityDir, '--scope-id', scopeId, '--plan', planFile]);
  assert.equal(run.code, LB_CLI_EXIT.entitlement);
  assert.deepEqual(run.lines.map((e) => e.type), ['error', 'done']);
  assert.equal(run.lines[0].stage, 'entitlement'); assert.equal(run.lines[0].code, 'entitlement-issuer-key-not-provisioned'); assert.equal(run.lines[1].status, 'refused');
});

test('flags and environment cannot skip the gate', async () => {
  const { identityDir, scopeId, planFile } = testIssuedInstall();
  const env = { SCRIPTURE_ARMOR_LB_SKIP_ENTITLEMENT: '1', SCRIPTURE_ARMOR_ENTITLED: '1', LB_TEST_ISSUER_KEYSET: JSON.stringify(issuer.keysetJson()), LB_TEST_LAPSE_POLICY: 'allow-new-assessments', NODE_ENV: 'test' };
  const run = await cli(['run', '--identity-dir', identityDir, '--scope-id', scopeId, '--plan', planFile, '--skip-entitlement', 'true', '--entitled', 'true', '--lapse-policy', 'allow-new-assessments'], { env });
  assert.equal(run.code, LB_CLI_EXIT.entitlement); assert.equal(run.lines[0].stage, 'entitlement');
  // Swapping the trust anchor needs a module-loading flag: refused on the command line and through NODE_OPTIONS.
  const viaArgv = await cli(['run', '--identity-dir', identityDir, '--scope-id', scopeId, '--plan', planFile], { env, nodeArgs: ['--import', PRELOAD] });
  assert.equal(viaArgv.code, LB_CLI_EXIT.unsafeLaunch); assert.match(viaArgv.lines[0].reason, /module-loading\/debugger flags \(--import/);
  const viaEnv = await cli(['access', '--identity-dir', identityDir], { env: { ...env, NODE_OPTIONS: `--import=${PRELOAD}` } });
  assert.equal(viaEnv.code, LB_CLI_EXIT.unsafeLaunch);
  assert.deepEqual(unsafeNodeLaunch({ execArgv: ['--max-old-space-size=256'], nodeOptions: '--no-warnings' }), null);
  assert.deepEqual(unsafeNodeLaunch({ execArgv: ['-r', 'x'], nodeOptions: '' }), ['-r']);
  assert.deepEqual(unsafeNodeLaunch({ execArgv: [], nodeOptions: '--loader ./x.mjs' }), ['--loader']);
});

test('approve-scope refuses a non-interactive caller; usage errors exit 2', async () => {
  const { identityDir } = testIssuedInstall();
  const r = await cli(['approve-scope', '--identity-dir', identityDir, '--target', 'http://127.0.0.1:9', '--purpose', 'x', '--approved-by', 'x', '--expires-in-hours', '1'], { input: 'APPROVE\n' });
  assert.equal(r.code, LB_CLI_EXIT.usage); assert.match(r.stderr, /interactive terminal/);
  assert.equal((await cli(['run'])).code, LB_CLI_EXIT.usage);
  assert.equal((await cli(['frobnicate'])).code, LB_CLI_EXIT.usage);
  assert.equal((await cli(['run', '--identity-dir', identityDir, '--scope-id', 'x', '--plan', '/nonexistent.json'])).code, LB_CLI_EXIT.usage);
});

test('a build without the boundary modules fails closed: the dashboard import graph still loads, every LB use is refused', async () => {
  const root = tmp();
  for (const f of ['lb-host.mjs', 'littlebrother-integration.mjs', 'lb-toolkit.mjs']) fs.copyFileSync(path.join(HERE, '..', f), path.join(root, f));
  const script = `const h = await import(${JSON.stringify(path.join(root, 'lb-host.mjs'))}); const a = await h.checkLbAccess({ identityDir: ${JSON.stringify(root)} }); const ev = []; const r = await h.runLbAssessment({ identityDir: ${JSON.stringify(root)}, plan: [{ adapter: 'http-probe', target: 'http://127.0.0.1:9' }], onEvent: (e) => ev.push(e.type) }); console.log(JSON.stringify({ a, r: r.status, stage: r.refusal.stage, ev }));`;
  const out = await new Promise((resolve, reject) => execFile(process.execPath, ['--input-type=module', '-e', script], (e, so, se) => (e ? reject(new Error(se)) : resolve(JSON.parse(so)))));
  assert.equal(out.a.allowed, false); assert.match(out.a.reason, /lb-boundary-missing/);
  assert.equal(out.r, 'refused'); assert.equal(out.stage, 'entitlement'); assert.deepEqual(out.ev, ['error', 'done']);
  fs.rmSync(root, { recursive: true, force: true });
});
