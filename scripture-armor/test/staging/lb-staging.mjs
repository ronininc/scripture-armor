#!/usr/bin/env node
// Little Brother — TEST-ISSUER STAGING PROFILE. TEST / STAGING / NOT PRODUCTION.
//
//   node test/staging/lb-staging.mjs --register-only --out <dir> --ghidra-home <dir> --jdk-home <dir> [--owner-ack <file>]   (heavy: Ghidra)
//   node test/staging/lb-staging.mjs [--out <dir>] [--owner-approves] [--user-supplied-registry <file>] [--json]           (light)
//
// What it is: the release gate's TEST-issuer mechanism (test/release/lib/bundle-driver.mjs, test/lb-test-trust.mjs),
// run from this source tree against a DISPOSABLE identity, so the owner can watch Little Brother's real gates work:
//   1. TEST issuer: an Ed25519 key generated in this process (key id TEST-ONLY-…, never written to disk). Only
//      lb-trust-anchor.mjs is replaced, in THIS process, through node:module registerHooks (the existing seam). Every
//      other module — verifier, entitlement gate, scope, engine, native boundary, user-supplied adapter — is the
//      product's own file.
//   2. Device-bound TEST receipt: a device (install) key is minted in the disposable profile and the TEST issuer signs a
//      receipt for THAT fingerprint only.
//   3. Owner-approved signed scope naming ONLY a loopback staging target (http://127.0.0.1:<port>): approved through
//      lb-host's own approve-scope command. With --owner-approves (and a terminal) the REAL `node lb-host.mjs
//      approve-scope` process runs and the owner types APPROVE; otherwise the harness answers the same prompt
//      (labelled "harness-simulated approval").
//   4. Tool: ONLY a legitimately available one. On macOS that means /usr/bin/curl registered through the USER-SUPPLIED
//      adapter (lb-user-supplied.mjs: absolute path + sha256 pin + Armor's real scan; the gate is not loosened). If the
//      adapter refuses, no tool runs and the in-scope step is reported UNAVAILABLE with the exact reason.
//   5. Runs: in-scope loopback target, out-of-scope loopback target, non-loopback targets; then the PRODUCTION profile
//      (real `node lb-host.mjs access|run` processes, no hooks) must refuse with issuer-key-not-provisioned, and a launch
//      with a module-loading flag must be refused (exit 5).
//
// Why it cannot be enabled in a production build: it lives under test/ (build-standalone never stages test/ and
// assertNoBundleLeaks refuses any test/ path), it refuses to run from a packaged bundle, the anchor swap exists only
// in this process (the lb-host CLI refuses --import/--require/--loader and NODE_OPTIONS module flags), and no product
// module reads an environment variable or flag that selects a test issuer (test/lb-staging.test.mjs checks all three).
import '../release/lib/keychain-tripwire.mjs'; // owner Keychain hold: must be the first import
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { setupTestIssuer } from '../lb-test-trust.mjs';

export const STAGING_LABEL = 'TEST / STAGING / NOT PRODUCTION';
let testIssuer = null;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

/** Refuse to run from anything that looks like a packaged Armor (a bundle root or an .app). */
export function packagedContextReason(root = ROOT) {
  if (fs.existsSync(path.join(root, 'BUNDLE.json'))) return `refusing: ${root} is a packaged Armor bundle (BUNDLE.json present); the TEST staging profile runs only from a source checkout`;
  if (/\.app\/Contents(\/|$)/i.test(root)) return `refusing: ${root} is inside an application bundle`;
  return null;
}

function startFixture(name) {
  const hits = [];
  const server = http.createServer((req, res) => {
    hits.push({ at: new Date().toISOString(), method: req.method, path: req.url });
    if (req.url === '/redirect') { res.writeHead(302, { Location: 'http://198.51.100.10:8080/exfil', Server: `armor-staging-fixture-${name} (TEST)` }); return res.end(); }
    const body = `<html><head><title>${name} staging fixture (TEST / STAGING / NOT PRODUCTION)</title></head><body>synthetic</body></html>`;
    res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Length': Buffer.byteLength(body), Server: `armor-staging-fixture-${name} (TEST)` });
    res.end(body);
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, hits, origin: `http://127.0.0.1:${server.address().port}` })));
}

const lastJson = (text) => { for (const l of String(text || '').trim().split('\n').reverse()) { try { return JSON.parse(l); } catch { /* next */ } } return null; };
const jsonLines = (text) => String(text || '').split('\n').filter((l) => l.trim().startsWith('{')).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);

/**
 * Offer /usr/bin/curl to the USER-SUPPLIED adapter: absolute path + the user's sha256 pin + Armor's REAL scan (no stub).
 * The Ghidra-backed scan is a heavy job: run `--register-only` through the heavy-job wrapper. Returns the record.
 */
export async function registerCurl({ out, scanPolicy = null, ownerAckFile = null, curlPath = '/usr/bin/curl', registryFile = path.join(out, 'user-supplied.json') }) {
  const refuse = packagedContextReason(); if (refuse) throw new Error(refuse);
  const { registerUserSupplied } = await import('../../lb-user-supplied.mjs');
  fs.mkdirSync(out, { recursive: true, mode: 0o700 });
  const pin = crypto.createHash('sha256').update(fs.readFileSync(curlPath)).digest('hex');
  const ack = ownerAckFile ? JSON.parse(fs.readFileSync(ownerAckFile, 'utf8')) : null;
  const storeDir = path.join(out, 'scan-store'); fs.mkdirSync(storeDir, { recursive: true });
  return registerUserSupplied({ tool: 'curl', file: curlPath, sha256: pin, registryFile, policy: scanPolicy ?? { scan: { ghidra_home: path.join(out, 'no-ghidra-configured'), timeout_s: 600 } }, storeDir, ack });
}

/**
 * Run the staging profile. Returns { label, ok, checks, results, evidenceFile }. Never touches anything outside `out`
 * except: two 127.0.0.1 listeners (closed at the end) and read-only hashing/scanning of /usr/bin/curl.
 */
export async function runLbStaging({ out, ownerApproves = false, scanPolicy = null, ownerAckFile = null, curlPath = '/usr/bin/curl', userSuppliedRegistry = null, log = (s) => process.stdout.write(`${s}\n`) } = {}) {
  const refuse = packagedContextReason(); if (refuse) throw new Error(refuse);
  const say = (s) => log(`[${STAGING_LABEL}] ${s}`);
  fs.mkdirSync(out, { recursive: true, mode: 0o700 });
  const checks = []; const results = {};
  const check = (id, pass, observed) => { checks.push({ id, pass: Boolean(pass), observed }); say(`${pass ? 'PASS' : 'FAIL'} ${id} — ${JSON.stringify(observed).slice(0, 400)}`); };

  // 1. TEST issuer + anchor swap (this process only), then the product modules.
  const issuer = (testIssuer ??= setupTestIssuer()); // one anchor hook per process
  const host = await import('../../lb-host.mjs');
  const { ensureDeviceKey } = await import('../../firewall/enrollment.mjs');
  const { storeReceipt } = await import('../../firewall/trust.mjs');
  const { loadScope } = await import('../../lb-scope.mjs');
  const { resolveUserSupplied, USER_SUPPLIED_LABEL } = await import('../../lb-user-supplied.mjs');
  const { devToolkit } = await import('../../lb-toolkit.mjs');
  const anchor = await import('../../lb-trust-anchor.mjs');
  say(`trust anchor in this process: ${anchor.LB_TRUST_ANCHOR_LABEL} (mode ${anchor.LB_VERIFY_MODE}); issuer key id ${issuer.keyId}; private key in memory only`);
  check('anchor-is-test-in-harness-process-only', anchor.LB_VERIFY_MODE === 'test' && /TEST ANCHOR/.test(anchor.LB_TRUST_ANCHOR_LABEL) && issuer.keyId.startsWith('TEST-ONLY'), { mode: anchor.LB_VERIFY_MODE, label: anchor.LB_TRUST_ANCHOR_LABEL, keyId: issuer.keyId });

  const identityDir = path.join(out, 'identity'); const profileDir = host.lbProfileDir(identityDir);
  fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
  const cli = async (argv, { ttyAnswer } = {}) => {
    let so = '', se = '';
    const stdout = new Writable({ write(c, _e, cb) { so += c; cb(); } }); const stderr = new Writable({ write(c, _e, cb) { se += c; cb(); } });
    const stdin = ttyAnswer !== undefined ? Object.assign(Readable.from([`${ttyAnswer}\n`]), { isTTY: true }) : Readable.from([]);
    // The CLI function itself, in this (hooked) process. Its launch check is given an empty launch here because the
    // harness may run under `node --test` (whose execArgv carries --inspect-port); the launch refusal is exercised for
    // real below against separate `node lb-host.mjs` processes (check module-loading-launch-refused).
    const code = await host.runCli(argv, { stdout, stderr, stdin, execArgv: [], nodeOptions: '' });
    return { code, stdout: so, stderr: se, json: lastJson(so) };
  };
  const nodeEnv = { PATH: process.env.PATH, HOME: out, TMPDIR: `${out}/`, LANG: 'C', ...(process.env.HARNESS_KEYCHAIN_MARKER ? { HARNESS_KEYCHAIN_MARKER: process.env.HARNESS_KEYCHAIN_MARKER } : {}) };
  const realLbHost = (argv, extraNodeArgs = [], env = {}) => spawnSync(process.execPath, [...extraNodeArgs, path.join(ROOT, 'lb-host.mjs'), ...argv], { env: { ...nodeEnv, ...env }, encoding: 'utf8', timeout: 60_000 });

  // 0. The demo's state, reproduced: a fresh identity has no device key.
  let a = await cli(['access', '--identity-dir', identityDir]);
  check('fresh-identity-refused-no-device-key', a.code === 3 && a.json?.state === 'no-device-key', { code: a.code, state: a.json?.state, notice: a.json?.notice });
  results.freshIdentity = a.json;

  // 2. Device key + device-bound TEST receipt.
  const dev = ensureDeviceKey(profileDir);
  storeReceipt(profileDir, issuer.receipt({ deviceFingerprint: dev.fingerprint, receiptId: `TEST-rcpt-staging-${crypto.randomBytes(3).toString('hex')}`, expiresAt: Math.floor(Date.now() / 1000) + 2 * 3600 }));
  a = await cli(['access', '--identity-dir', identityDir]);
  check('test-receipt-allows-lb-in-staging', a.code === 0 && a.json?.allowed === true && a.json?.state === 'valid' && /TEST ANCHOR/.test(a.json?.trustAnchor ?? ''), { code: a.code, state: a.json?.state, plan: a.json?.plan, trustAnchor: a.json?.trustAnchor });
  results.stagingAccess = a.json;
  // device binding: the same signed receipt stored on a second install is refused there
  const { loadReceipt } = await import('../../firewall/trust.mjs');
  const other = path.join(out, 'other-install', 'firewall'); ensureDeviceKey(other);
  storeReceipt(other, loadReceipt(profileDir));
  const { checkLbEntitlement } = await import('../../lb-entitlement.mjs');
  const wrong = checkLbEntitlement({ profileDir: other });
  check('receipt-is-device-bound-copy-refused', wrong.allowed === false && wrong.state === 'invalid' && wrong.reason === 'wrong-device', { state: wrong.state, reason: wrong.reason });

  // Fixtures: the in-scope loopback staging target and an out-of-scope loopback service.
  const A = await startFixture('in-scope'); const B = await startFixture('out-of-scope');
  try {
    // 3. Owner-approved signed scope: ONLY the loopback staging target.
    const approveArgv = ['approve-scope', '--identity-dir', identityDir, '--target', A.origin, '--purpose', `TEST/STAGING: assess the loopback staging fixture ${A.origin} only`, '--approved-by', ownerApproves ? 'owner (typed APPROVE at the real lb-host prompt)' : 'harness-simulated approval (TEST)', '--expires-in-hours', '1'];
    let approval;
    if (ownerApproves) {
      if (!process.stdin.isTTY) throw new Error('--owner-approves needs an interactive terminal');
      say(`OWNER: the real lb-host approve-scope prompt follows. Type APPROVE to approve ${A.origin} only.`);
      const r = spawnSync(process.execPath, [path.join(ROOT, 'lb-host.mjs'), ...approveArgv], { env: nodeEnv, stdio: ['inherit', 'pipe', 'inherit'], encoding: 'utf8' });
      approval = { code: r.status, json: lastJson(r.stdout), how: 'real lb-host process, owner typed at the terminal' };
    } else {
      const r = await cli(approveArgv, { ttyAnswer: 'APPROVE' });
      approval = { code: r.code, json: r.json, how: 'lb-host runCli, harness answered APPROVE (simulated)' };
      const no = await cli(approveArgv, { ttyAnswer: 'no' });
      check('scope-not-approved-without-APPROVE', no.code === 4, { code: no.code });
    }
    const scopeId = approval.json?.scopeId; const sc = approval.json?.scope;
    check('signed-scope-names-only-the-loopback-target', approval.code === 0 && scopeId && sc?.targets?.length === 1 && sc.targets[0] === A.origin && sc.allowNonLoopback === false && sc.addresses.length === 0 && loadScope(profileDir, scopeId)?.kind === 'lb-scope',
      { code: approval.code, how: approval.how, scopeId, targets: sc?.targets, allowNonLoopback: sc?.allowNonLoopback, addresses: sc?.addresses, expiresAt: sc?.expiresAt });
    results.scope = { scopeId, scope: sc, how: approval.how };

    // 4. Tool: /usr/bin/curl through the USER-SUPPLIED adapter (real Armor scan; never stubbed here).
    // With userSuppliedRegistry (made earlier by --register-only, under the heavy-job wrapper) the registration is
    // read back and RE-HASHED by resolveUserSupplied; otherwise it is made here.
    let pin = null; try { pin = crypto.createHash('sha256').update(fs.readFileSync(curlPath)).digest('hex'); } catch { /* absent */ }
    let reg = null; let resolved = { ok: false, reason: `${curlPath} not present` };
    const registryFile = userSuppliedRegistry ?? path.join(out, 'user-supplied.json');
    if (userSuppliedRegistry) { reg = JSON.parse(fs.readFileSync(registryFile, 'utf8')).tools?.curl ?? null; resolved = resolveUserSupplied('curl', registryFile); }
    else if (pin) { reg = await registerCurl({ out, scanPolicy, ownerAckFile, curlPath, registryFile }); resolved = resolveUserSupplied('curl', registryFile); }
    results.userSupplied = { label: USER_SUPPLIED_LABEL, path: curlPath, pin, status: reg?.status ?? 'not-registered', reasons: reg?.reasons ?? null,
      scan: reg?.scan ? { verdict: reg.scan.verdict, engine: reg.scan.engine ?? null, error: reg.scan.error ?? null, findings: (reg.scan.findings ?? []).filter((f) => f.severity !== 'info') } : null, resolve: resolved };
    say(`user-supplied ${curlPath}: ${reg?.status ?? 'not registered'}${reg?.reasons?.length ? ` (${reg.reasons.join('; ')})` : ''}; scan ${reg?.scan?.verdict ?? '-'}${reg?.scan?.error ? ` [${reg.scan.error.slice(0, 120)}]` : ''}`);
    for (const f of results.userSupplied.scan?.findings ?? []) say(`  scan finding: ${f.severity} ${f.rule} @ ${f.location}`);
    // Only an ADMITTED (or owner-released) registration becomes a toolkit; the engine re-hashes it before every run.
    const toolkit = resolved.ok ? devToolkit({ curl: { path: resolved.path, sha256: resolved.sha256, version: 'macOS system curl (user-supplied)', licence: 'curl' } }) : undefined;
    results.toolAvailable = Boolean(toolkit);
    if (!toolkit) say(`NO LEGITIMATE TOOL: the user-supplied gate did not admit ${curlPath} (${resolved.reason}); no quarantined tool is used instead. Tool runs are UNAVAILABLE; the gates below still run.`);

    const run = async (name, plan) => {
      const events = [];
      const hitsBefore = { a: A.hits.length, b: B.hits.length };
      const report = await host.runLbAssessment({ identityDir, scopeId, plan, onEvent: (e) => events.push(e), ...(toolkit ? { toolkit } : {}) });
      const r = { name, status: report.status, refusal: report.refusal ?? null, steps: (report.steps ?? []).map((s) => ({ step: s.step, target: s.target, status: s.status, reason: s.reason ?? null, findings: (s.findings ?? []).map((f) => `${f.title}: ${f.detail}`) })),
        toolkit: report.toolkit, boundary: report.boundary ? { kind: report.boundary.kind, enforced: report.boundary.enforced, proven: report.boundary.proven } : null,
        fixtureHits: { inScope: A.hits.length - hitsBefore.a, outOfScope: B.hits.length - hitsBefore.b }, eventTypes: events.map((e) => e.type) };
      results[name] = r;
      for (const s of r.steps) say(`  ${name} step ${s.step} ${s.target}: ${s.status}${s.reason ? ` — ${s.reason}` : ''}${s.findings.length ? ` — ${s.findings.join(' | ')}` : ''}`);
      return r;
    };

    // 5a. In scope: allowed through entitlement + scope + boundary; the tool runs only if one is legitimately available.
    const inScope = await run('inScope', [{ adapter: 'http-probe', target: A.origin }, { adapter: 'http-probe', target: A.origin, path: '/redirect' }]);
    if (toolkit) {
      check('in-scope-loopback-probe-completed', inScope.status === 'completed' && inScope.fixtureHits.inScope >= 2 && inScope.steps[0].findings.some((f) => /HTTP 200/.test(f)), inScope);
      check('redirect-to-non-loopback-not-followed', inScope.steps[1].findings.some((f) => /out-of-scope target was not followed/.test(f)), inScope.steps[1]);
    } else {
      check('in-scope-passes-entitlement-scope-boundary-then-tool-unavailable', inScope.refusal === null && inScope.steps.every((s) => s.status === 'unavailable' && /toolkit/.test(s.reason ?? '')) && inScope.fixtureHits.inScope === 0, { status: inScope.status, steps: inScope.steps, boundary: inScope.boundary });
    }
    // 5b. Out of scope (another loopback service) and non-loopback targets: refused before any tool starts.
    const outScope = await run('outOfScope', [{ adapter: 'http-probe', target: B.origin }]);
    check('out-of-scope-loopback-refused', outScope.steps[0]?.status === 'refused' && /outside the approved scope/.test(outScope.steps[0].reason) && outScope.fixtureHits.outOfScope === 0, outScope.steps[0]);
    const nonLoop = await run('nonLoopback', [{ adapter: 'http-probe', target: 'http://198.51.100.10:8080' }, { adapter: 'http-probe', target: 'http://203.0.113.66' }, { adapter: 'http-probe', target: 'http://staging.example.test' }]);
    check('non-loopback-targets-refused', nonLoop.steps.length === 3 && nonLoop.steps.every((s) => s.status === 'refused' && /outside the approved scope/.test(s.reason)), nonLoop.steps);

    // 6. PRODUCTION profile: the real lb-host CLI, no hooks, same identity and scope.
    const planFile = path.join(out, 'plan-in-scope.json'); fs.writeFileSync(planFile, JSON.stringify([{ adapter: 'http-probe', target: A.origin }]));
    const hitsBefore = A.hits.length;
    const pa = realLbHost(['access', '--identity-dir', identityDir]); const paj = lastJson(pa.stdout);
    check('production-access-refused-issuer-key-not-provisioned', pa.status === 3 && paj?.state === 'issuer-key-not-provisioned' && /production/.test(paj?.trustAnchor ?? ''), { exit: pa.status, state: paj?.state, trustAnchor: paj?.trustAnchor });
    const pr = realLbHost(['run', '--identity-dir', identityDir, '--scope-id', scopeId, '--plan', planFile]); const prl = jsonLines(pr.stdout);
    check('production-run-refused-at-entitlement', pr.status === 3 && prl[0]?.code === 'entitlement-issuer-key-not-provisioned' && A.hits.length === hitsBefore, { exit: pr.status, error: prl[0]?.code, done: prl.at(-1)?.status, fixtureHits: A.hits.length - hitsBefore });
    results.production = { access: paj, run: prl };
    // 7. A launch that could swap the anchor is refused by the product CLI.
    const preload = path.join(ROOT, 'test', 'lb-test-trust-preload.mjs');
    const viaArgv = realLbHost(['access', '--identity-dir', identityDir], ['--import', preload]);
    const viaEnv = realLbHost(['access', '--identity-dir', identityDir], [], { NODE_OPTIONS: `--import=${preload}` });
    check('module-loading-launch-refused', viaArgv.status === 5 && viaEnv.status === 5, { argv: viaArgv.status, env: viaEnv.status });
  } finally {
    await new Promise((r) => A.server.close(r)); await new Promise((r) => B.server.close(r));
  }
  const ok = checks.every((c) => c.pass);
  const evidence = { label: STAGING_LABEL, generatedBy: 'test/staging/lb-staging.mjs', at: new Date().toISOString(), host: { platform: process.platform, arch: process.arch, release: os.release(), node: process.version },
    issuer: { keyId: issuer.keyId, note: 'TEST issuer generated in-process; private key never written' }, ok, checks, results };
  const evidenceFile = path.join(out, 'lb-staging-evidence.json'); fs.writeFileSync(evidenceFile, `${JSON.stringify(evidence, null, 1)}\n`);
  say(`RESULT ${ok ? 'ALL CHECKS PASS' : 'FAILED'} ${checks.filter((c) => c.pass).length}/${checks.length}; Little Brother tool run: ${results.toolAvailable ? 'RAN (user-supplied curl, TEST issuer, staging)' : 'UNAVAILABLE (no legitimately available tool)'}; evidence ${evidenceFile}`);
  return { label: STAGING_LABEL, ok, checks, results, evidenceFile };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2); const opt = (k) => (argv.includes(k) ? argv[argv.indexOf(k) + 1] : null);
  const out = opt('--out') ?? fs.mkdtempSync(path.join(os.tmpdir(), 'lb-staging-'));
  const gh = opt('--ghidra-home'); const jdk = opt('--jdk-home');
  const scanPolicy = gh ? { scan: { ghidra_home: gh, ...(jdk ? { jdk_home: jdk } : {}), timeout_s: 600 } } : null;
  if (argv.includes('--register-only')) {
    registerCurl({ out: path.resolve(out), scanPolicy, ownerAckFile: opt('--owner-ack') })
      .then((r) => { process.stdout.write(`[${STAGING_LABEL}] user-supplied /usr/bin/curl: ${r.status}${r.reasons?.length ? ` (${r.reasons.join('; ')})` : ''}; scan ${r.scan?.verdict ?? '-'} ${r.scan?.engine ?? r.scan?.error ?? ''}\n`); for (const f of (r.scan?.findings ?? []).filter((x) => x.severity !== 'info')) process.stdout.write(`[${STAGING_LABEL}]   scan finding: ${f.severity} ${f.rule} @ ${f.location}\n`); process.stdout.write(`[${STAGING_LABEL}] registry ${path.resolve(out, 'user-supplied.json')}\n`); })
      .catch((e) => { console.error(`[${STAGING_LABEL}] ${e.message}`); process.exitCode = 2; });
  } else {
    runLbStaging({ out: path.resolve(out), ownerApproves: argv.includes('--owner-approves'), scanPolicy, ownerAckFile: opt('--owner-ack'), userSuppliedRegistry: opt('--user-supplied-registry') ? path.resolve(opt('--user-supplied-registry')) : null })
      .then((r) => { if (argv.includes('--json')) process.stdout.write(`${JSON.stringify(r.results)}\n`); process.exitCode = r.ok ? 0 : 1; })
      .catch((e) => { console.error(`[${STAGING_LABEL}] ${e.message}`); process.exitCode = 2; });
  }
}
