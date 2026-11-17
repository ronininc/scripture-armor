// lb-host.mjs — host wiring for the Little Brother bridge
// (littlebrother-integration.mjs), per INTEGRATION-NOTE-item-09-10.md
// Part A. The bridge ships inert by design: it loads only when the host
// names a module, injects a transport, and scopes the audit log. This
// module is that host side — the dashboard constructs the bridge
// through here and nowhere else.
//
// Configuration, following the tree's existing conventions:
//   * SCRIPTURE_ARMOR_LB_MODULE (the one env name the bridge itself
//     designates, read via its own lbModulePathFromEnv) names the
//     installed Little Brother module. Unset = the bridge returns its
//     named not-wired refusal object and Armor behaves exactly as it
//     did before this wiring existed: no enrichment, no audit file,
//     no behavior change.
//   * State is identity-dir-scoped, like the dashboard feed and the
//     device audit: the LB hash-chained audit log lives at
//     <identityDir>/littlebrother-audit.jsonl (LB owns the chain; this
//     host only names the path), and the local transport's data file
//     lives at <identityDir>/littlebrother-transport.json.
//
// Transport: LB ships no network code and the integration note leaves
// the transport decision to the host. Armor's host transport is a
// LOCAL FILE transport — it answers the bridge's documented transport
// calls ({ kind, target, params }) from a host-maintained JSON dataset
// of public-source records in the identity dir, and adds no network
// code of its own. Dataset shape, keyed by kind then target:
//   { "domain":   { "example.com":   { registrar, created, expires,
//                                      nameservers, status } },
//     "ip":       { "203.0.113.7":   { country, region, city, asn,
//                                      organization, reputation } },
//     "username": { "some-name":     { profiles: [{ platform, url,
//                                      exists, displayName }] } },
//     "web":      { "https://…":     { title, text } } }
// A missing dataset file fails closed: the transport throws and every
// network method returns LB's fail-closed refusal (which LB still
// audit-logs). An unknown target returns an empty payload, which the
// methods report as unverified evidence — never as fact.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createArmorLittleBrother, lbModulePathFromEnv, LB_INTEGRATION_VERSION } from './littlebrother-integration.mjs';
import { LB_TOOLKIT_MANIFEST, LB_TOOLKIT_SCHEMA, loadPackagedToolkit } from './lb-toolkit.mjs';

// The access boundary (entitlement, scope, engine) is loaded on first use, not at import: dashboard.mjs imports this
// file, and a bundle that does not (yet) ship lb-entitlement.mjs / lb-scope.mjs / lb-trust-anchor.mjs / firewall/*
// must still open its dashboard. Such a bundle FAILS CLOSED: every LB lookup and run is refused by name.
let boundary = null;
async function loadBoundary() {
  boundary ??= Promise.all([import('./lb-entitlement.mjs'), import('./lb-scope.mjs'), import('./lb-engine.mjs')])
    .then(([ent, scope, engine]) => ({ ok: true, ent, scope, engine }))
    .catch((error) => ({ ok: false, reason: `lb-boundary-missing: Little Brother's entitlement/scope modules are not in this build (${String(error?.message || error).slice(0, 160)})` }));
  return boundary;
}
// Mirrors of the boundary's identifiers for the read-only describe (asserted equal in test/lb-host-cli.test.mjs).
const LB_CAPABILITY = 'scripture-armor.little-brother';
const LB_ENTITLEMENT_SCHEMA = 'scripture-armor.lb-entitlement/1';
const LB_SCOPE_SCHEMA = 'scripture-armor.lb-scope/1';
const LB_EVENT_SCHEMA = 'scripture-armor.lb-events/1';
const LB_EVENT_TYPES = Object.freeze(['start', 'progress', 'output', 'finding', 'done', 'error']);
const LB_REPORT_SCHEMA = 'scripture-armor.lb-report/2';
export const LB_HOST_BOUNDARY_IDS = Object.freeze({ LB_CAPABILITY, LB_ENTITLEMENT_SCHEMA, LB_SCOPE_SCHEMA, LB_EVENT_SCHEMA, LB_EVENT_TYPES, LB_REPORT_SCHEMA });

// External entry point (owner decision 2026-11-16: Scripture Armor is the
// single owner of Little Brother; Kingmaker calls the installed Armor
// capability instead of bundling its own copy). This file is that entry
// point. Its interface is versioned by LB_HOST_INTERFACE and documented in
// LB-OWNERSHIP.md; a breaking change bumps the trailing number. Every
// object this module hands out carries the version so a caller can refuse
// an interface it does not understand.
//
// /2 (2026-11-17): Armor's paid-capability boundary. Every entry point that
// runs a tool or returns findings verifies the install's Armor entitlement
// (lb-entitlement.mjs) and runs only inside an approved, device-signed scope
// record (lb-scope.mjs). Tool runs stream versioned events
// (scripture-armor.lb-events/1). Nothing a caller passes — argument, flag or
// environment variable — skips either check.
export const LB_HOST_INTERFACE = 'scripture-armor.lb-host/2';
export const LB_PUBLIC_METHODS = Object.freeze(['usernameLookup', 'ipLookup', 'domainLookup', 'webRecon', 'emailFormatCheck']);

/** Absolute path of Armor's canonical governed LB module (Solomon cut), inside this tree or bundle. */
export function armorLbModulePath() {
  return fileURLToPath(new URL('./littlebrother/lib/littlebrother.mjs', import.meta.url));
}

/** The Armor tree/bundle this module was loaded from (the directory holding BUNDLE.json in a packaged build). */
export function armorBundleRoot() {
  return path.dirname(fileURLToPath(import.meta.url));
}

/** Armor's per-install trust profile (device key, entitlement receipt, clock high-water mark, approved LB scopes). */
export function lbProfileDir(identityDir) {
  return path.join(identityDir, 'firewall');
}

/**
 * Read-only description of this Armor's LB capability for an external
 * caller. Never loads the module, never writes, never runs a tool.
 */
export function describeLbHost({ env = process.env } = {}) {
  const canonicalModule = armorLbModulePath();
  return {
    interface: LB_HOST_INTERFACE,
    integration: LB_INTEGRATION_VERSION,
    canonicalModule,
    canonicalModulePresent: fs.existsSync(canonicalModule),
    configuredModule: lbModulePathFromEnv(env),
    build: 'solomon',
    publicMethods: [...LB_PUBLIC_METHODS],
    capability: LB_CAPABILITY,
    entitlement: { schema: LB_ENTITLEMENT_SCHEMA, verifier: 'firewall/trust.mjs verifyReceipt (signed, device-bound, pinned issuer key set in lb-trust-anchor.mjs)', lapsePolicySwitch: 'lb-trust-anchor.mjs LB_LAPSE_POLICY', cli: 'node lb-host.mjs access --identity-dir <dir>' },
    scope: { schema: LB_SCOPE_SCHEMA, approval: 'device-signed record stored in <identityDir>/firewall/lb-scopes/<scopeId>.json', cli: 'node lb-host.mjs approve-scope … (interactive TTY only)' },
    run: { cli: 'node lb-host.mjs run --identity-dir <dir> --scope-id <id> --plan <file|->', events: LB_EVENT_SCHEMA, eventTypes: [...LB_EVENT_TYPES], report: LB_REPORT_SCHEMA },
    nativeToolkit: { schema: LB_TOOLKIT_SCHEMA, manifest: LB_TOOLKIT_MANIFEST, entry: 'lb-host.mjs#runLbAssessment (lb-engine.mjs#createPackagedLbEngine underneath)' },
  };
}

export function lbAuditPath(identityDir) {
  return path.join(identityDir, 'littlebrother-audit.jsonl');
}

export function lbTransportDataPath(identityDir) {
  return path.join(identityDir, 'littlebrother-transport.json');
}

export function createLocalFileTransport(file) {
  return async ({ kind, target }) => {
    let data;
    try {
      data = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      throw new Error(`little brother local transport data unavailable at ${file} — fail-closed`);
    }
    const entry = data?.[kind]?.[target];
    if (entry !== undefined) return entry;
    if (kind === 'username') return { profiles: [] };
    if (kind === 'web') return { title: null, text: '' };
    return {};
  };
}

// Resolve the configured module reference the way a host should: an
// existing filesystem path becomes a file URL (so relative paths mean
// what the operator means, relative to the working directory); URLs
// and bare specifiers pass through untouched for the bridge's import.
function resolveModuleReference(value) {
  if (!value) return null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(value)) return value; // URL or scheme
  if (fs.existsSync(value)) return pathToFileURL(path.resolve(value)).href;
  return value; // let the bridge's import fail closed with its named refusal
}

/** The install's current LB access decision, safe to show (no key material). Fails closed if the boundary is absent. */
export async function checkLbAccess({ identityDir, profileDir } = {}) {
  if (!identityDir && !profileDir) throw new Error('lb-host: identityDir is required');
  const b = await loadBoundary();
  if (!b.ok) return { interface: LB_HOST_INTERFACE, schema: LB_ENTITLEMENT_SCHEMA, capability: LB_CAPABILITY, allowed: false, state: 'unavailable', kind: 'unverifiable', reason: b.reason, notice: 'Little Brother is not available in this Scripture Armor build.', protectionUnaffected: true };
  const d = b.ent.checkLbEntitlement({ profileDir: profileDir ?? lbProfileDir(identityDir) });
  return { interface: LB_HOST_INTERFACE, ...b.ent.publicEntitlementView(d) };
}

/**
 * createHostLittleBrother({ identityDir, env, transport, lbModulePath, profileDir })
 * Builds the bridge exactly as the integration note prescribes: module
 * path from the environment, host transport injected, audit log scoped
 * to the identity dir. With no module configured this resolves to the
 * bridge's inert not-wired object. A configured module whose factory
 * throws (e.g. LB's audit log refusing a corrupted persisted chain at
 * open) rejects — the host entry point catches that and degrades to
 * "no enrichment" loudly, never to a corrupted product flow.
 * lbModulePath (explicit, e.g. armorLbModulePath()) takes precedence over
 * the environment; an external caller uses it instead of mutating env.
 * /2: a WIRED bridge checks the install's Armor entitlement on EVERY
 * lookup()/enrichScanRecord() (profileDir defaults to <identityDir>/firewall);
 * without it, lookups return a named 'armor-entitlement-required' refusal and
 * enrichment returns no findings. entitlement() reports the current decision.
 * The returned object carries hostInterface: LB_HOST_INTERFACE.
 */
export async function createHostLittleBrother({ identityDir, env = process.env, transport, lbModulePath, profileDir } = {}) {
  if (!identityDir) throw new Error('lb-host: identityDir is required');
  const bridge = await createArmorLittleBrother({
    lbModulePath: resolveModuleReference(lbModulePath ?? lbModulePathFromEnv(env)),
    transport: transport ?? createLocalFileTransport(lbTransportDataPath(identityDir)),
    auditPath: lbAuditPath(identityDir),
  });
  const pdir = profileDir ?? lbProfileDir(identityDir);
  const entitlement = () => checkLbAccess({ profileDir: pdir });
  if (!bridge.wired) return Object.freeze({ ...bridge, hostInterface: LB_HOST_INTERFACE, entitlement });
  const refused = (d) => ({ ok: false, refused: true, reason: `armor-entitlement-required: ${d.state} — ${d.notice ?? d.reason}` });
  return Object.freeze({
    ...bridge,
    hostInterface: LB_HOST_INTERFACE,
    entitlement,
    async lookup(method, input) {
      const d = await checkLbAccess({ profileDir: pdir });
      return d.allowed ? bridge.lookup(method, input) : refused(d);
    },
    async enrichScanRecord(record) {
      const d = await checkLbAccess({ profileDir: pdir });
      if (!d.allowed) return { record, enrichment: { wired: true, entitled: false, results: [], findings: [], note: refused(d).reason } };
      return bridge.enrichScanRecord(record);
    },
  });
}

/**
 * Run the bridge's enrichment over a review result's findings and
 * return the enrichment block ({ wired, results, findings, audit }) —
 * or null when there is nothing to present (bridge unwired, not entitled,
 * no findings, or enrichment failed). NEVER throws: enrichment is
 * presentation-only and must not break the flow that produced the
 * review. The original findings array is not mutated; the caller
 * attaches the returned findings to the presentation layer only.
 */
export async function enrichFindings(lb, findings) {
  try {
    if (!lb || !lb.wired || !Array.isArray(findings) || !findings.length) return null;
    const { enrichment } = await lb.enrichScanRecord({ findings });
    if (!enrichment?.findings?.length) return null;
    return { ...enrichment, hostInterface: LB_HOST_INTERFACE };
  } catch {
    return null;
  }
}

/**
 * Armor's scope-approval act (dashboard / interactive CLI). Signs the record with this install's device key and
 * stores it in the profile. Returns { scopeId, scope }.
 */
export async function approveLbScope({ identityDir, profileDir, targets, addresses, allowNonLoopback, purpose, approvedBy, expiresAt, now } = {}) {
  const b = await loadBoundary(); if (!b.ok) throw new Error(b.reason);
  const { approveScope, storeScope, verifyScope } = b.scope;
  const pdir = profileDir ?? lbProfileDir(identityDir);
  const envelope = approveScope({ profileDir: pdir, targets, addresses, allowNonLoopback, purpose, approvedBy, expiresAt, now });
  const scopeId = storeScope(pdir, envelope);
  return { interface: LB_HOST_INTERFACE, scopeId, scope: verifyScope(envelope, { profileDir: pdir, now }).scope };
}

/**
 * runLbAssessment({ identityDir, profileDir?, scopeId | scope, plan, onEvent?, toolkit?, context? , signal? })
 * The API Kingmaker (or Armor's own UI) calls. Order: entitlement → scope → toolkit → steps (lb-engine.mjs). The
 * toolkit defaults to the packaged one verified in place in THIS Armor bundle; a caller-provided toolkit must be one
 * lb-toolkit.mjs produced (packaged or labelled dev) and never bypasses entitlement or scope. Returns the report
 * (scripture-armor.lb-report/2); onEvent receives scripture-armor.lb-events/1 events. signal (AbortSignal) cancels.
 */
export async function runLbAssessment({ identityDir, profileDir, scopeId, scope, plan, onEvent, toolkit, context, signal, lookup } = {}) {
  if (!identityDir && !profileDir) throw new Error('lb-host: identityDir is required');
  const pdir = profileDir ?? lbProfileDir(identityDir);
  const b = await loadBoundary();
  if (!b.ok) {
    const runId = `lbr-unavailable-${Date.now()}`; const steps = Array.isArray(plan) ? plan.length : 0;
    const ev = (seq, type, f) => ({ schema: LB_EVENT_SCHEMA, runId, seq, at: new Date().toISOString(), type, ...f });
    try { onEvent?.(ev(1, 'error', { stage: 'entitlement', code: 'entitlement-unavailable', message: b.reason })); onEvent?.(ev(2, 'done', { status: 'refused', stepsTotal: steps, stepsCompleted: 0, findings: 0, durationMs: 0 })); } catch { /* consumer */ }
    return { interface: LB_HOST_INTERFACE, schema: LB_REPORT_SCHEMA, runId, status: 'refused', refusal: { stage: 'entitlement', code: 'entitlement-unavailable', reason: b.reason }, steps: [], findings: [] };
  }
  const envelope = scope ?? (scopeId ? b.scope.loadScope(pdir, scopeId) : null);
  const engine = b.engine.createLbEngine({ toolkit: toolkit ?? loadPackagedToolkit({ bundleRoot: armorBundleRoot() }), profileDir: pdir, scope: envelope, onEvent, context, lookup });
  const onAbort = () => engine.cancel();
  signal?.addEventListener?.('abort', onAbort, { once: true });
  try { return { interface: LB_HOST_INTERFACE, ...(await engine.run(plan)) }; } finally { signal?.removeEventListener?.('abort', onAbort); }
}

// ---- CLI ----------------------------------------------------------------------------------------------------------
// node lb-host.mjs describe                                                        one JSON line (read-only)
// node lb-host.mjs access --identity-dir <dir>                                     one JSON line: entitlement decision
// node lb-host.mjs run --identity-dir <dir> --scope-id <id> --plan <file|->       NDJSON lb-events/1 on stdout
// node lb-host.mjs approve-scope --identity-dir <dir> --target <origin> [--target …] --purpose <text>
//      --approved-by <name> --expires-in-hours <n> [--allow-non-loopback --address <ip> …]   (interactive TTY only)
// Exit codes: 0 completed/allowed · 1 run incomplete/aborted/cancelled · 2 usage/plan · 3 entitlement refused ·
//             4 scope refused · 5 unsafe Node launch (module-loading flags in argv or NODE_OPTIONS).
export const LB_CLI_EXIT = Object.freeze({ ok: 0, incomplete: 1, usage: 2, entitlement: 3, scope: 4, unsafeLaunch: 5 });
const UNSAFE_FLAG = /^(--import|--require|-r|--loader|--experimental-loader|--experimental-test-module-mocks|--inspect|--inspect-brk|--inspect-wait|--inspect-port|--debug-port|--experimental-policy|--conditions|-C|--env-file|--env-file-if-exists|--experimental-vm-modules|--expose-internals)(=|$)/;

/** Module-loading/debugger flags that would let the launcher replace Armor's code (e.g. the trust anchor). */
export function unsafeNodeLaunch({ execArgv = process.execArgv, nodeOptions = process.env.NODE_OPTIONS } = {}) {
  const opts = String(nodeOptions ?? '').split(/\s+/).filter(Boolean);
  const hits = [...execArgv, ...opts].filter((a) => UNSAFE_FLAG.test(a));
  return hits.length ? hits : null;
}

function cliArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) { out._.push(a); continue; }
    const k = a.slice(2); const flag = ['allow-non-loopback'].includes(k);
    const v = flag ? true : argv[++i];
    if (['target', 'address'].includes(k)) (out[k] ??= []).push(v); else out[k] = v;
  }
  return out;
}

async function readStdin(stdin) { let s = ''; for await (const c of stdin) { s += c; if (s.length > 1_000_000) throw new Error('plan too large'); } return s; }

/** The CLI as a function (the process entry below calls it). Writes to the given streams; resolves to an exit code. */
export async function runCli(argv, { stdout = process.stdout, stderr = process.stderr, stdin = process.stdin, execArgv = process.execArgv, nodeOptions = process.env.NODE_OPTIONS, onSignal = null } = {}) {
  const line = (o) => stdout.write(`${JSON.stringify(o)}\n`);
  const [cmd] = argv;
  if (cmd === 'describe' && argv.length === 1) { line(describeLbHost()); return LB_CLI_EXIT.ok; }
  if (!['access', 'run', 'approve-scope'].includes(cmd)) { stderr.write('usage: node lb-host.mjs describe | access --identity-dir <dir> | run --identity-dir <dir> --scope-id <id> --plan <file|-> | approve-scope …\n'); return LB_CLI_EXIT.usage; }
  const unsafe = unsafeNodeLaunch({ execArgv, nodeOptions });
  if (unsafe) { line({ interface: LB_HOST_INTERFACE, refused: true, stage: 'launch', reason: `refused: Node was started with module-loading/debugger flags (${unsafe.join(' ')}); Little Brother's entitlement boundary does not run under them` }); return LB_CLI_EXIT.unsafeLaunch; }
  const a = cliArgs(argv.slice(1));
  const identityDir = a['identity-dir'];
  if (!identityDir || !path.isAbsolute(identityDir)) { stderr.write('--identity-dir <absolute dir> is required\n'); return LB_CLI_EXIT.usage; }
  if (cmd === 'access') { const v = await checkLbAccess({ identityDir }); line(v); return v.allowed ? LB_CLI_EXIT.ok : LB_CLI_EXIT.entitlement; }
  if (cmd === 'approve-scope') {
    if (!stdin.isTTY) { stderr.write('approve-scope needs an interactive terminal: scope approval is the user\'s act, not a caller\'s\n'); return LB_CLI_EXIT.usage; }
    const hours = Number(a['expires-in-hours']);
    if (!(hours > 0)) { stderr.write('--expires-in-hours <n> is required\n'); return LB_CLI_EXIT.usage; }
    stderr.write(`Approve Little Brother assessments of ${(a.target ?? []).join(', ')} for ${hours} h (purpose: ${a.purpose})? Type APPROVE: `);
    const answer = await new Promise((resolve) => { stdin.setEncoding('utf8'); stdin.once('data', (d) => resolve(String(d).trim())); });
    stdin.pause?.();
    if (answer !== 'APPROVE') { stderr.write('not approved\n'); return LB_CLI_EXIT.scope; }
    try { line(await approveLbScope({ identityDir, targets: a.target, addresses: a.address ?? [], allowNonLoopback: a['allow-non-loopback'] === true, purpose: a.purpose, approvedBy: a['approved-by'], expiresAt: Math.floor(Date.now() / 1000 + hours * 3600) })); return LB_CLI_EXIT.ok; }
    catch (e) { stderr.write(`${e.message}\n`); return LB_CLI_EXIT.scope; }
  }
  // run
  let plan;
  try {
    const text = a.plan === '-' ? await readStdin(stdin) : fs.readFileSync(String(a.plan ?? ''), 'utf8');
    const parsed = JSON.parse(text); plan = Array.isArray(parsed) ? parsed : parsed?.plan;
    if (!Array.isArray(plan)) throw new Error('plan must be a JSON array of steps or { plan: [...] }');
  } catch (e) { stderr.write(`plan unreadable: ${e.message}\n`); return LB_CLI_EXIT.usage; }
  const ac = new AbortController(); onSignal?.(() => ac.abort());
  const report = await runLbAssessment({ identityDir, scopeId: a['scope-id'], plan, onEvent: line, signal: ac.signal });
  if (report.status === 'refused') return report.refusal?.stage === 'entitlement' ? LB_CLI_EXIT.entitlement : report.refusal?.stage === 'scope' ? LB_CLI_EXIT.scope : LB_CLI_EXIT.usage;
  return report.status === 'completed' ? LB_CLI_EXIT.ok : LB_CLI_EXIT.incomplete;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli(process.argv.slice(2), { onSignal: (cancel) => { process.once('SIGTERM', cancel); process.once('SIGINT', cancel); } })
    .then((code) => { process.exitCode = code; })
    .catch((e) => { console.error(`lb-host: ${e.message}`); process.exitCode = 2; });
}
