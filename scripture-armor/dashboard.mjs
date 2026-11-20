#!/usr/bin/env node
import { renderArmorDashboard } from './dashboard-view.mjs';
import { resolveMembershipUrl } from './entitlement-gate.mjs';
import { readProtectionStatus } from './protection-status.mjs';
import { createDeviceProtection, deviceResources } from './device-protection.mjs';
import { reviewUploadedFile } from './sandbox-review.mjs';
import { appendProtectionFeed,readProtectionFeed } from './protection-feed.mjs';
import { preparePackagedAnalysisRuntime } from './analysis-runtime.mjs';
import { assertBundledNodeRuntime } from './node-runtime.mjs';
import {createRepositoryReview,repositoryReference} from './repository-review.mjs';
import {retrieveReviewLink,publicReviewURL} from './review-intake.mjs';
import {createOriginalEjection,reviewSource} from './review-ejection.mjs';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createIdentity, defaultIdentityDir, loadIdentity } from './armor.mjs';
import { hasCurrentAcceptance, recordAcceptance, TERMS_TEXT } from './terms.mjs';
import { scanFile, classifyBuffer } from './scan.mjs';
import { migrateCredentials, previewMigration } from './credential-vault.mjs';
import { createAccountSessionStore } from './account-session-store.mjs';
import { createArmorAccountSession } from './account-session.mjs';
import { createArmorResetClient } from './account-reset.mjs';
import { membershipView, storedArmorEntitlement } from './entitlement-client.mjs';
import { fetchPlan, downloadArtifact, applyUpdate } from './updater.mjs';
import { createTrialClient, trialPanelText, TRIAL_CANCEL_CONFIRM, TRIAL_CANCEL_NOTICE } from './membership-trial.mjs';
import { activateArmor } from './activation-flow.mjs';
import { hasPaidActivation, recordPaidActivation } from './paid-activation.mjs';
import { assertProductIdentityDir, canonicalPath } from './product-paths.mjs';
import { createHostLittleBrother, enrichFindings } from './lb-host.mjs';
import { createArmorSubmitter, submitQueueDir, submitVaultDir } from './submit-request.mjs';
import { createGuardedSubmitTransport, createHttpSubmitSend, createVaultLiveness, CRM_INTAKE_URL } from './submit-transport-guard.mjs';
import { daemonSocketFor } from './daemon-transport.mjs';
import { externalFile, sameExternalFile } from './vault-paths.mjs';
import { installationMetadata } from './installation-metadata.mjs';
import { runSecurityTest, runToolSequence, resolveLoopbackTarget } from './security-test.mjs';
import { streamBoot } from './boot-sequence.mjs';
import { createIncidentApi } from './incidents/dashboard-api.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PRODUCT_VERSION = JSON.parse(fs.readFileSync(path.join(HERE, 'package.json'), 'utf8')).version;
const DEFAULT_UPDATE_FEED = 'https://www.ronininc.org/armor-releases/latest.json';
// Headers sent on EVERY dashboard response (HTML, JSON, NDJSON, redirect, 404).
const SECURITY_HEADERS = Object.freeze({
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
});
const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
// Strict page CSP from SHA-256 hashes of the page's own inline <script>/<style>.
// No 'unsafe-inline', no 'unsafe-eval', and no nonce echoed into the DOM.
export function dashboardContentSecurityPolicy(html) {
  const hashes = (tag) => [...String(html).matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))]
    .map(m => `'sha256-${crypto.createHash('sha256').update(m[1], 'utf8').digest('base64')}'`);
  const scripts = hashes('script'), styles = hashes('style');
  return ["default-src 'none'", `script-src ${scripts.join(' ') || "'none'"}`, `style-src ${styles.join(' ') || "'none'"}`,
    'img-src data:', "connect-src 'self'", "base-uri 'none'", "form-action 'none'", "object-src 'none'", "frame-ancestors 'none'"].join('; ');
}
// Account-auth throttle (pen-test defect: no HTTP rate limit). Keyed per
// install + per client address + the email binding (bound account email, or the
// email submitted in the request), plus a coarser install+address bucket so
// rotating emails cannot bypass it. Sliding window; 429 + Retry-After.
export const AUTH_RATE_LIMIT = Object.freeze({ windowMs: 5 * 60_000, perEmail: 10, perAddress: 30 });
// General API limiter (pen-test F07: floods of /api/* drew zero 429s). Applies to
// every /api/* request and every ?launch= redeem attempt before dispatch, keyed by
// install id + client address + caller class. "anon" = no valid session cookie or
// header and no native-review header; "session"/"native" = a caller presenting one.
// The UI polls /api/status every 3 s (20/min), so `authed` leaves wide headroom.
// This bounds exhaustion only; it does not close the same-uid cookie replay (F02).
export const API_RATE_LIMIT = Object.freeze({ windowMs: 60_000, anon: 30, authed: 600 });
function slidingWindowTake(buckets, entries, windowMs, now = Date.now()) {
  let retryAfterMs = 0;
  for (const [key, max] of entries) {
    const hits = (buckets.get(key) || []).filter(t => now - t < windowMs);
    if (hits.length >= max) retryAfterMs = Math.max(retryAfterMs, windowMs - (now - hits[0]));
    buckets.set(key, hits);
  }
  if (!retryAfterMs) for (const [key] of entries) buckets.get(key).push(now);
  if (buckets.size > 4096) for (const [k, v] of buckets) if (!v.length || now - v[v.length - 1] >= windowMs) buckets.delete(k);
  return retryAfterMs ? Math.ceil(retryAfterMs / 1000) : 0;
}
export async function analyzeDashboardFile(target, analyze = scanFile) {
  // Ghidra refuses project locations with dot-prefixed path components.
  // Keep transient projects separate from the hidden identity/vault directory.
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'scripture-armor-analysis-'));
  try {
    fs.chmodSync(work, 0o700);
    return await analyze(target, { storeDir: work });
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}
/** Pure: why a dashboard launch must be refused (packaged + no valid native proof), or null. */
export function packagedLaunchRefusal({ bundled, nativeProof }) {
  if (!bundled) return null;
  return /^[a-f0-9]{64}$/.test(nativeProof || '') ? null : 'Scripture Armor: the dashboard runs only inside the Scripture Armor app (no native launch proof was supplied). Refusing to start.';
}
export function createArmorDashboard(options = {}) {
// Library/fixture instances are inert by default. Only the native entry point
// explicitly opts into the real OS store; tests must never clear a live login.
const account = createArmorAccountSession({ sessionStore: options.sessionStore ?? null, fetchImpl: options.fetchImpl || globalThis.fetch, installationProvider: () => installationMetadata(identityDir), entitlementProfile: () => path.join(identityDir, 'firewall') });
const resetClient = createArmorResetClient({ fetchImpl: options.fetchImpl || globalThis.fetch });
const identityDir = assertProductIdentityDir(options.identityDir || defaultIdentityDir());
// --- Self-updater wiring (updater.mjs). Shows the REAL state; fails closed and honest. ---
const updateFeedUrl = options.updateFeedUrl || DEFAULT_UPDATE_FEED;
const updateFetch = options.fetchImpl || globalThis.fetch;
function entitlementStateNow() { if (options.updateEntitlementState) return options.updateEntitlementState; try { return storedArmorEntitlement({ profileDir: path.join(identityDir, 'firewall') }).state; } catch { return 'unknown'; } }
function updatePlanToUi(plan) {
  if (plan.apply) return { state: 'available', current: PRODUCT_VERSION, version: plan.version, canApply: true, message: `Update available: version ${plan.version}. One click downloads it from ronininc.org, verifies it, and applies it.` };
  const r = String(plan.reason || '');
  if (r === 'not-newer') return { state: 'up-to-date', current: PRODUCT_VERSION, message: `You are up to date (version ${plan.current || PRODUCT_VERSION}).` };
  if (r === 'entitlement-locked') return { state: 'refused', reason: 'membership-lapsed', current: PRODUCT_VERSION, route: plan.route || null, message: `Updating is an EXTEND action and your membership is not active (${String(plan.state)}). Renew your membership to enable updates — standing protection is unaffected.` };
  if (r === 'signature:issuer-key-not-provisioned') return { state: 'refused', reason: 'issuer-key-not-provisioned', current: PRODUCT_VERSION, message: 'Updates are not available yet: the release signing key has not been provisioned on this installation, so no update can be verified or applied until the owner installs it.' };
  if (r.startsWith('signature:')) return { state: 'refused', reason: 'signature', current: PRODUCT_VERSION, message: `Update refused: the release signature did not verify (${r.slice(10)}). Your installation is unchanged.` };
  return { state: 'refused', reason: r || 'unknown', current: PRODUCT_VERSION, message: 'Update refused. Your installation is unchanged.' };
}
// A rolled-back update (updater-rollback.mjs) leaves a plain-language failure report;
// surface it so the app reports it instead of a silent, bricked install.
function rollbackNotice() {
  if (!options.updateFailureReportPath) return null;
  try { const r = JSON.parse(fs.readFileSync(options.updateFailureReportPath, 'utf8'));
    return r && r.rolledBack ? { failedVersion: r.failedVersion ?? null, runningVersion: r.runningVersion ?? null, reason: String(r.reason || 'the update did not start') } : null;
  } catch { return null; }
}
async function updateCheck() {
  const rolledBack = rollbackNotice();
  let plan;
  try { plan = await fetchPlan({ feedUrl: updateFeedUrl, fetchImpl: updateFetch, currentVersion: PRODUCT_VERSION, entitlementState: entitlementStateNow(), keyset: options.updateKeyset, mode: options.updateMode }); }
  catch { return { state: 'refused', reason: 'feed-unreachable', current: PRODUCT_VERSION, message: 'Could not reach the update service at ronininc.org. Your installation is unchanged; try again later.', rolledBack }; }
  return { ...updatePlanToUi(plan), rolledBack };
}
async function updateApply() {
  let plan;
  try { plan = await fetchPlan({ feedUrl: updateFeedUrl, fetchImpl: updateFetch, currentVersion: PRODUCT_VERSION, entitlementState: entitlementStateNow(), keyset: options.updateKeyset, mode: options.updateMode }); }
  catch { return { state: 'refused', reason: 'feed-unreachable', applied: false, current: PRODUCT_VERSION, message: 'Could not reach the update service at ronininc.org. Your installation is unchanged.' }; }
  if (!plan.apply) return { ...updatePlanToUi(plan), applied: false };
  if (!options.updateStagingRoot || !options.updatePointerPath) return { state: 'ready', version: plan.version, applied: false, current: PRODUCT_VERSION, message: `Update ${plan.version} is verified and ready. Automatic staging runs in the installed app; this environment is not configured to apply it.` };
  try {
    const artifactUrl = new URL(plan.mac.key, updateFeedUrl).href;
    const bytes = await downloadArtifact({ plan, artifactUrl, fetchImpl: updateFetch });
    const applied = applyUpdate({ plan, artifactBytes: bytes, stagingRoot: options.updateStagingRoot, pointerPath: options.updatePointerPath });
    return { state: 'applied', version: applied.version, applied: true, current: PRODUCT_VERSION, message: `Update ${applied.version} downloaded, verified, and staged. It becomes current on the next launch.` };
  } catch (e) { return { state: 'refused', reason: 'apply-failed', applied: false, current: PRODUCT_VERSION, message: `Could not apply the update: ${String(e.message).slice(0, 160)}. Your installation is unchanged.` }; }
}
const nativeReviewToken=options.nativeReviewToken||null;
// Pen-test F02 (same-user cookie replay): the native app hands the dashboard a per-launch proof over its stdin pipe and
// gives the same proof to its own WKWebView as a document-start user script. When set, every API call must carry it
// (x-armor-native-proof) IN ADDITION to the session cookie/token, so a cookie harvested or replayed by another same-user
// process is refused. The proof is never in the HTML, a cookie, an env var, a log or on disk.
const nativeProof=/^[a-f0-9]{64}$/.test(options.nativeProof||'')?options.nativeProof:null;
const originalEjection=createOriginalEjection({identityDir});
let protection = { connected: false, state: 'checking', activeAirlocks: 0, runningActivations: 0, wholeDeviceCoverageVerified: false };
let protectionCheckedAt = 0;
let protectionCheck = null;
async function refreshProtection() {
  if (Date.now() - protectionCheckedAt < 10000) return;
  if (!protectionCheck) protectionCheck = readProtectionStatus(identityDir).then(value => { protection = value; protectionCheckedAt = Date.now(); }).finally(() => { protectionCheck = null; });
  await protectionCheck;
}
const migrationManifest = options.migrationManifest || null;

const token = crypto.randomBytes(24).toString('base64url');
let launchNonce = crypto.randomBytes(24).toString('base64url');
const launchIssuedAt = Date.now();
const LAUNCH_TTL_MS = 300_000;
const SESSION_COOKIE = 'armor_ui_session';
function parseCookies(header) {
  const out = Object.create(null);
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function equalSecret(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = Buffer.from(a), bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}
function hasDashboardSession(req) {
  // F02 (re-fix 2026-11-17): when a native per-launch proof is set, EVERY credential path needs it. The session cookie's
  // value is the API token, so a harvested cookie replayed as x-scripture-armor-token used to skip the proof entirely.
  if (nativeProof && !equalSecret(String(req.headers['x-armor-native-proof'] || ''), nativeProof)) return false;
  if (equalSecret(String(req.headers['x-scripture-armor-token'] || ''), token)) return true;
  return equalSecret(parseCookies(req.headers.cookie)[SESSION_COOKIE] || '', token);
}
const rateLimit = { ...AUTH_RATE_LIMIT, ...(options.authRateLimit || {}) };
const rateBuckets = new Map();
function installationIdOrNull() { try { return installationMetadata(identityDir).installationId || null; } catch { return null; } }
function throttle(req, submittedEmail) {
  const now = Date.now(), address = String(req.socket?.remoteAddress || 'unknown'), install = installationIdOrNull() || 'unbound';
  let bound = null; try { bound = account.state().email || null; } catch {}
  const email = String(bound || submittedEmail || '').trim().toLowerCase();
  const keyOf = (...parts) => crypto.createHash('sha256').update(['scripture-armor.auth-rate/1', ...parts].join('\0')).digest('hex').slice(0, 32);
  return slidingWindowTake(rateBuckets, [[keyOf(install, address, email), rateLimit.perEmail], [keyOf(install, address), rateLimit.perAddress]], rateLimit.windowMs, now);
}
const apiLimit = { ...API_RATE_LIMIT, ...(options.apiRateLimit || {}) };
const apiBuckets = new Map();
function apiThrottle(req) {
  const address = String(req.socket?.remoteAddress || 'unknown'), install = installationIdOrNull() || 'unbound';
  const nativeOk = /^[a-f0-9]{64}$/.test(nativeReviewToken || '') && equalSecret(String(req.headers['x-armor-native-review-token'] || ''), nativeReviewToken);
  const caller = hasDashboardSession(req) ? 'session' : nativeOk ? 'native' : 'anon';
  const key = crypto.createHash('sha256').update(['scripture-armor.api-rate/1', install, address, caller].join('\0')).digest('hex').slice(0, 32);
  return slidingWindowTake(apiBuckets, [[key, caller === 'anon' ? apiLimit.anon : apiLimit.authed]], apiLimit.windowMs);
}
const feedFile = path.join(identityDir, 'dashboard-feed.jsonl');
// Incident observation + export (incidents/): reads existing telemetry; local-only; no sending transport.
const incidentApi = createIncidentApi({ identityDir });
// Little Brother enrichment (INTEGRATION-NOTE-item-09-10.md Part A):
// the bridge is built once per dashboard through the host wiring in
// lb-host.mjs, lazily, on the first review that could carry endpoint
// indicators. Unconfigured, the bridge is inert and every review
// behaves exactly as it did before this wiring. A configured module
// that fails to load (including LB refusing a corrupted persisted
// audit chain at open) degrades to "no enrichment" and says so in the
// protection feed — a review never fails because enrichment did.
let lbPromise = null;
const littleBrother = () => {
  if (!lbPromise) lbPromise = createHostLittleBrother({ identityDir }).catch((error) => {
    try { feed('littlebrother-unavailable', `Little Brother enrichment unavailable: ${error.message}. Reviews continue without enrichment.`); } catch {}
    return null;
  });
  return lbPromise;
};
// Attach-point helper: enrichment findings are appended to the
// presentation layer only — a separate `enrichment` block on the
// review response. The review's own findings, disposition, and digest
// are never touched.
async function enrichReviewResult(result) {
  const enrichment = await enrichFindings(await littleBrother(), result?.findings);
  if (enrichment) result.enrichment = { wired: true, findings: enrichment.findings, audit: enrichment.audit };
  return result;
}
const quarantineDir = path.join(identityDir, 'quarantine');
let analysisBusy = false, deviceLeaseUntil = 0, deviceRenewing = null, wasAuthenticated = false;
async function exclusiveAnalysis(operation) {
  if(analysisBusy) throw Error('Another protection analysis is running.');
  analysisBusy=true;try{return await operation();}finally{analysisBusy=false;}
}
const device = options.deviceProtection === true ? createDeviceProtection({
  identityDir, ...(options.deviceRoots ? {roots:options.deviceRoots} : {}),
  resources:async dir=>!repositoryReview?.state()||['completed','completed_with_gaps','paused_by_admin'].includes(repositoryReview.state().state)?!analysisBusy && await (options.deviceResources||deviceResources)(dir):false,
  isLicensed:()=>account.state().authenticated && Date.now()<deviceLeaseUntil,
  onEvent:(type,message)=>feed(type,message),
  analyze:target=>exclusiveAnalysis(async()=>{
    const bytes=fs.readFileSync(target);
    try {
      const result=await reviewUploadedFile(bytes,path.basename(target),{
        readRoots:reviewToolRoots(bytes,path.basename(target)),protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir});
      // Attach point — device-protection's analyze(copy) callback
      // boundary (INTEGRATION-NOTE Part A): endpoint indicators from
      // this analysis are enriched through the bridge and presented on
      // the protection feed. The {finding, limited} verdict returned
      // below is computed from the original analysis alone; enrichment
      // changes nothing about coverage or verdict claims.
      const enrichment=await enrichFindings(await littleBrother(), result.findings);
      if(enrichment) for(const f of enrichment.findings) feed('littlebrother-enrichment', `${f.location}: ${f.detail}`);
      return {finding:result.activeContent||result.format==='Sensitive key material'||result.findings.some(f=>f.severity!=='info')||
        Boolean(result.rea&&result.rea.verdict!=='clean')||Boolean(result.binary&&!['pass','not-applicable'].includes(result.binary.verdict)),limited:result.status==='limited'};
    }finally{bytes.fill(0);}
  }),
}) : null;
const repositoryReview=createRepositoryReview({identityDir,...(options.repositoryFetchBytes?{fetchBytes:options.repositoryFetchBytes}:{}),
  resources:async()=>!analysisBusy&&await(options.deviceResources||deviceResources)(identityDir),
  isLicensed:async()=>{await resumeDeviceChecks();return account.state().authenticated&&Date.now()<deviceLeaseUntil&&status().activated;},
  analyze:(bytes,name)=>exclusiveAnalysis(()=>reviewUploadedFile(bytes,name,{readRoots:reviewToolRoots(bytes,name),protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir})),
});
function reviewToolRoots(bytes,name) {
  if(classifyBuffer(bytes.subarray(0,16384),name)!=='binary'||!fs.existsSync(path.join(HERE,'BUNDLE.json')))return [];
  const tools=[preparePackagedAnalysisRuntime({bundleRoot:HERE})],jdk=path.join(HERE,'tools','jdk');
  if(fs.existsSync(jdk))tools.push(jdk);return tools;
}
async function resumeDeviceChecks(trigger='resume') {
  if(!device)return;
  if(!account.state().authenticated){deviceLeaseUntil=0;return;}
  if(Date.now()<deviceLeaseUntil-5000){device.start(trigger);return;}
  if(!deviceRenewing) deviceRenewing=(async()=>{
    try {
      const entitlement=await account.verifyEntitlement();
      if(!status().activated) return;
      deviceLeaseUntil=Math.min(Date.now()+60000,Number(entitlement.term.endsAt)*1000);
      if(Number.isFinite(deviceLeaseUntil)&&deviceLeaseUntil>Date.now())device.start(trigger);
    } catch {deviceLeaseUntil=0;}
    finally {deviceRenewing=null;}
  })();
  await deviceRenewing;
}
// Membership panel: the free trial on the Ronin funnel (membership-trial.mjs), addressed by the funnel's own
// membership email + application code. Held in memory for this dashboard process only — never written to disk, a
// cookie or the page. The trial view is display state: it never unlocks a paid feature (those stay on the signed
// receipt path above). options.membershipOrigin exists for tests / local isolated staging; the CLI never sets it.
const trialClient = createTrialClient({ fetchImpl: options.fetchImpl || globalThis.fetch, ...(options.membershipOrigin ? { origin: options.membershipOrigin } : {}) });
let trialCredentials = null, trialView = null;
function trialPanel() { return trialView ? { ...trialView, text: trialPanelText(trialView) } : null; }
const armorCheckout = Object.freeze({
  download: 'https://www.ronininc.org/armor/checkout?purpose=download',
  discordMembership: 'https://www.ronininc.org/armor/checkout?purpose=discord-membership',
});

// "Submit a request to Ronin Inc" (submit-request.mjs): filed under the
// dashboard's signed-in account only, queued in the product store first,
// delivered through the guarded transport. A test may inject
// options.submitTransport; the live default is the guarded CRM transport
// with vaultd liveness at this identity dir's socket.
const requestSubmitter = createArmorSubmitter({
  session: account,
  queueDir: submitQueueDir({ identityDir }),
  vaultDir: submitVaultDir({ identityDir }),
  transport: options.submitTransport ?? createGuardedSubmitTransport({
    endpoint: CRM_INTAKE_URL,
    send: createHttpSubmitSend({ endpoint: CRM_INTAKE_URL, fetchImpl: options.fetchImpl || globalThis.fetch }),
    vaultAlive: createVaultLiveness({ socketPath: daemonSocketFor(identityDir) }),
  }),
});

async function runRea(target) {
  const candidates = [path.join(HERE, 'rea', 'rea.mjs'), path.join(HERE, '..', 'lib', 'rea.mjs')];
  const modulePath = candidates.find((candidate) => fs.existsSync(candidate));
  if (!modulePath) throw new Error('REA_NOT_FOUND: the required REA scanner is not packaged');
  const { inspect } = await import(pathToFileURL(modulePath));
  return inspect([target]);
}

function feed(type, message, extra = {}) {
  fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
  appendProtectionFeed(feedFile,{ at: new Date().toISOString(), type, message, ...extra });
}

function readFeed() {return readProtectionFeed(feedFile);}

function json(res, status, body, extra = {}) {
  const data = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { ...SECURITY_HEADERS, 'content-security-policy': API_CSP, ...extra, 'content-type': 'application/json; charset=utf-8', 'content-length': data.length, 'cache-control': 'no-store' });
  res.end(data);
}

async function body(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 64 * 1024) throw new Error('request too large');
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new Error('Invalid JSON request.'); }
}

// Device firewall status, as persisted by firewall/first-install.mjs (firewall-status.json in the
// profile's firewall directory). Read-only here; only bounded text lines and state labels are
// passed to the page, never paths or evidence objects.
const FIREWALL_STATES = new Set(['inactive', 'incomplete', 'blocked', 'degraded', 'protected', 'lapsed-protected', 'revoked']);
function firewallStatus() {
  const fallback = { state: 'inactive', label: 'inactive', lines: ['Scripture Armor firewall: Inactive', 'The device firewall has not been set up on this installation.', 'Verified means probed on this device for the listed classes only.'] };
  try {
    const file = path.join(identityDir, 'firewall', 'firewall-status.json');
    const st = fs.lstatSync(file);
    if (!st.isFile() || st.size > 256 * 1024) return fallback;
    const v = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (v?.schema !== 'scripture-armor.firewall-status-view/1' || !FIREWALL_STATES.has(v.label) || !Array.isArray(v.lines)) return fallback;
    return { state: String(v.state), label: v.label, simulated: v.simulated === true, alert: v.alert === 'security-revocation' ? v.alert : null, lines: v.lines.slice(0, 60).map((l) => String(l).slice(0, 600)) };
  } catch { return fallback; }
}

function status() {
  const identity = loadIdentity(identityDir);
  let migration = { count: 0, entries: [] };
  try { migration = previewMigration(migrationManifest, { identityDir }); } catch (error) { migration = { count: 0, entries: [], error: error.message }; }
  return {
    activated: Boolean(account.state().authenticated && identity && hasCurrentAcceptance(identityDir, 'owner') && hasPaidActivation(identityDir, identity)),
    account: account.state(),
    // Membership is claimed only from a signed receipt verified for THIS install (same receipt/verifier/anchor as
    // the online check and Little Brother). The local paid-activation record never stands in for it.
    membership: membershipView(storedArmorEntitlement({ profileDir: path.join(identityDir, 'firewall') })),
    trial: trialPanel(),
    protection,
    firewall: firewallStatus(),
    repositoryReview:repositoryReview.state(),
    deviceScan: device?.state() || {state:'not_enabled',wholeDeviceCoverageVerified:false},
    label: identity?.label || null,
    migration,
    feed: readFeed(),
  };
}

function safeTarget(input) {
  return externalFile(String(input || ''), { identityDir });
}

async function reviewLinkResponse(input,res) {
    try{publicReviewURL(input.url);}catch(error){return json(res,400,{ok:false,error:error.message});}
    if(repositoryReference(input.url)){await device?.stop();const repositoryJob=repositoryReview.start(input.url);return json(res,202,{ok:true,repositoryJob});}
    if(!await(options.deviceResources||deviceResources)(identityDir))return json(res,503,{ok:false,error:'Review paused to preserve memory and disk headroom.'});
    await device?.stop();let intake;
    try {
      const result=await exclusiveAnalysis(async()=>{
        intake=await retrieveReviewLink(input.url);
        return reviewUploadedFile(intake.bytes,intake.name,{readRoots:reviewToolRoots(intake.bytes,intake.name),protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir});
      });
      if(intake.source.partial){
        result.status='limited';result.limitations.push(intake.source.scope);
        if(result.risk.level==='low')result.risk.level='unknown';
        result.announcement='Partial webpage review only. The first 16 MiB was inspected; the remainder was not retrieved. No complete-page safety verdict is issued. '+result.announcement;
      }
      await enrichReviewResult(result);
      feed('link-review',`Public ${intake.source.kind} review: ${result.disposition}, danger ${result.risk.level}. No linked content was executed.`);
      return json(res,200,{ok:true,review:result,source:intake.source});
    }finally{intake?.bytes.fill(0);device?.start('resume');}
}

async function api(req, res, url) {
  // Live security test (the in-app display's job): a REAL nuclei run against an authorized LOOPBACK lab target,
  // streamed line-by-line as text/plain so #securityTestPanel renders progress as it happens. Loopback-only (the
  // owner's own copy, like run-lane.sh's gate C) so it needs no paid entitlement; a non-loopback target is refused
  // before any network touch. Not wrapped by the JSON responder — it holds the connection open and flushes lines.
  if (req.method === 'POST' && url.pathname === '/api/securitytest') {
    // Native-app authorization: when a per-launch proof is in force (packaged app), the caller must present it. The
    // proof is injected only into this app's own WKWebView (never exposed to another origin or process), so this is
    // what makes bypassing the Origin check safe. In a dev run (no nativeProof) the check is a no-op.
    const claimedProof = String(req.headers['x-armor-native-proof'] || '');
    if (nativeProof && !(/^[a-f0-9]{64}$/.test(claimedProof) && crypto.timingSafeEqual(Buffer.from(claimedProof), Buffer.from(nativeProof)))) return json(res, 403, { ok: false, error: 'native app authorization required' });
    let input = {}; try { input = await body(req); } catch { input = {}; }
    const target = resolveLoopbackTarget(input.target);
    if (!target) return json(res, 400, { ok: false, error: 'The in-app security test runs only against an authorized loopback lab target (127.0.0.1 / localhost).' });
    res.writeHead(200, { ...SECURITY_HEADERS, 'content-security-policy': API_CSP, 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    const write = (line) => { try { res.write(String(line).replace(/\r?\n?$/, '\n')); } catch { /* client gone */ } };
    write('SCRIPTURE ARMOR — authorized security test (REAL nuclei run, nothing staged)');
    write(`target ${target}   ${new Date().toISOString()}`);
    write('');
    try { feed('securitytest', `Security test started against ${target}`, { target }); } catch {}
    try {
      const result = await runToolSequence({ target, onLine: write });
      // runToolSequence prints its own RESULT line; no redundant summary here.
      try { feed('securitytest', `Security test complete: ${result.findings} findings across ${result.tools} tools`, { target, findings: result.findings, tools: result.tools }); } catch {}
    } catch (error) {
      write('');
      write(`ERROR: ${error.message}`);
    }
    try { res.end(); } catch {}
    return;
  }
  // Launch sequence: tools load in order, then the device code inspection runs, streamed to the in-app terminal.
  if (req.method === 'POST' && url.pathname === '/api/boot') {
    const claimedProof = String(req.headers['x-armor-native-proof'] || '');
    if (nativeProof && !(/^[a-f0-9]{64}$/.test(claimedProof) && crypto.timingSafeEqual(Buffer.from(claimedProof), Buffer.from(nativeProof)))) return json(res, 403, { ok: false, error: 'native app authorization required' });
    res.writeHead(200, { ...SECURITY_HEADERS, 'content-security-policy': API_CSP, 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    const writeBoot = (l) => { try { res.write(String(l).replace(/\r?\n?$/, '\n')); } catch { /* client gone */ } };
    try { await streamBoot({ onLine: writeBoot, bundleRoot: HERE }); } catch (error) { writeBoot(`ERROR: ${error.message}`); }
    try { res.end(); } catch {}
    return;
  }
  if(req.method==='POST'&&['/api/review/native-file','/api/review/native-report','/api/review/native-finding','/api/review/native-retain','/api/review/native-link','/api/review/eject-original'].includes(url.pathname)) {
    const claimed=String(req.headers['x-armor-native-review-token']||'');
    if(!/^[a-f0-9]{64}$/.test(nativeReviewToken||'')||!/^[a-f0-9]{64}$/.test(claimed)||!crypto.timingSafeEqual(Buffer.from(claimed),Buffer.from(nativeReviewToken)))return json(res,403,{ok:false,error:'Native review authorization required.'});
    try{await account.verifyEntitlement();}catch{return json(res,403,{ok:false,error:'Sign in and activate before native file review.'});}
    if(!status().activated)return json(res,409,{ok:false,error:'Activate Scripture Armor first.'});
    const input=await body(req);
    if(url.pathname==='/api/review/native-report'){
      const file=repositoryReview.report(input.id);res.writeHead(200,{...SECURITY_HEADERS,'content-security-policy':API_CSP,'content-type':'application/x-ndjson','cache-control':'no-store'});fs.createReadStream(file).pipe(res);return;
    }
    if(url.pathname==='/api/review/native-retain'){
      if(Object.keys(input).length!==1||typeof input.text!=='string'||!input.text.trim()||input.text.length>32768)return json(res,400,{ok:false,error:'Select up to 32 KiB of useful text.'});
      if(!await(options.deviceResources||deviceResources)(identityDir))return json(res,503,{ok:false,error:'Retained-text review is waiting for memory and disk headroom. Try again shortly.'});
      await device?.stop();const bytes=Buffer.from(input.text,'utf8');
      try{const review=await exclusiveAnalysis(()=>reviewUploadedFile(bytes,'retained-notes.txt',{protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir}));
        if(review.disposition==='ejected'||review.status==='limited'||review.activeContent)return json(res,422,{ok:false,error:'Selected text still contains risk patterns or could not be fully inspected. Edit it before saving. The original has not been removed.'});
        return json(res,200,{ok:true,retainedText:input.text});
      }finally{bytes.fill(0);device?.start('resume');}
    }
    if(url.pathname==='/api/review/native-finding'){
      if(Object.keys(input).length!==1||typeof input.id!=='string'||!device?.findingPath(input.id))return json(res,404,{ok:false,error:'Finding expired. Scan the device again.'});
      input.path=device.findingPath(input.id);
    }
    if(url.pathname==='/api/review/native-link')return reviewLinkResponse(input,res);
    if(url.pathname==='/api/review/eject-original') {
      if(input.confirm!=='PERMANENTLY_REMOVE_REVIEWED_FILE')return json(res,400,{ok:false,error:'Native owner confirmation is required.'});
      await device?.stop();
      try{const ejection=await exclusiveAnalysis(()=>originalEjection.eject(input.id));feed('original-ejected',ejection.announcement);return json(res,200,{ok:true,ejection});}
      finally{device?.start('resume');}
    }
    if(!await(options.deviceResources||deviceResources)(identityDir))return json(res,503,{ok:false,error:'Review paused to preserve memory and disk headroom.'});
    await device?.stop();let source;
    try {
      const review=await exclusiveAnalysis(async()=>{
        if(options.nativeReviewRoot){const root=fs.realpathSync(options.nativeReviewRoot),file=fs.realpathSync(input.path);if(!file.startsWith(root+path.sep))throw Error('Native fixture review is restricted to its disposable file scope.');}
        source=reviewSource(input.path,{identityDir});
        return reviewUploadedFile(source.bytes,path.basename(source.target.path),{readRoots:reviewToolRoots(source.bytes,path.basename(source.target.path)),protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir});
      });
      const sourceEjectionId=originalEjection.register(source,review);
      await enrichReviewResult(review);
      feed('native-file-review',`Native file review: ${review.disposition}, danger ${review.risk.level}. Original removal requires confirmation.`);
      return json(res,200,{ok:true,review,sourceEjectionId,nativeSourcePath:source.target.path});
    }finally{source?.bytes.fill(0);device?.start('resume');}
  }
  if (!hasDashboardSession(req)) return json(res, 403, { ok: false, error: 'forbidden' });
  if (url.pathname.startsWith('/api/incidents')) return incidentApi.handle(req, res, url, { json, body });
  if (req.method === 'GET' && url.pathname === '/api/account/me') {
    try { await account.ensureAuthenticated(); return json(res, 200, { ok: true, ...account.state() }); }
    catch { return json(res, 401, { ok: false, ...account.state(), error: 'Sign in and verify your email code.' }); }
  }
  if (req.method === 'POST' && /^\/api\/account\/(register|login|verify|resend|logout)$/.test(url.pathname)) {
    const action = url.pathname.split('/').pop();
    let input;
    try { input = await body(req); } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
    if (action !== 'logout') {
      const retryAfter = throttle(req, typeof input?.email === 'string' ? input.email : '');
      if (retryAfter) return json(res, 429, { ok: false, error: 'Too many sign-in attempts. Try again later.', retryAfterSeconds: retryAfter }, { 'retry-after': String(retryAfter) });
    }
    try {
      if(['register','login','logout'].includes(action))originalEjection.clear();
      const result=await account[action](input);
      if(action==='logout'){deviceLeaseUntil=0;wasAuthenticated=false;await device?.stop();}
      else if(result.authenticated){wasAuthenticated=true;await resumeDeviceChecks('login');}
      return json(res,200,{ok:true,...result});
    }
    catch (error) { return json(res, 403, { ok: false, error: error.message, ...account.state() }); }
  }
  // Self-serve password reset (A3) — proxies the CRM reset endpoints. Never
  // signs the dashboard in; the server signs other sessions out and the user
  // signs in fresh. Behind the same local dashboard-session gate as login.
  if (req.method === 'POST' && /^\/api\/account\/reset\/(request|verify)$/.test(url.pathname)) {
    const which = url.pathname.endsWith('/request') ? 'request' : 'verify';
    let input;
    try { input = await body(req); } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
    const retryAfter = throttle(req, typeof input?.email === 'string' ? input.email : '');
    if (retryAfter) return json(res, 429, { ok: false, error: 'Too many requests. Try again later.', retryAfterSeconds: retryAfter }, { 'retry-after': String(retryAfter) });
    try {
      const result = which === 'request' ? await resetClient.requestCode(input) : await resetClient.resetPassword(input);
      return json(res, 200, { ok: true, ...result });
    } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/membership/trial') {
    let input;
    try { input = await body(req); } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
    const retryAfter = throttle(req, typeof input?.email === 'string' ? input.email : '');
    if (retryAfter) return json(res, 429, { ok: false, error: 'Too many membership checks. Try again later.', retryAfterSeconds: retryAfter }, { 'retry-after': String(retryAfter) });
    try {
      const credentials = { email: input.email, code: input.code };
      trialView = await trialClient.status(credentials);
      trialCredentials = credentials;
      return json(res, 200, { ok: true, trial: trialPanel() });
    } catch (error) { return json(res, 403, { ok: false, error: error.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/membership/trial/cancel') {
    let input;
    try { input = await body(req); } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
    if (input?.confirm !== TRIAL_CANCEL_CONFIRM) return json(res, 400, { ok: false, error: 'Confirm the cancellation first.' });
    if (!trialCredentials) return json(res, 409, { ok: false, error: 'Check your membership first.' });
    try {
      trialView = await trialClient.cancel({ ...trialCredentials, confirm: TRIAL_CANCEL_CONFIRM });
      if (!trialView.alreadyCancelled) feed('membership', 'Free trial cancelled in the app. Not charged; no payment or repayment will be requested; trial access ended now.');
      return json(res, 200, { ok: true, trial: trialPanel() });
    } catch (error) { return json(res, 409, { ok: false, error: error.message }); }
  }
  if (req.method === 'POST' && /^\/api\/installation\/(revoke|resume)$/.test(url.pathname)) {
    try {
      const action = url.pathname.endsWith('/revoke') ? 'revokeInstallation' : 'resumeInstallation';
      const result=await account[action]();
      if(action==='revokeInstallation'){originalEjection.clear();deviceLeaseUntil=0;await device?.stop();}
      else await resumeDeviceChecks('login');
      return json(res,200,result);
    } catch (error) { return json(res, 403, { ok: false, error: error.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/request/submit') {
    try { await account.ensureAuthenticated(); } catch { return json(res, 401, { ok: false, error: 'Sign in and verify your email code before submitting a request.' }); }
    const input = await body(req);
    try {
      const result = await requestSubmitter.submit({
        type: input.type, name: input.name, source: input.source,
        description: input.description, license: input.license, notes: input.notes,
      });
      return json(res, 200, { ok: true, id: result.record.id, delivery: result.delivery, confirmation: result.confirmation });
    } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }
  if(req.method==='POST'&&url.pathname==='/api/review/repository-control'){
    await account.verifyEntitlement();const input=await body(req);
    if(input.action==='pause')repositoryReview.pause();else if(input.action==='resume')repositoryReview.resume();else return json(res,400,{ok:false,error:'Choose pause or resume.'});
    return json(res,200,{ok:true,repositoryJob:repositoryReview.state()});
  }
  if (req.method === 'GET' && url.pathname === '/api/status') {
    await refreshProtection();
    try { await account.resume(); } catch { /* unavailable secure storage or expired remote session stays signed out */ }
    const authenticated=account.state().authenticated;
    await resumeDeviceChecks(authenticated&&!wasAuthenticated?'login':'resume');
    wasAuthenticated=authenticated;
    return json(res, 200, { ok: true, ...status() });
  }
  if (req.method === 'GET' && url.pathname === '/api/update/check') return json(res, 200, { ok: true, update: await updateCheck() });
  if (req.method === 'POST' && url.pathname === '/api/update/apply') return json(res, 200, { ok: true, update: await updateApply() });
  if (req.method === 'POST' && url.pathname === '/api/installation/health') {
    try {
      const input = await body(req), platform = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform];
      return json(res, 200, await account.reportHealth({ ...input, product: 'scripture-armor', platform }));
    } catch (error) { return json(res, 403, { ok: false, error: error.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/activate') {
    const input = await body(req);
    try { await account.ensureAuthenticated(); } catch { return json(res, 401, { ok: false, error: 'Sign in and verify your email code before activation.' }); }
    if (input.acceptTerms !== true || input.confirmMigration !== true) return json(res, 400, { ok: false, error: 'activation requires terms and migration confirmation' });
    try { await account.reserveInstallation(); }
    catch (error) { return json(res, error.status === 409 ? 409 : 403, { ok: false, error: error.message }); }
    const currentIdentity = loadIdentity(identityDir);
    const alreadyActive = Boolean(currentIdentity && hasCurrentAcceptance(identityDir, 'owner') && hasPaidActivation(identityDir, currentIdentity));
    let activated;
    try {
      if (alreadyActive) await account.verifyEntitlement();
      activated = await activateArmor({
        input,
        alreadyActive,
        verifyEntitlement: () => account.verifyEntitlement(),
        ensureIdentity: () => loadIdentity(identityDir) || createIdentity(identityDir, input.label || os.hostname()),
        acceptTerms: () => { if (!hasCurrentAcceptance(identityDir, 'owner')) recordAcceptance(identityDir, 'owner'); },
        migrateCredentials: () => migrationManifest ? migrateCredentials({ identityDir, manifestFile: migrationManifest, allowPlaintextBackup: input.allowPlaintextBackup === true }) : { imported: [] },
        recordFeed: ({ migrated }) => feed('activation', 'Scripture Armor activated', { migrated }),
        recordPaidActivation: (identity, entitlement) => recordPaidActivation(identityDir, identity, entitlement),
      });
    } catch (error) { return json(res, /terms and migration/.test(error.message) ? 400 : 403, { ok: false, error: error.message }); }
    await resumeDeviceChecks('activation');
    return json(res, 200, { ok: true, activated: true, migrated: activated.migrated, entitlement: activated.entitlement });
  }
  if (req.method === 'POST' && url.pathname === '/api/review/upload') {
    try {await account.verifyEntitlement();} catch {return json(res,403,{ok:false,error:'Sign in and activate before file review.'});}
    if(!status().activated)return json(res,409,{ok:false,error:'Activate Scripture Armor first.'});
    if(!/^application\/octet-stream(?:;|$)/i.test(req.headers['content-type']||''))return json(res,415,{ok:false,error:'Upload one file as binary data.'});
    let name;try{name=decodeURIComponent(String(req.headers['x-armor-filename']||''));}catch{return json(res,400,{ok:false,error:'Invalid file name.'});}
    if(!name||name.length>256||name!==path.basename(name)||/[\0\r\n]/.test(name)||/^(?:identity\.json|\.env(?:\..*)?)$|\.(?:pem|p12|key)$/i.test(name))return json(res,400,{ok:false,error:'Choose a review file, not a private key or credential store.'});
    const chunks=[];let count=0;
    for await(const chunk of req){count+=chunk.length;if(count>16*1024*1024)return json(res,413,{ok:false,error:'The single-file limit is 16 MiB.'});chunks.push(chunk);}
    const upload=Buffer.concat(chunks);
    try {
      if(!await (options.deviceResources||deviceResources)(identityDir))return json(res,503,{ok:false,error:'Review paused to preserve memory and disk headroom.'});
      await device?.stop();
      const result=await exclusiveAnalysis(async()=>{
        return reviewUploadedFile(upload,name,{readRoots:reviewToolRoots(upload,name),protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir});
      });
      await enrichReviewResult(result);
      feed('file-review',`Sandbox review of ${name}: ${result.disposition}, danger ${result.risk.level}. Uploaded content was not executed.`);
      return json(res,200,{ok:true,review:result});
    }finally{upload.fill(0);for(const chunk of chunks)chunk.fill(0);device?.start('resume');}
  }
  if(req.method==='POST'&&url.pathname==='/api/review/link') {
    try{await account.verifyEntitlement();}catch{return json(res,403,{ok:false,error:'Sign in and activate before link review.'});}
    if(!status().activated)return json(res,409,{ok:false,error:'Activate Scripture Armor first.'});
    const input=await body(req);
    return reviewLinkResponse(input,res);
  }
  if (req.method === 'POST' && url.pathname === '/api/device/scan') {
    if(!device)return json(res,503,{ok:false,error:'Automatic device scanning is not enabled in this runtime.'});
    await resumeDeviceChecks('manual');
    if(!account.state().authenticated||Date.now()>=deviceLeaseUntil)return json(res,403,{ok:false,error:'Sign in and activate this installation before analysis.'});
    return json(res,202,{ok:true,deviceScan:device.state()});
  }
  if (req.method === 'POST' && url.pathname === '/api/scan') {
    try { await account.verifyEntitlement(); } catch (error) { return json(res, account.state().authenticated ? 403 : 401, { ok: false, error: error.message || 'A verified account and current membership are required.' }); }
    if (!status().activated) return json(res, 409, { ok: false, error: 'activate Scripture Armor first' });
    const input = await body(req);
    const targetState = safeTarget(input.path), target = targetState.path;
    const {rea,cls,record} = await exclusiveAnalysis(async()=>{
      const rea=await runRea(target);return {rea,...await analyzeDashboardFile(target)};
    });
    feed('scan', `Scanned ${path.basename(target)}: Armor ${record.verdict}, REA ${rea.verdict}`, { path: target, class: cls, verdict: record.verdict, rea: rea.verdict });
    return json(res, 200, { ok: true, class: cls, record, rea });
  }
  if (req.method === 'POST' && url.pathname === '/api/clean') {
    try { await account.verifyEntitlement(); } catch (error) { return json(res, account.state().authenticated ? 403 : 401, { ok: false, error: error.message || 'A verified account and current membership are required.' }); }
    if (!status().activated) return json(res, 409, { ok: false, error: 'activate Scripture Armor first' });
    const input = await body(req);
    if (input.confirm !== 'QUARANTINE') return json(res, 400, { ok: false, error: 'clean requires QUARANTINE confirmation' });
    const targetState = safeTarget(input.path), target = targetState.path;
    const {rea,cls,record} = await exclusiveAnalysis(async()=>{
      const rea=await runRea(target);return {rea,...await analyzeDashboardFile(target)};
    });
    if ((record.verdict === 'pass' || record.verdict === 'not-applicable') && rea.verdict === 'clean') return json(res, 409, { ok: false, error: 'clean refused: current Armor and REA scans found nothing to quarantine', record, rea });
    fs.mkdirSync(quarantineDir, { recursive: true, mode: 0o700 });
    sameExternalFile(targetState, { identityDir });
    const destination = path.join(quarantineDir, `${Date.now()}-${path.basename(target)}`);
    fs.renameSync(target, destination);
    feed('clean', `Quarantined ${path.basename(target)}`, { path: target, quarantine: destination, class: cls, verdict: record.verdict });
    return json(res, 200, { ok: true, quarantined: true, original: target, destination, record, rea });
  }
  return json(res, 404, { ok: false, error: 'not found' });
}

const logo = (() => { try { return fs.readFileSync(path.join(HERE, 'ui', 'scripture-armor-crest-ronin.png')).toString('base64'); } catch { return ''; } })();
const html = renderArmorDashboard({ logo, termsText: TERMS_TEXT, checkout: armorCheckout, trialCancelNotice: TRIAL_CANCEL_NOTICE, membershipUrl: resolveMembershipUrl() });
const pageCsp = dashboardContentSecurityPolicy(html);

let mutationBusy = false;
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  try {
    const localOrigin = `http://127.0.0.1:${server.address()?.port}`;
    if (req.headers.host !== new URL(localOrigin).host) return json(res, 403, { ok: false, error: 'invalid local host' });
    if (url.pathname.startsWith('/api/') || url.searchParams.has('launch')) {
      const retryAfter = apiThrottle(req);
      if (retryAfter) return json(res, 429, { ok: false, error: 'Too many requests. Try again later.', retryAfterSeconds: retryAfter }, { 'retry-after': String(retryAfter) });
    }
    // The live security test is a long-lived STREAM, not a quick mutation: route it straight to its handler so it
    // neither holds the single-mutation lock nor is subject to the Origin-header CSRF check (the page's fetch() does
    // not carry an Origin header the way the native app's URLSession does). It is instead gated by the per-launch
    // native proof inside its handler, plus the loopback host check above — a stronger control than Origin.
    if (req.method === 'POST' && (url.pathname === '/api/securitytest' || url.pathname === '/api/boot')) return await api(req, res, url);
    if (req.method === 'POST') {
      if (req.headers.origin !== localOrigin || (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin')) return json(res, 403, { ok: false, error: 'local origin required' });
      if (mutationBusy) return json(res, 409, { ok: false, error: 'Wait for the current request to finish.' });
      mutationBusy = true;
      try { return await api(req, res, url); } finally { mutationBusy = false; }
    }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' || url.pathname !== '/') { res.writeHead(404, { ...SECURITY_HEADERS, 'content-security-policy': API_CSP, 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' }); return res.end('not found'); }
    const launch = url.searchParams.get('launch');
    if (launch != null) {
      if (!launchNonce || (Date.now() - launchIssuedAt) > LAUNCH_TTL_MS || !equalSecret(launch, launchNonce)) {
        return json(res, 403, { ok: false, error: 'launch redeem required' });
      }
      launchNonce = null; // single-use on success only
      res.writeHead(302, {
        'Set-Cookie': `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Strict; Max-Age=86400`,
        ...SECURITY_HEADERS,
        // Keep the native-pane flag across the one-time redeem redirect.
        Location: url.searchParams.get('native') === '1' ? '/?native=1' : '/',
        'Cache-Control': 'no-store',
      });
      return res.end();
    }
    res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': pageCsp });
    res.end(html);
  } catch (error) { json(res, 500, { ok: false, error: error.message }); }
});
server.on('listening',()=>device?.start('installation'));
server.on('close',()=>{repositoryReview.close();void device?.stop();});
// In-process only (tests / parent). Never written into HTML or HTTP bodies.
server.armorApiToken = token;
Object.defineProperty(server, 'armorLaunchNonce', { get: () => launchNonce, enumerable: true });
return server;
}

if (process.argv[1] && canonicalPath(process.argv[1]) === canonicalPath(fileURLToPath(import.meta.url))) {
  try { assertBundledNodeRuntime(HERE); } catch (error) { console.error(`error: ${error.message}`); process.exit(1); }
  // Deep binary analysis (Ghidra) is prepared only when this bundle actually ships it (full flavor). A security-test /
  // small flavor bundle has BUNDLE.json but no tools/ghidra; the dashboard (and the live security-test panel) still
  // boot — only the manual Ghidra file-analysis path is unavailable, and it reports that itself when invoked.
  if(fs.existsSync(path.join(HERE,'BUNDLE.json'))&&fs.existsSync(path.join(HERE,'tools','ghidra'))) process.env.SCRIPTURE_GHIDRA_HOME=preparePackagedAnalysisRuntime({bundleRoot:HERE});
  process.env._JAVA_OPTIONS='-Xmx512m -XX:ActiveProcessorCount=1 -XX:ParallelGCThreads=1 -XX:ConcGCThreads=1';
  const args = process.argv.slice(2);
  const option = (name, fallback) => { const index = args.indexOf(name); return index >= 0 ? args[index + 1] : fallback; };
  const port = Number(option('--port', process.env.SCRIPTURE_ARMOR_UI_PORT || 8788));
  // Launch secrets: over the stdin pipe from the native app (SCRIPTURE_ARMOR_SECRETS_STDIN=1) — another same-user process
  // cannot read a pipe, while environment variables are readable via the process table. The env var stays only as the
  // development fallback for the review token when no native app is present.
  let secrets = {};
  if (process.env.SCRIPTURE_ARMOR_SECRETS_STDIN === '1') {
    secrets = await new Promise((resolve) => { let buf = ''; process.stdin.setEncoding('utf8');
      process.stdin.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { process.stdin.pause(); try { resolve(JSON.parse(buf.slice(0, i))); } catch { resolve({}); } } });
      process.stdin.on('end', () => { try { resolve(JSON.parse(buf)); } catch { resolve({}); } }); });
  }
  // F02 residual: a PACKAGED Armor (BUNDLE.json beside this file) only serves its dashboard to the native app, which
  // supplies a per-launch proof. Started any other way (a browser, another process) it refuses to run rather than serve
  // a cookie-only session a same-user process could replay.
  const refusal = packagedLaunchRefusal({ bundled: fs.existsSync(path.join(HERE,'BUNDLE.json')), nativeProof: secrets.nativeProof });
  if (refusal) { console.error(refusal); process.exit(78); }
  const server = createArmorDashboard({ deviceProtection:true, nativeReviewToken:secrets.nativeReviewToken||process.env.SCRIPTURE_ARMOR_NATIVE_REVIEW_TOKEN||null, nativeProof:secrets.nativeProof||null, sessionStore:createAccountSessionStore(), identityDir: option('--identity-dir', defaultIdentityDir()), migrationManifest: option('--migration-manifest', process.env.SCRIPTURE_ARMOR_MIGRATION_MANIFEST || null) });
  server.listen(port, '127.0.0.1', () => {
    const launch = server.armorLaunchNonce;
    console.log(`Scripture Armor UI: http://127.0.0.1:${server.address().port}/?launch=${launch}`);
    console.log('Loopback only. Open the printed launch URL once; the API session is an HttpOnly cookie (not embedded in HTML).');
  });
}
