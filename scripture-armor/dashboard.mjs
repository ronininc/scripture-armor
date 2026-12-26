#!/usr/bin/env node
import { renderArmorDashboard } from './dashboard-view.mjs';
import { readProtectionStatus } from './protection-status.mjs';
import { createDeviceProtection, deviceResources } from './device-protection.mjs';
import { reviewUploadedFile } from './sandbox-review.mjs';
import { appendProtectionFeed,readProtectionFeed } from './protection-feed.mjs';
import { preparePackagedAnalysisRuntime } from './analysis-runtime.mjs';
import {createRepositoryReview,repositoryReference} from './repository-review.mjs';
import {retrieveReviewLink,publicReviewURL,SANDBOX_REVIEW_BYTES} from './review-intake.mjs';
import {normalizeRunControls} from './run-program-controls.mjs';
import {compileWebTestFindings,mergeDangerLevel,hostResolutionFindings,sortFindings} from './web-test-findings.mjs';
import {buildComplianceReport} from './compliance-report.mjs';
import {extractLinks,parseLinkListFile,parseLeadList,createDraftQueue,createBatchJobs} from './batch-intake.mjs';
import {processCompletionEvents,createWebTestLedger} from './completion-watcher.mjs';
import {createFirewallBridge} from './firewall-bridge.mjs';
import {checkForUpdates, stageUpdate} from './updater.mjs';
import {purgeFlaggedFiles, targetsFromReviewFindings, PURGE_CONFIRM_TOKEN} from './purge.mjs';
import {recordBlocklistVerdicts, readBlocklistLog} from './blocklist-feed.mjs';
import {renewPfAnchorIfOlder} from './pf-anchor-reload.mjs';
import {attachExplanation} from './finding-explain.mjs';
import {createOriginalEjection,reviewSource} from './review-ejection.mjs';
import {createGateScanner,createSeenStore,createClipboardPoller,createPbpasteReader} from './gate-scanners.mjs';
import {runArsenalPass, arsenalHumanGateAccepted} from './arsenal-runner.mjs';
import {createCodeScanController} from './code-scan-controls.mjs';
import {emitFindingReports} from './finding-reports.mjs';
import {runLocalModelAnalysisPass} from './local-model-analysis.mjs';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import {promises as dnsPromises} from 'node:dns';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawn } from 'node:child_process';
import { createIdentity, defaultIdentityDir, loadIdentity } from './armor.mjs';
import { hasCurrentAcceptance, recordAcceptance, TERMS_TEXT } from './terms.mjs';
import { scanFile, classifyBuffer } from './scan.mjs';
import { migrateCredentials, previewMigration } from './credential-vault.mjs';
import { createAccountSessionStore } from './account-session-store.mjs';
import { createArmorAccountSession } from './account-session.mjs';
import { activateArmor } from './activation-flow.mjs';
import { createCanaryHome } from './canary-home.mjs';
import { createLiveFeed } from './live-feed.mjs';
import { createPhoneNode } from './phone-node.mjs';
import { createAppPermissions } from './app-permissions.mjs';
import { hasActivation, recordActivation } from './activation-record.mjs';
import { assertProductIdentityDir, canonicalPath } from './product-paths.mjs';
import { createHostLittleBrother, enrichFindings } from './lb-host.mjs';
import { createArmorSubmitter, submitQueueDir, submitVaultDir } from './submit-request.mjs';
import { createGuardedSubmitTransport, createHttpSubmitSend, createVaultLiveness, CRM_INTAKE_URL } from './submit-transport-guard.mjs';
import { loadPqcWrapConfig, createPqcWrappedFetch } from './pqc-wrap.mjs';
import { daemonSocketFor } from './daemon-transport.mjs';
import { externalFile, sameExternalFile } from './vault-paths.mjs';
import { installationMetadata, machineHash } from './installation-metadata.mjs';
import TOOL_CATALOG from './tool-catalog.json' with {type:'json'};
import TOOL_REGISTRY from './tool-registry.json' with {type:'json'};
import {createScanProgress} from './scan-progress.mjs';
import {loadBrainPicker,ollamaInstalledTags} from './brain-picker-binding.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const UNCIAL_FONT_ROUTE = '/ui/uncial-antiqua.woff2';
const UNCIAL_FONT_FILE = 'uncial-antiqua.woff2';
const FONT_ROUTES = new Map([[UNCIAL_FONT_ROUTE, UNCIAL_FONT_FILE], ['/ui/sealed-hand.woff2', 'sealed-hand.woff2']]);

// Exact allowlisted UI asset. The request path is never joined: the route
// matches one pathname, then this reads one filename inside ui/. A symlink
// that resolves anywhere else is refused, and the bytes must be a wOFF2.
function readFont(name) {
  let dir;
  try { dir = fs.realpathSync(path.join(HERE, 'ui')); } catch { return null; }
  const expected = path.join(dir, name);
  let real;
  try { real = fs.realpathSync(expected); } catch { return null; }
  if (real !== expected || path.basename(real) !== name) return null;
  let bytes;
  try { bytes = fs.readFileSync(real); } catch { return null; }
  if (bytes.length < 48 || bytes.subarray(0, 4).toString('latin1') !== 'wOF2') return null;
  return bytes;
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
// The vault line names the machine, and the machine's name belongs to
// the operating system: when the owner renames their Mac, the app shows
// the new name on its own. The identity record keeps the label it was
// activated under — that label is history, not the display name.
// (Owner fix, 2026-11-22: a rename that left the app showing the old
// name read as the app ignoring the owner's own machine.)
export function machineLabel(identity) {
  return os.hostname() || identity?.label || null;
}

// Daemon ownership (root-cause fix, 2026-11-23): the app must bring its
// own protection daemon up. Before this, the dashboard only CHECKED the
// daemon's socket — a copy installed without the terminal launcher ran
// forever with automatic protection disconnected and no way to heal.
// Idempotent: a daemon that already answers is left alone. vaultd exits
// at once when no identity exists yet (first run), so callers retry on
// an interval; the retry is quiet after the first note.
let daemonSpawnAt = 0, daemonExitNoted = false;
async function ensureVaultDaemon(identityDir) {
  try {
    if ((await readProtectionStatus(identityDir)).connected) return true;
    const now = Date.now();
    if (now - daemonSpawnAt < 15000) return false;
    daemonSpawnAt = now;
    const logPath = path.join(identityDir, 'vaultd.log');
    let out;
    try { out = fs.openSync(logPath, 'a'); } catch { out = 'ignore'; }
    const child = spawn(process.execPath, [path.join(HERE, 'vaultd.mjs'), 'serve', '--identity-dir', identityDir], { detached: true, stdio: ['ignore', out, out], cwd: HERE });
    child.unref();
    console.log('armor dashboard: vault daemon was not answering; started vaultd (pid ' + child.pid + '), log: ' + logPath);
    await new Promise(r => setTimeout(r, 600));
    if (child.exitCode !== null) {
      if (!daemonExitNoted) { daemonExitNoted = true; console.log('armor dashboard: vaultd exited at once (code ' + child.exitCode + ') — the identity may not exist yet; will keep retrying quietly.'); }
      return false;
    }
    for (let i = 0; i < 20; i++) { await new Promise(r => setTimeout(r, 250)); if ((await readProtectionStatus(identityDir)).connected) { console.log('armor dashboard: vault daemon connected'); return true; } }
    console.log('armor dashboard: vault daemon started but did not connect within 5s; see ' + logPath);
    return false;
  } catch (e) { console.log('armor dashboard: daemon ensure failed: ' + (e && e.message)); return false; }
}

export function webTestAnnouncement(level) {
  return 'Full web test completed in a sealed cell: the page and everything it loaded were run and watched. The page source was also read on its own, without running it. Danger rating: ' + String(level || 'unknown').toUpperCase() + '. Inspection has limits; this is not a clean-device verdict.';
}

// Local-model findings arrive after announcement, reasons, disposition,
// and the compliance report were built from the earlier lanes. Merge the
// findings, then rebuild those derived fields so the review the page
// shows matches the final danger level.
export function refreshWebTestPresentation(review, modelFindings) {
  const added = (Array.isArray(modelFindings) ? modelFindings : []).map(attachExplanation);
  if (!added.length || !review) return review;
  review.webTest = review.webTest || {};
  review.webTest.findings = sortFindings([...(review.webTest.findings || []), ...added]);
  review.risk = review.risk || { level: 'unknown', reasons: [] };
  if (!Array.isArray(review.risk.reasons)) review.risk.reasons = [];
  review.risk.level = mergeDangerLevel(review.webTest.findings, review.findings || []);
  const addedReasons = added.filter((f) => f.severity !== 'info').slice(0, 4).map((f) => (f.title || f.rule || 'Local model finding') + ': ' + (f.detail || ''));
  if (addedReasons.length) review.risk.reasons = [...addedReasons, ...review.risk.reasons].slice(0, 8);
  if (added.some((f) => f.severity === 'critical' || f.severity === 'high') && review.disposition === 'reviewed') review.disposition = 'review-needed';
  review.complianceReport = buildComplianceReport({
    target: review.webTest.url,
    findings: review.webTest.findings,
    coverage: review.webTest.summary?.coverage || {},
    durationMs: review.webTest.durationMs ?? null,
  });
  review.announcement = webTestAnnouncement(review.risk.level);
  return review;
}

export function createArmorDashboard(options = {}) {
// Library/fixture instances are inert by default. Only the native entry point
// explicitly opts into the real OS store; tests must never clear a live login.
const identityDir = assertProductIdentityDir(options.identityDir || defaultIdentityDir());
// Flagship Part 3: PQC wrap on the Ronin-controlled HTTP egress seam.
// That seam stays off unless SCRIPTURE_ARMOR_PQC_WRAP=1, because the
// live ronininc.org endpoints cannot unwrap yet. When the flag is on,
// unmarked responses are refused. The isolation box always seals v4.
// Arsenal tool I/O is sealed across the seatbelt by arsenal-runner.
// This HTTP flag stays off unless SCRIPTURE_ARMOR_PQC_WRAP=1.
const pqcWrapConfig = loadPqcWrapConfig({ identityDir });
const egressFetch = pqcWrapConfig.enabled
  ? createPqcWrappedFetch({ core: pqcWrapConfig.core, fetchImpl: options.fetchImpl || globalThis.fetch })
  : (options.fetchImpl || globalThis.fetch);
const account = createArmorAccountSession({ sessionStore: options.sessionStore ?? null, fetchImpl: egressFetch, installationProvider: () => ({ ...installationMetadata(identityDir), machineHash: machineHash() }) });
const nativeReviewToken=options.nativeReviewToken||null;
const originalEjection=createOriginalEjection({identityDir});
// Flagship Part 1: the firewall bridge is the dashboard's one seam
// to the carried-over card-lane firewall set (firewall/). Its
// status reads are capability-probed and fail LOUD — a missing or
// unreadable piece reports the state as unknown, never as a quiet
// "not installed". firewallState caches the last proven read for
// /api/status, the way `protection` caches the daemon read; it
// stays null until a read actually proves something.
const firewall=createFirewallBridge({identityDir});
let firewallState=null;
// Flagship Part 2: the updater core's inputs. The version is the
// bundle's own, passed by the shell at spawn; without it the check
// compares against 0.0.0 — unreachable in practice, because an
// unprovisioned key slot refuses before any compare. The key slot
// is a file that ships ABSENT until the owner provisions the
// issuer keypair at publish time; absent => pinnedIssuerKey()
// returns null => the core reports issuer-key-not-provisioned and
// makes zero network requests.
const armorVersion = process.env.SCRIPTURE_ARMOR_VERSION || '0.0.0';
const issuerKeyPath = path.join(HERE, 'issuer-key.pem');
const latestUrl = 'https://ronininc.org/armor/latest.json';
const updateStagingDir = path.join(identityDir, 'update-staging');
function pinnedIssuerKey() {
  try { return fs.existsSync(issuerKeyPath) ? fs.readFileSync(issuerKeyPath, 'utf8') : null; } catch { return null; }
}
// Flagship Part 4: purge source registry. A completed native file
// review mints a purge source id (returned to the page as
// purgeSourceId) naming the reviewed original exactly the way the
// ejection lane's sourceEjectionId does — the page references the
// original by id, never by a path it supplies. Entries expire on
// the ejection lane's own five-minute discipline.
const purgeSources = new Map();
// Armor looks for an update a minute after it starts and twice a day, so nobody has to remember to. It asks one public
// address for the signed record and sends nothing about this computer. Downloading and installing stay a button.
let updateReady = null;
async function lookForUpdate() {
  if (armorVersion === '0.0.0') return;
  const r = await (options.checkForUpdates ?? checkForUpdates)({ currentVersion: armorVersion, latestUrl, pinnedPublicKeyPem: pinnedIssuerKey() });
  if (r.status === 'update-available') { if (updateReady !== r.latest.version) feed('update-ready', `Scripture Armor ${r.latest.version} is ready to install.`); updateReady = r.latest.version; }
  else if (r.status === 'up-to-date') updateReady = null;
}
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
const feedFile = path.join(identityDir, 'dashboard-feed.jsonl');
// Completion watcher ownership (flagship Part 6, 2026-11-23): the
// dashboard owns the completion watcher the way it owns vaultd — the
// difference is mechanical, not conceptual. completion-watcher.mjs
// ships as a library whose deliver() is injected by its caller; it
// has no serve entry and no child process to spawn, so the dashboard
// runs the sweep itself — on the listen interval and after each
// recorded completion — with deliver() bound to a DRY-RUN sink that
// appends the rendered payload to report-deliveries.log. No send
// code, no network, no credentials: the live Resend path is a later,
// owner-gated step, and this module never grows one.
const completionsFile = path.join(identityDir, 'job-completions.jsonl');
const completionStateFile = path.join(identityDir, 'completion-watcher-state.json');
const deliveriesLog = path.join(identityDir, 'report-deliveries.log');
let completionSweepRunning = false;
async function ensureCompletionWatcher() {
  if (completionSweepRunning) return;
  completionSweepRunning = true;
  try {
    await processCompletionEvents({ eventsPath: completionsFile, statePath: completionStateFile, deliver: async (payload) => { fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 }); fs.appendFileSync(deliveriesLog, JSON.stringify(payload) + '\n'); } });
  } catch (e) { console.log('armor dashboard: completion watcher sweep failed: ' + (e && e.message)); }
  finally { completionSweepRunning = false; }
}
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
const dashboardSettingsFile = path.join(identityDir, 'dashboard-settings.json');
// Home-surface palette: the only user setting the dashboard persists. Keys are
// the camelCase names the view maps to its CSS variables; values are #rrggbb.
const PALETTE_KEYS = new Set(['bg','bgGlow','panel','panelDeep','line','lineSoft','text','muted','inputBg','inputText','gold','goldText','goldDeep','goldWash','mint','green','greenDeep','greenWash','greenText','chipLine','chipBg','chipText','onGreen','shieldA','shieldB','danger','dangerBright','dangerDeep','dangerWash','termBg','termText','termDim','termAccent']);
function cleanPalette(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const palette = {};
  for (const [key, value] of Object.entries(input)) {
    if (!PALETTE_KEYS.has(key) || typeof value !== 'string' || !/^#[0-9a-f]{6}$/i.test(value)) return null;
    palette[key] = value.toLowerCase();
  }
  return palette;
}
function readPalette() {
  try { return cleanPalette(JSON.parse(fs.readFileSync(dashboardSettingsFile, 'utf8'))?.palette); } catch { return null; }
}
// Gate scanners (flagship spec item 4): the second key in the same
// settings file. Absent = ON — the whole program defaults on (owner
// ruling, 2026-11-26); the user turns it off from the settings
// surface. Both writers MERGE into the file: the palette writer
// previously replaced the whole document, which would have erased
// this key (and a gate writer doing the same would erase the
// palette). One settings document, merged writes.
function readDashboardSettings() {
  try { const parsed = JSON.parse(fs.readFileSync(dashboardSettingsFile, 'utf8')); return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}; } catch { return {}; }
}
function writeDashboardSettings(patch) {
  fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(dashboardSettingsFile, JSON.stringify({ ...readDashboardSettings(), ...patch }), { mode: 0o600 });
}
function gateScannersEnabledSetting() {
  return readDashboardSettings().gateScanners !== false;
}
// Brain Library dropdown (owner order, 2026-12-19): the dashboard's brain
// setting reads the Kingmaker Brain Library through lib/brain-picker.mjs —
// the same view-model `kingmaker models brains` prints — and a pin writes
// through the picker's selectBrain(), the same saveModelChoice() path
// `kingmaker models use` writes (state/local-model.txt). The chain is
// reached through brain-picker-binding.mjs (bundle-resident first, checkout
// fallback, fail closed with the wall named), and the engine's paths are
// resolved with the chain's own resolvePaths() — this module invents no
// second choice file and no parallel pin store. options.brainPicker is the
// test seam, the same injection shape as options.fetchImpl.
let brainPickerPromise = null;
function brainPicker() {
  if (!brainPickerPromise) {
    brainPickerPromise = (async () => {
      if (options.brainPicker) return options.brainPicker;
      const { picker, pathsModule } = await loadBrainPicker();
      return { loadBrainChoices: picker.loadBrainChoices, selectBrain: picker.selectBrain, paths: pathsModule.resolvePaths() };
    })();
  }
  return brainPickerPromise;
}
// The installed set comes from the binding's loopback Ollama probe
// (brain-picker-binding.mjs ollamaInstalledTags) — this module makes no
// direct fetch calls; its network goes through its injected seams.
async function brainChoicesResponse(res) {
  let bp;
  try { bp = await brainPicker(); } catch (error) { return json(res, 503, { ok: false, error: error.message }); }
  const vm = await bp.loadBrainChoices({ paths: bp.paths, installedTags: await ollamaInstalledTags() });
  return json(res, 200, { ok: true, ...vm });
}
async function brainSelectResponse(input, res) {
  let bp;
  try { bp = await brainPicker(); } catch (error) { return json(res, 503, { ok: false, error: error.message }); }
  if (!input || typeof input.tag !== 'string' || !input.tag) return json(res, 400, { ok: false, error: 'Choose a brain from the list first.' });
  const vm = await bp.loadBrainChoices({ paths: bp.paths, installedTags: await ollamaInstalledTags() });
  const entry = vm.entries.find((e) => e.tag === input.tag || e.slug === input.tag || e.id === input.tag);
  if (!entry) return json(res, 400, { ok: false, error: 'That brain is not in the Brain Library list for this Mac. Refresh the list and choose again.' });
  // Not on this Mac yet: refuse LOUD, naming the pull — the pin must never
  // point the local lane at weights that do not exist here (the CLI's own
  // rule for `models use` on an uninstalled library entry).
  if (!entry.installed) return json(res, 422, { ok: false, error: `${entry.tag} is in the Brain Library but is not on this Mac yet, so it cannot be pinned. Pull it first: kingmaker models library pull ${entry.tag}` });
  const chosen = bp.selectBrain(bp.paths, entry.tag);
  feed('brain-choice', `Brain pinned to ${chosen} from the Brain Library panel. It takes effect when Kingmaker next starts.`);
  return json(res, 200, { ok: true, chosen });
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
      const access=await account.verifyAccess();
      if(!status().activated) return;
      deviceLeaseUntil=Math.min(Date.now()+60000,Number(access.term.endsAt)*1000);
      if(Number.isFinite(deviceLeaseUntil)&&deviceLeaseUntil>Date.now())device.start(trigger);
    } catch {deviceLeaseUntil=0;}
    finally {deviceRenewing=null;}
  })();
  await deviceRenewing;
}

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
    send: createHttpSubmitSend({ endpoint: CRM_INTAKE_URL, fetchImpl: egressFetch }),
    vaultAlive: createVaultLiveness({ socketPath: daemonSocketFor(identityDir) }),
  }),
});

const canaryHome = createCanaryHome({ identityDir, account, fetchImpl: egressFetch, feed: (type, message) => feed(type, message), ...(options.homeDir ? { home: options.homeDir } : {}) });
const liveFeed = createLiveFeed({ identityDir, protectionFeed: () => readProtectionFeed(feedFile), firewallState: () => firewallState });
const phoneNode = createPhoneNode({ identityDir, feed: (type, message) => feed(type, message), ...options.phoneNode });
const appPermissions = createAppPermissions({ identityDir, feed: (type, message) => feed(type, message), ...options.appPermissions });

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
const TOOL_IDS=new Map(TOOL_REGISTRY.tools.map(tool=>[tool.id,tool]));
// SCAN page progress bar / percent / ETA: real units only (web-test stages +
// one unit per bound arsenal tool). See scan-progress.mjs.
const codeScan=createCodeScanController({identityDir,feed:(type,message)=>feed(type,message),exclusive:operation=>exclusiveAnalysis(operation)});
const scanProgress=createScanProgress({boundTools:TOOL_REGISTRY.tools.filter(tool=>tool.toolPath).length});
const TOOL_STAGES=new Set(TOOL_REGISTRY.stages.map(stage=>stage.id));
const TOOL_STATES=new Set(['started','completed','skipped','failed']);
const toolRunOrder=new Map();
function toolActivity(scan,link,toolId,stage,state,status='') {
  if(!TOOL_IDS.has(toolId)||!TOOL_STAGES.has(stage)||!TOOL_STATES.has(state))throw Error('invalid tool activity');
  const clean=String(status).replace(/[\r\n\t]+/g,' ').replace(/\s+/g,' ').trim().slice(0,120);
  const order=(toolRunOrder.get(scan)||0)+1;toolRunOrder.set(scan,order);
  feed('tool-activity',`${toolId} ${state}`,{scan,run:scan,link,order,toolId,stage,state,status:clean});
}

function readFeed() {return readProtectionFeed(feedFile);}

// Flagship spec item 4: gate scanners — automatic scan-on-contact.
// gate-scanners.mjs owns the trigger, the dedupe and the rate
// limits; the pieces below are this dashboard's existing lanes,
// injected: scanOne is the manual native-link lane's own core
// (guarded intake -> source review -> nothing executed), and the
// verdict recorder is the web-test lane's blocklist call, unchanged.
// The gate runs only while this install is activated, like every
// other native lane, and only while the settings toggle is on
// (default on). Every outcome surfaces on the protection feed,
// which status() already serves; status() also carries the
// scanner's counters.
const gateSeenFile = path.join(identityDir, 'gate-scanners-seen.json');
async function runGateReview(job) {
  await device?.stop(); let intake;
  try {
    return await exclusiveAnalysis(async () => {
      intake = await retrieveReviewLink(job.url);
      const review = await reviewUploadedFile(intake.bytes, intake.name, { readRoots: reviewToolRoots(intake.bytes, intake.name), protectedRoots: [identityDir, identityDir + '.installation'], retentionIdentityDir: identityDir });
      if (intake.source.partial) { review.status = 'limited'; if (review.risk.level === 'low') review.risk.level = 'unknown'; }
      await enrichReviewResult(review);
      feed('gate-scan', `Gate scan (contact link review): ${review.disposition}, danger ${review.risk.level}. No linked content was executed. The full sealed-cell web test remains available from the review surface.`);
      return { danger: review.risk.level, disposition: review.disposition, findings: review.findings || [] };
    });
  } finally { intake?.bytes.fill(0); device?.start('resume'); }
}
const gateActivated = () => {
  const identity = loadIdentity(identityDir);
  return Boolean(account.state().authenticated && identity && hasCurrentAcceptance(identityDir, 'owner') && hasActivation(identityDir, identity));
};
const gateScanner = createGateScanner({
  isEnabled: () => gateScannersEnabledSetting() && gateActivated(),
  scanOne: runGateReview,
  recordVerdicts: ({ target, findings, runId }) => recordBlocklistVerdicts({ identityDir, target, findings, runId, lookup: async (host) => dnsPromises.lookup(host, { all: true, verbatim: true }) }),
  onEvent: (type, record) => {
    if (type === 'gate-refused') feed('gate-refused', `Gate scanner refused ${record.url}: ${record.reason}`);
    else if (type === 'gate-blocklist') feed('firewall-blocklist', `Gate scan verdict condemned ${[...new Set(record.added.map((e) => e.host))].join(', ')}: ${record.added.length} address entr${record.added.length === 1 ? 'y' : 'ies'} added to the firewall blocklist feed. The pf anchor takes the feed at the firewall layer's next anchor load.`);
    else if (type === 'gate-blocklist-unresolved') feed('firewall-blocklist', 'Gate-condemned host(s) could not be resolved for the blocklist feed: ' + record.unresolved.join(', ') + '. Nothing was recorded for them.');
    else if (type === 'gate-blocklist-failed') feed('firewall-blocklist', 'The blocklist feed could not be written for a gate verdict: ' + record.error);
    else if (type === 'gate-dropped') feed('gate-dropped', `Gate scanner dropped ${record.count} link(s) (${record.reason === 'queue-full' ? 'queue full' : 'hourly cap reached'}). They were not scanned.`);
    else if (type === 'gate-scan-failed') feed('gate-scan-failed', `Gate scan failed for ${record.url}: ${record.error}`);
    else if (type === 'gate-disabled-drop') feed('gate-scanner', 'Gate scanners are off, or this install is not activated; a contact link was not scanned.');
  },
  seenStore: createSeenStore({ file: gateSeenFile }),
});
const gatePoller = process.platform === 'darwin' ? createClipboardPoller({
  readText: createPbpasteReader(),
  intervalMs: 1000,
  onContact: (contact) => gateScanner.handleContact(contact),
  onError: (error) => feed('gate-scanner', 'Gate scanner clipboard watch could not read the clipboard: ' + error.message + '. Clipboard gate scanning is dark until a read succeeds; in-app link review is unaffected.'),
}) : null;

// Resource headroom for runs the user explicitly starts by hand
// (sandbox review routes). deviceResources() itself is unchanged and
// still hard-gates the background lanes (device protection tick,
// repository review). A user-initiated run is never refused for
// headroom: the measurement only downgrades the run to a warning —
// a feed line here, headroom:'low' on the response — because the
// owner, not the gate, decides what runs on their machine. (Owner
// defect report, 2026-11-23: the 503 refusal made the flagship web
// test un-runnable on the 8 GB / low-disk hardware class it ships
// to.) A measurement that throws counts as low headroom, not as a
// refusal.
async function userRunHeadroom() {
  let ok = true;
  try { ok = await (options.deviceResources||deviceResources)(identityDir); } catch { ok = false; }
  if (!ok) feed('resource-headroom', 'Resource headroom is low on this device; running anyway at your request.');
  return ok ? 'ok' : 'low';
}

function json(res, status, body) {
  const data = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': data.length, 'cache-control': 'no-store' });
  res.end(data);
}

async function body(req, limit = 64 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > limit) throw new Error('request too large');
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new Error('Invalid JSON request.'); }
}

function status() {
  const identity = loadIdentity(identityDir);
  let migration = { count: 0, entries: [] };
  try { migration = previewMigration(migrationManifest, { identityDir }); } catch (error) { migration = { count: 0, entries: [], error: error.message }; }
  const activatedNow = Boolean(account.state().authenticated && identity && hasCurrentAcceptance(identityDir, 'owner') && hasActivation(identityDir, identity));
  // One protection verdict (2026-11-27, the continuity fix): every
  // surface renders from these same fields — this panel's headline
  // and the menu-bar companion reading /api/review/native-status —
  // so the app can no longer tell the owner he is protected in one
  // place and unprotected in another. The verdict names its gap in
  // the same breath; the detail lines stay below it.
  const daemonConnected = !!(protection && protection.state && !['checking', 'daemon_unavailable'].includes(protection.state));
  const fwState = firewallState && firewallState.state;
  const verdict = !activatedNow
    ? { state: 'not-activated', headline: 'Not activated — sign in and activate to turn protection on.' }
    : !daemonConnected
      ? { state: 'daemon-down', headline: 'Not protected — the device daemon is not connected.' }
      : fwState === 'verified-active'
        ? { state: 'protected', headline: 'Protected — automatic protection is active and the firewall is verified.' }
        : fwState === 'not-installed'
          ? { state: 'protected-no-firewall', headline: 'Protected — automatic protection is active. The firewall is not installed.' }
          : { state: 'protected-firewall-unverified', headline: 'Protected — automatic protection is active. Firewall enforcement is not yet verified; see the firewall line below.' };
  return {
    activated: activatedNow,
    account: account.state(),
    protection,
    protectionAt: protectionCheckedAt ? new Date(protectionCheckedAt).toISOString() : null,
    firewall: firewallState,
    verdict,
    repositoryReview:repositoryReview.state(),
    scanProgress:scanProgress.state(),
    codeScan:codeScan.state(),
    gateScanners: gateScanner.state(),
    deviceScan: device?.state() || {state:'not_enabled',wholeDeviceCoverageVerified:false},
    label: machineLabel(identity),
    migration,
    updateReady,
    feed: readFeed(),
  };
}

function safeTarget(input) {
  return externalFile(String(input || ''), { identityDir });
}

function intakeOptionsFromInput(input = {}) {
  const controls = normalizeRunControls(input);
  const options = {
    headers: controls.headers,
    userAgent: input.userAgent ?? input.user_agent,
    rps: controls.rps,
  };
  if (input.scope !== undefined) options.scope = input.scope;
  if (input.maxDepth !== undefined) options.maxDepth = input.maxDepth;
  if (input.pageBudget !== undefined) options.pageBudget = input.pageBudget;
  return options;
}

function reviewSliceBytes(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length) return bytes;
  return bytes.length > SANDBOX_REVIEW_BYTES ? Buffer.from(bytes.subarray(0, SANDBOX_REVIEW_BYTES)) : bytes;
}

async function reviewCrawledIntake(intake, reviewOpts) {
  const pages = Array.isArray(intake.pages) && intake.pages.length
    ? intake.pages
    : [{ bytes: intake.bytes, contentType: intake.contentType, url: intake.url }];
  let merged = null;
  const rank = { low: 0, unknown: 1, moderate: 2, high: 3, critical: 4 };
  for (const page of pages) {
    const slice = reviewSliceBytes(page.bytes);
    if (!slice?.length) continue;
    const name = /html/i.test(page.contentType || '') ? 'webpage.html' : (intake.name || 'linked-content.data');
    const review = await reviewUploadedFile(slice, name, { ...reviewOpts, readRoots: reviewToolRoots(slice, name) });
    if (!merged) { merged = review; continue; }
    merged.findings = [...(merged.findings || []), ...(review.findings || [])].slice(0, 100);
    if ((rank[review.risk?.level] ?? 0) > (rank[merged.risk?.level] ?? 0)) merged.risk = review.risk;
    if (review.disposition === 'ejected' || (review.disposition === 'review-needed' && merged.disposition === 'reviewed')) merged.disposition = review.disposition;
    if (review.status === 'limited') merged.status = 'limited';
    if (Array.isArray(review.limitations)) merged.limitations = [...(merged.limitations || []), ...review.limitations];
  }
  if (!merged) throw Error('No in-scope page bytes were available for review.');
  return merged;
}

async function webTestResponse(input,res) {
    let probe;
    try{probe=JSON.parse(input.probe);}catch{return json(res,400,{ok:false,error:'The web test record could not be read.'});}
    try{publicReviewURL(input.url);}catch(error){return json(res,400,{ok:false,error:error.message});}
    let intakeOptions;
    try{intakeOptions=intakeOptionsFromInput(input);}catch(error){return json(res,400,{ok:false,error:error.message});}
    if(!probe||probe.schema!=='scripture-armor.web-probe/1'||probe.url!==input.url)return json(res,400,{ok:false,error:'The web test record does not match the requested link.'});
    const headroom=await userRunHeadroom();
    // Sandbox review terminal (owner requirement, 2026-11-23): every
    // stage of this run appends one feed line scoped to this run id;
    // the review pane renders the latest run's lines as a live
    // terminal. Every line below names a stage that actually runs —
    // the worker's own stage events arrive through onProgress.
    const runId=crypto.randomUUID();
    const term=line=>{try{feed('run-terminal',line,{run:runId,term:1});}catch{}};
    const ledger = createWebTestLedger({ eventsPath: completionsFile, jobId: runId, url: input.url });
    scanProgress.start(runId, { label: input.url });
    const checkpoint = (stage) => {
      scanProgress.stage(stage);
      try { ledger.checkpoint(stage); }
      catch (error) { feed('completion-ledger', 'Could not record ' + stage + ': ' + error.message); }
    };
    checkpoint('start');
    const progressLine=ev=>{if(!ev||typeof ev.tool!=='string')return;
      const tool=TOOL_IDS.get(ev.tool),state={start:'started',done:'completed',skip:'skipped',fail:'failed'}[ev.phase];if(!tool||!state)return;
      toolActivity(runId,input.url,ev.tool,tool.defaultStage,state,ev.detail||'');
      term('['+ev.tool+'] '+({started:'running…',completed:'done',skipped:'not run',failed:'failed'}[state])+(ev.detail?' — '+ev.detail:''));};
    term('[web-test] run started — '+input.url);
    if(headroom==='low')term('[resources] headroom is low on this device — running anyway at your request');
    let intake;
    try {
      await device?.stop();
      const result=await exclusiveAnalysis(async()=>{
        checkpoint('intake');
        term('[intake] retrieving the page source…');
        intake=await retrieveReviewLink(input.url, intakeOptions);
        term('[intake] done — '+intake.bytes.length+' bytes'+(intake.pages?.length>1?' across '+intake.pages.length+' in-scope pages':''));
        checkpoint('source-review');
        term('[source-review] running the page source through the review lane…');
        const review=await reviewCrawledIntake(intake,{protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir,onProgress:progressLine});
        term('[source-review] done — '+(review.findings||[]).length+' source finding'+((review.findings||[]).length===1?'':'s'));
        const sourceScripts=[];
        try{const html=intake.bytes.toString('utf8');for(const m of html.matchAll(/<script[^>]*\ssrc\s*=\s*["']([^"']+)["']/gi)){try{sourceScripts.push(new URL(m[1],input.url).href);}catch{}}}catch{}
        checkpoint('cell-probe');
        term('[cell-probe] compiling the sealed-cell record…');
        const compiled=compileWebTestFindings(probe,{sourceScripts});
        term('[cell-probe] done — '+compiled.findings.length+' behavior finding'+(compiled.findings.length===1?'':'s'));
        checkpoint('host-resolution');
        term('[host-resolution] resolving the names the page used…');
        const resolution=await hostResolutionFindings(probe,async(host)=>dnsPromises.lookup(host,{all:true,verbatim:true}));
        term('[host-resolution] done — '+resolution.checkedHosts+' host'+(resolution.checkedHosts===1?'':'s')+' checked, '+resolution.findings.length+' private-address finding'+(resolution.findings.length===1?'':'s'));
        if(resolution.findings.length)compiled.findings=sortFindings([...compiled.findings,...resolution.findings]);
        const findings=compiled.findings.map(attachExplanation);
        review.risk.level=mergeDangerLevel(compiled.findings,review.findings||[]);
        if(compiled.findings.length)review.risk.reasons.unshift(...compiled.findings.filter(f=>f.severity!=='info').slice(0,4).map(f=>f.title+': '+f.detail));
        review.risk.reasons=review.risk.reasons.slice(0,8);
        if(compiled.findings.some(f=>['critical','high'].includes(f.severity))&&review.disposition==='reviewed')review.disposition='review-needed';
        const limitations=[];
        if(resolution.unresolvedHosts.length)limitations.push('These names the page used could not be resolved for the private-address check: '+resolution.unresolvedHosts.join(', ')+'.');
        if(compiled.summary.coverage.timedOut)limitations.push('The page was still active when the test’s time limit ended; later behavior was not watched.');
        if(compiled.summary.coverage.requestCapHit)limitations.push('The page loaded more resources than the test records; the census is partial.');
        review.webTest={targetExecuted:true,url:probe.url,finalUrl:probe.finalUrl||probe.url,durationMs:compiled.summary.durationMs,findings,summary:compiled.summary,limitations};
        review.complianceReport=buildComplianceReport({target:probe.url,findings:compiled.findings,coverage:compiled.summary.coverage,durationMs:compiled.summary.durationMs});
        review.announcement=webTestAnnouncement(review.risk.level);
        return review;
      });
      checkpoint('enrichment');
      await enrichReviewResult(result);
      // Flagship Part 8, step 4: enforcement feed. A verdict that
      // condemns a host (critical/high behavior findings) records
      // that host's addresses into the firewall blocklist feed
      // (blocklist-feed.mjs), logged against this run's completion
      // record. A feed failure never fails the web test. The pf
      // anchor itself is reloaded by the firewall layer at its
      // next anchor load — this app holds no privileged channel
      // to pfctl, and the feed line says so rather than claiming
      // the running anchor changed.
      checkpoint('blocklist');
      try {
        const fed = await recordBlocklistVerdicts({ identityDir, target: result.webTest.url, findings: result.webTest.findings, runId, lookup: async (host) => dnsPromises.lookup(host, { all: true, verbatim: true }) });
        if (fed.added.length) feed('firewall-blocklist', `Web test verdict condemned ${[...new Set(fed.added.map((e) => e.host))].join(', ')}: ${fed.added.length} address entr${fed.added.length === 1 ? 'y' : 'ies'} added to the firewall blocklist feed (${fed.feedPath}). The pf anchor takes the feed at the firewall layer's next anchor load.`);
        if (fed.held && fed.held.length) feed('firewall-blocklist', 'Not blocked, held for your review: ' + fed.held.map((h) => h.host).join(', ') + ' — named only by in-page telemetry the native probe could not corroborate, so it was not added to the firewall blocklist feed. The finding stays in the report.');
        if (fed.unresolved.length) feed('firewall-blocklist', 'Condemned host(s) could not be resolved for the blocklist feed: ' + fed.unresolved.join(', ') + '. Nothing was recorded for them.');
      } catch (error) { feed('firewall-blocklist', 'The blocklist feed could not be written: ' + error.message); }
      // Arsenal wiring (2026-11-27, owner ruling: no inventory-only
      // tools): after the verdict, every bound Colosseum tool is
      // called in registry order and records its true state through
      // the same activity feed the native tools use.
      let arsenal = { ran: 0, verified: 0, skipped: 0, failed: 0, needsRuntimeIds: [] };
      let localModel = { analyzed: 0, failed: 0, skipped: 0, model: null, findings: [] };
      try {
        checkpoint('arsenal');
        const humanGate = input.arsenalHumanGate && typeof input.arsenalHumanGate === 'object' ? input.arsenalHumanGate : {
          confirmed: input.arsenalConfirm === 'RUN_ARSENAL_PASS',
          token: typeof input.arsenalConfirm === 'string' ? input.arsenalConfirm : '',
          intake: typeof input.humanIntake === 'string' ? input.humanIntake : '',
          source: typeof input.intakeSource === 'string' ? input.intakeSource : '',
        };
        if (!arsenalHumanGateAccepted(humanGate)) {
          term('[arsenal] withheld — explicit human confirmation of manual intake is required.');
          feed('arsenal', 'The arsenal pass was withheld: pasteboard scan-on-copy and unconfirmed bar submit cannot start it. Confirm manual intake to run the boxed arsenal.');
          arsenal = { ran: 0, verified: 0, skipped: TOOL_REGISTRY.tools.filter((tool) => tool.toolPath).length, failed: 0, needsRuntimeIds: [], gated: true };
        } else {
        term('[arsenal] calling the full arsenal in sequence…');
        arsenal = await runArsenalPass({ tools: TOOL_REGISTRY.tools, target: result.webTest.url, humanGate, record: (toolId, stage, state, status) => { scanProgress.tool(state); toolActivity(runId, input.url, toolId, stage, state, status); } });
        }
        // Local-model lane: cover needs-runtime skips by analyzing already-
        // collected artifacts with an abliterated local model only. Read-only;
        // never attacks the target. Counts as analyzed (not a silent skip).
        const needsRuntime = Array.isArray(arsenal.needsRuntimeIds) ? arsenal.needsRuntimeIds : [];
        if (needsRuntime.length) {
          checkpoint('local-model');
          term('[local-model] covering ' + needsRuntime.length + ' needs-runtime check' + (needsRuntime.length === 1 ? '' : 's') + ' with a local abliterated model…');
          let pageSource = '';
          try { pageSource = intake?.bytes ? intake.bytes.toString('utf8') : ''; } catch { pageSource = ''; }
          localModel = await runLocalModelAnalysisPass({
            toolIds: needsRuntime,
            tools: TOOL_REGISTRY.tools,
            target: result.webTest.url,
            pageSource,
            probe,
            sourceFindings: result.findings || [],
            behaviorFindings: result.webTest.findings || [],
            hostResolution: { checkedHosts: result.webTest.summary?.hostsChecked, unresolvedHosts: [], findings: [] },
            record: (toolId, stage, state, status) => { scanProgress.tool(state); toolActivity(runId, input.url, toolId, stage, state, status); },
          });
          if (localModel.findings?.length) refreshWebTestPresentation(result, localModel.findings);
          term('[local-model] done — ' + (localModel.analyzed || 0) + ' analyzed by ' + (localModel.model || 'local model') + ', ' + (localModel.findings?.length || 0) + ' finding' + ((localModel.findings?.length || 0) === 1 ? '' : 's'));
        }
        const stillSkipped = Math.max(0, (arsenal.skipped || 0) - (localModel.analyzed || 0));
        term('[arsenal] done — ' + (arsenal.ran || 0) + ' ran on target, ' + (localModel.analyzed || 0) + ' analyzed by local model, ' + arsenal.verified + ' callable/inventory, ' + stillSkipped + ' skipped (wrong-kind / needs-build / not-runnable), ' + ((arsenal.failed || 0) + (localModel.failed || 0)) + ' failed');
      } catch (error) {
        feed('arsenal', 'The arsenal pass could not run: ' + error.message);
        throw error;
      }
      checkpoint('verdict');
      const verdict = '[verdict] danger '+String(result.risk.level||'unknown').toUpperCase()+' — '+result.webTest.findings.length+' behavior finding'+(result.webTest.findings.length===1?'':'s')+', '+(result.findings||[]).length+' source finding'+((result.findings||[]).length===1?'':'s');
      feed('run-terminal', verdict, {run: runId, term: 1});
      try {
        ledger.complete(verdict, {
          findings: result.webTest.findings,
          danger: result.risk.level,
          coverage: result.webTest.summary?.coverage,
          durationMs: result.webTest.durationMs,
          registeredEmail: account.state()?.email,
        });
        void ensureCompletionWatcher();
        feed('web-test', verdict, { run: runId, status: 'complete', verdict });
      } catch (error) { feed('completion-ledger', 'Could not publish completion: ' + error.message); }
      scanProgress.complete(verdict);
      return json(res,200,{ok:true,review:result,headroom,runId,source:{...intake.source,scope:'Full web test: the page and everything it loaded ran inside a sealed cell and were watched. The page source was also read without running it.'}});
    }catch(error){scanProgress.fail(error&&error.message||'the run did not finish');term('[web-test] FAILED — '+(error&&error.message||'the run did not finish'));throw error;}
    finally{intake?.bytes.fill(0);device?.start('resume');}
}
async function reviewLinkResponse(input,res) {
    try{publicReviewURL(input.url);}catch(error){return json(res,400,{ok:false,error:error.message});}
    let intakeOptions;
    try{intakeOptions=intakeOptionsFromInput(input);}catch(error){return json(res,400,{ok:false,error:error.message});}
    if(repositoryReference(input.url)){await device?.stop();const repositoryJob=repositoryReview.start(input.url);return json(res,202,{ok:true,repositoryJob});}
    const headroom=await userRunHeadroom();
    await device?.stop();let intake;
    try {
      const result=await exclusiveAnalysis(async()=>{
        intake=await retrieveReviewLink(input.url, intakeOptions);
        return reviewCrawledIntake(intake,{protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir});
      });
      if(intake.source.partial){
        result.status='limited';result.limitations.push(intake.source.scope);
        if(result.risk.level==='low')result.risk.level='unknown';
        result.announcement='Partial webpage review only. The adaptive intake prefix was inspected; the remainder was not retrieved. No complete-page safety verdict is issued. '+result.announcement;
      }
      await enrichReviewResult(result);
      feed('link-review',`Public ${intake.source.kind} review: ${result.disposition}, danger ${result.risk.level}. No linked content was executed.`);
      return json(res,200,{ok:true,review:result,source:intake.source,headroom});
    }finally{intake?.bytes.fill(0);device?.start('resume');}
}

async function gateContactResponse(input,res) {
  // Spec item 4, native seam: the app shell's NSPasteboard
  // changeCount watcher posts changed clipboard text here. The
  // payload is identical to the built-in poller's contact, and the
  // scanner cannot tell the two apart. Activation was already
  // enforced above, with every other native route.
  if (typeof input.text !== 'string' || !input.text) return json(res, 400, { ok: false, error: 'Gate contact needs clipboard text.' });
  const receipt = gateScanner.handleContact({ source: typeof input.source === 'string' ? input.source : 'native', text: input.text.slice(0, 512 * 1024) });
  return json(res, 200, { ok: true, gate: receipt });
}

async function batchIntakeResponse(input,res) {
  // Flagship Part 7 intake: pasted text, or a dropped file's text, is
  // parsed HERE — server-side, by batch-intake.mjs — and the caller
  // receives one job per link in the shipped native-webtest route
  // shape, to run sequentially through the native chain. A dropped
  // file that is not a link list returns isLinkList:false with no
  // jobs, so the page falls back to the ordinary single-file review.
  if (typeof input.fileText === 'string') {
    if(/\.(?:csv|json)$/i.test(String(input.fileName||''))){
      try{const parsed=parseLeadList(input.fileText,input.fileName),urlColumn=typeof input.urlColumn==='string'?input.urlColumn:parsed.columns.find(column=>/^(?:url|website|link|target)$/i.test(column)),labelColumn=typeof input.labelColumn==='string'?input.labelColumn:parsed.columns.find(column=>/^(?:business(?: name)?|name|company)$/i.test(column));if(!urlColumn)return json(res,200,{ok:true,isLinkList:true,needsColumns:true,columns:parsed.columns,jobs:[]});const draft=createDraftQueue(parsed.rows,{urlColumn,labelColumn});return json(res,200,{ok:true,isLinkList:true,jobs:createBatchJobs(draft.valid.map(row=>row.url),{source:'file'}).map((job,index)=>({...job,label:draft.valid[index].label})),count:draft.valid.length,duplicates:draft.duplicates.length,rejected:draft.rejected.length});}catch(error){return json(res,400,{ok:false,error:'Lead list could not be read: '+error.message});}
    }
    const parsed = parseLinkListFile(Buffer.from(input.fileText, 'utf8'), typeof input.fileName === 'string' ? input.fileName : 'dropped-file.txt');
    if (!parsed.isLinkList) return json(res, 200, { ok: true, isLinkList: false, jobs: [], rejectedLines: parsed.rejectedLines.length });
    return json(res, 200, { ok: true, isLinkList: true, jobs: createBatchJobs(parsed.links, { source: 'file' }), count: parsed.links.length });
  }
  if (typeof input.text === 'string') {
    const draft=createDraftQueue(parseLeadList(input.text,'paste.txt').rows,{urlColumn:'url'}),jobs=createBatchJobs(draft.valid.map(row=>row.url),{source:'paste'}).map((job,index)=>({...job,label:draft.valid[index].label}));
    return json(res,200,{ok:true,isLinkList:false,jobs,count:jobs.length,duplicates:draft.duplicates.length,rejected:draft.rejected.length,duplicateRows:draft.duplicates,rejectedRows:draft.rejected});
  }
  return json(res, 400, { ok: false, error: 'Batch intake needs pasted text or the text of a dropped file.' });
}

async function refreshFirewallState() {
  const result = await firewall.status();
  if (!result.ok) return result;
  const blocklist = readBlocklistLog(identityDir);
  firewallState = { ...result.firewall, install: result.install, blocklist: { count: blocklist.count, hosts: blocklist.hosts } };
  return { ok: true, firewall: firewallState };
}

async function firewallStatusResponse(input,res) {
  const result = await refreshFirewallState();
  if (!result.ok) return json(res, 503, { ok: false, error: result.error, firewall: { anchor: firewall.anchor, state: 'unknown' } });
  return json(res, 200, result);
}

async function firewallInstallResponse(input,res) {
  const result = firewall.install();
  if (!result.ok) return json(res, 500, { ok: false, error: result.error });
  if (result.started) feed('firewall-install', 'Firewall first-install started from the app; its log is at ' + result.log + '. Its outcome is reported by the firewall status read, not by this start.');
  return json(res, 202, { ok: true, started: result.started, alreadyRunning: Boolean(result.alreadyRunning), log: result.log });
}

async function purgeResponse(input,res) {
  // Flagship Part 4: purge the flagged original of a completed
  // native review. The body mirrors the eject-original contract —
  // the original is referenced by the id the review minted
  // (purgeSourceId), never by a page-supplied path — and carries
  // the review's findings, from which purge.mjs derives its
  // targets (a source with no recorded hash yields NO targets;
  // standing is never invented). Dry-run is the default; a live
  // run requires the body's confirm to equal purge.mjs's own
  // PURGE_CONFIRM_TOKEN. The response is purge.mjs's receipt
  // manifest, verbatim, under `purge`.
  const entry = typeof input.id === 'string' ? purgeSources.get(input.id) : null;
  if (!entry) return json(res, 400, { ok: false, error: 'Purge source expired or unknown. Review the file again.' });
  if (entry.until < Date.now()) { purgeSources.delete(input.id); return json(res, 400, { ok: false, error: 'Purge source expired. Review the file again.' }); }
  if (!Array.isArray(input.findings)) return json(res, 400, { ok: false, error: 'Purge needs the review\u2019s findings.' });
  const targets = targetsFromReviewFindings(input.findings, { path: entry.path, contentSha256: entry.contentSha256 });
  if (!targets.length) return json(res, 422, { ok: false, error: 'This review recorded no content hash for its original, so purge standing cannot be proven. Nothing was purged.' });
  const dryRun = input.dryRun !== false;
  const action = input.action === 'remove' ? 'remove' : 'quarantine';
  const receiptPath = path.join(identityDir, 'purge-receipts', 'purge-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json');
  await device?.stop();
  try {
    const manifest = await purgeFlaggedFiles({ targets, identityDir, dryRun, confirm: typeof input.confirm === 'string' ? input.confirm : '', action, receiptPath });
    if (manifest.fatal) return json(res, 400, { ok: false, error: manifest.fatal, purge: manifest });
    if (!dryRun) purgeSources.delete(input.id);
    feed('purge', `Purge ${dryRun ? 'dry run' : 'live run'} over ${manifest.summary.total} flagged original(s): ${manifest.summary.purged} purged, ${manifest.summary.wouldPurge} would purge, ${manifest.summary.refused} refused, ${manifest.summary.absent} already absent.`);
    return json(res, 200, { ok: true, purge: manifest });
  } finally { device?.start('resume'); }
}

async function api(req, res, url) {
  if(req.method==='POST'&&['/api/review/native-status','/api/review/native-file','/api/review/native-report','/api/review/native-finding','/api/review/native-retain','/api/review/native-link','/api/review/eject-original','/api/review/native-webtest','/api/review/native-batch','/api/review/native-firewall-status','/api/review/native-firewall-install','/api/review/native-purge','/api/review/native-gate-contact'].includes(url.pathname)) {
    const claimed=String(req.headers['x-armor-native-review-token']||'');
    if(!/^[a-f0-9]{64}$/.test(nativeReviewToken||'')||!/^[a-f0-9]{64}$/.test(claimed)||!crypto.timingSafeEqual(Buffer.from(claimed),Buffer.from(nativeReviewToken)))return json(res,403,{ok:false,error:'Native review authorization required.'});
    // The native shell needs the same authoritative state as the panel even
    // when that state is inactive. This route cannot sit behind sign-in
    // verification or the companion would infer false from an auth error.
    if(url.pathname==='/api/review/native-status')return json(res,200,{ok:true,...status()});
    try{await account.verifyAccess();}catch{return json(res,403,{ok:false,error:'Sign in and activate before native file review.'});}
    if(!status().activated)return json(res,409,{ok:false,error:'Activate Scripture Armor first.'});
    const input=await body(req, ['/api/review/native-webtest','/api/review/native-batch','/api/review/native-gate-contact'].includes(url.pathname) ? 2*1024*1024 : undefined);
    if(url.pathname==='/api/review/native-report'){
      const file=repositoryReview.report(input.id);res.writeHead(200,{'content-type':'application/x-ndjson','cache-control':'no-store'});fs.createReadStream(file).pipe(res);return;
    }
    if(url.pathname==='/api/review/native-retain'){
      if(Object.keys(input).length!==1||typeof input.text!=='string'||!input.text.trim()||input.text.length>32768)return json(res,400,{ok:false,error:'Select up to 32 KiB of useful text.'});
      const headroom=await userRunHeadroom();
      await device?.stop();const bytes=Buffer.from(input.text,'utf8');
      try{const review=await exclusiveAnalysis(()=>reviewUploadedFile(bytes,'retained-notes.txt',{protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir}));
        if(review.disposition==='ejected'||review.status==='limited'||review.activeContent)return json(res,422,{ok:false,error:'Selected text still contains risk patterns or could not be fully inspected. Edit it before saving. The original has not been removed.'});
        return json(res,200,{ok:true,retainedText:input.text,headroom});
      }finally{bytes.fill(0);device?.start('resume');}
    }
    if(url.pathname==='/api/review/native-finding'){
      if(Object.keys(input).length!==1||typeof input.id!=='string'||!device?.findingPath(input.id))return json(res,404,{ok:false,error:'Finding expired. Scan the device again.'});
      input.path=device.findingPath(input.id);
    }
    if(url.pathname==='/api/review/native-link')return reviewLinkResponse(input,res);
    if(url.pathname==='/api/review/native-gate-contact')return gateContactResponse(input,res);
    if(url.pathname==='/api/review/native-webtest')return webTestResponse(input,res);
    if(url.pathname==='/api/review/native-batch')return batchIntakeResponse(input,res);
    if(url.pathname==='/api/review/native-firewall-status')return firewallStatusResponse(input,res);
    if(url.pathname==='/api/review/native-firewall-install')return firewallInstallResponse(input,res);
    if(url.pathname==='/api/review/native-purge')return purgeResponse(input,res);
    if(url.pathname==='/api/review/eject-original') {
      if(input.confirm!=='PERMANENTLY_REMOVE_REVIEWED_FILE')return json(res,400,{ok:false,error:'Native owner confirmation is required.'});
      await device?.stop();
      try{const ejection=await exclusiveAnalysis(()=>originalEjection.eject(input.id));feed('original-ejected',ejection.announcement);return json(res,200,{ok:true,ejection});}
      finally{device?.start('resume');}
    }
    const headroom=await userRunHeadroom();
    await device?.stop();let source;
    try {
      const review=await exclusiveAnalysis(async()=>{
        if(options.nativeReviewRoot){const root=fs.realpathSync(options.nativeReviewRoot),file=fs.realpathSync(input.path);if(!file.startsWith(root+path.sep))throw Error('Native fixture review is restricted to its disposable file scope.');}
        source=reviewSource(input.path,{identityDir});
        return reviewUploadedFile(source.bytes,path.basename(source.target.path),{readRoots:reviewToolRoots(source.bytes,path.basename(source.target.path)),protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir});
      });
      const sourceEjectionId=originalEjection.register(source,review);
      let purgeSourceId=null;
      if(review.contentSha256&&source?.target?.path){purgeSourceId=crypto.randomUUID();purgeSources.set(purgeSourceId,{path:source.target.path,contentSha256:review.contentSha256,until:Date.now()+5*60000});for(const [pid,entry] of purgeSources)if(entry.until<Date.now())purgeSources.delete(pid);}
      await enrichReviewResult(review);
      feed('native-file-review',`Native file review: ${review.disposition}, danger ${review.risk.level}. Original removal requires confirmation.`);
      return json(res,200,{ok:true,review,sourceEjectionId,purgeSourceId,headroom,nativeSourcePath:source.target.path});
    }finally{source?.bytes.fill(0);device?.start('resume');}
  }
  if (req.headers['x-scripture-armor-token'] !== token) return json(res, 403, { ok: false, error: 'forbidden' });
  if (url.pathname === '/api/settings/palette') {
    if (req.method === 'GET') return json(res, 200, { ok: true, palette: readPalette() });
    if (req.method === 'POST') {
      const palette = cleanPalette((await body(req)).palette);
      if (!palette) return json(res, 400, { ok: false, error: 'palette must map known color names to #rrggbb values' });
      fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
      writeDashboardSettings({ palette });
      return json(res, 200, { ok: true, palette });
    }
    return json(res, 405, { ok: false, error: 'method not allowed' });
  }
  if (url.pathname === '/api/settings/gate-scanners') {
    if (req.method === 'GET') return json(res, 200, { ok: true, gateScanners: { enabled: gateScannersEnabledSetting(), state: gateScanner.state() } });
    if (req.method === 'POST') {
      const input = await body(req);
      if (typeof input.enabled !== 'boolean') return json(res, 400, { ok: false, error: 'enabled must be true or false' });
      writeDashboardSettings({ gateScanners: input.enabled });
      feed('gate-scanner', 'Gate scanners ' + (input.enabled ? 'enabled' : 'disabled') + ' from the settings surface. While on and activated, links that reach the clipboard or the app are reviewed on contact; links clicked inside a browser are not seen.');
      return json(res, 200, { ok: true, gateScanners: { enabled: gateScannersEnabledSetting(), state: gateScanner.state() } });
    }
    return json(res, 405, { ok: false, error: 'method not allowed' });
  }
  // Brain Library dropdown routes: same token posture as the settings
  // routes above (they sit behind the dashboard token check). The choices
  // route returns the picker's view-model untouched, libraryError and all,
  // so a degraded read paints as a degraded panel, never an empty one.
  if (url.pathname === '/api/brain/choices') {
    if (req.method !== 'GET') return json(res, 405, { ok: false, error: 'method not allowed' });
    return brainChoicesResponse(res);
  }
  if (url.pathname === '/api/brain/select') {
    if (req.method !== 'POST') return json(res, 405, { ok: false, error: 'method not allowed' });
    return brainSelectResponse(await body(req), res);
  }
  if (url.pathname === '/api/update/check') {
    if (req.method !== 'POST') return json(res, 405, { ok: false, error: 'method not allowed' });
    const result = await checkForUpdates({ currentVersion: armorVersion, latestUrl, pinnedPublicKeyPem: pinnedIssuerKey() });
    return json(res, 200, { ok: true, ...result });
  }
  if (url.pathname === '/api/update/stage') {
    if (req.method !== 'POST') return json(res, 405, { ok: false, error: 'method not allowed' });
    const input = await body(req);
    // Never stage a manifest the page supplies: re-check, then
    // stage only the verified latest at the requested version.
    const check = await checkForUpdates({ currentVersion: armorVersion, latestUrl, pinnedPublicKeyPem: pinnedIssuerKey() });
    if (check.status !== 'update-available') return json(res, 409, { ok: false, error: 'No verified update is available to stage.', status: check.status });
    if (typeof input.version !== 'string' || input.version !== check.latest.version) return json(res, 409, { ok: false, error: 'The requested version is not the verified update.' });
    const staged = await stageUpdate({ latest: check.latest, stagingDir: updateStagingDir });
    if (staged.status !== 'staged') return json(res, 502, { ok: false, error: 'The update could not be staged.', ...staged });
    feed('update-staged', `Update ${check.latest.version} staged and hash-verified at ${staged.path}.`);
    return json(res, 200, { ok: true, staged: { version: check.latest.version, path: staged.path, sha256: staged.sha256, size: staged.size } });
  }
  if (req.method === 'GET' && url.pathname === '/api/account/me') {
    try { await account.ensureAuthenticated(); return json(res, 200, { ok: true, ...account.state() }); }
    catch { return json(res, 401, { ok: false, ...account.state(), error: 'Sign in and verify your email code.' }); }
  }
  if (req.method === 'POST' && /^\/api\/account\/(register|login|verify|resend|logout)$/.test(url.pathname)) {
    const action = url.pathname.split('/').pop();
    try {
      if(['register','login','logout'].includes(action))originalEjection.clear();
      const result=await account[action](await body(req));
      if(action==='logout'){deviceLeaseUntil=0;wasAuthenticated=false;await device?.stop();}
      else if(result.authenticated){wasAuthenticated=true;await resumeDeviceChecks('login');}
      return json(res,200,{ok:true,...result});
    }
    catch (error) { return json(res, 403, { ok: false, error: error.message, ...account.state() }); }
  }
  if (req.method === 'POST' && /^\/api\/account\/(reset-request|reset-verify)$/.test(url.pathname)) {
    const action = url.pathname.endsWith('reset-request') ? 'resetRequest' : 'resetVerify';
    try {
      const result = await account[action](await body(req));
      if (result.authenticated) { wasAuthenticated = true; await resumeDeviceChecks('login'); }
      return json(res, 200, { ok: true, ...result });
    } catch (error) { return json(res, 403, { ok: false, error: error.message, ...account.state() }); }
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
    await account.verifyAccess();const input=await body(req);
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
    const alreadyActive = Boolean(currentIdentity && hasCurrentAcceptance(identityDir, 'owner') && hasActivation(identityDir, currentIdentity));
    let activated;
    try {
      if (alreadyActive) await account.verifyAccess();
      activated = await activateArmor({
        input,
        alreadyActive,
        verifyAccess: () => account.verifyAccess(),
        ensureIdentity: () => loadIdentity(identityDir) || createIdentity(identityDir, input.label || os.hostname()),
        acceptTerms: () => { if (!hasCurrentAcceptance(identityDir, 'owner')) recordAcceptance(identityDir, 'owner'); },
        migrateCredentials: () => migrationManifest ? migrateCredentials({ identityDir, manifestFile: migrationManifest, allowPlaintextBackup: input.allowPlaintextBackup === true }) : { imported: [] },
        recordFeed: ({ migrated }) => feed('activation', 'Scripture Armor activated', { migrated }),
        recordActivation: (identity, access) => recordActivation(identityDir, identity, access),
      });
    } catch (error) { return json(res, /terms and migration/.test(error.message) ? 400 : 403, { ok: false, error: error.message }); }
    await resumeDeviceChecks('activation');
    return json(res, 200, { ok: true, activated: true, migrated: activated.migrated, access: activated.access });
  }
  if (req.method === 'POST' && url.pathname === '/api/review/upload') {
    try {await account.verifyAccess();} catch {return json(res,403,{ok:false,error:'Sign in and activate before file review.'});}
    if(!status().activated)return json(res,409,{ok:false,error:'Activate Scripture Armor first.'});
    if(!/^application\/octet-stream(?:;|$)/i.test(req.headers['content-type']||''))return json(res,415,{ok:false,error:'Upload one file as binary data.'});
    let name;try{name=decodeURIComponent(String(req.headers['x-armor-filename']||''));}catch{return json(res,400,{ok:false,error:'Invalid file name.'});}
    if(!name||name.length>256||name!==path.basename(name)||/[\0\r\n]/.test(name)||/^(?:identity\.json|\.env(?:\..*)?)$|\.(?:pem|p12|key)$/i.test(name))return json(res,400,{ok:false,error:'Choose a review file, not a private key or credential store.'});
    const chunks=[];let count=0;
    for await(const chunk of req){count+=chunk.length;if(count>16*1024*1024)return json(res,413,{ok:false,error:'The single-file limit is 16 MiB.'});chunks.push(chunk);}
    const upload=Buffer.concat(chunks);
    try {
      const headroom=await userRunHeadroom();
      await device?.stop();
      const result=await exclusiveAnalysis(async()=>{
        return reviewUploadedFile(upload,name,{readRoots:reviewToolRoots(upload,name),protectedRoots:[identityDir,identityDir+'.installation'],retentionIdentityDir:identityDir});
      });
      await enrichReviewResult(result);
      let findingReports=null; try{findingReports=emitFindingReports(result,path.join(identityDir,'findings','review-'+crypto.createHash('sha256').update(name).digest('hex').slice(0,12)),{target:name,sourceLabel:'seatbelt-review'}).index;}catch{findingReports=null;}
      feed('file-review',`Sandbox review of ${name}: ${result.disposition}, danger ${result.risk.level}. `+(result.execution?.attempted?(result.execution.timedOut?'The binary was run in the sealed execution sandbox and stopped at the time cap.':'The binary was also run in the sealed execution sandbox (exit '+result.execution.exitCode+').'):'Uploaded content was not executed.'));
      return json(res,200,{ok:true,review:result,headroom,findingReports});
    }finally{upload.fill(0);for(const chunk of chunks)chunk.fill(0);device?.start('resume');}
  }
  if(req.method==='POST'&&url.pathname==='/api/review/link') {
    try{await account.verifyAccess();}catch{return json(res,403,{ok:false,error:'Sign in and activate before link review.'});}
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
  if (req.method === 'POST' && url.pathname === '/api/code-scan') {
    try { await account.verifyAccess(); } catch { return json(res, 403, { ok: false, error: 'Sign in and activate before reading code.' }); }
    if (!status().activated) return json(res, 409, { ok: false, error: 'Activate Scripture Armor first.' });
    try { return json(res, 200, { ok: true, ...await codeScan.act(await body(req, 1024 * 1024)) }); }
    catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }
  if (url.pathname === '/api/live' && ['GET', 'POST'].includes(req.method)) {
    if (!status().activated) return json(res, 409, { ok: false, error: 'Sign in and activate Scripture Armor first.' });
    try { return json(res, 200, req.method === 'GET' ? { ok: true, live: liveFeed.state() } : { ok: true, ...liveFeed.tryIt((await body(req)).text) }); }
    catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }
  // Blocking keeps working when the account server cannot be reached, so this only needs an activated installation.
  if (['GET', 'POST'].includes(req.method) && url.pathname === '/api/permissions') {
    if (!status().activated) return json(res, 409, { ok: false, error: 'Sign in and activate Scripture Armor first.' });
    try { return json(res, 200, { ok: true, ...(req.method === 'GET' ? { permissions: await appPermissions.state() } : await appPermissions.act(await body(req))) }); }
    catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }
  if (req.method === 'GET' && url.pathname === '/api/permissions/icon') return json(res, 200, { ok: true, icon: status().activated ? await appPermissions.icon(req.headers['x-armor-app']) : null });
  // The list is a GET, so the page's polling never holds the one-change-at-a-time lock.
  if (['GET', 'POST'].includes(req.method) && url.pathname === '/api/phones') {
    try { await account.verifyAccess(); } catch { return json(res, 403, { ok: false, error: 'Sign in and activate first.' }); }
    if (!status().activated) return json(res, 409, { ok: false, error: 'Activate Scripture Armor first.' });
    try { return json(res, 200, { ok: true, ...await phoneNode.act(req.method === 'GET' ? { action: 'list' } : await body(req)) }); }
    catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/sealed') {
    try { await account.verifyAccess(); } catch { return json(res, 403, { ok: false, error: 'Sign in and activate first.' }); }
    if (!status().activated) return json(res, 409, { ok: false, error: 'Activate Scripture Armor first.' });
    try { return json(res, 200, { ok: true, ...await canaryHome.act(await body(req, 24 * 1024 * 1024)) }); }
    catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }
  if (req.method === 'POST' && url.pathname === '/api/scan') {
    try { await account.verifyAccess(); } catch (error) { return json(res, account.state().authenticated ? 403 : 401, { ok: false, error: error.message || 'Sign in with your verified account first.' }); }
    if (!status().activated) return json(res, 409, { ok: false, error: 'activate Scripture Armor first' });
    const input = await body(req),run=crypto.randomUUID();
    const targetState = safeTarget(input.path), target = targetState.path;
    let result;
    try{result=await exclusiveAnalysis(async()=>{
      let rea;
      toolActivity(run,target,'rea-inspection','rea','started','Inspecting the selected file.');
      try{rea=await runRea(target);toolActivity(run,target,'rea-inspection','rea','completed','Inspection completed.');}
      catch(error){toolActivity(run,target,'rea-inspection','rea','failed','Inspection did not complete.');throw error;}
      toolActivity(run,target,'source-scan','armor-scan','started','Analyzing the selected file.');
      try{
        const analyzed=await analyzeDashboardFile(target),engine=analyzed?.record?.engine?.name;
        toolActivity(run,target,'binary-analysis','ghidra',engine==='ghidra-headless'?'completed':'skipped',engine==='ghidra-headless'?'Binary analysis completed.':'This file did not use the binary engine.');
        toolActivity(run,target,'source-scan','armor-scan','completed','Analysis completed.');
        return {rea,...analyzed};
      }catch(error){toolActivity(run,target,'source-scan','armor-scan','failed','Analysis did not complete.');throw error;}
    });}finally{toolRunOrder.delete(run);}
    const {rea,cls,record}=result;
    let findingReports = null; try { findingReports = emitFindingReports({ record, rea }, path.join(identityDir, 'findings', run), { target: path.basename(target), sourceLabel: 'dashboard-scan' }).index; } catch { findingReports = null; }
    feed('scan', `Scanned ${path.basename(target)}: Armor ${record.verdict}, REA ${rea.verdict}`, { run, path: target, class: cls, verdict: record.verdict, rea: rea.verdict });
    return json(res, 200, { ok: true, class: cls, record, rea, findingReports });
  }
  if (req.method === 'POST' && url.pathname === '/api/clean') {
    try { await account.verifyAccess(); } catch (error) { return json(res, account.state().authenticated ? 403 : 401, { ok: false, error: error.message || 'Sign in with your verified account first.' }); }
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
const reportLogo = (() => { try { return fs.readFileSync(path.join(HERE, 'ui', 'scripture-armor-crest-report.png')).toString('base64'); } catch { return ''; } })();
const emblemMasks = (() => { const read = name => { try { return fs.readFileSync(path.join(HERE, 'ui', name)).toString('base64'); } catch { return ''; } }; return { knot: read('emblem-knot-mask.png'), network: read('emblem-network-mask.png'), crest: read('emblem-crest-mask.png') }; })(); const html = renderArmorDashboard({ token, logo, reportLogo, emblemMasks, termsText: TERMS_TEXT, version: armorVersion });

let mutationBusy = false;
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  try {
    const localOrigin = `http://127.0.0.1:${server.address()?.port}`;
    if (req.headers.host !== new URL(localOrigin).host) return json(res, 403, { ok: false, error: 'invalid local host' });
    if (req.method === 'POST') {
      if (req.headers.origin !== localOrigin || (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin')) return json(res, 403, { ok: false, error: 'local origin required' });
      if (mutationBusy) return json(res, 409, { ok: false, error: 'Wait for the current request to finish.' });
      mutationBusy = true;
      try { return await api(req, res, url); } finally { mutationBusy = false; }
    }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method === 'GET' && FONT_ROUTES.has(url.pathname)) {
      const font = readFont(FONT_ROUTES.get(url.pathname));
      if (!font) { res.writeHead(404); return res.end('not found'); }
      res.writeHead(200, { 'content-type': 'font/woff2', 'content-length': font.length, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
      return res.end(font);
    }
    if (req.method !== 'GET' || url.pathname !== '/') { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; img-src data:; font-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'" });
    res.end(html);
  } catch (error) { json(res, 500, { ok: false, error: error.message }); }
});
let updateTimers=[];
server.on('listening',()=>{const look=()=>void lookForUpdate().catch(()=>{});updateTimers=[setTimeout(look,options.updateCheckDelayMs??60_000),setInterval(look,12*3600_000)];for(const t of updateTimers)t.unref();device?.start('installation');gatePoller?.start();canaryHome.start();appPermissions.start();if(status().activated)void phoneNode.resume();});
server.on('close',()=>{for(const t of updateTimers)clearTimeout(t);repositoryReview.close();gatePoller?.stop();canaryHome.stop();appPermissions.stop();void phoneNode.stop();void device?.stop();});
if (options.autoInstallFirewall === true && process.platform === 'darwin') {
  server.once('listening', () => {
    let refreshing = false;
    const refresh = async () => {
      if (refreshing) return;
      refreshing = true;
      try { await refreshFirewallState(); }
      catch (error) { console.error('Firewall status refresh: ' + error.message); }
      finally { refreshing = false; }
    };
    void firewall.installOnLaunch().then(refresh).then(() => { if (firewallState?.installationFilesPresent) renewPfAnchorIfOlder({ identityDir }); });
    const timer = setInterval(refresh, 5000);
    timer.unref();
    server.once('close', () => clearInterval(timer));
  });
}
return server;
}

// Module-scope completion sweep for the standalone entry point below.
// ensureCompletionWatcher() is scoped inside createArmorDashboard (it
// closes over the factory's identityDir) and fires after each recorded
// completion; the entry point is outside the factory, so it runs this
// twin — same files, same dry-run sink — on listen and on the interval.
// (2026-11-23: the entry point previously called the factory-scoped
// name directly and the service died at startup with a ReferenceError.)
let completionSweepMainRunning = false;
async function runCompletionSweep(identityDir) {
  if (completionSweepMainRunning) return;
  completionSweepMainRunning = true;
  try {
    await processCompletionEvents({ eventsPath: path.join(identityDir, 'job-completions.jsonl'), statePath: path.join(identityDir, 'completion-watcher-state.json'), deliver: async (payload) => { fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 }); fs.appendFileSync(path.join(identityDir, 'report-deliveries.log'), JSON.stringify(payload) + '\n'); } });
  } catch (e) { console.log('armor dashboard: completion watcher sweep failed: ' + (e && e.message)); }
  finally { completionSweepMainRunning = false; }
}

if (process.argv[1] && canonicalPath(process.argv[1]) === canonicalPath(fileURLToPath(import.meta.url))) {
  if(fs.existsSync(path.join(HERE,'BUNDLE.json'))) process.env.SCRIPTURE_GHIDRA_HOME=preparePackagedAnalysisRuntime({bundleRoot:HERE});
  process.env._JAVA_OPTIONS='-Xmx512m -XX:ActiveProcessorCount=1 -XX:ParallelGCThreads=1 -XX:ConcGCThreads=1';
  const args = process.argv.slice(2);
  const option = (name, fallback) => { const index = args.indexOf(name); return index >= 0 ? args[index + 1] : fallback; };
  const port = Number(option('--port', process.env.SCRIPTURE_ARMOR_UI_PORT || 8788));
  const identityDir = option('--identity-dir', defaultIdentityDir());
  const server = createArmorDashboard({ deviceProtection:true, autoInstallFirewall:fs.existsSync(path.join(HERE,'BUNDLE.json')), nativeReviewToken:process.env.SCRIPTURE_ARMOR_NATIVE_REVIEW_TOKEN||null, sessionStore:createAccountSessionStore(), identityDir, migrationManifest: option('--migration-manifest', process.env.SCRIPTURE_ARMOR_MIGRATION_MANIFEST || null) });
  server.listen(port, '127.0.0.1', () => {
    console.log(`Scripture Armor UI: http://127.0.0.1:${server.address().port}/`);
    console.log('Loopback only. The API requires this process\'s one-time token.');
    ensureVaultDaemon(identityDir);
    setInterval(() => { ensureVaultDaemon(identityDir); }, 30000).unref();
    runCompletionSweep(identityDir);
    setInterval(() => { runCompletionSweep(identityDir); }, 30000).unref();
  });
}
