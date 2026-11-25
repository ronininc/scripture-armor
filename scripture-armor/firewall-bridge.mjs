// Firewall bridge (flagship Part 1, 2026-11-23) — the dashboard's
// one seam to the carried-over card-lane firewall set:
//
//   firewall/first-install.mjs   first-run install of the pf anchor
//                                + boot LaunchDaemon, behind the
//                                one-time admin prompt (the prompt
//                                lives inside that piece; this
//                                bridge invents no prompt of its own)
//   firewall/status.mjs          reads the pf anchor state
//   firewall/status-cli.mjs      the same read as a CLI (fallback)
//
// STATUS READ — FIXED 2026-11-23 (the flagship walk found the old
// probe chain could never succeed: firewall/status.mjs is the
// protection-status MODEL — it exports computeStatus, no pf reader
// — and firewall/status-cli.mjs needs a <profileDir> argument and
// prints text, not JSON, so the fallback always exited 2. The panel
// therefore read "unknown" forever and the INSTALL button, which
// renders only on a proven not-installed state, could never appear.
// The read below is the card lane's own proven one, the same probes
// mac/card-host/device-protection-status.sh runs: installed =
// the boot LaunchDaemon plist AND the installed anchor file exist;
// Enforcement is verified only when direct reads show PF enabled,
// the active main ruleset references Armor's anchor, and that anchor
// has live Armor rules. The root reload receipt remains useful recent
// evidence that a load landed, but it cannot replace those three live
// observations. Unreadable evidence stays null and is never reported
// as inactive or active.
//
// The install leg is fire-and-verify, never fire-and-claim: it
// starts first-install.mjs detached (the admin prompt may wait on
// a human far longer than any request timeout), logs to
// <identityDir>/firewall-install.log, and reports `started` — the
// installed state is only ever reported by a later status() read.

import fs from 'node:fs';
import path from 'node:path';
import { spawn, execFile } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const FIREWALL_ANCHOR = 'com.ronininc.scripture-armor';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const FW_RECEIPT_SCHEMA = 'scripture-armor.pf-reload/1';
const FW_RECEIPT_MAX_AGE_MS = 90_000; // three 30 s daemon cadences

export function receiptProvesLoaded(receipt, now = Date.now()) {
  const observed = Date.parse(receipt && receipt.observedAt);
  return !!(receipt && receipt.schema === FW_RECEIPT_SCHEMA && receipt.loaded === true
    && Number.isFinite(observed) && now - observed >= 0
    && now - observed <= FW_RECEIPT_MAX_AGE_MS);
}

// Only recognize exact directional rules emitted by the shipped baseline,
// not a table-name substring in an allow rule, label, or an inactive dump.
export function readBaselineRuleCoverage(output) {
  if (typeof output !== 'string') return null;
  const lines = output.split('\n').map(line => line.replace(/\s+#.*$/, '').trim().replace(/\s+/g, ' '));
  const has = rule => lines.includes(rule);
  return {
    inboundIPv4: has('block drop in quick inet from <armor_block4> to any'),
    inboundIPv6: has('block drop in quick inet6 from <armor_block6> to any'),
    outboundIPv4: has('block return out quick inet from any to <armor_block4>'),
    outboundIPv6: has('block return out quick inet6 from any to <armor_block6>'),
    defaultInboundDeny: has('block drop in quick all'),
  };
}
export function referencesArmorAnchor(output) {
  if (typeof output !== 'string') return null;
  return /^\s*anchor\s+(?:"com\.ronininc\.scripture-armor"|'com\.ronininc\.scripture-armor'|com\.ronininc\.scripture-armor)(?:\s|$)/m.test(output);
}

// Map a carried-over status read onto the panel's firewall field.
// Conservative by construction: a field is true only when the
// source explicitly carries it; anything else stays false/null
// and rides along in `detail` for the receipt.
export function normalizeFirewallState(raw, source, observedAt = new Date().toISOString()) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const installationFilesPresent = r.installationFilesPresent === true || r.installed === true || r.isInstalled === true;
  const pfEnabled = typeof r.pfEnabled === 'boolean' ? r.pfEnabled : null;
  const mainRulesetReferencesAnchor = typeof r.mainRulesetReferencesAnchor === 'boolean' ? r.mainRulesetReferencesAnchor : null;
  const liveAnchorRulesPresent = typeof r.liveAnchorRulesPresent === 'boolean' ? r.liveAnchorRulesPresent : null;
  const baselineCoverage = r.baselineCoverage ?? null;
  const baselineRulesVerified = baselineCoverage === null ? null : ['inboundIPv4','inboundIPv6','outboundIPv4','outboundIPv6','defaultInboundDeny'].every(key => baselineCoverage[key] === true);
  const enforcementActive = installationFilesPresent && pfEnabled === true
    && mainRulesetReferencesAnchor === true && liveAnchorRulesPresent === true && baselineRulesVerified === true;
  const evidenceComplete = [pfEnabled, mainRulesetReferencesAnchor, liveAnchorRulesPresent].every(v => typeof v === 'boolean');
  const rulesCount = typeof r.rulesCount === 'number' ? r.rulesCount
    : Array.isArray(r.rules) ? r.rules.length
    : Array.isArray(r.anchorRules) ? r.anchorRules.length
    : null;
  return {
    anchor: FIREWALL_ANCHOR,
    installed: installationFilesPresent,
    installationFilesPresent,
    pfEnabled,
    mainRulesetReferencesAnchor,
    liveAnchorRulesPresent,
    anchorLoaded: liveAnchorRulesPresent === true,
    enforcementActive,
    baselineCoverage,
    baselineRulesVerified,
    evidenceComplete,
    state: !installationFilesPresent ? 'not-installed'
      : enforcementActive ? 'verified-active'
      : evidenceComplete && pfEnabled && mainRulesetReferencesAnchor && liveAnchorRulesPresent ? 'baseline-unverified'
      : evidenceComplete ? 'verified-inactive'
      : 'installed-unverified',
    rulesCount,
    receiptLoaded: r.receiptLoaded === true,
    readErrors: r.readErrors ?? {},
    observedAt,
    detail: typeof r.detail === 'string' ? r.detail : typeof r.message === 'string' ? r.message : null,
    source,
  };
}

export function createFirewallBridge({ here = HERE, identityDir, spawnImpl = spawn, execFileImpl = execFile } = {}) {
  const statusModulePath = path.join(here, 'firewall', 'status.mjs');
  const statusCliPath = path.join(here, 'firewall', 'status-cli.mjs');
  const firstInstallPath = path.join(here, 'firewall', 'first-install.mjs');
  const installLog = identityDir ? path.join(identityDir, 'firewall-install.log') : null;
  let installChild = null;
  let lastInstall = null;

  const FW_PLIST = '/Library/LaunchDaemons/org.ronininc.scripture-armor-firewall.plist';
  const FW_HOST_DIR = '/Library/Application Support/ScriptureArmor/firewall';
  const FW_ANCHOR_FILE = path.join(FW_HOST_DIR, 'armor-anchor.conf');
  const FW_RECEIPT_FILE = path.join(FW_HOST_DIR, 'last-reload.json');
  const PFCTL = '/sbin/pfctl';

  function pfctlRead(args) {
    return new Promise((resolve) => {
      execFileImpl(PFCTL, args, { timeout: 5000 }, (error, stdout, stderr) => {
        const denied = /permission denied|operation not permitted/i.test(String(stderr || error?.message || ''));
        resolve(error ? { output: null, error: denied ? 'permission-denied' : 'read-failed' } : { output: String(stdout), error: null });
      });
    });
  }

  async function status() {
    const install = installChild ? { running: true, log: installLog }
      : lastInstall ? { running: false, lastExitCode: lastInstall.exitCode, finishedAt: lastInstall.finishedAt, log: installLog }
      : null;
    try {
      const installed = fs.existsSync(FW_PLIST) && fs.existsSync(FW_ANCHOR_FILE);
      if (!installed) {
        return { ok: true, firewall: { ...normalizeFirewallState({ installed: false }, 'firewall-bridge/pfctl'), install } };
      }
      let rulesCount = null;
      const anchorRead = await pfctlRead(['-a', FIREWALL_ANCHOR, '-sr']);
      const infoRead = await pfctlRead(['-s', 'info']);
      const mainRead = await pfctlRead(['-sr']);
      const { output: rules } = anchorRead;
      const { output: mainRules } = mainRead;
      const state = /^Status:[ \t]*(Enabled|Disabled)\b/m.exec(infoRead.output ?? '')?.[1];
      const pfEnabled = state ? state === 'Enabled' : null;
      const readErrors = { info: infoRead.error ?? (state ? null : 'unrecognized-status'), main: mainRead.error, anchor: anchorRead.error };
      const mainRulesetReferencesAnchor = referencesArmorAnchor(mainRules);
      const baselineCoverage = readBaselineRuleCoverage(rules);
      const liveAnchorRulesPresent = baselineCoverage === null ? null : Object.values(baselineCoverage).some(Boolean);
      if (rules !== null) {
        rulesCount = rules.split('\n').filter((l) => l.trim().length > 0).length;
      }
      let receiptLoaded = false;
      if (liveAnchorRulesPresent !== true) {
        try {
          const receipt = JSON.parse(fs.readFileSync(FW_RECEIPT_FILE, 'utf8'));
          receiptLoaded = receiptProvesLoaded(receipt);
        } catch {}
      }
      const complete = [pfEnabled, mainRulesetReferencesAnchor, liveAnchorRulesPresent].every(v => typeof v === 'boolean');
      const active = pfEnabled === true && mainRulesetReferencesAnchor === true && baselineCoverage !== null && Object.values(baselineCoverage).every(Boolean);
      const detail = active ? 'Live PF status, main-ruleset anchor reference, and Armor anchor rules were read directly.'
        : !complete ? 'Installed; live PF enforcement evidence is incomplete or unreadable from this process.'
        : 'Installed; readable live PF evidence did not establish the full Armor baseline.';
      return { ok: true, firewall: { ...normalizeFirewallState({ installationFilesPresent: true, pfEnabled, mainRulesetReferencesAnchor, liveAnchorRulesPresent, baselineCoverage, receiptLoaded, rulesCount, readErrors, detail }, 'firewall-bridge/pfctl'), install } };
    } catch (error) {
      return { ok: false, state: 'unknown', error: 'Firewall status could not be read: ' + (error && error.message) };
    }
  }

  // Start the carried-over first-install detached. Returns
  // { ok:true, started:true, log } — started, NOT installed; the
  // panel learns the outcome from status() once the anchor is
  // actually live. A missing piece is a loud refusal.
  function install() {
    if (installChild) return { ok: true, started: false, alreadyRunning: true, log: installLog };
    if (!fs.existsSync(firstInstallPath)) {
      return { ok: false, error: 'Firewall first-install piece is not present in this build (firewall/first-install.mjs missing). Nothing was started.' };
    }
    let out = 'ignore';
    if (installLog) {
      try { fs.mkdirSync(path.dirname(installLog), { recursive: true, mode: 0o700 }); out = fs.openSync(installLog, 'a'); } catch { out = 'ignore'; }
    }
    const child = spawnImpl(process.execPath, [firstInstallPath], { detached: true, stdio: ['ignore', out, out], cwd: here });
    installChild = child;
    child.on('close', (code) => { lastInstall = { exitCode: code, finishedAt: new Date().toISOString() }; if (installChild === child) installChild = null; });
    child.on('error', () => { lastInstall = { exitCode: null, finishedAt: new Date().toISOString() }; if (installChild === child) installChild = null; });
    child.unref();
    return { ok: true, started: true, log: installLog };
  }

  return { status, install, anchor: FIREWALL_ANCHOR };
}
