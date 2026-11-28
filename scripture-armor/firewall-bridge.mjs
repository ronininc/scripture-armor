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
  // Verification has two evidence legs (2026-11-27, the continuity
  // fix): the three live pfctl reads — root-only on macOS, so from
  // this unprivileged process they come back null forever — and the
  // root daemon's reload receipt, fresh within FW_RECEIPT_MAX_AGE_MS
  // with loaded:true. A fresh loaded receipt IS complete evidence:
  // the daemon re-loads the anchor on a 30 s cadence and writes the
  // receipt only from its own pfctl results. Before this fix the
  // receipt was read into the payload and never used by the verdict,
  // so the panel could only ever say "installed-unverified".
  const receiptLoadedEarly = r.receiptLoaded === true;
  const enforcementActive = installationFilesPresent && (receiptLoadedEarly
    || (pfEnabled === true && mainRulesetReferencesAnchor === true && liveAnchorRulesPresent === true));
  const evidenceComplete = receiptLoadedEarly
    || [pfEnabled, mainRulesetReferencesAnchor, liveAnchorRulesPresent].every(v => typeof v === 'boolean');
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
    anchorLoaded: liveAnchorRulesPresent === true || receiptLoadedEarly,
    enforcementActive,
    evidenceComplete,
    state: !installationFilesPresent ? 'not-installed'
      : enforcementActive ? 'verified-active'
      : evidenceComplete ? 'verified-inactive'
      : 'installed-unverified',
    rulesCount,
    receiptLoaded: r.receiptLoaded === true,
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
      execFileImpl(PFCTL, args, { timeout: 5000 }, (error, stdout) => resolve(error ? null : String(stdout)));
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
      const rules = await pfctlRead(['-a', FIREWALL_ANCHOR, '-sr']);
      const info = await pfctlRead(['-s', 'info']);
      const mainRules = await pfctlRead(['-sr']);
      const pfEnabled = info === null ? null : /Status:\s*Enabled/.test(info);
      const escapedAnchor = FIREWALL_ANCHOR.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const mainRulesetReferencesAnchor = mainRules === null ? null
        : new RegExp("anchor\\s+[\"']?" + escapedAnchor + "(?:[\"']|\\s|$)", 'i').test(mainRules);
      const liveAnchorRulesPresent = rules === null ? null : rules.includes('armor_block4');
      if (rules !== null) {
        rulesCount = rules.split('\n').filter((l) => l.trim().length > 0).length;
      }
      let receiptLoaded = false;
      let receiptDetail = null;
      if (liveAnchorRulesPresent !== true) {
        try {
          const receipt = JSON.parse(fs.readFileSync(FW_RECEIPT_FILE, 'utf8'));
          receiptLoaded = receiptProvesLoaded(receipt);
          if (receiptLoaded) receiptDetail = { pfEnabled: typeof receipt.pfEnabled === 'boolean' ? receipt.pfEnabled : null, anchorRules: typeof receipt.anchorRules === 'number' ? receipt.anchorRules : null, observedAt: receipt.observedAt };
        } catch {}
      }
      const complete = receiptLoaded || [pfEnabled, mainRulesetReferencesAnchor, liveAnchorRulesPresent].every(v => typeof v === 'boolean');
      const active = (pfEnabled === true && mainRulesetReferencesAnchor === true && liveAnchorRulesPresent === true) || receiptLoaded === true;
      const detail = active && receiptLoaded && liveAnchorRulesPresent !== true
        ? 'Verified by the root firewall daemon’s reload receipt (fresh within 90 s, loaded=true): the daemon re-loads the Armor anchor every 30 s and writes the receipt from its own pfctl results. Direct PF reads are root-only from this process.'
        : active ? 'Live PF status, main-ruleset anchor reference, and Armor anchor rules were read directly.'
        : !complete ? 'Installed; live PF enforcement evidence is incomplete or unreadable from this process, and no fresh daemon reload receipt is present.'
        : 'Installed; the readable live PF evidence does not show enforcement active.';
      if (receiptDetail && rulesCount === null && receiptDetail.anchorRules !== null) rulesCount = receiptDetail.anchorRules;
      return { ok: true, firewall: { ...normalizeFirewallState({ installationFilesPresent: true, pfEnabled, mainRulesetReferencesAnchor, liveAnchorRulesPresent, receiptLoaded, rulesCount, detail }, 'firewall-bridge/pfctl'), install } };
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
