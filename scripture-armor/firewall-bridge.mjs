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
// loaded = pfctl shows the anchor's armor_block4 rules with pf
// Enabled, or the root reload program's receipt (last-reload.json,
// schema scripture-armor.pf-reload/1) proves a load landed. A state
// is claimed only when a probe actually proves it; an unreadable pf
// (it needs root from this process) is carried in `detail`, never
// dressed up as a state.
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
export function normalizeFirewallState(raw, source) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const anchorLoaded = r.anchorLoaded === true || r.loaded === true || (r.anchor != null && r.anchor.loaded === true);
  const installed = r.installed === true || r.isInstalled === true || anchorLoaded;
  const rulesCount = typeof r.rulesCount === 'number' ? r.rulesCount
    : Array.isArray(r.rules) ? r.rules.length
    : Array.isArray(r.anchorRules) ? r.anchorRules.length
    : null;
  return {
    anchor: FIREWALL_ANCHOR,
    installed,
    anchorLoaded,
    state: anchorLoaded ? 'loaded' : installed ? 'installed-not-loaded' : 'not-installed',
    rulesCount,
    detail: typeof r.detail === 'string' ? r.detail : typeof r.message === 'string' ? r.message : null,
    source,
  };
}

export function createFirewallBridge({ here = HERE, identityDir, spawnImpl = spawn } = {}) {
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
      execFile(PFCTL, args, { timeout: 5000 }, (error, stdout) => resolve(error ? null : String(stdout)));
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
      let loaded = false;
      let rulesCount = null;
      let via = null;
      const rules = await pfctlRead(['-a', FIREWALL_ANCHOR, '-sr']);
      const info = await pfctlRead(['-s', 'info']);
      if (rules !== null && rules.includes('armor_block4') && info !== null && /Status:\s*Enabled/.test(info)) {
        loaded = true;
        via = 'pfctl';
        rulesCount = rules.split('\n').filter((l) => l.trim().length > 0).length;
      }
      if (!loaded) {
        try {
          const receipt = JSON.parse(fs.readFileSync(FW_RECEIPT_FILE, 'utf8'));
          if (receiptProvesLoaded(receipt)) {
            loaded = true;
            via = 'reload-receipt';
          }
        } catch {}
      }
      const detail = loaded
        ? (via === 'reload-receipt' ? 'Anchor load proven by the root reload receipt (last-reload.json); the direct pf read needs root from this process.' : null)
        : (rules === null
          ? 'Installed (anchor file + boot LaunchDaemon present). The live load state could not be read from this process \u2014 pf reads need root \u2014 and no reload receipt is present.'
          : 'Installed; the anchor is not loaded in the running pf ruleset.');
      return { ok: true, firewall: { ...normalizeFirewallState({ installed: true, anchorLoaded: loaded, rulesCount, detail }, 'firewall-bridge/pfctl'), install } };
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
