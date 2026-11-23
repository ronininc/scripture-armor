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
// SEAM — SEAT-VERIFIED-AT-BUILD: the carried-over set's exact
// export names and return shapes are verified when the set is
// lifted into the tree (BUILD-STATE.md Phase 2 notes §1 names the
// files; their interfaces were not in the VM copies). This bridge
// therefore capability-probes: status comes from status.mjs's
// readFirewallStatus (or firewallStatus) export when present, else
// from status-cli.mjs's JSON stdout. A piece that is missing, or
// present but unreadable, is reported LOUDLY as an error — never
// as a quiet "not installed". A state is claimed only when the
// probe actually proves it: anchorLoaded is true only when the
// source says so in as many words.
//
// The install leg is fire-and-verify, never fire-and-claim: it
// starts first-install.mjs detached (the admin prompt may wait on
// a human far longer than any request timeout), logs to
// <identityDir>/firewall-install.log, and reports `started` — the
// installed state is only ever reported by a later status() read.

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const FIREWALL_ANCHOR = 'com.ronininc.scripture-armor';
const HERE = path.dirname(fileURLToPath(import.meta.url));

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

  async function statusViaCli() {
    if (!fs.existsSync(statusCliPath)) return null;
    const output = await new Promise((resolve, reject) => {
      const child = spawnImpl(process.execPath, [statusCliPath], { cwd: here, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '', err = '';
      const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} reject(new Error('firewall status CLI did not answer within 10 seconds')); }, 10000);
      child.stdout.on('data', (c) => { out += c; });
      child.stderr.on('data', (c) => { err += c; });
      child.on('error', (error) => { clearTimeout(timer); reject(error); });
      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0) return reject(new Error('firewall status CLI exited ' + code + (err ? ': ' + err.trim().slice(0, 300) : '')));
        try { resolve(JSON.parse(out)); } catch { reject(new Error('firewall status CLI did not return JSON')); }
      });
    });
    return normalizeFirewallState(output, 'firewall/status-cli.mjs');
  }

  async function status() {
    const install = installChild ? { running: true, log: installLog }
      : lastInstall ? { running: false, lastExitCode: lastInstall.exitCode, finishedAt: lastInstall.finishedAt, log: installLog }
      : null;
    try {
      if (!fs.existsSync(statusModulePath)) {
        const viaCli = await statusViaCli().catch(() => null);
        if (viaCli) return { ok: true, firewall: { ...viaCli, install } };
        return { ok: false, state: 'unknown', error: 'Firewall status pieces are not present in this build (firewall/status.mjs and firewall/status-cli.mjs are both missing). The firewall state is unknown, not "not installed".' };
      }
      const mod = await import(pathToFileURL(statusModulePath).href);
      const reader = typeof mod.readFirewallStatus === 'function' ? mod.readFirewallStatus
        : typeof mod.firewallStatus === 'function' ? mod.firewallStatus
        : typeof mod.default === 'function' ? mod.default
        : null;
      if (!reader) {
        const viaCli = await statusViaCli().catch(() => null);
        if (viaCli) return { ok: true, firewall: { ...viaCli, install } };
        return { ok: false, state: 'unknown', error: 'firewall/status.mjs exports no status reader this bridge can call (expected readFirewallStatus). The firewall state is unknown, not "not installed".' };
      }
      const raw = await reader();
      return { ok: true, firewall: { ...normalizeFirewallState(raw, 'firewall/status.mjs'), install } };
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
