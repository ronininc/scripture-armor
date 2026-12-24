// Reads the macOS firewall state and coordinates the packaged first install.
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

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

export function createFirewallBridge({ here = HERE, identityDir, execFileImpl = execFile } = {}) {
  const installer = path.join(here, 'mac', 'card-host', 'firewall-pf-install.sh');
  const compiler = path.join(here, 'firewall', 'adapters', 'pf-anchor-cli.mjs');
  const installLog = identityDir ? path.join(identityDir, 'firewall-install.log') : null;
  let attempt = null;
  let autoChecked = false;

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
    const install = attempt;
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
      let packets = null;
      {
        try {
          const receipt = JSON.parse(fs.readFileSync(FW_RECEIPT_FILE, 'utf8'));
          receiptLoaded = receiptProvesLoaded(receipt);
          if (receiptLoaded && install?.running && Date.parse(receipt.observedAt) >= install.startedAt) install.loaded = true;
          if (receiptLoaded && Number.isSafeInteger(receipt.packetsBlocked) && Number.isSafeInteger(receipt.packetsAllowed)) packets = { blocked: receipt.packetsBlocked, allowed: receipt.packetsAllowed, observedAt: receipt.observedAt };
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
      return { ok: true, firewall: { ...normalizeFirewallState({ installationFilesPresent: true, pfEnabled, mainRulesetReferencesAnchor, liveAnchorRulesPresent, receiptLoaded, rulesCount, detail }, 'firewall-bridge/pfctl'), packets, install } };
    } catch (error) {
      return { ok: false, state: 'unknown', error: 'Firewall status could not be read: ' + (error && error.message) };
    }
  }

  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  const execute = (file, args, timeout) => new Promise((resolve, reject) => {
    execFileImpl(file, args, { timeout, maxBuffer: 256 * 1024 }, (error, stdout, stderr) => {
      const lines = [stdout, stderr].filter(Boolean).join('\n').trim();
      if (error) reject(Object.assign(error, { lines }));
      else resolve(lines);
    });
  });

  function writeLog(line) {
    fs.appendFileSync(installLog, line + '\n', { mode: 0o600 });
  }

  async function firstInstall(run) {
    let temporary;
    try {
      fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
      writeLog(new Date(run.startedAt).toISOString() + ' first install');
      if (process.platform !== 'darwin') throw Error('The macOS packet-filter installer requires macOS');
      for (const file of [compiler, installer, path.join(path.dirname(installer), 'firewall-pf-reload.sh')]) {
        if (!fs.existsSync(file)) throw Error('Missing packaged installer file: ' + file);
      }
      run.step = 'compile-anchor';
      temporary = fs.mkdtempSync(path.join(identityDir, 'firewall-install-'));
      const anchor = path.join(temporary, 'armor-anchor.conf');
      writeLog(await execute(process.execPath, [compiler, '--out', anchor], 15000));
      run.step = 'admin-install';
      const command = 'on run argv\n' +
        'set installCommand to "/bin/zsh " & quoted form of item 1 of argv & " " & quoted form of item 2 of argv & " --source app-first-install 2>&1"\n' +
        'do shell script installCommand with prompt "Scripture Armor needs administrator approval to configure its firewall." with administrator privileges\nend run';
      writeLog(await execute('/usr/bin/osascript', ['-e', command, installer, anchor], 300000));
      run.step = 'verify-daemon-reload';
      for (let n = 0; n < 15; n += 1) {
        await status();
        if (run.loaded) {
          run.verified = true;
          writeLog('verify-daemon-reload: fresh reload receipt, loaded=true');
          return;
        }
        await sleep(2000);
      }
      throw Error('No fresh daemon reload receipt with loaded=true');
    } catch (error) {
      const lines = error.lines?.trim();
      if (lines) {
        const installerStep = [...lines.matchAll(/^ARMOR_INSTALL_STEP=(.+)$/gm)].at(-1)?.[1];
        if (installerStep) run.step = installerStep;
      }
      run.errorLine = (lines?.split('\n').at(-1) || error.message).slice(0, 500);
      try { writeLog('failed-at-' + run.step + ': ' + run.errorLine); } catch {}
    } finally {
      run.running = false;
      if (temporary) fs.rmSync(temporary, { recursive: true, force: true });
    }
  }

  function install() {
    if (attempt?.running) return { ok: true, started: false, alreadyRunning: true, log: installLog };
    if (!installLog) return { ok: false, error: 'Firewall installation needs an identity directory' };
    attempt = { running: true, step: 'preflight', startedAt: Date.now() };
    void firstInstall(attempt);
    return { ok: true, started: true, log: installLog };
  }

  async function installOnLaunch() {
    if (autoChecked) return;
    autoChecked = true;
    const current = await status();
    if (current.ok && current.firewall.installationFilesPresent === false && !attempt) install();
  }

  return { status, install, installOnLaunch, anchor: FIREWALL_ANCHOR };
}
