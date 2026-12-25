// pf anchor reload — the app side of the reload channel (Flagship
// Part 8(iii) remainder, built 2026-11-23).
//
// Before this module, blocklist-feed.mjs wrote the feed and stopped:
// the anchor com.ronininc.scripture-armor is loaded by root-owned
// pieces only, so a verdict's block landed at the firewall layer's
// NEXT anchor load — a reboot or a reinstall. This module is the
// missing half. After blocklist-feed.mjs records a changed feed,
// it calls requestPfAnchorReload(), which:
//
//   1. compiles the anchor from the tree's own compiler — the
//      bundled baseline POLICY (firewall/baseline.mjs, hash-pinned)
//      plus THIS device's live feed (the identity dir's
//      blocklist-feed.json), through effectivePolicy +
//      compilePfAnchor, the exact path pf-anchor-cli.mjs uses for
//      the bundled anchor. Policy changes are NOT this channel's
//      business (they stay with the first-install lane); this
//      channel carries feed revisions only.
//   2. stages the compiled anchor + a reload request into the
//      drop-box the privileged install created for it:
//      /Library/Application Support/ScriptureArmor/firewall/incoming
//      (root-owned, mode 0733 — the app can drop files in, it cannot
//      read or list what is there, and it cannot create the
//      directory if the privileged path was never installed).
//   3. reports exactly what happened. The root LaunchDaemon
//      org.ronininc.scripture-armor-firewall (firewall-pf-reload.sh,
//      RunAtLoad + every 30 s) validates the staged anchor (sha256
//      against the request, the armor_block4 guard, a pfctl parse
//      check), installs it root-owned, loads it, and writes
//      last-reload.json. THAT receipt — read back here by
//      readPfReloadReceipt() — is the only proof a reload landed;
//      this module never claims the running anchor changed.
//
// If the privileged path is not installed (no drop-box, not
// writable), the request reports { requested: false, reason } and
// the feed simply waits for the next anchor load, exactly as
// before. Nothing here touches pfctl, and nothing here runs as
// anything but the app's own user.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { effectivePolicy } from './firewall/policy-v2.mjs';
import { bundledBaseline } from './firewall/baseline.mjs';
import { compilePfAnchor, ANCHOR } from './firewall/adapters/macos-pf.mjs';

export const PF_RELOAD_REQUEST_SCHEMA = 'scripture-armor.pf-reload-request/1';
export const PF_RELOAD_RECEIPT_SCHEMA = 'scripture-armor.pf-reload/1';
export const PF_HOST_DIR_DEFAULT = '/Library/Application Support/ScriptureArmor/firewall';
export const PF_STAGING_DIR_ENV = 'SCRIPTURE_ARMOR_PF_STAGING_DIR';
export const PF_HOST_DIR_ENV = 'SCRIPTURE_ARMOR_PF_HOST_DIR';
export const PF_ANCHOR_STAGED_NAME = 'armor-anchor.conf';
export const PF_RELOAD_REQUEST_NAME = 'reload-request.json';
export const PF_RELOAD_RECEIPT_NAME = 'last-reload.json';
// blocklist-feed.mjs's BLOCKLIST_FEED_NAME, restated (not imported:
// that module imports this one, and the seam must stay acyclic).
const FEED_NAME = 'blocklist-feed.json';

export function pfHostDir(env = process.env) {
  return env[PF_HOST_DIR_ENV] || PF_HOST_DIR_DEFAULT;
}

export function pfStagingDir(env = process.env) {
  return env[PF_STAGING_DIR_ENV] || path.join(pfHostDir(env), 'incoming');
}

// Compile the anchor for the identity dir's CURRENT feed. With no
// feed file yet, the bundled baseline feed compiles (the anchor the
// installer itself would load). A feed file that exists but does
// not validate throws — effectivePolicy refuses it — and the
// caller reports the refusal; a verdict feed is never silently
// replaced by the bundled one.
export function compileAnchorFromFeed({ identityDir } = {}) {
  if (!identityDir) throw new Error('pf-reload: an identity directory is required');
  const { policy } = bundledBaseline();
  const feedPath = path.join(identityDir, FEED_NAME);
  let feed;
  if (fs.existsSync(feedPath)) {
    feed = JSON.parse(fs.readFileSync(feedPath, 'utf8'));
  } else {
    feed = bundledBaseline().feed;
  }
  const eff = effectivePolicy(policy, feed);
  const compiled = compilePfAnchor(eff);
  return {
    text: compiled.text,
    sha256: crypto.createHash('sha256').update(compiled.text).digest('hex'),
    revisionTag: compiled.revisionTag,
    feedRevision: Number.isSafeInteger(feed?.revision) ? feed.revision : null,
    feedId: feed?.feedId || null,
    anchor: ANCHOR,
  };
}

function writeAtomic(file, text, mode) {
  const tmp = `${file}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, text, { mode });
  fs.renameSync(tmp, file);
}

// Stage a reload request for the root daemon. Never throws: every
// failure is reported in the result, because a web test must not
// fail over a firewall side-channel. Returns one of:
//   { requested: true, sha256, feedRevision, revisionTag, stagingDir }
//   { requested: false, reason }
export function requestPfAnchorReload({ identityDir, stagingDir, env = process.env } = {}) {
  const dir = stagingDir || pfStagingDir(env);
  try {
    const compiled = compileAnchorFromFeed({ identityDir });
    // The drop-box is created by the privileged install (root, mode
    // 0733). If it does not exist, creating it here would fail
    // against the root-owned host dir on a real install — and on a
    // machine without the install it would stage requests nobody
    // consumes. Refuse honestly instead.
    if (!fs.existsSync(dir)) {
      return { requested: false, reason: 'privileged-path-not-installed', stagingDir: dir };
    }
    writeAtomic(path.join(dir, PF_ANCHOR_STAGED_NAME), compiled.text, 0o644);
    const request = {
      schema: PF_RELOAD_REQUEST_SCHEMA,
      anchor: compiled.anchor,
      sha256: compiled.sha256,
      feedRevision: compiled.feedRevision,
      feedId: compiled.feedId,
      revisionTag: compiled.revisionTag,
      at: new Date().toISOString(),
    };
    writeAtomic(path.join(dir, PF_RELOAD_REQUEST_NAME), JSON.stringify(request, null, 2) + '\n', 0o644);
    return { requested: true, sha256: compiled.sha256, feedRevision: compiled.feedRevision, revisionTag: compiled.revisionTag, stagingDir: dir };
  } catch (e) {
    return { requested: false, reason: String(e?.message || e).slice(0, 200), stagingDir: dir };
  }
}

// The root side's receipt for the last reload it actually loaded
// (last-reload.json in the host dir, world-readable). Null when no
// reload has ever landed — the honest state, never an error.
export function readPfReloadReceipt({ hostDir, env = process.env } = {}) {
  const file = path.join(hostDir || pfHostDir(env), PF_RELOAD_RECEIPT_NAME);
  try {
    const receipt = JSON.parse(fs.readFileSync(file, 'utf8'));
    return receipt && receipt.schema === PF_RELOAD_RECEIPT_SCHEMA ? receipt : null;
  } catch { return null; }
}

// An update can bring new rules, but the helper keeps the ones it was installed with.
// At every start: when this Mac's loaded rules are not the ones this version ships, ask
// the root helper to load them. No password is needed; the drop-box is already there.
export function renewPfAnchorIfOlder({ identityDir, env = process.env } = {}) {
  const loaded = readPfReloadReceipt({ env })?.sha256 || null;
  try { if (loaded === compileAnchorFromFeed({ identityDir }).sha256) return { requested: false, reason: 'current' }; } catch (e) { return { requested: false, reason: String(e?.message || e).slice(0, 200) }; }
  return requestPfAnchorReload({ identityDir, env });
}
