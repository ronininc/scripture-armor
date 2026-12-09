// Blocklist feed (flagship Part 8, step 4 — enforcement feed,
// 2026-11-23). When a full web test's verdict condemns a host — a
// critical or high BEHAVIOR finding (basis observed or shielded)
// whose location names that host — the host is resolved and its
// addresses are recorded as entries in a blocklist feed written in
// the firewall policy layer's own schema
// (scripture-armor.blocklist-feed/1, firewall/policy-v2.mjs
// validateFeed: canonical CIDRs, reason ≤ 200 chars, no loopback
// overlap, prefix no broader than /8 v4 or /16 v6).
//
// Two files live under the identity dir:
//   firewall-blocklist.jsonl — the append-only verdict log. Every
//     addition names the host, the address, the rule and severity
//     that condemned it, the tested target, and the run record
//     (the completion ledger's jobId) that produced it. This log
//     is what the protection panel inspects.
//   blocklist-feed.json — the feed document itself, entries merged
//     and deduped by CIDR, revision incremented on every change.
//
// Reload channel (built 2026-11-23): after a changed feed is
// written, this module asks pf-anchor-reload.mjs to stage a
// reload request into the drop-box the privileged install
// created; the root LaunchDaemon validates and loads it, and its
// last-reload.json receipt is the only proof a reload landed.
// This module still never touches pfctl itself and never claims
// the running anchor changed — the reload outcome rides in the
// result as `reload`, and when the privileged path is not
// installed it reports requested:false and the feed waits for
// the next anchor load, exactly as it did before the channel
// existed. A host is never added on a static-only, moderate,
// low, or info result.

import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';

export const BLOCKLIST_FEED_SCHEMA = 'scripture-armor.blocklist-feed/1';
export const BLOCKLIST_FEED_ID = 'scripture-armor-blocklist';
export const BLOCKLIST_LOG_NAME = 'firewall-blocklist.jsonl';
export const BLOCKLIST_FEED_NAME = 'blocklist-feed.json';

function hostOf(value) {
  if (typeof value !== 'string' || !value) return null;
  try { return new URL(value).hostname.toLowerCase() || null; } catch { return null; }
}

// Extract the condemned hosts from one web test's findings.
// Critical/high only; the finding's location names the host (for
// web-host-resolves-private the location IS the bare host).
export function condemnedHosts(findings, target) {
  const pageHost = hostOf(target);
  const hosts = new Map();
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!f || !['critical', 'high'].includes(f.severity)) continue;
    if (!['observed', 'shielded'].includes(f.basis)) continue;
    // PR #23 review P1: page-world hook telemetry the native probe could not
    // corroborate never drives automatic enforcement — a page could otherwise
    // name an unrelated victim host and get its addresses blocked. Those
    // findings stay in the report; heldHosts() lists them for owner review.
    if (f.evidence === 'page-hook' && f.corroborated !== true) continue;
    let host = hostOf(f.location);
    if (!host && typeof f.location === 'string' && !f.location.includes('/')) host = f.location.toLowerCase();
    if (!host || host === 'localhost') continue;
    if (!hosts.has(host)) hosts.set(host, { host, rule: f.rule || 'unknown', severity: f.severity });
  }
  void pageHost;
  return [...hosts.values()];
}

// Hosts named only by uncorroborated page-hook findings: reported, never
// blocked automatically.
export function heldHosts(findings) {
  const held = new Map();
  for (const f of Array.isArray(findings) ? findings : []) {
    if (!f || !['critical', 'high'].includes(f.severity)) continue;
    if (!['observed', 'shielded'].includes(f.basis)) continue;
    if (!(f.evidence === 'page-hook' && f.corroborated !== true)) continue;
    let host = hostOf(f.location);
    if (!host && typeof f.location === 'string' && !f.location.includes('/')) host = f.location.toLowerCase();
    if (!host || host === 'localhost' || held.has(host)) continue;
    held.set(host, { host, rule: f.rule || 'unknown', severity: f.severity, reason: 'uncorroborated-page-telemetry' });
  }
  return [...held.values()];
}
function cidrFor(address) {
  const family = net.isIP(address);
  if (family === 4) return address + '/32';
  if (family === 6) return address + '/128';
  return null;
}

function isLoopback(address) {
  return address === '127.0.0.1' || address === '::1' || /^127\./.test(address);
}

export function readBlocklistLog(identityDir) {
  const logPath = path.join(identityDir, BLOCKLIST_LOG_NAME);
  try {
    const entries = fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean).map((line) => { try { return JSON.parse(line); } catch { return null; } }).filter(Boolean);
    return { count: entries.length, hosts: [...new Set(entries.map((e) => e.host))], entries };
  } catch { return { count: 0, hosts: [], entries: [] }; }
}

// Record one web test's condemned hosts. `lookup(host)` resolves
// to address records ([{address}] or ['1.2.3.4']) — the dashboard
// passes its dns lookup, proofs pass a fixture. Returns
// { added: [{host,address,cidr,rule,severity}], feedPath, logPath }.
// Hosts that do not resolve are skipped and named in `unresolved`;
// nothing is recorded for them.
export async function recordBlocklistVerdicts({ identityDir, target, findings, runId = null, lookup, now = () => new Date() } = {}) {
  const logPath = path.join(identityDir, BLOCKLIST_LOG_NAME);
  const feedPath = path.join(identityDir, BLOCKLIST_FEED_NAME);
  const condemned = condemnedHosts(findings, target);
  const result = { added: [], unresolved: [], held: heldHosts(findings), feedPath, logPath };
  if (!condemned.length || typeof lookup !== 'function') return result;

  const existing = readBlocklistLog(identityDir).entries;
  const seenPairs = new Set(existing.map((e) => e.host + '|' + e.address));

  let feed = null;
  try { feed = JSON.parse(fs.readFileSync(feedPath, 'utf8')); } catch { feed = null; }
  if (!feed || feed.schema !== BLOCKLIST_FEED_SCHEMA || !Array.isArray(feed.entries)) {
    feed = { schema: BLOCKLIST_FEED_SCHEMA, feedId: BLOCKLIST_FEED_ID, revision: 0, label: 'Hosts condemned by Scripture Armor full web tests on this device. Written by blocklist-feed.mjs; each change requests a pf anchor reload through pf-anchor-reload.mjs, and the root daemon receipt (last-reload.json) proves the load.', entries: [] };
  }
  const feedCidrs = new Set(feed.entries.map((e) => e.cidr));
  const at = now().toISOString();
  const logLines = [];

  for (const item of condemned) {
    let records;
    try { records = await lookup(item.host); } catch { result.unresolved.push(item.host); continue; }
    const addresses = [...new Set((records || []).map((r) => (typeof r === 'string' ? r : r && r.address)).filter(Boolean))];
    if (!addresses.length) { result.unresolved.push(item.host); continue; }
    for (const address of addresses) {
      if (isLoopback(address)) continue;
      const cidr = cidrFor(address);
      if (!cidr) continue;
      const pair = item.host + '|' + address;
      if (seenPairs.has(pair)) continue;
      seenPairs.add(pair);
      const entry = { host: item.host, address, cidr, rule: item.rule, severity: item.severity, target: target || null, runId, at };
      logLines.push(JSON.stringify(entry));
      result.added.push(entry);
      if (!feedCidrs.has(cidr)) {
        feedCidrs.add(cidr);
        feed.entries.push({ cidr, reason: ('Web test verdict: ' + item.rule + ' (' + item.severity + ') at ' + String(target || '') + (runId ? ' run ' + runId : '')).slice(0, 200) });
      }
    }
  }

  if (logLines.length) {
    fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
    fs.appendFileSync(logPath, logLines.join('\n') + '\n');
    feed.revision = (Number.isSafeInteger(feed.revision) ? feed.revision : 0) + 1;
    fs.writeFileSync(feedPath, JSON.stringify(feed, null, 2) + '\n', { mode: 0o600 });
    // The feed changed: request the anchor reload through the
    // privileged path's drop-box. A failure here never fails the
    // web test — the outcome is reported, not thrown.
    try {
      const { requestPfAnchorReload } = await import('./pf-anchor-reload.mjs');
      result.reload = requestPfAnchorReload({ identityDir });
    } catch (e) {
      result.reload = { requested: false, reason: String(e?.message || e).slice(0, 200) };
    }
  }
  return result;
}
