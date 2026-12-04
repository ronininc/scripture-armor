#!/usr/bin/env node
// canary-watch — automatic canary-failure tracing for Scripture Armor.
// Robbie's order, 2026-10-29: "the last time the canary failed, I had to
// manually trace it — unfuck that." When a canary failure signal appears,
// this check assembles the trace itself — which canary, what check failed,
// what the canary protects, daemon liveness, last-known-good — and prints
// it. Silence = healthy, same contract as the vaultd/github watchdogs:
// the cron lane delivers stdout to the main chat; empty stdout, no message.
//
// SIGNALS — published surfaces only. This tool NEVER looks inside
// ~/.scripture-armor or any armor-covered folder (the owner's rule:
// looking is a breach). It reads exactly three things:
//   1. the vault daemon's own owner-channel status —
//      `node ~/workspace/scripture-armor-v2/vaultd.mjs status` — which
//      publishes anomalies (count + anomaly_canaries), the reseal_overdue
//      canary list, registry_integrity, pending, seal_fp, uptime;
//   2. systemctl's view of the daemon unit (liveness evidence);
//   3. the public site canary package over HTTPS — status code + SHA-256
//      of the served bytes, compared against the tested-bytes pin.
//
// FAILURE CLASSES TRACED (transitions only — a standing bad state fires
// once, then stays silent until it changes or clears):
//   ANOMALY        a beacon named a Tier-2 canary; the daemon set its
//                  anomaly hold (SPEC §1.7.2). Canaries are NAMED when the
//                  daemon publishes anomaly_canaries (patched vaultd);
//                  against an older build the trace carries the count and
//                  says so — that gap is why the patch exists.
//   RESEAL OVERDUE new canaries lapse past their tier reseal window.
//   INTEGRITY      registry_integrity flips away from ok — every canary's
//                  consumption state is untrusted while it stands.
//   DAEMON DOWN    status unreachable; trace carries last-known-good.
//   SITE CANARY    the public package stops serving (non-200/unreachable)
//                  or its bytes drift from the tested pin.
//   SEAL CHANGE    the daemon answers under a different seal fingerprint.
//   STATE MISMATCH recovery state-continuity check (Robbie's rule,
//                  2026-10-31 16:35): every self-recovery compares the
//                  last healthy pre-down state against the first
//                  post-recovery state, daemon-published signals only,
//                  volatile PID/uptime excluded. Match = clean recovery,
//                  stated in the RECOVERED trace. ANY difference = STATE
//                  MISMATCH — possible foreign entry during the down
//                  window, never silent. A recovery with no pre-down
//                  baseline is reported NOT VERIFIED, never assumed clean.
// Recoveries print one line. First run records the baseline silently —
// including the standing reseal-overdue backlog — unless a hard failure
// (daemon down, integrity failed, anomalies present, site wrong) already
// stands, which prints immediately, mirroring the github watchdog.

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile, writeFile, appendFile } from "node:fs/promises";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

const dir = dirname(fileURLToPath(import.meta.url));
const STATE_PATH = process.env.CANARY_WATCH_STATE || `${dir}/state.json`;
const TRACES_PATH = process.env.CANARY_WATCH_TRACES || `${dir}/traces.log`;
const FIXTURE_PATH = process.env.CANARY_WATCH_FIXTURE || null;

const VAULTD = `${process.env.HOME}/workspace/scripture-armor-v2/vaultd.mjs`;
const SITE_URL = "https://ronininc.org/armor-test/canary-package.scripture";
// Tested-bytes pin: site-armor-test live pass 2026-10-26 (sha256 of the
// served package, 4614 bytes), re-verified live 2026-10-29.
const SITE_SHA256_PIN = "fd9c590fabb4f32981d065bb6605736b198b7c559eee3cf7950718bac61460f0";
const SITE_BYTES = 4614;
// This installation's seal fingerprint, as published by the daemon's own
// status (also the vaultd watchdog's verification pin).
const SEAL_FP_PIN = "a1e008c57cedae9b2c6811aa07975b74acc44b07dca6118910fcb9f474b7c41f";

const nowIso = () => new Date().toISOString();
const short = (fp) => (fp ? `${fp.slice(0, 8)}…${fp.slice(-3)}` : "?");

function run(file, args, timeout = 25_000) {
  return new Promise((resolve) => {
    execFile(file, args, { timeout }, (err, stdout, stderr) => {
      resolve({ err: err ? String(err.message || err) : null, stdout: stdout || "", stderr: stderr || "" });
    });
  });
}

async function collectLive() {
  const [st, sys] = await Promise.all([
    run("node", [VAULTD, "status"]),
    run("systemctl", ["show", "scripture-vaultd", "-p", "ActiveState", "-p", "MainPID"], 10_000),
  ]);
  let status = null, statusError = st.err;
  if (!st.err) {
    const lines = st.stdout.split("\n").filter(Boolean);
    try { status = JSON.parse(lines[lines.length - 1]); } catch { statusError = "unparseable status output"; }
    if (status && status.ok !== true) { statusError = `daemon answered not-ok: ${JSON.stringify(status).slice(0, 200)}`; status = null; }
  }
  let systemctl = null, pid = null;
  if (!sys.err) {
    for (const line of sys.stdout.split("\n")) {
      if (line.startsWith("ActiveState=")) systemctl = line.slice("ActiveState=".length).trim();
      if (line.startsWith("MainPID=")) { const n = Number(line.slice("MainPID=".length)); pid = n > 0 ? n : null; }
    }
  }
  let site;
  try {
    const res = await fetch(SITE_URL, { signal: AbortSignal.timeout(20_000), redirect: "follow" });
    const buf = Buffer.from(await res.arrayBuffer());
    site = { http: res.status, sha256: createHash("sha256").update(buf).digest("hex"), bytes: buf.length };
  } catch (e) {
    site = { error: String(e.message || e) };
  }
  return { status, statusError, systemctl, pid, site };
}

async function collectFixture() {
  const fx = JSON.parse(await readFile(FIXTURE_PATH, "utf8"));
  return {
    status: fx.status ?? null,
    statusError: fx.status ? null : (fx.status_error || "fixture: daemon unreachable"),
    systemctl: fx.systemctl ?? null,
    pid: fx.pid ?? null,
    site: fx.site,
  };
}

function snapshot(raw, prior, now) {
  const s = raw.status;
  const overdueList = s && Array.isArray(s.reseal_overdue) ? [...s.reseal_overdue] : [];
  const firstSeen = {};
  for (const c of overdueList) {
    firstSeen[c] = prior?.overdue?.first_seen?.[c] || (prior?.overdue?.canaries?.includes(c) ? prior.at : now);
  }
  return {
    at: now,
    daemon: s
      ? { up: true, label: s.label ?? null, seal_fp: s.seal_fp ?? null, uptime_s: s.uptime_s ?? null, systemctl: raw.systemctl, pid: raw.pid }
      : { up: false, error: raw.statusError, systemctl: raw.systemctl, pid: raw.pid },
    anomalies: s
      ? { count: typeof s.anomalies === "number" ? s.anomalies : 0, canaries: Array.isArray(s.anomaly_canaries) ? [...s.anomaly_canaries] : null }
      : null,
    overdue: s ? { canaries: overdueList, first_seen: firstSeen } : null,
    integrity: s ? (s.registry_integrity ?? null) : null,
    pending: s ? (s.pending ?? null) : null,
    issued: s ? (s.registry_issued ?? null) : null,
    site: raw.site,
  };
}

// State-continuity view of a snapshot: daemon-published signals only,
// volatile fields (uptime, pid, systemctl string) excluded per the rule.
function continuityOf(snap) {
  if (!snap || !snap.daemon.up) return null;
  return {
    label: snap.daemon.label ?? null,
    seal_fp: snap.daemon.seal_fp ?? null,
    integrity: snap.integrity ?? null,
    anomalies_count: snap.anomalies ? snap.anomalies.count : null,
    anomaly_canaries: snap.anomalies?.canaries ? [...snap.anomalies.canaries].sort() : null,
    overdue_canaries: snap.overdue ? [...snap.overdue.canaries].sort() : null,
    pending: snap.pending ?? null,
    issued: snap.issued ?? null,
  };
}

function continuityDiffs(a, b) {
  const diffs = [];
  for (const k of Object.keys(b)) {
    if (JSON.stringify(a?.[k] ?? null) !== JSON.stringify(b[k])) {
      diffs.push([k, a?.[k] ?? null, b[k]]);
    }
  }
  return diffs;
}

// SITE CANARY check RETIRED by owner order 2026-11-08: Robbie took the
// public package down himself on 2026-10-31 and the check was never
// re-baselined, so it kept tracing his own takedown. siteOk is now
// permanently true — the site surface is still recorded in snapshots
// for the record, but it never traces, never gates health, and its
// recovery never prints. All other failure classes are untouched.
const siteOk = () => true;
const healthy = (snap) =>
  snap.daemon.up && snap.integrity === "ok" && (snap.anomalies?.count ?? 0) === 0 && siteOk(snap.site);

function goodSummary(snap) {
  if (!snap) return "no baseline recorded";
  return `daemon ${snap.daemon.up ? "up" : "DOWN"}, anomalies ${snap.anomalies ? snap.anomalies.count : "?"}, ` +
    `integrity ${snap.integrity ?? "?"}, overdue ${snap.overdue ? snap.overdue.canaries.length : "?"}, ` +
    `site ${snap.site?.error ? "unreachable" : `HTTP ${snap.site?.http}`}`;
}

function daemonLine(snap) {
  if (!snap.daemon.up) return `DOWN — status call failed (${snap.daemon.error}); systemctl ${snap.daemon.systemctl ?? "unknown"}`;
  const pin = snap.daemon.seal_fp === SEAL_FP_PIN ? "pin match" : "PIN MISMATCH";
  return `UP — ${snap.daemon.label}, seal fp ${short(snap.daemon.seal_fp)} (${pin}), uptime ${snap.daemon.uptime_s}s, systemctl ${snap.daemon.systemctl ?? "?"}${snap.daemon.pid ? ` (pid ${snap.daemon.pid})` : ""}, registry_issued ${snap.issued}, pending ${snap.pending}`;
}

async function main() {
  const now = nowIso();
  const raw = FIXTURE_PATH ? await collectFixture() : await collectLive();

  let prior = null;
  try { prior = JSON.parse(await readFile(STATE_PATH, "utf8")); } catch { prior = null; }
  const priorSnap = prior?.snapshot ?? null;
  const cur = snapshot(raw, priorSnap, now);

  const lastGood = healthy(cur) ? { at: now, summary: goodSummary(cur) }
    : (prior?.last_known_good ?? (priorSnap && healthy(priorSnap) ? { at: priorSnap.at, summary: goodSummary(priorSnap) } : null));

  const events = []; // {kind, headline, fields:[[k,v],...]}
  const firstRun = !priorSnap;

  // --- daemon down / recovered ---
  if (!cur.daemon.up && (firstRun || priorSnap.daemon.up)) {
    events.push({
      kind: "DAEMON DOWN",
      headline: "the vault daemon does not answer — no canary can be checked or honored",
      fields: [
        ["failed check", `owner-channel status via vaultd.mjs status (${cur.daemon.error})`],
        ["daemon", daemonLine(cur)],
        ["last good", lastGood ? `${lastGood.at} — ${lastGood.summary}` : "no known-good state recorded"],
      ],
    });
  }
  if (cur.daemon.up && priorSnap && !priorSnap.daemon.up) {
    // Recovery state-continuity check (Robbie's rule, 2026-10-31 16:35):
    // last healthy pre-down state vs first post-recovery state.
    const base = prior?.last_healthy ?? (priorSnap.daemon.up ? { at: priorSnap.at, continuity: continuityOf(priorSnap) } : null);
    // NOTE: priorSnap here is the DOWN snapshot, so the baseline can only
    // come from the persisted last_healthy record; without one this
    // recovery is NOT VERIFIED and says so.
    const fields = [["daemon", daemonLine(cur)], ["down since", priorSnap.at]];
    if (!base || !base.continuity) {
      fields.push(["state continuity", "NOT VERIFIED — no last-healthy snapshot predates this outage; the baseline starts with this recovery and no cleanliness is claimed for it"]);
      events.push({ kind: "RECOVERED", headline: "vault daemon answers again", fields });
    } else {
      const diffs = continuityDiffs(base.continuity, continuityOf(cur));
      if (!diffs.length) {
        fields.push(["state continuity", `MATCH — post-recovery state identical to the last healthy state (${base.at}) across seal, integrity, anomalies, overdue set, pending and issued counts; volatile signals excluded`]);
        events.push({ kind: "RECOVERED", headline: "vault daemon answers again", fields });
      } else {
        fields.push(["state continuity", `MISMATCH — ${diffs.length} field(s) differ from the last healthy state (${base.at}); see the STATE MISMATCH trace below`]);
        events.push({ kind: "RECOVERED", headline: "vault daemon answers again", fields });
        events.push({
          kind: "STATE MISMATCH",
          headline: "post-recovery daemon state DIFFERS from the last healthy state before the outage — possible foreign entry during the down window; never cleared silently",
          fields: [
            ...diffs.map(([k, was, nowV]) => [`diff ${k}`, `was ${JSON.stringify(was)} -> now ${JSON.stringify(nowV)}`]),
            ["daemon", daemonLine(cur)],
            ["note", "a field that moved because of legitimate issuance in the gap between the last healthy check and the fall reads here too — investigate and explain; do not clear without an account"],
          ],
        });
      }
    }
  }

  if (cur.daemon.up) {
    // --- seal change ---
    if (priorSnap?.daemon?.seal_fp && cur.daemon.seal_fp && priorSnap.daemon.seal_fp !== cur.daemon.seal_fp) {
      events.push({
        kind: "SEAL CHANGE",
        headline: "the daemon answers under a DIFFERENT seal fingerprint than last check",
        fields: [
          ["was", priorSnap.daemon.seal_fp],
          ["now", cur.daemon.seal_fp],
          ["daemon", daemonLine(cur)],
          ["last good", lastGood ? `${lastGood.at} — ${lastGood.summary}` : "no known-good state recorded"],
        ],
      });
    }
    // --- integrity ---
    if (cur.integrity !== "ok" && (firstRun || priorSnap.integrity === "ok")) {
      events.push({
        kind: "INTEGRITY",
        headline: "registry integrity is NOT ok — canary consumption state is untrusted",
        fields: [
          ["failed check", `daemon status registry_integrity = ${JSON.stringify(cur.integrity)} (expected "ok")`],
          ["protects", "every registered canary — the daemon refuses unwraps on store-integrity while this stands"],
          ["daemon", daemonLine(cur)],
          ["last good", lastGood ? `${lastGood.at} — ${lastGood.summary}` : "no known-good state recorded"],
        ],
      });
    }
    if (cur.integrity === "ok" && priorSnap && priorSnap.integrity !== null && priorSnap.integrity !== "ok") {
      events.push({ kind: "RECOVERED", headline: "registry integrity ok again", fields: [["daemon", daemonLine(cur)]] });
    }
    // --- anomalies ---
    const pa = priorSnap?.anomalies?.count ?? 0;
    const ca = cur.anomalies.count;
    if (ca > pa || (firstRun && ca > 0)) {
      const newOnes = cur.anomalies.canaries
        ? cur.anomalies.canaries.filter((c) => !(priorSnap?.anomalies?.canaries ?? []).includes(c))
        : null;
      const fields = [
        ["failed check", `daemon registry anomaly count ${pa} -> ${ca} — a beacon named a Tier-2 canary and the daemon set its anomaly hold (SPEC §1.7.2); the entry refuses activations until the owner clears it (clear-anomaly)`],
        ["protects", "the sealed issuance(s) behind the named canary(ies) — registry path/repo detail is not published on the status channel"],
        ["daemon", daemonLine(cur)],
        ["last good", lastGood ? `${lastGood.at} — ${lastGood.summary}` : "no known-good state recorded"],
      ];
      if (newOnes && newOnes.length) fields.splice(1, 0, ["canary", newOnes.join(", ")]);
      else if (cur.anomalies.canaries) fields.splice(1, 0, ["canary", cur.anomalies.canaries.join(", ") || "(none named)"]);
      else fields.splice(1, 0, ["canary", `NOT NAMED by the running daemon build (count only, ${ca} standing) — the anomaly_canaries status field ships in the patched vaultd and names them after its next restart; until then the count is the published signal`]);
      events.push({ kind: "ANOMALY", headline: "a Tier-2 canary tripped its anomaly hold", fields });
    }
    if (ca === 0 && pa > 0) {
      events.push({ kind: "RECOVERED", headline: `anomaly hold cleared (was ${pa})`, fields: [["daemon", daemonLine(cur)]] });
    }
    // --- reseal overdue growth ---
    const pOver = priorSnap?.overdue?.canaries ?? [];
    const cOver = cur.overdue.canaries;
    const newOver = cOver.filter((c) => !pOver.includes(c));
    if (!firstRun && newOver.length) {
      const shown = newOver.slice(0, 20).join(", ") + (newOver.length > 20 ? `, … (+${newOver.length - 20} more)` : "");
      events.push({
        kind: "RESEAL OVERDUE",
        headline: `${newOver.length} canary(ies) newly past their reseal window — reseal debt now ${cOver.length}`,
        fields: [
          ["canary", shown],
          ["failed check", "daemon status reseal_overdue grew — these issuances passed their tier reseal_hours without a reseal"],
          ["protects", "the sealed issuance(s) behind the named canary(ies) — supersede-by-reseal is the only cure; the old packages beacon-refuse as superseded once resealed"],
          ["daemon", daemonLine(cur)],
          ["last good", lastGood ? `${lastGood.at} — ${lastGood.summary}` : "no known-good state recorded"],
        ],
      });
    }
    if (cOver.length === 0 && pOver.length > 0) {
      events.push({ kind: "RECOVERED", headline: `reseal-overdue backlog fully cleared (was ${pOver.length})`, fields: [["daemon", daemonLine(cur)]] });
    }
  }

  // --- site canary package ---
  const pSite = priorSnap?.site ?? null;
  const cSite = cur.site;
  if (!siteOk(cSite) && (firstRun || siteOk(pSite) || JSON.stringify(pSite) !== JSON.stringify(cSite))) {
    // Fire on: first sight of a bad state, a good->bad flip, or a CHANGE
    // within badness (e.g. drift hash moves again). Standing bad = silent.
    const what = cSite.error
      ? `unreachable (${cSite.error})`
      : cSite.http !== 200
        ? `HTTP ${cSite.http} (expected 200)`
        : `bytes drifted — sha256 ${cSite.sha256} (${cSite.bytes} B) vs tested pin ${SITE_SHA256_PIN} (${SITE_BYTES} B)`;
    events.push({
      kind: "SITE CANARY",
      headline: "the public canary package is not serving its tested bytes",
      fields: [
        ["canary", `site package ${SITE_URL}`],
        ["failed check", what],
        ["protects", "the public demonstration/tripwire package — the world is no longer downloading the tested canary"],
        ["daemon", daemonLine(cur)],
        ["last good", lastGood ? `${lastGood.at} — ${lastGood.summary}` : "no known-good state recorded"],
      ],
    });
  }
  if (siteOk(cSite) && pSite && !siteOk(pSite)) {
    events.push({ kind: "RECOVERED", headline: "site canary package serving its tested bytes again", fields: [["site", `HTTP 200, sha256 ${short(cSite.sha256)}…, ${cSite.bytes} B`]] });
  }

  // --- persist state, then emit ---
  // last_healthy: the recovery continuity baseline (Robbie's rule,
  // 2026-10-31 16:35). Updated on EVERY daemon-healthy snapshot so the
  // next recovery compares against the last state seen healthy before
  // the fall — never against the down snapshot itself. Daemon health
  // only (up + integrity ok + no anomalies): the continuity check is
  // about the vault daemon's own state, and the separate site-canary
  // surface must not starve the baseline — while the site package
  // stands down (HTTP 404, open item), a site-gated baseline would
  // never establish and every recovery would read NOT VERIFIED.
  const daemonHealthy = cur.daemon.up && cur.integrity === "ok" && (cur.anomalies?.count ?? 0) === 0;
  const lastHealthy = daemonHealthy
    ? { at: now, continuity: continuityOf(cur) }
    : (prior?.last_healthy ?? null);
  await writeFile(STATE_PATH, JSON.stringify({ snapshot: cur, last_known_good: lastGood, last_healthy: lastHealthy }, null, 2) + "\n");

  if (events.length) {
    const blocks = events.map((e) => {
      const lines = [`CANARY TRACE — ${e.kind}: ${e.headline}`, `  when:          ${now}`];
      for (const [k, v] of e.fields) lines.push(("  " + k + ":").padEnd(18) + v);
      return lines.join("\n");
    });
    const text = blocks.join("\n\n");
    await appendFile(TRACES_PATH, `\n===== ${now} =====\n${text}\n`).catch(() => {});
    console.log(text);
  }
  // healthy or unchanged: print nothing.
}

main().catch((e) => {
  // The watch itself failing must not be silent — that was the original sin.
  console.log(`CANARY TRACE — WATCH ERROR: canary-watch itself failed to run (${String(e.message || e)}). No canary state was checked this run.`);
  process.exit(0);
});
