#!/usr/bin/env node
// canary-watch proof: fixture-driven transitions against a throwaway
// state file. Healthy = silence; each failure class fires exactly once,
// names its canary, and carries daemon liveness + last-known-good;
// standing bad states stay silent; recoveries print one line.
import { execFile } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = dirname(fileURLToPath(import.meta.url));
const tmp = await mkdtemp(join(tmpdir(), "canary-watch-test-"));
const STATE = join(tmp, "state.json");
const TRACES = join(tmp, "traces.log");
const FIXTURE = join(tmp, "fixture.json");

const SEAL = "a1e008c57cedae9b2c6811aa07975b74acc44b07dca6118910fcb9f474b7c41f";
const PIN = "fd9c590fabb4f32981d065bb6605736b198b7c559eee3cf7950718bac61460f0";

const healthyStatus = (over = {}) => ({
  ok: true, label: "htch-runtime", seal_fp: SEAL, uptime_s: 100, pending: 0,
  registry_issued: 5125, registry_integrity: "ok",
  anomalies: 0, anomaly_canaries: [], reseal_overdue: ["canary-overdue-1"],
  ...over,
});
const fx = (statusOver = {}, rest = {}) => ({
  status: healthyStatus(statusOver),
  systemctl: "active", pid: 3593,
  site: { http: 200, sha256: PIN, bytes: 4614 },
  ...rest,
});

async function run(fixture) {
  await writeFile(FIXTURE, JSON.stringify(fixture));
  return new Promise((resolve, reject) => {
    execFile("node", [`${dir}/check.mjs`], {
      env: { ...process.env, CANARY_WATCH_FIXTURE: FIXTURE, CANARY_WATCH_STATE: STATE, CANARY_WATCH_TRACES: TRACES },
      timeout: 30_000,
    }, (err, stdout, stderr) => (err ? reject(new Error(stderr || err.message)) : resolve(stdout)));
  });
}

let pass = 0, fail = 0;
function expect(name, cond, detail = "") {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? " — " + detail : ""}`); }
}
const silent = async (name, fixture) => expect(name, (await run(fixture)) === "");
const speaks = async (name, fixture, needles) => {
  const out = await run(fixture);
  const missing = needles.filter((n) => !out.includes(n));
  expect(name, out.length > 0 && missing.length === 0, missing.length ? `missing ${JSON.stringify(missing)} in: ${out.slice(0, 300)}` : "no output");
  return out;
};

// 1–2. Healthy baseline: silent, twice (standing overdue backlog baselined).
await silent("healthy baseline is silent", fx());
await silent("healthy steady state is silent", fx());

// 3. Named anomaly fires with the canary, the check, liveness, last good.
await speaks("anomaly (named) fires a full trace",
  fx({ anomalies: 1, anomaly_canaries: ["canary-ANOM-1"] }),
  ["CANARY TRACE — ANOMALY", "canary-ANOM-1", "anomaly count 0 -> 1", "UP — htch-runtime", "last good"]);
// 4. Standing anomaly: no spam.
await silent("standing anomaly stays silent", fx({ anomalies: 1, anomaly_canaries: ["canary-ANOM-1"] }));
// 5. Clear: one recovery line.
await speaks("anomaly clear prints one recovery line", fx(), ["RECOVERED", "anomaly hold cleared"]);

// 6. Count-only anomaly (pre-patch daemon): fires, and NAMES the limitation.
{
  const f = fx({ anomalies: 2 }); delete f.status.anomaly_canaries;
  await speaks("anomaly (count-only, old daemon) fires with the gap stated",
    f, ["CANARY TRACE — ANOMALY", "NOT NAMED by the running daemon build"]);
  await silent("standing count-only anomaly stays silent", f);
  const c = fx(); delete c.status.anomaly_canaries;
  await speaks("count-only anomaly clear prints recovery", c, ["RECOVERED"]);
}

// 7. New reseal-overdue canary: named; repeat silent.
await speaks("new overdue canary fires named",
  fx({ reseal_overdue: ["canary-overdue-1", "canary-NEW-OVERDUE"] }),
  ["CANARY TRACE — RESEAL OVERDUE", "canary-NEW-OVERDUE", "reseal debt now 2"]);
await silent("standing overdue set stays silent", fx({ reseal_overdue: ["canary-overdue-1", "canary-NEW-OVERDUE"] }));

// 8. Integrity flip fires; steady bad silent; recovery one line.
await speaks("integrity flip fires", fx({ registry_integrity: "failed: HMAC mismatch" }), ["CANARY TRACE — INTEGRITY"]);
await silent("standing integrity failure stays silent", fx({ registry_integrity: "failed: HMAC mismatch" }));
await speaks("integrity recovery prints one line", fx(), ["RECOVERED", "integrity ok again"]);

// 9. Site canary: drift fires with both hashes; change within badness
//    (drift -> 404 -> unreachable) fires again; recovery one line.
await speaks("site byte drift fires with expected/observed hashes",
  fx({}, { site: { http: 200, sha256: "a".repeat(64), bytes: 9999 } }),
  ["CANARY TRACE — SITE CANARY", "drifted", PIN]);
await silent("standing drift stays silent", fx({}, { site: { http: 200, sha256: "a".repeat(64), bytes: 9999 } }));
await speaks("site 404 fires", fx({}, { site: { http: 404, sha256: "b".repeat(64), bytes: 0 } }), ["HTTP 404"]);
await speaks("site unreachable fires", fx({}, { site: { error: "fetch failed" } }), ["unreachable"]);
await speaks("site recovery prints one line", fx(), ["RECOVERED", "tested bytes again"]);

// 10. Daemon down: trace carries last-known-good; steady down silent; back = recovery.
await speaks("daemon down fires with last-known-good",
  { status: null, status_error: "connect ENOENT (socket)", systemctl: "failed", pid: null, site: { http: 200, sha256: PIN, bytes: 4614 } },
  ["CANARY TRACE — DAEMON DOWN", "last good"]);
await silent("standing daemon-down stays silent",
  { status: null, status_error: "connect ENOENT (socket)", systemctl: "failed", pid: null, site: { http: 200, sha256: PIN, bytes: 4614 } });
await speaks("daemon recovery prints", fx(), ["RECOVERED", "answers again"]);

// 11. Seal change fires.
await speaks("seal fingerprint change fires",
  fx({ seal_fp: "f".repeat(64) }), ["CANARY TRACE — SEAL CHANGE"]);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
