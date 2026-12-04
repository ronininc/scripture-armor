# canary-watch — automatic canary-failure tracing for Scripture Armor

Robbie's order, 2026-10-29: *"the last time the canary failed, I had to
manually trace it — unfuck that."* This tool makes a canary failure
produce its own trace and surface through the same lane as the other
defensive watches (a scheduled check whose stdout reaches the main chat;
silence = healthy). No manual digging: the trace names the canary, the
check that failed and its evidence, what the canary protects, daemon
liveness at the time, and the last-known-good state.

## The canary map — what "canary" is here, and what can fail

"Canary" names several mechanisms in Scripture Armor. All of them were
mapped from the code (`~/workspace/scripture-armor-v2/`, the v2 SPEC)
before anything was built:

1. **Issuance canary** — every sealed package carries a random-UUID
   `canary` in its signed metadata frame (`armor.mjs`: `canary:
   crypto.randomUUID()`). Wrapping registers `(canary, plaintext sha256,
   expiry, sender)` with the vault daemon. At presentation (a "beacon")
   the daemon judges the canary: never-issued, superseded, expired,
   revoked, store-integrity, and anomaly-held are the refusal classes.
2. **Anomaly hold (Tier-2)** — a beacon naming a Tier-2 canary sets a
   registry `anomaly` on the entry (SPEC §1.7.2); the entry refuses
   further activations until the owner clears it (`clear-anomaly`,
   logged). **This was the manual-trace hole:** the daemon's published
   status carried only the anomaly *count* — which canary tripped was
   recorded nowhere outside the armor store, so attribution meant
   digging through the registry and beacon log by hand.
3. **Reseal overdue** — issuances carry a tier `reseal_hours`; past the
   window they stand overdue until resealed (the old package then
   beacon-refuses as superseded). Status publishes the full overdue
   canary list — 97 stood overdue at this tool's first baseline
   (2026-10-29) — but not when each lapsed or whether the set moved.
4. **Tracing canaries (`CANARY-TRACE-*`)** — planted decoy documents; a
   foreign touch that presents one beacons its id. The beacon record
   itself lives in the daemon's beacon log (see Residual gaps).
5. **Site canary package** — the public tripwire/demonstration package
   at `https://ronininc.org/armor-test/canary-package.scripture`.
   Tested bytes pinned 2026-10-26: sha256 `fd9c590f…460f0`, 4614 B.
   Nothing watched it; its last verification was manual (2026-10-28).
   **RETIRED 2026-11-08 by Robbie's order:** he took the package down
   himself on 2026-10-31 and the check was never re-baselined, so it
   kept tracing his own takedown. The site surface is still recorded
   in snapshots but never traces and never gates health. All other
   checks (daemon liveness, anomaly holds, reseal overdue, registry
   integrity, seal change, state continuity) are unchanged.
6. **Registry integrity** — the store's HMAC integrity state; while it
   stands failed, the daemon refuses unwraps on store-integrity, i.e.
   every canary's consumption state is untrusted.

## Signals — published surfaces only

Hard rule, the owner's: **looking inside `~/.scripture-armor` is itself
a breach.** This tool never lists, reads, or hashes anything in an
armor-covered folder. It consumes only:

- the daemon's **owner-channel status** (`node
  ~/workspace/scripture-armor-v2/vaultd.mjs status`) — seal_fp, uptime,
  pending, registry_issued, registry_integrity, anomalies +
  anomaly_canaries, the reseal_overdue list;
- **systemctl**'s ActiveState/MainPID for the unit (liveness evidence);
- the **public HTTPS behavior** of the site canary package (status code
  + SHA-256 of served bytes vs the tested pin).

## What fires (transitions only — standing states stay silent)

`ANOMALY` (named canaries when the daemon publishes them) ·
`RESEAL OVERDUE` (newly lapsed canaries, named) · `INTEGRITY` ·
`DAEMON DOWN` / `RECOVERED` · `SITE CANARY` (non-200, unreachable, or
byte drift; a *change* within a bad state fires again, a standing bad
state does not) · `SEAL CHANGE`. Recoveries print one line. The first
run baselines silently — including the standing overdue backlog —
unless a hard failure already stands. Every fired trace is also
appended to `traces.log` beside the check, and the full snapshot +
last-known-good live in `state.json`.

## The one instrumentation change

`scripture-armor-v2/vaultd.mjs`, owner-channel status only: added
`anomaly_canaries` — the list of canaries under anomaly hold — exactly
mirroring the pre-existing `reseal_overdue` list one field below it.
The public (requester) status is untouched and still carries the count
alone. Until the running daemon next restarts onto the patched build,
canary-watch traces anomalies at count level and *says so in the
trace*; after the restart, anomaly traces name their canaries.

## Running it

```
node check.mjs        # silent when healthy/unchanged; prints traces
node test.mjs         # fixture proof: 22 transition scenarios
```

Scheduled: the `canary-watch` cron (every 15 min) runs `check.mjs` and
delivers any output to the main chat verbatim — the github-watchdog
lane. Test/override hooks: `CANARY_WATCH_STATE`, `CANARY_WATCH_TRACES`,
`CANARY_WATCH_FIXTURE` (a JSON file with canned status/site results —
used by the proof suite; never set in production).

## Residual gaps — what still can't self-trace, and why

- **Beacon-level attribution of tracing canaries.** A `CANARY-TRACE-*`
  trip is recorded in the daemon's beacon log, which lives inside the
  armor store. Reading it is the radar hook's owner-granted exception,
  not this tool's: the looking-is-a-breach rule keeps canary-watch on
  published signals only. If a trip sets an anomaly, canary-watch names
  the canary; a log-only trip still surfaces through the radar lane,
  not this one. Closing this fully needs a daemon-published beacon
  digest on the status channel — a daemon change beyond the smallest
  instrumentation, left for the owner's call.
- **What a registry canary protects, in path/repo terms.** Status
  publishes canary ids, not the issuance's file/repo extras (those live
  in the registry, inside the armor store). Traces therefore state
  "a sealed issuance in the vault registry" rather than a path. The
  site canary is the exception: its trace names the exact package URL.
- **Between-checks window.** Polling at 15 min means a failure is
  traced at the next run, not the instant it happens; the state diff
  still reconstructs what changed, when it was first seen, and what
  the last-known-good was.
