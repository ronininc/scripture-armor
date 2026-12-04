# PUSH-TO-PRODUCTION 2 — Codex-review fix pass (lanes 1 + 2)

Ordered by Robbie, 2026-10-26 18:43 MST ("the scripture fix that needs to be
done on the standalone scripter app"), priority confirmed 19:14 ("That is your
current priority alongside Kingmaker. Get it done.").
Executed via the GitHub connector `push-files`, one commit, one lane.

## Result

- **Repo / branch:** ronininc/scripture-armor, main
- **Parent:** `6085fcecad22d9a6d7e6621377fa9795e8fd056a` (verified as live
  head immediately before the push; it had NOT moved)
- **New head / commit:** `a4e13f0855c9481aa96140ae475ecfc4b47eae30`
  (list_commits confirms it sits directly on 6085fce)

## What shipped

Lane 1 (Codex review 1, report `../codex-review-2026-10-26/ARMOR-FIX-REPORT.md`):
F1 bounded cell-egress framing; F4 durable custody testimony
(`unsettled-testimony.jsonl`, fsynced before wipe, replayed on start);
F5 drain-timeout is now an explicit failure state with unresolved frame
identities recorded. (F2's fail-open served-ledger fix ships in the
Kingmaker merged tree, commit cf7e648 — not this repo.)

Lane 2 (Codex gaps report, report `../codex-review-2026-10-26/ARMOR-FIX-REPORT-2.md`):
- **G1** — `verifyFrameSignature` derives Ed25519 + ML-DSA fingerprints from
  the embedded keys and requires equality with the claimed fingerprints;
  vaultd recovery records candidates only when embedded keys string-equal
  the selected address-book entry, re-derives the binding at approval, and
  the recovery listing shows the address-book label + derived fingerprints.
- **G3** — approved returns are crash-atomic: staged plaintext → durable
  `returning/<canary>.json` record → fsync'd registry consumption → atomic
  publish; startup recovery resolves interrupted transactions with the
  registry as authority (uncommitted staging destroyed, committed returns
  published, foreign destination content never overwritten).
- **G5** — per-line 1 MiB cap before `JSON.parse` and unconditional residual
  cap on both local channels and the mesh listener; mesh gained a 512-frame
  per-connection budget. Named residual: no mesh byte-rate/parse-time budget.
- **G6** — policy defaults ONLY on ENOENT; `policy-unreadable` /
  `policy-malformed` / `policy-invalid` named errors with type/range/enum
  validation; daemon dispatch contained (bad policy refuses, never crashes).
- **G7** — all secret writes atomic (tmp+fsync+rename+dir fsync); identity
  migration keeps a never-overwritten verified backup at
  `identity.json.pre-migration-backup` and re-verifies after rewrite.
- **G8** — outbox parses line-wise: valid entries survive, bad lines
  quarantined verbatim (`registry-outbox.quarantine.jsonl` + forensic
  `.corrupt-<ts>` copy), corruption counted in daemon status.
- **G13** — README v4-format truth + registry-HMAC prose; open-standalone
  states its verification is self-consistent only and bypasses the
  registry/one-shot rule.
- **G10** — `test/run-all-tests.mjs` runs all 9 suites and fails on any
  unallowlisted FAIL/SKIP (allowlist ships empty); `npm test` points at it.

Assessed only, NOT fixed (by design of the lanes): G2 (airlock/Ghidra
least-privilege — needs a dedicated-uid design decision), G9 (HARD cells
unimplemented), G12/F3 (immutable staged runtime for the daemon — the
largest remaining armor item; design together with G2).

## Battery evidence (build VM)

Lane runs: airlock 69/69, cell 112/112, codex-gaps 47/47, default 53/53,
scan 83/0 (4 phase-2 deferrals by design), estate 27/0, v4-pq 22/22,
phase4 68/0, gemini-fix 23/23 — final aggregate run: ALL SUITES PASSED,
exit 0. **Independent re-check by Muse before the push:** the new
codex-gaps battery re-run standalone — 47/47, exit 0.

## Push set — exactly 12 paths, blob-verified both directions

Sync base per path was verified BEFORE the push: remote blob @ 6085fce vs
the local baseline commit `d69e599` (production bytes) — 8 paths matched
exactly, 3 paths confirmed absent remotely (new test files), and README
diverged (see below). Post-push read-back @ a4e13f08: all 12 blobs match
the staged bytes exactly.

| Path | Blob @ a4e13f08 (read-back) |
|---|---|
| `README.md` | `54e9b764377417e06e643ea572ef39df2c8bc892` |
| `airlock.mjs` | `8275edd443bea2bbc2a1be1a1c254e7a353c1766` |
| `armor.mjs` | `9762b9c159dfe0e096bf5bf52043b7d3b15817e4` |
| `open-standalone.mjs` | `a595692d224f957294f750353e6f2d55c8224612` |
| `package.json` | `8471db855ad1c76308a379cdf1806e01c5f2756e` |
| `scan.mjs` | `640bbc22e67ae6a1ab4e25e1c9067b2fbf25cfbf` |
| `test/aggregate-allowlist.txt` | `c3a1c46e1ed80ab8f56dac77a0381afd061c7414` (new) |
| `test/run-all-tests.mjs` | `2c8e3282cae017469f5a689dde993b5deaf94875` (new) |
| `test/run-tests-codex-gaps.mjs` | `70738628d7b175ef495fd895a5ca40edc193fa83` (new) |
| `test/run-tests-v2-airlock.mjs` | `e6179de1155cb9b73d71eb4977e78891bfbf8535` |
| `test/run-tests-v2-cell.mjs` | `2c17d42366833715be13e1229729528ba9d8cfc4` |
| `vaultd.mjs` | `c97e79d9513546f1b5d3e350cd0496fc8bf8651c` |

## ⚠️ README reconciliation (divergence found and reconciled, not papered over)

The v2 working tree's README documents the v2 tree's own multipatform
installer work (Linux/Windows sections) and does NOT match production's
README, which diverged at b5546b2. Lane 2's G13 edits were made against the
v2 README. Pushing the v2 README whole would have published installer
claims for files the public repo does not carry and reverted production's
own doc state. Instead: the three G13 hunks (registry/outbox prose,
v4 format compatibility, tests section) were extracted as a patch, all
three anchors verified verbatim in production's README, the patch applied
onto production's bytes, and the result (36-line delta vs production,
blob `54e9b764…`) is what shipped. The v2 tree keeps its own README; the
installer documentation discrepancy rides with the still-pending
multipatform production merge, unchanged.

## Mechanics

- Staging dir: `~/workspace/armor-push-staging` (11 files copied byte-exact
  from the fixed tree at HEAD `c532821`; README constructed as above).
- All 11 non-README staging blobs verified == fixed-tree HEAD blobs before
  the push.
- Sync record: `~/workspace/armor-push-staging.muse-github-snapshot-sync.json`
  (entry for commit a4e13f08, the 12 paths above).
- No 429s; single push, single commit; ONE GitHub lane throughout.

## Mac half — CLOSED 2026-10-26 ~20:26 MST

Executed per Codex's update hygiene, same evening:
- Robbie cloned the repo fresh to `~/scripture-armor-new`; HEAD verified
  `a4e13f0855c9481aa96140ae475ecfc4b47eae30`, working tree clean.
- Swap (Robbie's sudo brick): LaunchDaemon `org.ronininc.scripture-vaultd`
  booted out; old checkout moved to `~/scripture-armor-683db5b-backup`
  (intact, rollback preserved); new tree moved into `~/scripture-armor`.
  First bootstrap raced the bootout ("Bootstrap failed: 5:
  Input/output error"); the retry landed.
- Muse verified the swap from the bridge before the restart: new tree in
  place with byte-size-exact files (vaultd.mjs 197,631 B == pushed blob
  size; armor.mjs 125,143; scan.mjs 45,954; airlock.mjs 18,961).
- Daemon verified RUNNING the new code: launchd log shows clean starts
  with the install's original identity (seal fp `872e8fa6…` — state home
  `~/.scripture-armor` untouched throughout); `vaultd.log` + live
  `vaultd.sock` fresh at 2026-10-27T03:25:59Z (20:25:59 MST).
- The across-reboot LaunchDaemon proof stays open until the Mac's next
  real restart (this was a kickstart-class restart, not a reboot).
