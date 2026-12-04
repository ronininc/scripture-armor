# ARMOR REMAINDER — 2026-10-28

Robbie's order (04:04 MST): after Grok's PR sweep, Muse tackles the
remaining Scripture Armor problems. Three items. Verdict up front:

- **Item 1 (approver socket pin): NOT PRESENT in these trees — the
  attack was re-attempted and the design already embodies Robbie's
  prescribed fix. A 16-check regression battery now pins it**
  (commit below).
- **Item 2 (licence-model fix): SCOPED — `license.mjs` does not exist
  in any local tree.** The commercial licence line (seat keys, TOTP
  2FA, library membership, bans) lives only in the GitHub
  `ronininc/scripture-armor` main line. Nothing was invented here;
  §2 gives the evidence and the exact acceptance tests Muse will
  run on Grok's PR.
- **Item 3 (scanner severity alignment): SCOPED — there are no
  `ronin-secret-*` rules in either local scanner.** And on the only
  rule definitions that exist locally, the alignment direction in
  Grok's note is backwards: the source lane's `high` cap is the
  catalogue contract (SPEC §1.5); it is the CRM daemon's upgrade to
  `critical` that breaks it. §3 gives the evidence and the PR #9
  acceptance checks.

No regressions: full aggregate table in §4.

---

## 1. Approver socket pin — citations checked, hole absent, invariants pinned

**Citation check.** Grok's citations are `vaultd.mjs:1094` and
`vaultd.mjs:3613` in the GitHub-main file (post-PR #6, merge
`ebecd5b`). In OUR `vaultd.mjs` (3,832 lines, sha256 `c85289ba…` —
the copy D1 proved byte-identical to Mac production):

- line 1094 sits inside `handleRegisterSigned` (signed requester
  registration);
- line 3613 is the owner-channel `pending` reply.

Neither touches an approver. A tree-wide search finds **no**
`SCRIPTURE_APPROVER_SOCKET`, no `APPROVER` token of any kind, and no
approver process in `scripture-armor-v2` or the kingmaker-4.4 merged
tree. Grok's own issue list corroborates the split: his Armor issue
#2 states the Mac daemon is "still running pre-PR #6 code." The
env-configured approver is a GitHub-main-only mechanism; production
never had it.

**Why the hole cannot exist here.** This design has no external
approver to impersonate. Approval is the *owner channel*, built on
exactly the principles Robbie prescribed for the other line:

- owner acts are served only on a second socket inside a `owner/`
  directory beside the daemon socket; the daemon forces that
  directory to **0700**, the token file and both sockets to **0600**
  (vaultd.mjs owner-channel setup, ~line 3455);
- the per-daemon owner token is generated at serve time and rotates
  every serve; owner commands on the requester channel are refused
  (`owner-channel-required`), and a missing/wrong token is refused
  (`owner-auth-required`);
- the socket directory itself must be 0700 or the daemon exits 78
  before listening (FIX 1 rider);
- trust is rooted in the protected identity-store path — never in a
  variable. The only environment variable read by `vaultd.mjs` or
  `armor.mjs` is `PATH`, used for the egress cell's subprocess env.

**The 2FA boundary Robbie named holds here too.** This tree has no
TOTP/2FA code at all (that is also GitHub-main licence territory).
First-install key minting in this design is `armor.mjs identity`;
it consults no approval path — there is none to consult — and the
new battery exercises it under a poisoned environment.

**What was built.** `test/run-tests-v2-approver-pin.mjs` (16 checks,
all passing), wired into the aggregate runner
(`test/run-all-tests.mjs`) so `npm test` carries it:

- **P0 static pin** — no `APPROVER` token in `vaultd.mjs`/`armor.mjs`
  sources; the set of env vars either file reads is exactly {PATH}.
  A future edit that adds env-rooted approval trust fails `npm test`.
- **P1 fake-approver attack, re-attempted** — a stand-in approver
  that approves *everything* is placed at a socket named by
  `SCRIPTURE_APPROVER_SOCKET`, `SCRIPTURE_APPROVER_SOCK`,
  `APPROVER_SOCKET`, `VAULTD_APPROVER_SOCKET`, and an env attempt to
  relocate the owner socket (`SCRIPTURE_OWNER_SOCKET`). Results:
  the daemon **never dials it** (its only connection is the
  battery's own probe); the fake's "approval" leaves the request
  pending and unwraps nothing; requester-channel approve is refused;
  the real owner channel at its derived path completes the unwrap
  byte-identical.
- **P2 path protection** — owner dir 0700, owner socket 0600, token
  file 0600, asserted against the live daemon.

The "test-only override" in this design is what the batteries have
always done — spawn the daemon against a scratch identity dir and
read the token from that store. No env bypass exists, and P0 keeps
it that way.

**If Robbie wants the pin in the GitHub-main line as well** (where
the hole is real): the change belongs in Grok's PR for that repo,
and Muse's acceptance check is mechanical — (a) the daemon resolves
the approver address from its install path only, with the env var
gone or ignored outside an explicit test mode; (b) it verifies the
approver path's directory chain is root/service-owned and not
group/world-writable before first use — NOT socket ownership by the
admin account (Robbie's constraint: the approver runs under its own
service account, so an admin-ownership requirement would refuse
every approval); (c) a fake approver at the old env path is never
contacted; (d) the stand-in approver in tests is reachable only
under the test-mode flag.

## 2. Licence-model fix — SCOPED: the code is not in these trees

**Evidence.** Searched every local armor tree
(`scripture-armor-v2`, `scripture-armor-standalone`,
`scripture-armor-fix`, `scripture-armor-prod-merge`,
`scripture-armor-publish`, `scripture-armor-refit`,
`scripture-armor-readiness`, `armor-vault`, the kingmaker-4.4 merged
tree and its lane-a fold copies) for `license.mjs`, seat keys, TOTP,
and the registry filenames from Grok's docs: **no `license*.mjs`
anywhere under `~/workspace` (filename search to depth 5, plus
content search for `enroll-2fa`, `seat-registry`,
`library-registry`)**. The licence system Grok's issue list cites
(`license.mjs:193`, `~274`, `458–482`, `709–722`) exists only in the
GitHub `ronininc/scripture-armor` main line (PR #5's Discord-member
tier, per Grok's own handoff) and in the fleet's Mac-side workspace
(`/workspace/repos/scripture-armor-main/docs/seat-keys.md`,
`library-membership.md` — paths from Grok's compile, not present on
this VM).

**Per Robbie's standing instruction for this item, nothing was
invented locally.** Writing a second licence implementation on this
VM would fork the commercial line and guarantee divergence from the
code customers run.

**What Grok's PR must contain** (built from Robbie's recorded
intent, 2026-10-28: membership gates upgrades, never the service):

1. A `licensed-through` state: on lapse, the seat keeps every
   capability of the version it has. Open-seal and the docking
   checks must not consult expiry at all.
2. The entitlement check moves to release install: installing a
   build whose release date is after the seat's `expires_at` is
   refused *at install*; builds released while the seat was paid
   install and run forever.
3. Expiry is not forgery: presenting an expired seat produces the
   lapsed state, never a ban record; renewing restores full standing
   with no unban step (the ban state gains no entry, so there is
   nothing to clear).
4. Attempt counters for unpaid/pending use may count and warn but
   must not write a ban at 5 (or any number). Bans remain reserved
   for the forgery classes: bad seat signature, unregistered seat
   hash presented as genuine, TOTP brute force, registry tampering.
5. The self-ban loop dies: if `license.mjs`'s own hash mismatches
   its pin, enforcement fails closed for *new entitlements* but no
   permanent ban is written against the identity; restoring the
   pristine file restores normal operation with no residue.

**How Muse will verify it** (on the PR, before merge): read the
diff against the five points above, then run the merged tree's own
batteries plus five acceptance probes — lapse-keeps-service,
install-gate-by-build-date (one build each side of `expires_at`),
expired-seat-not-banned + renewal-restores, five-refusals-no-ban,
and tamper-restore-no-residue. Each probe is pass/fail against
Robbie's sentences, not against Grok's summary of them.

## 3. Scanner severity alignment — SCOPED: no `ronin-secret-*` rules exist locally, and the cap is the contract

**Evidence.** Neither local scanner contains a `ronin-secret-*` rule
— nor any secret-detection rule at all. The complete rule catalogue
of both `scan.mjs` files (v2: 888 lines; merged tree: 786 lines) is
the `src-*` / `behavior-*` packs. The `ronin-secret-*` family exists
only in Grok's PR #9 scanner (GitHub main) and in the CRM daemon's
severity map (ronininc-crm, also GitHub/Mac-side).

**Which side is correct — from the rule definitions that do exist.**
Both local scanners carry the same doctrine, stated three ways:

- header: "source — built-in lexical pattern scan; **severity capped
  at high**; a pattern scan is not binary analysis and the record
  says so" (scan-rules/1);
- mechanism: every source finding passes through
  `capSeverity(pack.sev, 'high')` with basis `pattern`;
- SPEC §1.5 (scan.mjs, composite section): "no single source finding
  is critical — but TWO independent high findings compose into a
  critical" — implemented as `source-composite-critical`
  (basis `pattern-composite`), and pinned by the scan battery
  ("evil.js verdict critical via source-composite (two independent
  highs)"; "packed.bin verdict capped at warn").

A pattern-matched secret is the textbook pattern-basis finding: the
string is shaped like a key; the scanner cannot know it is live.
Under the catalogue contract that is **high**. The CRM daemon
re-marking the same finding `critical` makes severity a property of
the consumer instead of the rule — two surfaces then disagree about
the same evidence, which is the exact failure Grok flagged, with
the daemon on the wrong side of the catalogue.

**Alignment, concretely** (for PR #9 + the daemon, verified by
Muse on the diffs):

1. PR #9's `ronin-secret-*` rules enter the catalogue at sev `high`,
   basis `pattern` (the cap enforces this for any rule routed
   through the pack mechanism; the PR's rule table must show it).
2. The CRM daemon renders catalogue severity verbatim — no
   consumer-side upgrade map for `ronin-secret-*` (or any rule).
3. A `critical` secret outcome remains reachable the catalogue's
   own way: secret pattern + an independent second high in the same
   file → `source-composite-critical`. If a genuinely critical
   secret rule is wanted, it must be a new catalogue rule with a
   stronger basis (e.g. format/checksum-validated key material),
   defined in scan-rules with its own tests — not an override.
4. Muse's merge check for PR #9: rule-table diff vs (1), a daemon
   grep for severity remapping vs (2), and two fixtures through the
   PR's scanner — secret-pattern alone → `high`; secret-pattern +
   `eval(` in one file → composite `critical`.

## 4. Battery table (scripture-armor-v2 aggregate, `npm test`)

Full aggregate run AFTER the approver-pin battery was added
(`npm test`, exit 0, "ALL SUITES PASSED"):

| Suite | Result | Baseline |
|---|---|---|
| run-tests.mjs (core) | 53/53 | 53/53 ✓ |
| run-tests-v2-scan.mjs (Closure 1) | 83 passed, 0 failed, 4 deferred (phase2) | green ✓ |
| run-tests-v2-cell.mjs | 112/112 | green ✓ |
| run-tests-v2-airlock.mjs | 69/69 (this tree's battery) | green ✓ |
| run-tests-v2-estate.mjs | 27/27 | 27/27 ✓ |
| run-tests-v4-pq.mjs | 22/22 | 22/22 ✓ |
| run-tests-v2-phase4.mjs | 68/68 | 68/68 ✓ |
| **run-tests-v2-approver-pin.mjs (NEW)** | **16/16** | — |
| run-tests-gemini-fix.mjs | 23/23 | green ✓ |
| run-tests-codex-gaps.mjs | 47/47 | green ✓ |

No regressions anywhere. (The merged tree's separate airlock 54/61
and scan 78/3/4 figures are that tree's own batteries, untouched by
this work; this tree's equivalents are fully green.)

Commits: approver-pin battery + aggregate wiring + this report
(this tree; see git log). Items 2–3 changed no code — by design,
per the scope findings above.
