# Scripture Armor — open PR disposition pass

Repo: `ronininc/scripture-armor`, all PRs against `main`. Pass run 2026-11-23 (owner's order), read-only — nothing merged, closed, or commented.

Method notes: the `scripture-armor` commit status is Armor's own scanner verdict on the PR's head commit tree, not a diff-scoped review — per PR #19's own body, `main` itself scans at 1 critical / 12 high across eight test files, so counts below are substantially inherited tree state. Mergeability returned `null` on first fetch for every PR and settled on re-fetch; the settled values are recorded. "Engine-repo state only" means the shipped app is built from a separate local tree (`armor-fixes`) whose contents the API cannot settle.

## PR #19 — Tests: move planted payloads into fixtures; rename the execFile helper

Status: combined failure — `scripture-armor`: FAIL (critical) — crit 1 · high 5 · med 12 · low 0.

Changes: 13 files, +36/−14, 1 commit — four planted test payloads moved into `test/fixtures-lang/cases/` (the scanner's fixture-allowlist location), eight test suites repointed to read them, `execFile` helper renamed.

Mergeability: mergeable, state unstable (no conflicts; blocked only by the red status).

Judgment: this is the gate-hygiene PR — it exists because `main` itself is red on the same rules. Its own head still fails at crit 1, so the fixture move reduces the noise but does not clear the gate; the remaining findings live in the suites themselves.

Recommendation: **FIX-FIRST** — blocking findings on its own head: crit 1 · high 5 · med 12. Merging it would not make `main` worse (`main` is already red on the same rules), but it cannot be called the fix while its own head still trips a critical.

## PR #18 — Licensing, combined: sign-up wording + seal permit + account passes

Status: combined failure — `scripture-armor`: FAIL (critical) — crit 1 · high 12 · med 25 · low 0 (worst counts in the pile).

Changes: 19 files, +536/−23, 7 commits — the #15+#16+#17 stack merged into one branch: `license.mjs` +136, `scripts/issue-pass.mjs`, seal-permit and account-pass test suites, `armor.mjs` and `vaultd.mjs` hooks.

Mergeability: NOT mergeable, state dirty (conflicts with `main`).

Judgment: superseded. The membership system was built server-side in the CRM Worker and went live 2026-11-22 (member accounts, CRM-issued sign-in codes, pricing on the membership, delete/reset); the shipped app authenticates against that system, not against engine-side Ed25519 account passes or seal permits. The PR's own body frames it as an alternative to merging #15/#16/#17 individually — all three are superseded with it.

Recommendation: **CLOSE as superseded** — the whole licensing stack shipped via the CRM; this branch is also conflicted and carries the pile's worst scan counts.

## PR #17 — license: signed account passes (owner, 30-day free start, monthly membership)

Status: combined SUCCESS — `scripture-armor`: pass — crit 0 · high 0 · med 2 · low 0.

Changes: 5 files, +301/−0, 2 commits — `verifyAccountPass` (offline Ed25519 pass checked against an authority key), `license.mjs` +121, `scripts/issue-pass.mjs`, account-pass test suite.

Mergeability: NOT mergeable, state dirty (conflicts with `main`) despite the green scan.

Judgment: superseded in mechanism. The shipped membership is a server-side account system (CRM-issued sign-in codes, server-verified sessions); the shipped app does not read pass files from `SCRIPTURE_ACCOUNT_PASS` / `policy.json` / the store, which is the entire mechanism this PR builds. The 30-day-free + $99/month terms it encodes did ship — through the CRM, not through this code.

Recommendation: **CLOSE as superseded** — green scan, but it implements a licensing mechanism the product does not use, and it no longer merges cleanly anyway.

## PR #16 — Require a 30-day seal permit before sealing

Status: combined failure — `scripture-armor`: FAIL (critical) — crit 1 · high 11 · med 21 · low 0.

Changes: 14 files, +213/−10, 2 commits — sealing (`wrap` / `wrap-repo`) gated on a daemon-issued, identity-signed `seal-permit.json` valid 30 days; `armor.mjs` +55, `vaultd.mjs` +18, seal-permit test suite.

Mergeability: mergeable, state unstable (no conflicts; red status).

Judgment: superseded, and its model contradicts the shipped service shape. In the shipped product, installing Armor applies the PQC protection and purge automatically and protection already placed stays permanently, paying or not; nothing in the shipped build gates sealing behind a renewable 30-day permit. Membership sells reach (aiming Armor at other products), not continued permission to seal your own device.

Recommendation: **CLOSE as superseded** — the permit gate is a licensing model the shipped product deliberately does not have.

## PR #15 — Unactivated copies say "Sign up (make an account to activate)"

Status: combined failure — `scripture-armor`: fail (high) — crit 0 · high 1 · med 10 · low 0.

Changes: 3 files, +22/−13, 1 commit — `license.mjs` wording: one sign-up line for everyone, `SIGN_UP_LABEL` / `ACCOUNT_URL` constants, placeholder Discord invite and per-audience buy/join hints removed.

Mergeability: mergeable, state unstable (no conflicts; red status).

Judgment: partially superseded. Activation-by-account shipped — through the CRM membership (the app signs in against it), not through this wording change. Whether the shipped app's unactivated copy already says the equivalent of "Sign up (make an account to activate)" cannot be settled from this API — engine-repo state only, build-tree check owed. This is the one stack member whose content (exact unactivated-copy wording) might still be wanted verbatim.

Recommendation: **HOLD for owner decision** — the flow it names is live via the CRM, but only a build-tree check settles whether the shipped app's unactivated wording matches this text; close it if it does, port the wording if it doesn't.

## PR #14 — scan: installer admin prompts and ES module imports are no longer rated high by accident

Status: combined failure — `scripture-armor`: FAIL (critical) — crit 2 · high 44 · med 16 · low 1 (highest high count in the pile; substantially inherited from its Nov 10 base).

Changes: 2 files, +76/−5, 2 commits — `scan-langs.mjs` gains a narrow `skipLine` for the AppleScript `do shell script … with administrator privileges` installer pattern; scan-languages test suite +51.

Mergeability: mergeable, state unstable (no conflicts; red status).

Judgment: a genuine, narrow false-positive fix — the rule misfires on AppleScript string concatenation, and per the PR body the same misfire reds PRs in the Kingmaker repo. The fix itself is not superseded by anything shipped. Whether the local build tree's scanner already carries it: engine-repo state only, build-tree check owed.

Recommendation: **FIX-FIRST** — the diff is sound and small, but its head gate reads crit 2 · high 44 (inherited tree state), so it cannot be verified green until the gate can separate the diff from the tree — the same hygiene problem #19 attacks. Land it together with or after #19's cleanup, and run the build-tree check before assuming the shipped scanner needs it.

## PR #13 — Seal the identity keys at rest, and add threshold custody

Status: combined SUCCESS — `scripture-armor`: pass — crit 0 · high 0 · med 10 · low 0.

Changes: 10 files, +1,397/−9, 3 commits — `identity.json` sealed at rest (ChaCha20-Poly1305, scrypt-derived unlock key, passphrase never an argument), new `custody.mjs` (+459) for threshold custody, `armor.mjs` +328, three new test suites (custody, identity-seal, identity-rotation).

Mergeability: mergeable, state CLEAN — the only green-and-clean PR in the pile.

Judgment: not superseded by anything in the shipped record. It closes a real flaw the PR body names plainly: the vault identity's four private keys sit whole and in the clear behind file mode 0600 alone. Whether the local build tree already seals identity cannot be settled from this API — engine-repo state only, build-tree check owed before assuming the shipped app has or lacks it.

Recommendation: **MERGE** — green scan, clean merge state, and it fixes a live credential-at-rest exposure. The merge settles the engine repo only; the build-tree check decides whether the shipped app needs the same change ported.

## PR #12 — Fix scoped npm typosquat matching

Status: combined failure — `scripture-armor`: FAIL (critical) — crit 3 · high 34 · med 2 · low 0 (oldest scanner-branch base, Nov 1; counts substantially inherited, and its own regression fixtures are deliberate lookalike manifests).

Changes: 5 files, +212/−9, 11 commits — `scan-langs.mjs` compares canonical scoped npm identities instead of discarding scopes, recognises the official `@modelcontextprotocol/server` identity, flags namespace impersonation (`@evil/express`); three regression fixture packages + scan-languages tests +96. PR body: 122 passed, 0 failed, no severity reductions or exemptions.

Mergeability: mergeable, state unstable (no conflicts; red status).

Judgment: a genuine detection fix with passing tests and an explicitly stated no-weakening boundary — not superseded. It suffers the same gate problem as #19/#14: a scanner-improvement PR whose own planted lookalikes and stale base keep its head red. Whether the build tree's matcher already has it: engine-repo state only, build-tree check owed.

Recommendation: **FIX-FIRST** — blocking: head gate crit 3 · high 34. The diff is merge-worthy on its evidence; it needs the fixture/gate hygiene (#19) and a rebase onto current `main` before its scan can be read fairly.

## PR #11 — Remove public prices from README, docs and shipped strings

Status: combined failure — `scripture-armor`: fail (high) — crit 0 · high 1 · med 10 · low 0.

Changes: 6 files, +11/−17, 1 commit — removes '$99/month' from `README` and `license.mjs`/`vaultd.mjs` status fields (`SEAT_PRICE_USD` dropped), removes '$1,500 per seat' from `docs/library-membership.md` and `docs/seat-keys.md`.

Mergeability: NOT mergeable, state dirty (conflicts with `main`).

Judgment: mixed against current doctrine. Pricing doctrine is a flat public $99 stated in the funnel, with enterprise handled by meeting and volume discount — never a public per-seat figure. Removing the $1,500-per-seat wording matches doctrine exactly; removing $99/month from package-shipped strings is a presentation choice, not a doctrine requirement, since $99 is the public price. The PR body also records that `ronininc-crm#387` re-pins a release build to this commit and says "Don't merge without Robbie." The CRM's own README/docs were corrected separately on 2026-11-23; that does not settle this engine repo's strings.

Recommendation: **HOLD for owner decision** — pricing copy is the owner's call, the branch conflicts with `main`, and a CRM release pin references this exact commit, so closing it blind could strand that pin.

## PR #7 — DNS Shield: filtering resolver for iPhone over OpenHead (tailnet-only, DoH upstream)

Status: combined failure — `scripture-armor`: fail (high) — crit 0 · high 2 · med 8 · low 0.

Changes: 18 files, +1,308/−1, 3 commits — a whole new subsystem: zero-dependency Node DNS filter (`dns-shield.mjs` +371) binding loopback + tailnet only, DoH upstream (Quad9/Cloudflare), HaGeZi blocklists, hash-chained query log; a Cloudflare Worker variant; a macOS LaunchDaemon installer; an unsigned iOS DoH `.mobileconfig` profile; docs + two test suites.

Mergeability: NOT mergeable, state dirty (conflicts with `main`; untouched since Nov 3).

Judgment: not superseded, not shipped. The phone app that shipped carries 4 on-device tools and no DNS layer; this resolver (Mac-hosted, tailnet-serving, plus an iOS profile) is a separate product surface that was never merged or released. It is the largest body of unmerged work in the repo, and its iOS-profile piece touches the phone lane, whose outgoing-layer audit is still open.

Recommendation: **HOLD for owner decision** — future-work candidate or abandonment candidate; only the owner can say whether DNS filtering is a Ronin product surface. If it lives, it needs a rebase and its own ship plan; if it dies, closing it deletes nothing that shipped.
