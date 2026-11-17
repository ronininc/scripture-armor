# Review of the 42 preserved files and the Little Brother full-method stubs (2026-11-17)

Compared with the Armor candidate `build/armor-local-vault` dec0722 (1.2.4). Nothing has been deleted; this branch keeps
every file. Recommendation per group — owner decision before anything is dropped.

## A. Not actually unique — already in Armor (4 modules + their battery)
`custody.mjs`, `refit-store.mjs`, `refit-estate.mjs`, `refit-gates.mjs` are **byte-identical** to the copies already
tracked in Armor at `harness/interop/guest-run-widening/scripture-armor/` and `harness/two-endpoint/guest-bundle/scripture-armor/`
(including the Shamir generator-0x03 fix described in REFIT-BUILD-REPORT.md). `test/run-tests-refit.mjs`, `test/soak-refit.mjs`,
`REFIT-BUILD-REPORT.md` document that Addendum M "refit" line (Shamir custody, estate, untrusted transport).
**Recommendation:** if the refit line is wanted in the product, port it from the harness copies as its own reviewed feature
branch (dependencies: `armor.mjs` v3 package API, `refit-net.mjs`; open legs per the report: HARD-cell/firecracker unproven,
multi-machine gate unmet, live cold-boot rules unverified, Headscale swap is an ops step). Otherwise: no action — nothing is lost.

## B. Older variants of files the candidate has since rewritten (30 files)
The "+N lines" in these are older code, not missing features: the candidate has the same features in evolved form
(archive/zip limits in `agnostic-review.mjs`, decompile limits in `scan.mjs` + `ScriptureScan.java`, review roots in
`dashboard.mjs`, build lists in `build-standalone.mjs`, etc.). Spot-checked: `ScriptureScan.java`, `dashboard.mjs`,
`agnostic-review.mjs`, `build-standalone.mjs`, `LICENSE`.
- `LICENSE` here is the old **"PLACEHOLDER — no license chosen"** text; the candidate's LICENSE is the proprietary commercial
  licence. Keep the candidate's.
- The `test/run-tests-v2-*.mjs` variants are the Kingmaker-side copies of Armor's batteries; the candidate's versions are current.
**Recommendation:** superseded; drop after your sign-off (the branch keeps them recoverable).

## C. Sealed bundle files (2)
`armor-bundle.scripture`, `armor-bundle.key.scripture` — the sealed in-payload Armor copy and its key escrow. The escrow's
private key was published in Kingmaker's public repo (see `proofs/release-readiness-2026-11-17/ESCROW-KEY-INCIDENT.md`), so
these are readable by anyone. **Recommendation:** obsolete (the mechanism is removed); drop.

## D. Harness odds and ends (3)
`harness/two-endpoint/drive-vm.py`, `harness/two-endpoint/driver.out`, `.gitignore` — a VM driver for the two-endpoint test
and its captured output. **Recommendation:** move `drive-vm.py` into Armor's `harness/two-endpoint/` if that VM test is still
used (it needs the owner's VM host); drop `driver.out` (captured output) and the `.gitignore`.

## E. Little Brother full-method stubs (`methods-full.mjs`, recoverable at `git show aad707e:stack/littlebrother/lib/methods-full.mjs` in Kingmaker)
`phoneLookup`, `personLookup`, `breachQuery`: stubs that refuse without a founder tap token and, even with one, return a
`stub: true, verified: false` record with **no source wired** ("wiring a live source is a founder act").
- Armor's boundary law (`littlebrother/boundary-spec.md`) keeps the full set out of Armor's product; Kingmaker no longer carries LB.
- **Recommendation:** do not ship them anywhere now. If person/phone/breach lookups are ever wanted, they belong in a separate,
  owner-gated Armor module behind the LB entitlement + signed-scope boundary, with a named lawful data source, legal review and
  the breach module still OFF by default (as in 6ed0a97). Until then they live only in git history.
- Unresolved dependency: they need `verifyTap` (a founder tap verifier) that exists nowhere in the current tree.
