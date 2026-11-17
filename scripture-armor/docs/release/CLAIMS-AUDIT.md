# Claims audit: statements the 1.2.4 candidate contradicts

Base: `build/armor-local-vault` @ `0c144ec`. **Line numbers refer to the files at `0c144ec`**, before the edits on
`build/armor-release-docs`.

Searched:
- README, product.json, package.json, CHANGELOG and the top-level `*.md`;
- `vault/*.md`, `firewall/*.md`, `LB-OWNERSHIP.md`;
- user-facing strings in `dashboard-view.mjs`, `dashboard.mjs`, `terms.mjs`, `mac/ScriptureArmorApp.swift`,
  `entitlement-client.mjs`, `lb-entitlement.mjs` and `firewall/status-view.mjs`.

Searched terms: FIPS, certified, military, unbreakable, quantum-safe/proof, guarantee, "keeps working", notarized,
release-ready, version labels, and package-version, Node, token and lapse statements.

**Result for the requested marketing terms:** no "FIPS-validated", "certified", "military-grade", "unbreakable" or
"quantum-proof" claim exists in user-facing text.
- "FIPS 203" and "FIPS 204" appear only as algorithm-standard names in design docs (`vault/VAULT-REPORT.md:54-55`,
  `vault/KEY-CUSTODY-DESIGN-v2.md:286`). That is acceptable. Suggestion: add "(algorithm standard; Armor is not a
  FIPS 140-3 validated module)" on first use.
- The "guarantee" hits (`finding-explain.mjs:784`, `review-presentation.mjs:31,45`, `review-ejection.mjs:42`,
  `mac/ScriptureArmorApp.swift:445`) all *disclaim* a guarantee. No change needed.

Status column:
- **FIXED (docs)**: edited on this branch;
- **FIXED (code)**: a trivially safe string change, with a test;
- **OWNER**: needs an owner decision or wording choice, so it is left as is with a suggestion.

## A. Contradicted by the candidate

| # | File:line @0c144ec | Current text | Why it is wrong now | Suggested replacement | Status |
|---|---|---|---|---|---|
| A1 | `README.md:864-867` | "if a membership lapses, the version you already hold keeps working in full; only future upgrades stop." | `LB_LAPSE_POLICY = 'refuse-new-assessments'` (`lb-trust-anchor.mjs:27`): a lapsed install cannot start new Little Brother assessments. Paid dashboard actions (Scan, Clean, review) also re-verify the entitlement. | "If a membership lapses, protection that is already running keeps running on its last verified rules, and your vault and sealed packages stay fully usable. Updates and new paid features pause until renewal, including new Little Brother assessments (current policy; owner decision pending)." | FIXED (docs). The LB policy itself stays OWNER. |
| A2 | `product.json` `pricing.licenceRule` | "A lapse locks improvements only, never the service." | Does not say whether LB assessments are "the service". The shipped policy refuses them on lapse (`LB-OWNERSHIP.md` "Lapse policy"). | Keep the rule, and decide `LB_LAPSE_POLICY`. If refuse stays, add: "New Little Brother assessments are a paid improvement and pause on lapse." | OWNER (product data; not edited) |
| A3 | `README.md:186-188` | "Legacy v1–v3 packages still open, under exactly the cryptography they were honestly sealed with" | F-3b: v1–v3 frames are refused by every verifier (`armor.mjs` `MIN_FRAME_VERSION = 4`). They open only with `open-standalone.mjs --legacy-classical-read` (offline, logged). | "Legacy v1–v3 packages are refused by default; an owner can read one old package at a time with the audited offline `open-standalone.mjs --legacy-classical-read`, then re-seal it under v4." | FIXED (docs) |
| A4 | `README.md:812-820` | "Packages are `SCRIPTURE-ARMOR v1` … packages wrapped by either open in both." | The header magic is still `SCRIPTURE-ARMOR v1`, but frame versions below v4 are refused. A 1.2.4 daemon does not open v1–v3 packages wrapped by an older tool. | Add the F-3b minimum-version rule and the legacy read path. | FIXED (docs) |
| A5 | `README.md:155` | `` `v` `` = "Format version (1)." | New packages are written at v4. Verifiers require v ≥ 4. | "Format version. New packages are v4; frames below v4 are refused (FORMAT.md, Version policy)." | FIXED (docs) |
| A6 | `README.md:888` | "It still requires a supported installed Node runtime" | 1.2.4 bundles a hash-verified Node v26.4.0 and refuses every other Node (`requiresExternalNode: false`). | "It carries its own verified Node runtime (v26.4.0, pinned in BUNDLE.json) and refuses any other; a source checkout needs Node ≥ 24." | FIXED (docs) |
| A7 | `README.md:5` | "Zero-dependency Node.js ≥ 24. No npm install, no network, no account." | True for the CLI, `vaultd` and packages. The app bundles Node, and the dashboard needs an account, network and a signed entitlement for activation and paid features. | "The CLI and vault daemon are zero-dependency Node.js ≥ 24 with no npm install, no network and no account; the packaged app bundles its own Node, and its dashboard needs an account and a signed membership receipt for paid features." | FIXED (docs) |
| A8 | `README.md:26-27` | "its API requires a fresh per-process token" | F02 fix (fafa008): no token is rendered. The API needs an HttpOnly session cookie from a one-time launch redeem, plus the native per-launch proof. | "…its API requires the session cookie from a one-time launch redeem and, in the packaged app, the native per-launch proof; no token is rendered into the page." | FIXED (docs) |
| A9 | `README.md:13` | "Scripture Armor has no password." | The v5 vault has a passphrase (≥ 12 chars) and recovery words. The dashboard has an account password. The point being made is about packages. | "A package has no password: there is a *machine* instead…" | FIXED (docs) |
| A10 | `README.md:54` | "the post-quantum vault status" | The dashboard shows the credential-import state (v4 hybrid packages), **not** the v5 vault. Activation never creates the v5 vault. | "the credential-store status (v4 hybrid packages)" | FIXED (docs) |
| A11 | `README.md:177-179` | "an attacker must break both … harvest-now/decrypt-later is closed for every v4 package." | This is a confidentiality design claim. It is not independently reviewed (review PENDING). It assumes correct implementations and ML-KEM-768 holding. Open reviewer items: the KDF does not bind recipient keys, and the payload AEAD has no AAD. | Keep it, and qualify: "…closed for every v4 package as long as ML-KEM-768 holds (design claim; independent review pending). It covers confidentiality; sender authenticity needs the pinned ML-DSA key (F-3)." | FIXED (docs) |
| A12 | `README.md:851-857` | "totals **431 checks**" | Stale. The suite at 736ec5e is 568 node tests (544 pass, 0 fail, 23 skip, 1 todo), legacy harness 53/53, security suite 54/54. | Replace with a pointer to `docs/release/RELEASE-NOTES-1.2.4.md` §1 and the dated counts. | FIXED (docs) |
| A13 | `dashboard-view.mjs:24` | `INSTALLER V1.2.2` | The candidate is 1.2.4. The label was a hard-coded snapshot from 1.2.2. | `INSTALLER V1.2.4`. A test now pins the label to `package.json`. | FIXED (code) + test |
| A14 | `dashboard-view.mjs:24` | "POST-QUANTUM VAULT ACTIVE" (status card after activation) | Activation creates `identity.json` and, if a manifest is supplied, v4-sealed credential packages. It does **not** create or unlock the v5 vault. The label implies a vault state that does not exist. | "ACTIVATED · CREDENTIALS SEALED (HYBRID X25519 + ML-KEM-768)", or show the real v5 vault state once a creation UI exists. | OWNER (UI wording; not trivially safe) |
| A15 | `dashboard-view.mjs:24` | "Post-quantum containment, scanning, and a vault that answers only to you." | "Answers only to you" is contradicted by the same-user limits: owner token readable by same-uid processes (C2) for non-dock approvals; binding forgeable by restarting `vaultd` (F-4 KNOWN LIMIT); user-writable code. | "Post-quantum sealing, scanning, and a local vault gated by your approval. Protects against other users and offline theft, not against malware running as you." | OWNER |
| A16 | `dashboard-view.mjs:25` | "Activation will create the protected vault without moving unrelated credentials." | Same as A14. No vault is created by activation. | "Activation will set up this installation's identity without moving unrelated credentials." | OWNER |
| A17 | `package.json:6` | "…and a vault daemon that answers only to its owner." | Same as A15. | "…and a vault daemon that acts only on owner approval (same-user limits: see SECURITY-MODEL.md)." | OWNER (package metadata) |
| A18 | `terms.mjs:35-38` | "strong standard encryption (ChaCha20-Poly1305 AEAD, with each file's key sealed to the receiving machine via X25519, and every package signed with Ed25519…)" | Describes v1–v3. v4, the only version accepted, is hybrid X25519 + ML-KEM-768 with Ed25519 + ML-DSA-65. | Update to the v4 suite. **The terms are content-hashed for acceptance**, so a change bumps `TERMS_VERSION` and needs re-acceptance. | OWNER |

## B. Internal docs out of date (not user-facing)

| # | File:line @0c144ec | Current text | Correction | Status |
|---|---|---|---|---|
| B1 | `LB-OWNERSHIP.md:81-82` | "`entitlement-client.mjs` (online, unsigned JSON over HTTPS) … still feeds the firewall's online lease." | Since 08c4579, `entitlement-client.mjs` accepts only signed, install-bound receipts and refuses unsigned `ronin.armor-entitlement/v1`. | FIXED (docs) |
| B2 | `LB-OWNERSHIP.md:170-176` | "Packaging requirement (… not done here)" | `build-standalone.mjs` now ships `lb-entitlement.mjs`, `lb-scope.mjs`, `lb-trust-anchor.mjs`, `lb-container-fallback.mjs` and the firewall runtime, and requires them for release. | FIXED (docs; heading annotated) |
| B3 | `lb-scope.mjs:21` (code comment) | "approveScope() is Armor's own act (the dashboard or `lb-host.mjs approve-scope` …)" | The dashboard has no scope-approval surface in 1.2.4. Only `lb-host.mjs approve-scope` (TTY) exists. | OWNER/dev (comment only; left) |
| B4 | `vaultd.mjs:2674` (code comment) | "the standalone bundle does not ship vault/ yet" | `vault/` ships since 20e9567, and `owner-approval.mjs` is required (78602e0). | dev (comment only; left) |
| B5 | `RELEASE-READINESS.md:3` | "NOT release-ready — 419/431 …" | Stale (2026-10). The current state is `docs/release/RELEASE-NOTES-1.2.4.md`. Still "not release-ready". | FIXED (docs; superseded note added) |
| B6 | `CHANGELOG.md` 1.2.4 section | Lists only the packaging, Node and Ghidra changes and the F02 and socket fixes. | Omits the F-1…F-12 fixes, signed entitlements, LB ownership and gates, incidents, and the compatibility breaks. | FIXED (docs; pointer to the release notes added) |

## C. Checked and found consistent
- `lb-entitlement.mjs:33` and `entitlement-client.mjs:76-77,196,198` lapse and issuer notices: they say running
  protection is unaffected and that new paid features or LB are paused. Consistent with the code.
- `firewall/status-view.mjs:25` "Protected (updates paused: membership lapsed)": shown only with verified
  enforcement (`firewall/FIREWALL-REPORT.md` §1).
- `dashboard-view.mjs` "Whole-device coverage is not yet verified", and the firewall "Inactive / not attached" lines:
  consistent.
- `mac/ScriptureArmorApp.swift` user strings (Node verification failures, removal and erasure disclaimers):
  consistent.
- `CHANGELOG.md:3` "candidate … not signed, not notarized, not published": consistent.
