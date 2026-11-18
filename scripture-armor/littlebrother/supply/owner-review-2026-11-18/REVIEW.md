# Little Brother toolkit — owner review (2026-11-18)

**What this is.** Everything drafted for your one sitting: per tool a licence proposal with its evidence, an UNSIGNED scan acknowledgement (exactly what `owner-ack.mjs draftAck` produces) and, where licence evidence exists, an UNSIGNED admission (exactly what `draftAdmission` produces once the licence decision is 'yes' with that evidence). Nothing here is signed, decided or recorded. The real inventory (`littlebrother/supply/inventory.json`) was only read. How to sign: `SIGN-ONCE.md`.

**True count.** 21 darwin-arm64 records are quarantined, not 16: 19 tools (gobuster, ffuf, dalfox, testssl-sh, sqlmap, ssh-audit, nikto, yara, john, hydra, binwalk, exiftool, clamav, subfinder, httpx, nuclei, hashcat, katana, temurin-jdk) plus the 2 runtimes (node, python-runtime). The signing set also carries the 8 existing runtime acknowledgement drafts for the other platforms (node@darwin-x64, node@linux-x64, node@linux-arm64, node@win-x64, python-runtime@darwin-x64, python-runtime@linux-x64, python-runtime@linux-arm64, python-runtime@win-x64) — acknowledgement only, no admission. ghidra (Armor's own engine, platform "all") is outside this set.

**What signing can and cannot do.** Three tools cannot be admitted by any signature because their provenance fails (ffuf, john, clamav): apply-batch refuses them. A signed admission records a licence 'yes' only with the exact evidence listed in that tool's licence-proposal.json. Only single-binary tools can be packaged in today's toolkit layout, and of those only gobuster has both local bytes and admissible evidence (see "Stageable today").

**Added 2026-11-18 — the PenClaw card package (4 new entries).** This folder now also carries `penclaw`, `trivy`, `semgrep` and `chromium-headless-shell` (nuclei was already in the batch — it is part of the PenClaw package too, not duplicated). See the section **"PenClaw card package"** at the end for their findings, licences, recommendations and the card-layout limitation. The one-sitting batch is now **33 entries / 57 drafts** (was 29 / 49). The recommended command (which leaves the not-shippable tools unsigned) now also excludes `chromium-headless-shell`, giving **42 drafts / 25 entries** — see `SIGN-ONCE.md`.

## Summary

| # | Tool | Version | Provenance | Findings to acknowledge | Licence (SPDX / class) | Admission drafted | Stageable today | Recommendation |
|---|---|---|---|---|---|---|---|---|
| 1 | gobuster | 3.8.2 | verified | 6 (critical 1, high 5) | Apache-2.0 / permissive | yes (1 file) | single binary | sign (with conditions) |
| 2 | ffuf | 2.3.0 | **FAILS (not acknowledgeable)** | 7 (high 5, medium 1, info 1) | MIT / permissive | yes (1 file) | single binary | **do not ship** |
| 3 | dalfox | 3.3.0 | verified | 25 (high 5, info 20) | MIT / permissive | **no** — no evidence | single binary | **do not ship** |
| 4 | testssl-sh | 3.2.5 | verified | 48 (high 34, medium 7, info 7) | GPL-2.0-only / copyleft | yes (1 file) | shell-script tree (needs bash + openssl) | sign (with conditions) |
| 5 | sqlmap | 1.10.11 | verified | 88 (critical 5, high 57, medium 5, info 21) | GPL-2.0-or-later / copyleft | yes (5 files) | Python source tree | **do not ship** |
| 6 | ssh-audit | 3.9.0 | verified | 2 (high 1, info 1) | MIT / permissive | yes (1 file) | Python source tree | sign (with conditions) |
| 7 | nikto | 2.6.1 | verified | 37 (high 35, info 2) | GPL-2.0-only (code); databases under separate CIRT.net terms / copyleft+restricted-data | yes (3 files) | Perl source tree | **do not ship** |
| 8 | yara | 4.6.0 | verified | 122 (high 47, medium 16, info 22, gate 37) | BSD-3-Clause / permissive | yes (2 files) | SOURCE tree | sign (with conditions) |
| 9 | john | 1.9.0-jumbo-1 | **FAILS (not acknowledgeable)** | 226 (critical 2, high 213, info 10, gate 1) | GPL-2.0-or-later (core) + mixed jumbo licences / copyleft | yes (5 files) | SOURCE tree | **do not ship** |
| 10 | hydra | 9.7 | verified | 3 (high 1, medium 1, info 1) | AGPL-3.0-only WITH OpenSSL-exception / network-copyleft | yes (4 files) | SOURCE tree | **do not ship** |
| 11 | binwalk | 3.1.0 | verified | 10 (critical 1, high 6, info 3) | MIT / permissive | yes (2 files) | SOURCE tree (Rust) | hold |
| 12 | exiftool | 13.64 | verified | 311 (critical 7, high 265, medium 1, info 28, gate 10) | Artistic-1.0-Perl OR GPL-1.0-or-later / perl-terms | yes (1 file) | Perl source tree (uses macOS /usr/bin/perl) | owner/legal choice |
| 13 | python-runtime | 3.15.2+20261110 | verified | 740 (critical 6, high 342, medium 90, low 1, info 299, gate 2) | PSF-2.0 / permissive | yes (43 files) | runtime for the card (portable runtimes) | sign (with conditions) |
| 14 | clamav | 1.5.4 | **FAILS (not acknowledgeable)** | 824 (critical 3, high 582, medium 109, low 5, info 125) | GPL-2.0-only / copyleft | yes (1 file) | multi-binary pkg payload | **do not ship** |
| 15 | subfinder | 2.17.0 | verified | 1 (gate 1) | MIT / permissive | yes (1 file) | single binary | hold |
| 16 | httpx | 1.12.0 | verified | 1 (gate 1) | MIT / permissive | yes (1 file) | single binary | hold |
| 17 | nuclei | 3.11.1 | verified | 1 (gate 1) | MIT / permissive | yes (1 file) | single binary | hold |
| 18 | hashcat | 8.0.0 | verified | 157 (critical 11, high 142, info 4) | MIT / permissive | yes (5 files) | SOURCE tree | hold |
| 19 | katana | 1.8.0 | verified | 1 (gate 1) | MIT / permissive | yes (1 file) | single binary | hold |
| 20 | node | 26.13.1 | verified | 57 (high 18, info 38, gate 1) | MIT / permissive | yes (1 file) | runtime | sign (with conditions) |
| 21 | temurin-jdk | 25.0.5+8 | verified | 406 (critical 5, high 255, medium 119, info 27) | GPL-2.0-only WITH Classpath-exception-2.0 / copyleft-with-exception | yes (253 files) | Armor's own engine JDK (Ghidra) | sign (with conditions) |

Severity "gate" = a coverage fact (file not analysed / not fully analysed), not an observed behaviour. Every finding with its location is in `<tool>/findings.md`.

## gobuster 3.8.2

- **Upstream:** https://github.com/OJ/gobuster — artifact https://github.com/OJ/gobuster/releases/download/v3.8.2/gobuster_Darwin_arm64.tar.gz
- **Artifact sha256:** `dc37fdfcb67db44e90f54db785218e2ed4ba4fe7552979f9032c6cc8df93d94e` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/gobuster/gobuster_Darwin_arm64.tar.gz)
- **Provenance:** checksum verified against https://github.com/OJ/gobuster/releases/download/v3.8.2/gobuster_3.8.2_checksums.txt; signatures: gh-attestation: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 6 — critical 1, high 5. By class: file classified, not this rule 5, false-positive-not-fixed 1.
- **Critical / owner-review / not-analysed rows (read these):**
  - critical `sink-reachability` in `gobuster` at `runtime.osinit_hack_trampoline -> execve @ 10007c734` — false-positive-not-fixed
- **Other rows:** 5, e.g. high `dangerous-import` @ `gobuster`:`import: accept`; high `dangerous-import` @ `gobuster`:`import: bind`; high `dangerous-import` @ `gobuster`:`import: connect` — full list in `gobuster/findings.md`.
- **Licence:** Apache-2.0 (class permissive). Licence matrix: Apache-2.0 (tool); 15 linked Go modules — verdict needs-owner-decision.
- **Linked Go modules:** 15 (go1.25.1; source: go version -m (offline, go version go1.27.1 darwin/arm64) on the gated binary). None of the commonly-MPL-2.0 names. Full list in licence-proposal.json.
- **Obligations:** Apache-2.0: ship the LICENSE text and any NOTICE file unchanged; state changes if modified. Go module notices (as for the other Go tools) must ship. No source obligation. | licence matrix: LICENSE (+ any NOTICE) + module notices | Go: statically linked Go binary: every linked module's licence/notice must ship; modules under MPL-2.0 need their source (or a written offer) made available
- **Licence evidence the admission binds to (1):** `LICENSE` 58d1e17ffe51… (re-hashed OK)
- **Still missing before release:** third-party notices for the linked Go modules (generate from the v3.8.2 go.sum, e.g. go-licenses)
- **Stageable today:** single binary — stageable (bytes present locally)
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `e2de9fcf6974e9f117082710663c33299eb078373eb0d3b2e3090d3bb8fce359` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend signing, after the Go module notices are generated and added. Apache-2.0 tool; provenance is a same-release checksum (unsigned upstream). The one critical row is the Go runtime's own start-up shim (runtime.osinit_hack_trampoline -> execve), classified false-positive-not-fixed; the five high rows are ordinary socket imports.

## ffuf 2.3.0

- **Upstream:** https://github.com/ffuf/ffuf — artifact https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_macOS_arm64.tar.gz
- **Artifact sha256:** `891e6358f7c72c951ce6fcef82a3736e91b34034e95edbd305505c9d31cfff13` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/ffuf/ffuf_2.3.0_macOS_arm64.tar.gz)
- **Provenance:** checksum verified against https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_checksums.txt; signatures: gh-attestation: none-published; openpgp: unknown-signer (publisher signs). **Not acknowledgeable — the gate refuses this tool whatever is signed:** publisher signs (openpgp) but the signature was not verified (unknown-signer)
- **Scan findings to acknowledge:** 7 — high 5, medium 1, info 1. By class: file classified, not this rule 7.
- **Other rows:** 7, e.g. high `dangerous-import` @ `ffuf`:`import: accept`; high `dangerous-import` @ `ffuf`:`import: bind`; high `dangerous-import` @ `ffuf`:`import: connect` — full list in `ffuf/findings.md`.
- **Licence:** MIT (class permissive). Licence matrix: MIT (tool); 7 linked Go modules — verdict needs-owner-decision.
- **Linked Go modules:** 7 (go1.27.1; source: go version -m (offline, go version go1.27.1 darwin/arm64) on the gated binary). None of the commonly-MPL-2.0 names. Full list in licence-proposal.json.
- **Obligations:** MIT: ship ffuf's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | licence matrix: LICENSE + module notices | Go: statically linked Go binary: every linked module's licence/notice must ship; modules under MPL-2.0 need their source (or a written offer) made available
- **Licence evidence the admission binds to (1):** `LICENSE` 27efda573d21… (re-hashed OK)
- **Still missing before release:** a verifiable publisher signature: ffuf signs its checksum file with key F860001E7E0108E9, which is not published at any allow-listed key source
- **Stageable today:** single binary — but refused by provenance
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `a574d0c33513ae62d2e083431d40bf3ad00b3a6720bfd1e3c27cd59fdcf5476a` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend NOT signing. Provenance cannot be verified, and the gate refuses provenance failures whatever is signed (apply-batch will refuse it). Only the publisher publishing that key, then a fresh gate run, can change this.

## dalfox 3.3.0

- **Upstream:** https://github.com/hahwul/dalfox — artifact https://github.com/hahwul/dalfox/releases/download/v3.3.0/dalfox-v3.3.0-macos-aarch64.tar.gz
- **Artifact sha256:** `081501f630d6df2bd83b8cdd98e9c2426f86025c0d14c4e8aff7193ec296818d` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/dalfox/dalfox-v3.3.0-macos-aarch64.tar.gz)
- **Provenance:** checksum verified against https://github.com/hahwul/dalfox/releases/download/v3.3.0/dalfox-v3.3.0-macos-aarch64.tar.gz.sha256; signatures: gh-attestation: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 25 — high 5, info 20. By class: unclassified 25.
- **Other rows:** 25, e.g. high `dangerous-import` @ `dalfox`:`import: accept`; high `dangerous-import` @ `dalfox`:`import: bind`; high `dangerous-import` @ `dalfox`:`import: connect` — full list in `dalfox/findings.md`.
- **Licence:** MIT (class permissive). Licence matrix: MIT per upstream repository — NO licence file in the release archive (binary only); Rust crates linked — verdict needs-owner-decision.
- **Obligations:** MIT: ship LICENSE. dalfox v3 is Rust: the statically linked crates' licences (dalfox.cdx.xml SBOM on the release lists them) must ship as notices. | licence matrix: obtain the exact LICENSE for v3.3.0 + crate notices before any decision
- **Licence evidence the admission binds to (0):** **none — no licence file in the artifact**
- **Still missing before release:** a licence text: the v3.3.0 macOS release archive contains NO licence file (MIT is asserted only by the upstream repository); Rust crate notices (the release's dalfox.cdx.xml SBOM lists them; not in the artifact)
- **Stageable today:** single binary — stageable once a licence text exists
- **Drafts:** ack — draftAck() output; admission — NOT drafted: no licence evidence in the artifact. Proposal digest `a2c72991da58b4c035cf23469be1f4d3fd95a5649640346c9829d6c66d1efc80` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend NOT shipping this artifact yet. There is no licence file in it, so there is no evidence an admission could rest on: no admission draft was produced. The scan acknowledgement may be signed (5 high import facts + info rows), but it admits nothing on its own.

## testssl-sh 3.2.5

- **Upstream:** https://github.com/testssl/testssl.sh — artifact https://github.com/testssl/testssl.sh/archive/refs/tags/v3.2.5.tar.gz
- **Artifact sha256:** `23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/testssl-sh/testssl.sh-v3.2.5.tar.gz)
- **Provenance:** checksum verified against GitHub git tree 063004b9832403461750228133613fcadd28c658 of testssl/testssl.sh tag v3.2.5 (commit 4f17be931a9d60f3f987975aea8221f1a8eaf7aa); signatures: git-tag-signature: verified. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 48 — high 34, medium 7, info 7. By class: file classified, not this rule 20, true-capability-expected 28.
- **Other rows:** 48, e.g. high `dangerous-import` @ `openssl.Darwin.x86_64`:`import: accept`; high `dangerous-import` @ `openssl.Darwin.x86_64`:`import: bind`; high `dangerous-import` @ `openssl.Darwin.x86_64`:`import: connect` — full list in `testssl-sh/findings.md`.
- **Licence:** GPL-2.0-only (class copyleft). Licence matrix: GPL-2.0 (LICENSE); bundles OpenSSL test binaries (bin/openssl.*) — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** GPL-2.0-only: the program is the shell script itself, so shipping it unmodified also ships its source; keep LICENSE and headers. The tag archive's bundled x86_64 OpenSSL binaries (bin/) are not to be shipped.
- **Obligations:** GPL-2.0: the script is its own source; ship LICENSE and keep copyright headers; modifications must stay GPL-2.0 with source. The tag archive also contains prebuilt Linux OpenSSL binaries under bin/ (not for macOS) — those are NOT shipped. Uses the system /bin/bash (3.2) and an OpenSSL/LibreSSL binary at runtime (macOS /usr/bin/openssl is LibreSSL: reduced cipher coverage). | licence matrix: GPL-2.0 text + source offer; OpenSSL licence for bin/ | GPL-2.0-only: the program is the shell script itself, so shipping it unmodified also ships its source; keep LICENSE and headers. The tag archive's bundled x86_64 OpenSSL binaries (bin/) are not to be shipped.
- **Licence evidence the admission binds to (1):** `testssl.sh-3.2.5/LICENSE` 8177f9751321… (re-hashed OK)
- **Still missing before release:** a packaging layout for script trees in the toolkit (today only one executable per tool); runtime dependency: system bash 3.2 + /usr/bin/openssl (LibreSSL 3.3) — testssl.sh warns about LibreSSL coverage; a full OpenSSL build is not shipped
- **Stageable today:** shell-script tree (needs bash + openssl) — NOT stageable in today's single-binary toolkit layout
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `bcce4a75d83f8b69b12a2a58d1c67069b35415634abfc169933df7b2258100ee` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend signing only if you accept shipping a GPL-2.0 program alongside Armor (mere aggregation; Armor calls it as a separate program). 0 critical; the high rows are its own test harness and maintainer utilities.

## sqlmap 1.10.11

- **Upstream:** https://github.com/sqlmapproject/sqlmap — artifact https://files.pythonhosted.org/packages/47/db/8a61684d95050ba8b89388d7d8f3851b289e8be1c762118c7a7114a2c2bb/sqlmap-1.10.11.tar.gz
- **Artifact sha256:** `b9f4f09a7c7fc044c359b8df2c4c12c565ec87049b7c07d3a176a67928df287f` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/sqlmap/sqlmap-1.10.11.tar.gz)
- **Provenance:** checksum verified against PyPI JSON API digest (pypi.org/pypi/sqlmap/1.10.11/json); signatures: pypi-attestation: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 88 — critical 5, high 57, medium 5, info 21. By class: unclassified 11, file classified, not this rule 23, true-capability-expected 43, false-positive-fixed 3, suspicious-owner-review 4, false-positive-not-fixed 4.
- **Critical / owner-review / not-analysed rows (read these):**
  - critical `source-composite-critical` in `sqlmap-1.10.11/sqlmap/lib/core/common.py` at `common.py` — true-capability-expected
  - critical `source-composite-critical` in `sqlmap-1.10.11/sqlmap/lib/core/settings.py` at `settings.py` — false-positive-fixed
  - high `src-py-subprocess-shell` in `sqlmap-1.10.11/sqlmap/lib/core/update.py` at `update.py:52` — suspicious-owner-review
  - high `src-py-subprocess-shell` in `sqlmap-1.10.11/sqlmap/lib/core/update.py` at `update.py:138` — suspicious-owner-review
  - high `behavior-covert-exfiltration` in `sqlmap-1.10.11/sqlmap/lib/core/update.py` at `update.py` — suspicious-owner-review
  - critical `source-composite-critical` in `sqlmap-1.10.11/sqlmap/lib/core/update.py` at `update.py` — suspicious-owner-review
  - critical `source-composite-critical` in `sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py` at `inject.py` — true-capability-expected
  - critical `source-composite-critical` in `sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py` at `bottle.py` — true-capability-expected
- **Other rows:** 80, e.g. info `source-lane-notice` @ `read_file_export_extension.sql`:`read_file_export_extension.sql`; high `src-py-eval-exec` @ `read_file_export_extension.sql`:`read_file_export_extension.sql:1`; info `source-lane-notice` @ `beep.py`:`beep.py` — full list in `sqlmap/findings.md`.
- **Licence:** GPL-2.0-or-later (class copyleft). Licence matrix: GPL-2.0-or-later 'with the clarifications and exceptions described below' — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** GPL-2.0-or-later "with clarifications": the licensor states that a product which integrates/aggregates sqlmap into a proprietary executable installer, or executes sqlmap and parses its results, is a derived work that must be GPL unless a commercial licence is bought.
- **Obligations:** GPL-2.0+: ship LICENSE + doc/THIRD-PARTY.md, keep notices; it is distributed as source (satisfies the source obligation for sqlmap itself). Per sqlmap's licence interpretation, integrating it into proprietary Armor requires an owner/legal decision or a commercial licence from the sqlmap authors. Needs a Python 3 runtime (see python-runtime). | licence matrix: GPL text + source; THIRD-PARTY.md components (BSD/MIT/LGPL-3.0/PSF) | GPL-2.0-or-later "with clarifications": the licensor states that a product which integrates/aggregates sqlmap into a proprietary executable installer, or executes sqlmap and parses its results, is a derived work that must be GPL unless a commercial licence is bought.
- **Licence evidence the admission binds to (5):** `sqlmap-1.10.11/sqlmap/LICENSE` b1bbb62f5b27… (re-hashed OK); `sqlmap-1.10.11/sqlmap/doc/AUTHORS` 0f5a9c84cb57… (re-hashed OK); `sqlmap-1.10.11/sqlmap/doc/THIRD-PARTY.md` d43a4139307d… (re-hashed OK); `sqlmap-1.10.11/sqlmap/thirdparty/identywaf/LICENSE` d846fdc47a11… (re-hashed OK); `sqlmap-1.10.11/sqlmap/thirdparty/socks/LICENSE` 7027e214e014… (re-hashed OK)
- **Still missing before release:** a legal opinion, or a commercial licence from the sqlmap authors (buying is outside this work); runtime dependency: Python 3 runtime (python-runtime recipe or user-supplied)
- **Stageable today:** Python source tree — NOT stageable today (needs python-runtime and a script-tree layout)
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 5 evidence file(s). Proposal digest `cef36357121e4698d01f8e60c9f675a6bf7608b4c65649549f3b7c232ec3f129` (bound into the signed admission's statement).
- **Proposed licence verdict:** no (the `decision` field is left null for you).
- **Recommendation:** Recommend NOT shipping. The licensor's own text describes exactly Armor's use (packaged in a paid installer, executed with its results parsed) as a derived work. Also 5 critical rows, 4 of them classified suspicious-owner-review (a self-update path through pip/git via a shell).

## ssh-audit 3.9.0

- **Upstream:** https://github.com/jtesta/ssh-audit — artifact https://github.com/jtesta/ssh-audit/releases/download/v3.9.0/v3.9.0.tar.gz
- **Artifact sha256:** `618ec29801c3abefcef8bb8177f918dcba6b3542f0803ce510cd13bfcd13815d` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/ssh-audit/v3.9.0.tar.gz)
- **Provenance:** checksum verified against GitHub release asset digest for jtesta/ssh-audit@v3.9.0/v3.9.0.tar.gz (publisher has no checksum file; digest computed by GitHub at upload); signatures: gh-attestation: none-published; openpgp: verified (publisher signs) — Joseph S. Testa II <jtesta@positronsecurity.com>. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 2 — high 1, info 1. By class: file classified, not this rule 1, true-capability-expected 1.
- **Other rows:** 2, e.g. info `source-lane-notice` @ `debug.sh`:`debug.sh`; high `behavior-silent-persistence` @ `debug.sh`:`debug.sh:6` — full list in `ssh-audit/findings.md`.
- **Licence:** MIT (class permissive). Licence matrix: MIT — verdict yes.
- **Obligations:** MIT: ship LICENSE. Needs a Python 3 runtime (see python-runtime). | licence matrix: ship LICENSE
- **Licence evidence the admission binds to (1):** `ssh-audit-3.9.0/LICENSE` cf918955bf80… (re-hashed OK)
- **Still missing before release:** a Python runtime (python-runtime, itself in this batch); runtime dependency: Python 3 runtime (python-runtime recipe or user-supplied)
- **Stageable today:** Python source tree — NOT stageable today (needs python-runtime and a script-tree layout)
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `3165e5d9d8fb8d0c28d63aeba118d107e4b58271fe11d5a0f55d7752f1827dfa` (bound into the signed admission's statement).
- **Proposed licence verdict:** yes (the `decision` field is left null for you).
- **Recommendation:** Recommend signing. MIT, OpenPGP-signed release (verified), one high row in a test/container script. Admission makes it admissible; it still cannot be packaged until a Python runtime and a script-tree layout exist.

## nikto 2.6.1

- **Upstream:** https://github.com/sullo/nikto — artifact https://github.com/sullo/nikto/archive/refs/tags/2.6.1.tar.gz
- **Artifact sha256:** `d1ca1acb05d81a5a6f374c0afdd76b33afa0089278631a20673c0210a71d992f` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/nikto/nikto-2.6.1.tar.gz)
- **Provenance:** checksum verified against GitHub git tree f190fdd197ab2b2a99f8de8280cb5ebc45d0df8d of sullo/nikto tag 2.6.1 (commit d201dac320fc5187eac75e723dd07a716196ec5a); signatures: git-tag-signature: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 37 — high 35, info 2. By class: unclassified 37.
- **Other rows:** 37, e.g. info `source-lane-notice` @ `nikto.pl`:`nikto.pl`; high `src-shell-eval` @ `nikto.pl`:`nikto.pl:353`; info `source-lane-notice` @ `LW2.pm`:`LW2.pm` — full list in `nikto/findings.md`.
- **Licence:** GPL-2.0-only (code); databases under separate CIRT.net terms (class copyleft+restricted-data). Licence matrix: GPL-3.0 (code; COPYING) — NOT GPL-2.0 as LB-TOOL-INVENTORY.md states; databases under separate CIRT.net terms; LibWhisker BSD — verdict no.
- **Source-offer / copyleft duty:** Code: GPL-3.0 per COPYING (the inventory's SPDX "GPL-2.0-only" disagrees with the file — the file says GPL-3.0). Databases: NOT GPL — "may only be distributed as part of the official Nikto package or installer"; db_tests "may not be used with any software product without written permission".
- **Obligations:** GPL-2.0 for the Perl code (ship COPYING + COPYING.LibWhisker; it is its own source). The databases are NOT GPL: program/databases/db_* (2.6.1) state "(c) 2001 Chris Sullo, All Rights Reserved. This file may only be distributed and used with the full Nikto package. This file may not be used with any software product without written permission from Chris Sullo (sullo@cirt.net)" — shipping or driving them from Armor needs that written permission. | licence matrix: GPL-3.0 text + source; CIRT.net database terms | Code: GPL-3.0 per COPYING (the inventory's SPDX "GPL-2.0-only" disagrees with the file — the file says GPL-3.0). Databases: NOT GPL — "may only be distributed as part of the official Nikto package or installer"; db_tests "may not be used with any software product without written permission".
- **Licence evidence the admission binds to (3):** `nikto-2.6.1/COPYING` effcb7d17a1e… (re-hashed OK); `nikto-2.6.1/COPYING.LibWhisker` fd1a9c0e47fd… (re-hashed OK); `nikto-2.6.1/program/databases/db_tests` 496e2eeb7c6b… (re-hashed OK)
- **Still missing before release:** written permission from CIRT.net for the databases; runtime dependency: Net::SSLeay / IO::Socket::SSL for HTTPS targets (not in macOS system perl)
- **Stageable today:** Perl source tree — NOT stageable today
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 3 evidence file(s). Proposal digest `13121313b09a7bd7777267468fd33e68aaa29f4817fb3ed19acce8e512124d7d` (bound into the signed admission's statement).
- **Proposed licence verdict:** no (the `decision` field is left null for you).
- **Recommendation:** Recommend NOT shipping. The database terms forbid exactly this use without written permission from CIRT.net, and Nikto does not work without its databases. Do not sign the admission.

## yara 4.6.0

- **Upstream:** https://github.com/VirusTotal/yara — artifact https://github.com/VirusTotal/yara/archive/refs/tags/v4.6.0.tar.gz
- **Artifact sha256:** `61ab80084e3f83e1b73a95057058e2ae1db5f87f291e32654e191d410297f0e5` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/yara/yara-4.6.0.tar.gz)
- **Provenance:** checksum verified against GitHub git tree 62ed3f914f406dc671d687a83744e26c4bd546bb of VirusTotal/yara tag v4.6.0 (commit 6d47342e825e59f5d8f20874d0778332bcec83a6); signatures: git-tag-signature: verified. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 122 — high 47, medium 16, info 22, gate 37. By class: unclassified 5, true-capability-expected 3, file classified, not this rule 77, gate-fact-not-a-behaviour 37.
- **Other rows:** 122, e.g. info `source-lane-notice` @ `scan.c`:`scan.c`; high `src-py-eval-exec` @ `scan.c`:`scan.c:856`; high `src-py-eval-exec` @ `scan.c`:`scan.c:869` — full list in `yara/findings.md`.
- **Licence:** BSD-3-Clause (class permissive). Licence matrix: BSD-3-Clause (COPYING) — verdict yes.
- **Obligations:** BSD-3-Clause: ship COPYING; no endorsement. If built with OpenSSL/jansson/libmagic, their licences ship too. | licence matrix: ship COPYING; re-evaluate the build's linked libraries
- **Licence evidence the admission binds to (2):** `yara-4.6.0/AUTHORS` d902a212df8c… (re-hashed OK); `yara-4.6.0/COPYING` efdabc1c1f65… (re-hashed OK)
- **Still missing before release:** a build (needs autoconf/automake/GNU libtool, absent) and a gate run on the built binary; licences of whatever the build links (OpenSSL/jansson/libmagic if enabled); runtime dependency: autoconf, automake (bootstrap.sh); libtoolize — absent on this Mac (Apple /usr/bin/libtool is not GNU libtool); runtime dependency: autoconf + automake + GNU libtool for bootstrap.sh (absent; brew install is not allowed)
- **Stageable today:** SOURCE tree — nothing packageable until a sandboxed build's output passes the gate on its own
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 2 evidence file(s). Proposal digest `fc242ec6c08ff14c95d5dd0b6d6e4a2ba16dc9786a5e66f65045c92aa21d1b68` (bound into the signed admission's statement).
- **Proposed licence verdict:** yes (the `decision` field is left null for you).
- **Recommendation:** Recommend signing if you want the source tree admitted (BSD-3-Clause, signed tag commit). Note it admits SOURCE only; the 37 "unscanned" rows are test-corpus binaries. No yara binary can ship from this signature.

## john 1.9.0-jumbo-1

- **Upstream:** https://www.openwall.com/john/ — artifact https://www.openwall.com/john/k/john-1.9.0-jumbo-1.tar.xz
- **Artifact sha256:** `f5d123f82983c53d8cc598e174394b074be7a77756f5fb5ed8515918c81e7f3b` (not present locally)
- **Provenance:** checksum not-verified (artifact signature uses SHA-1 (rejected by policy); no checksum file is published by Openwall); signatures: openpgp: weak-hash-rejected (publisher signs) — Openwall offline signing key. **Not acknowledgeable — the gate refuses this tool whatever is signed:** checksum not-verified: artifact signature uses SHA-1 (rejected by policy); no checksum file is published by Openwall; publisher signs (openpgp) but the signature was not verified (weak-hash-rejected)
- **Scan findings to acknowledge:** 226 — critical 2, high 213, info 10, gate 1. By class: file classified, not this rule 75, false-positive-not-fixed 3, unclassified 2, true-capability-expected 145, gate-fact-not-a-behaviour 1.
- **Critical / owner-review / not-analysed rows (read these):**
  - critical `source-composite-critical` in `john-1.9.0-jumbo-1/run/lib/ExifTool.pm` at `ExifTool.pm` — file-level: true-capability-expected + false-positive-fixed
  - critical `source-composite-critical` in `john-1.9.0-jumbo-1/run/pdf2john.pl` at `pdf2john.pl` — file-level: true-capability-expected
  - gate `verdict:executable-not-analysed` in `john-1.9.0-jumbo-1/src/packaging/com.openwall.John.desktop` at `(whole file)` — gate-fact-not-a-behaviour
- **Other rows:** 223, e.g. info `source-lane-notice` @ `1password2john.py`:`1password2john.py`; high `src-py-eval-exec` @ `1password2john.py`:`1password2john.py:128`; info `source-lane-notice` @ `codepage.pl`:`codepage.pl` — full list in `john/findings.md`.
- **Licence:** GPL-2.0-or-later (core) + mixed jumbo licences (class copyleft). Licence matrix: GPL-2.0-or-later with OpenSSL/unRAR linking exception; jumbo components under mixed relaxed terms — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** GPL-2.0-or-later with OpenSSL/unRAR linking exception; jumbo components under mixed relaxed terms.
- **Obligations:** GPL-2.0+: ship doc/LICENSE + doc/COPYING; jumbo files carry relaxed/BSD/public-domain notices (doc/LICENSE.mpi etc.) that must be kept; corresponding source (this tarball) must accompany binaries or a written offer. Linking OpenSSL needs the GPL OpenSSL exception stated in doc/LICENSE. | licence matrix: GPL text + source offer; per-component notices | GPL-2.0-or-later with OpenSSL/unRAR linking exception; jumbo components under mixed relaxed terms.
- **Licence evidence the admission binds to (5):** `john-1.9.0-jumbo-1/doc/COPYING` 8177f9751321… (as recorded; bytes not on this Mac); `john-1.9.0-jumbo-1/doc/LICENSE` 49717f6b9378… (as recorded; bytes not on this Mac); `john-1.9.0-jumbo-1/doc/LICENSE.mpi` 99ead42943d1… (as recorded; bytes not on this Mac); `john-1.9.0-jumbo-1/src/LICENSE.gost` d79b92af0a15… (as recorded; bytes not on this Mac); `john-1.9.0-jumbo-1/src/aes/aesni/LICENSE` 51849f3c02c9… (as recorded; bytes not on this Mac)
- **Still missing before release:** a SHA-256 publisher signature or checksum from Openwall
- **Stageable today:** SOURCE tree — and refused by provenance
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 5 evidence file(s). Proposal digest `dc40f8826a911087d62c90dc54d20d70964d10992ae7df55dc4f8f26ca75563a` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend NOT signing. Openwall publishes only a SHA-1 OpenPGP signature and no checksum: provenance is unverifiable and the gate refuses it whatever is signed.

## hydra 9.7

- **Upstream:** https://github.com/vanhauser-thc/thc-hydra — artifact https://github.com/vanhauser-thc/thc-hydra/archive/refs/tags/v9.7.tar.gz
- **Artifact sha256:** `8dbe11e5858b8c1aab7bd670bc39a3483accd09e147d3dd981fe11a7fa0d10de` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/hydra/thc-hydra-9.7.tar.gz)
- **Provenance:** checksum verified against GitHub git tree 0676ca718fe8e352636fc99c1c30a2e9fba74dc5 of vanhauser-thc/thc-hydra tag v9.7 (commit 6c11ce2dff19ce81630c12b001d821dcd4d1567c); signatures: git-tag-signature: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 3 — high 1, medium 1, info 1. By class: unclassified 3.
- **Other rows:** 3, e.g. info `source-lane-notice` @ `hydra.c`:`hydra.c`; high `src-py-eval-exec` @ `hydra.c`:`hydra.c:1277`; medium `behavior-removal-resistance` @ `hydra.c`:`hydra.c:1232` — full list in `hydra/findings.md`.
- **Licence:** AGPL-3.0-only WITH OpenSSL-exception (class network-copyleft). Licence matrix: AGPL-3.0-only with OpenSSL exception — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** AGPL-3.0-only (with OpenSSL exception): every recipient must be offered the complete corresponding source; the network clause also applies to anyone interacting with a modified version over a network.
- **Obligations:** AGPL-3.0 (+ OpenSSL linking exception): ship LICENSE; corresponding source must accompany binaries or be offered; AGPL §13: if users interact with a modified hydra over a network, that source must be offered to them too. Bundling in proprietary Armor is aggregation only if hydra stays a separate program — owner/legal decision recorded as required. | licence matrix: AGPL-3.0 text + complete corresponding source | AGPL-3.0-only (with OpenSSL exception): every recipient must be offered the complete corresponding source; the network clause also applies to anyone interacting with a modified version over a network.
- **Licence evidence the admission binds to (4):** `thc-hydra-9.7/LICENSE` 8486a10c4393… (re-hashed OK); `thc-hydra-9.7/LICENSE_OPENSSL` afd7ad735baf… (re-hashed OK); `thc-hydra-9.7/hydra-gtk/AUTHORS` e3b0c44298fc… (re-hashed OK); `thc-hydra-9.7/hydra-gtk/COPYING` 32b1062f7da8… (re-hashed OK)
- **Still missing before release:** a build; a decision to accept AGPL-3.0 obligations; runtime dependency: optional protocol libs (libssh, mysql, postgres, freerdp...) absent; a minimal build would cover fewer protocols
- **Stageable today:** SOURCE tree — nothing built
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 4 evidence file(s). Proposal digest `5fd21ba2d45d033a727466e41935164599ce906f1e7ff6275b49aea49c34e6cf` (bound into the signed admission's statement).
- **Proposed licence verdict:** no (the `decision` field is left null for you).
- **Recommendation:** Recommend NOT shipping in the paid bundle. AGPL-3.0 carries the strongest source-offer duty here, and the artifact is source only (nothing to package).

## binwalk 3.1.0

- **Upstream:** https://github.com/ReFirmLabs/binwalk — artifact https://github.com/ReFirmLabs/binwalk/archive/refs/tags/v3.1.0.tar.gz
- **Artifact sha256:** `06f595719417b70a592580258ed980237892eadc198e02363201abe6ca59e49a` (re-hashed OK: /private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad/lb-supply/stage/quarantine/binwalk/binwalk-3.1.0.tar.gz)
- **Provenance:** checksum verified against GitHub git tree 55c7e0f63d235f06f885d3829152405fabb27428 of ReFirmLabs/binwalk tag v3.1.0 (commit 4fdab3d464d97b68e0af9088df3f9e2e1545b21c); signatures: git-tag-signature: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 10 — critical 1, high 6, info 3. By class: true-capability-expected 6, file classified, not this rule 3, suspicious-owner-review 1.
- **Critical / owner-review / not-analysed rows (read these):**
  - critical `source-composite-critical` in `binwalk-3.1.0/Dockerfile` at `Dockerfile` — true-capability-expected
  - high `src-shell-download` in `binwalk-3.1.0/dependencies/src.sh` at `src.sh:36` — suspicious-owner-review
- **Other rows:** 8, e.g. high `src-shell-pipe-exec` @ `Dockerfile`:`Dockerfile:22`; high `src-shell-download` @ `Dockerfile`:`Dockerfile:22`; info `source-lane-notice` @ `src.sh`:`src.sh` — full list in `binwalk/findings.md`.
- **Licence:** MIT (class permissive). Licence matrix: MIT (LICENSE); 156 Rust crates in Cargo.lock, licences not in the tree — verdict needs-owner-decision.
- **Obligations:** MIT: ship LICENSE + the licences of every statically linked crate (cargo about / Cargo.lock). | licence matrix: MIT + crate notices (cargo-about/cargo-deny report)
- **Licence evidence the admission binds to (2):** `binwalk-3.1.0/LICENSE` 479efc8ae548… (re-hashed OK); `binwalk-3.1.0/src/signatures/copyright.rs` 2ea66e6a8fa8… (re-hashed OK)
- **Still missing before release:** a build; notices for the 156 Rust crates in Cargo.lock (cargo-about or equivalent); runtime dependency: binwalk v3 extraction relies on external extractors (7z, sasquatch, jefferson, unblob tools...) for most formats; signature identification works without them
- **Stageable today:** SOURCE tree (Rust) — nothing built
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 2 evidence file(s). Proposal digest `664e0db0fd5a7f0eb3fb24109e4e8fb1d0f3570327a48b5fdc1b43df478ab199` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend holding. MIT tool, but source only, crate licences not yet in evidence, and one critical row (its Dockerfile) plus one suspicious-owner-review row (a plain-HTTP download in dependencies/src.sh).

## exiftool 13.64

- **Upstream:** https://exiftool.org — artifact https://sourceforge.net/projects/exiftool/files/Image-ExifTool-13.64.tar.gz/download
- **Artifact sha256:** `dcb9f6be1f6705ee826a92d1522e3fec1d0b3749cdc061b03c46873d5fe204fc` (not present locally)
- **Provenance:** checksum verified against https://exiftool.org/checksums.txt; signatures: publisher-signature: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 311 — critical 7, high 265, medium 1, info 28, gate 10. By class: unclassified 30, false-positive-not-fixed 8, file classified, not this rule 260, false-positive-fixed 4, gate-fact-not-a-behaviour 9.
- **Critical / owner-review / not-analysed rows (read these):**
  - gate `verdict:executable-not-analysed` in `Image-ExifTool-13.64/config_files/frameCount.config` at `(whole file)`
  - critical `source-composite-critical` in `Image-ExifTool-13.64/exiftool` at `exiftool` — false-positive-not-fixed
  - critical `source-composite-critical` in `Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm` at `Exif.pm` — file-level: true-capability-expected + false-positive-fixed
  - critical `source-composite-critical` in `Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm` at `Jpeg2000.pm` — file-level: true-capability-expected + false-positive-fixed
  - critical `source-composite-critical` in `Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm` at `MakerNotes.pm` — file-level: true-capability-expected + false-positive-fixed
  - critical `source-composite-critical` in `Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm` at `Validate.pm` — file-level: true-capability-expected + false-positive-fixed
  - critical `source-composite-critical` in `Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl` at `Writer.pl` — file-level: true-capability-expected + false-positive-fixed
  - critical `source-composite-critical` in `Image-ExifTool-13.64/lib/Image/ExifTool.pm` at `ExifTool.pm` — false-positive-not-fixed
- **Other rows:** 303, e.g. high `src-eval-call` @ `exiftool`:`exiftool:6217`; high `src-shell-download` @ `exiftool`:`exiftool:8117`; high `src-shell-eval` @ `exiftool`:`exiftool:27` — full list in `exiftool/findings.md`.
- **Licence:** Artistic-1.0-Perl OR GPL-1.0-or-later (class perl-terms). Licence matrix: Perl terms: 'same terms as Perl itself (either the Perl Artistic License or GPL)' — stated in README; no separate LICENSE file — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** "Same terms as Perl itself": Artistic-1.0 OR GPL-1.0-or-later. Shipping it unmodified ships its source; on the GPL path the source is the program itself.
- **Obligations:** "Same terms as Perl itself": Artistic-1.0 or GPL-1.0+. Redistributing the unmodified Perl distribution with its README/licence statement satisfies both (the program IS its source). Modified copies must be documented/renamed (Artistic) or carry source (GPL). Runs on the system /usr/bin/perl (Apple, 5.34) — Perl itself is NOT shipped. | licence matrix: ship the README licence statement (and Artistic/GPL texts); no modification without the Artistic conditions | "Same terms as Perl itself": Artistic-1.0 OR GPL-1.0-or-later. Shipping it unmodified ships its source; on the GPL path the source is the program itself.
- **Licence evidence the admission binds to (1):** `Image-ExifTool-13.64/README` 59f9e36a2c9b… (as recorded; bytes not on this Mac)
- **Still missing before release:** your choice of the Artistic-1.0 path (or GPL); Artistic/GPL licence texts to ship beside the README statement; runtime dependency: uses the macOS system perl (/usr/bin/perl 5.34); Apple marks scripting runtimes deprecated — a future macOS may drop it
- **Stageable today:** Perl source tree (uses macOS /usr/bin/perl) — NOT stageable today
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `38047110dea16a0a606a31d8d09a4beaa94bb023e2e45d30c60a36851246dbe3` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Owner/legal choice. Recommend signing only if you choose the Artistic path and accept reliance on macOS's /usr/bin/perl (Apple marks it deprecated). The 7 critical rows are Perl eval in tag-table modules — read them in findings.md.

## python-runtime 3.15.2+20261110

- **Upstream:** https://github.com/astral-sh/python-build-standalone — artifact https://github.com/astral-sh/python-build-standalone/releases/download/20261110/cpython-3.15.2%2B20261110-aarch64-apple-darwin-install_only_stripped.tar.gz
- **Artifact sha256:** `7e58607647b5b4832092a339ff1c55eeeccee128221232509b8fc8d27957065e` (not present locally)
- **Provenance:** checksum verified against https://github.com/astral-sh/python-build-standalone/releases/download/20261110/SHA256SUMS; signatures: gh-attestation: verified. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 740 — critical 6, high 342, medium 90, low 1, info 299, gate 2. By class: unclassified 633, file classified, not this rule 71, false-positive-fixed 2, true-capability-expected 31, false-positive-not-fixed 3.
- **Critical / owner-review / not-analysed rows (read these):**
  - gate `verdict:unscanned-engine-error` in `python/bin/python3.15` at `(whole file)`
  - gate `verdict:unscanned-engine-error` in `python/lib/libpython3.15.dylib` at `(whole file)`
  - critical `sink-reachability` in `python/lib/libtcl9.0.dylib` at `Tcl_ExecObjCmd -> execvp @ 0014e2c4`
  - critical `sink-reachability` in `python/lib/libtcl9.0.dylib` at `Tcl_OpenObjCmd -> execvp @ 0014e2c4`
  - critical `source-composite-critical` in `python/lib/python3.15/_pyrepl/pager.py` at `pager.py`
  - critical `source-composite-critical` in `python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js` at `d3.min.js`
  - critical `source-composite-critical` in `python/lib/python3.15/pydoc.py` at `pydoc.py`
  - critical `source-composite-critical` in `python/lib/python3.15/trace.py` at `trace.py`
- **Other rows:** 732, e.g. high `partial:network-exec-capability` @ `python3.15`:`(whole file)`; high `sink-reachability` @ `libitcl4.3.8.dylib`:`Itcl_IsObjectCmd -> strcpy @ 000326ec`; high `sink-reachability` @ `libitcl4.3.8.dylib`:`Itcl_IsObjectCmd -> strcpy @ 00032818` — full list in `python-runtime/findings.md`.
- **Licence:** PSF-2.0 (class permissive). Licence matrix: PSF-2.0 (python/lib/python3.13/LICENSE.txt) + bundled OpenSSL Apache-2.0, Tcl/Tk, SQLite, pip vendored packages (MIT/Apache/BSD/MPL-2.0 certifi) — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** MPL-2.0 (certifi, vendored by pip): file-level copyleft — make those files' source available.
- **Obligations:** PSF-2.0: retain the PSF licence and copyright notice; ship the bundled libraries' notices. No source obligation. pip vendors certifi (MPL-2.0): ship without pip, or ship certifi's source files unmodified. | licence matrix: PSF licence + every bundled notice; MPL-2.0 source for certifi | MPL-2.0 (certifi, vendored by pip): file-level copyleft — make those files' source available.
- **Licence evidence the admission binds to (43):** `python/lib/python3.15/LICENSE.txt` b0e25a78cffb… (as recorded; bytes not on this Mac); `python/lib/python3.15/site-packages/pip/_vendor/cachecontrol/LICENSE.txt` 86eeee87be2a… (as recorded; bytes not on this Mac); `python/lib/python3.15/site-packages/pip/_vendor/certifi/LICENSE` e93716da6b9c… (as recorded; bytes not on this Mac); `python/lib/python3.15/site-packages/pip/_vendor/distlib/LICENSE.txt` 808e10c8a6ab… (as recorded; bytes not on this Mac); `python/lib/python3.15/site-packages/pip/_vendor/distro/LICENSE` cb5e8e7e5f4a… (as recorded; bytes not on this Mac); `python/lib/python3.15/site-packages/pip/_vendor/idna/LICENSE.md` 1a9a4f0e3d47… (as recorded; bytes not on this Mac); … 37 more
- **Still missing before release:** either drop pip/ensurepip, or ship certifi's MPL-2.0 source; third-party notices under python/share or the PSF LICENSE.txt
- **Stageable today:** runtime for the card (portable runtimes) — not staged by the macOS app build; bytes NOT on this Mac
- **Drafts:** ack — identical to the existing drafts-2026-11-18/python-runtime-darwin-arm64.ack.UNSIGNED.json; admission — draftAdmission() on an inventory COPY with licence 'yes' + 43 evidence file(s). Proposal digest `d3daf3d6dfcd8711f00fdf67d4ee593e7eebf5640dd85bebeef2255cc7dcdbd2` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend signing only together with removing pip/ensurepip (or shipping certifi's source). The critical rows are interpreter capabilities (Tcl exec, pydoc/pager/trace launching processes) — expected for a runtime, but read them.

## clamav 1.5.4

- **Upstream:** https://github.com/Cisco-Talos/clamav — artifact https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.4/clamav-1.5.4.macos.universal.pkg
- **Artifact sha256:** `df7fa753e2f9f67f3bc99b2a40a3be7ef559088c68ad6bdf66b4b5764e965bd6` (not present locally)
- **Provenance:** checksum verified against GitHub release asset digest for Cisco-Talos/clamav@clamav-1.5.4/clamav-1.5.4.macos.universal.pkg (publisher has no checksum file; digest computed by GitHub at upload); signatures: apple-pkg-signature: verified (publisher signs); openpgp: weak-hash-rejected (publisher signs) — Talos (Talos, Cisco Systems Inc.) <research@sourcefire.com>. **Not acknowledgeable — the gate refuses this tool whatever is signed:** publisher signs (openpgp) but the signature was not verified (weak-hash-rejected)
- **Scan findings to acknowledge:** 824 — critical 3, high 582, medium 109, low 5, info 125. By class: unclassified 10, false-positive-not-fixed 11, file classified, not this rule 162, false-positive-fixed 1, true-capability-expected 640.
- **Critical / owner-review / not-analysed rows (read these):**
  - critical `source-composite-critical` in `pkg/clamav-1.5.4.macos.universal-documentation.pkg/Payload/usr/local/clamav/share/doc/ClamAV/html/highlight-abc7f01d.js` at `highlight-abc7f01d.js` — file-level: false-positive-not-fixed
  - critical `source-composite-critical` in `pkg/clamav-1.5.4.macos.universal-documentation.pkg/Payload/usr/local/clamav/share/doc/ClamAV/html/mermaid-eefea253.min.js` at `mermaid-eefea253.min.js` — false-positive-not-fixed
  - critical `source-composite-critical` in `pkg/clamav-1.5.4.macos.universal-documentation.pkg/Payload/usr/local/clamav/share/doc/ClamAV/html/searchindex-f120d447.js` at `searchindex-f120d447.js` — false-positive-not-fixed
- **Other rows:** 821, e.g. info `source-lane-notice` @ `ace-2a3cd908.js`:`ace-2a3cd908.js`; high `src-py-eval-exec` @ `ace-2a3cd908.js`:`ace-2a3cd908.js:28`; info `source-lane-notice` @ `book-a0b12cfe.js`:`book-a0b12cfe.js` — full list in `clamav/findings.md`.
- **Licence:** GPL-2.0-only (class copyleft). Licence matrix: GPL-2.0 (pkg/Resources/License.txt); statically/dynamically includes OpenSSL, libcurl, libxml2, PCRE2, json-c, libmspack (LGPL-2.1), UnRAR (libclamunrar), Rust crates — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** GPL-2.0-only: complete corresponding source (clamav-1.5.4.tar.gz) or a 3-year written offer; libmspack LGPL-2.1; UnRAR licence.
- **Obligations:** GPL-2.0: ship COPYING + every third-party licence in the pkg (COPYING/ directory); accompany the binaries with the complete corresponding source (clamav-1.5.4.tar.gz from the same release, which includes libclamav, libclammspack (LGPL-2.1) and libclamunrar) or a written offer valid 3 years; same for any modification. The pkg is NOT installed — only its payload is extracted. NO SIGNATURE DATABASE is shipped: the ClamAV databases (main/daily/bytecode .cvd) are distributed by Cisco-Talos separately under their own terms and must be fetched by the user with freshclam (rate-limited, mirror terms) or supplied by the user; Armor must not redistribute them. | licence matrix: GPL-2.0 text + written source offer; LGPL-2.1 (libmspack) relinking terms; UnRAR licence text (missing); OpenSSL/curl/libxml2/PCRE2 notices | GPL-2.0-only: complete corresponding source (clamav-1.5.4.tar.gz) or a 3-year written offer; libmspack LGPL-2.1; UnRAR licence.
- **Licence evidence the admission binds to (1):** `pkg/Resources/License.txt` 0c4fd2fa9733… (as recorded; bytes not on this Mac)
- **Still missing before release:** a SHA-256 OpenPGP signature from Talos (or an owner POLICY change, which is a gate change, not a signature); the UnRAR licence text (not in the pkg); a source offer (GPL-2.0); runtime dependency: ClamAV signature database (freshclam download or user-supplied; never bundled)
- **Stageable today:** multi-binary pkg payload — and refused by provenance
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `95e129d4dba4101dfeff84534110ad6ad9c472d846fea9d3b478b21b0250b22e` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend NOT signing. Talos signs with SHA-1, which the gate rejects; apply-batch will refuse ClamAV whatever is signed.

## subfinder 2.17.0

- **Upstream:** https://github.com/projectdiscovery/subfinder — artifact https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_macOS_arm64.zip
- **Artifact sha256:** `012d6ff91ef932ac6d1a321fb5735cf1412168d163e6adbc6cbe5fc42fe03c3b` (not present locally)
- **Provenance:** checksum verified against https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_checksums.txt; signatures: gh-attestation: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 1 — gate 1. By class: gate-fact-not-a-behaviour 1.
- **Critical / owner-review / not-analysed rows (read these):**
  - gate `verdict:unscanned-engine-error` in `subfinder` at `(whole file)` — gate-fact-not-a-behaviour
- **Licence:** MIT (class permissive). Licence matrix: MIT (tool); 97 linked Go modules — verdict needs-owner-decision.
- **Linked Go modules:** 97 (go1.26.0; source: go build info parsed from the gated binary on 2026-11-17 (armor-supply-final gomods.json; binary not on this Mac now)). None of the commonly-MPL-2.0 names. Full list in licence-proposal.json.
- **Obligations:** MIT: ship subfinder's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | MIT: ship subfinder's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | licence matrix: LICENSE.md + module notices | Go: statically linked Go binary: every linked module's licence/notice must ship; modules under MPL-2.0 need their source (or a written offer) made available
- **Licence evidence the admission binds to (1):** `LICENSE.md` cbcdaab87df3… (as recorded; bytes not on this Mac)
- **Still missing before release:** Go module notices; a full Armor scan of the binary (Ghidra could not finish on this 8 GB Mac; only a partial table scan exists)
- **Stageable today:** single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `453ac23e0ac9f8e6facf48faab4e58bb77fdd7be344f71c764b505a5ece17692` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend holding until the Go module notices exist. Signing the acknowledgement means accepting a binary that was never fully analysed (the "verdict:unscanned-engine-error" row).

## httpx 1.12.0

- **Upstream:** https://github.com/projectdiscovery/httpx — artifact https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_macOS_arm64.zip
- **Artifact sha256:** `21d60328b383dba8a9fe249ac76b12edda4ec2e52a9cb21876c0a79123675569` (not present locally)
- **Provenance:** checksum verified against https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_checksums.txt; signatures: gh-attestation: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 1 — gate 1. By class: gate-fact-not-a-behaviour 1.
- **Critical / owner-review / not-analysed rows (read these):**
  - gate `verdict:unscanned-engine-error` in `httpx` at `(whole file)` — gate-fact-not-a-behaviour
- **Licence:** MIT (class permissive). Licence matrix: MIT (tool); 150 linked Go modules — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** MPL-2.0 modules (commonly; verify): github.com/go-sql-driver/mysql@v1.10.0, github.com/gosimple/slug@v1.15.0, github.com/gosimple/unidecode@v1.0.1, github.com/hashicorp/go-version@v1.9.0
- **Linked Go modules:** 150 (go1.26.0; source: go build info parsed from the gated binary on 2026-11-17 (armor-supply-final gomods.json; binary not on this Mac now)). Commonly MPL-2.0 (verify): github.com/go-sql-driver/mysql@v1.10.0, github.com/gosimple/slug@v1.15.0, github.com/gosimple/unidecode@v1.0.1, github.com/hashicorp/go-version@v1.9.0. Full list in licence-proposal.json.
- **Obligations:** MIT: ship httpx's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | MIT: ship httpx's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | licence matrix: LICENSE.md + module notices; MPL-2.0 source offer | Go: statically linked Go binary: every linked module's licence/notice must ship; modules under MPL-2.0 need their source (or a written offer) made available
- **Licence evidence the admission binds to (1):** `LICENSE.md` cbcdaab87df3… (as recorded; bytes not on this Mac)
- **Still missing before release:** Go module notices (some modules commonly MPL-2.0: source offer); a full Armor scan of the binary
- **Stageable today:** single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `7941567ba3d5af631252b3ae9c41fdfa7009bf663870d09dca666f9654903bee` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend holding until the Go module notices exist (it links modules commonly published under MPL-2.0, which need a source offer). Signing the acknowledgement accepts a binary that was never fully analysed.

## nuclei 3.11.1

- **Upstream:** https://github.com/projectdiscovery/nuclei — artifact https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_macOS_arm64.zip
- **Artifact sha256:** `7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0` (not present locally)
- **Provenance:** checksum verified against https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_checksums.txt; signatures: gh-attestation: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 1 — gate 1. By class: gate-fact-not-a-behaviour 1.
- **Critical / owner-review / not-analysed rows (read these):**
  - gate `verdict:unscanned-engine-error` in `nuclei` at `(whole file)` — gate-fact-not-a-behaviour
- **Licence:** MIT (class permissive). Licence matrix: MIT (tool); 379 linked Go modules, licences not in artifact — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** MPL-2.0 modules (commonly; verify): github.com/go-sql-driver/mysql@v1.10.0, github.com/gosimple/slug@v1.15.0, github.com/gosimple/unidecode@v1.0.1, github.com/hashicorp/go-cleanhttp@v0.5.2, github.com/hashicorp/go-retryablehttp@v0.7.8, github.com/hashicorp/go-uuid@v1.0.3, github.com/hashicorp/go-version@v1.8.0, github.com/hashicorp/golang-lru/v2@v2.0.7
- **Linked Go modules:** 379 (go1.26.5; source: go build info parsed from the gated binary on 2026-11-17 (armor-supply-final gomods.json; binary not on this Mac now)). Commonly MPL-2.0 (verify): github.com/go-sql-driver/mysql@v1.10.0, github.com/gosimple/slug@v1.15.0, github.com/gosimple/unidecode@v1.0.1, github.com/hashicorp/go-cleanhttp@v0.5.2, github.com/hashicorp/go-retryablehttp@v0.7.8, github.com/hashicorp/go-uuid@v1.0.3, github.com/hashicorp/go-version@v1.8.0, github.com/hashicorp/golang-lru/v2@v2.0.7. Full list in licence-proposal.json.
- **Obligations:** MIT: ship nuclei's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | MIT: ship nuclei's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | licence matrix: ship LICENSE.md + every linked module's licence/notice; MPL-2.0 modules: offer their source | Go: statically linked Go binary: every linked module's licence/notice must ship; modules under MPL-2.0 need their source (or a written offer) made available
- **Licence evidence the admission binds to (1):** `LICENSE.md` 5fa6644d2dd1… (as recorded; bytes not on this Mac)
- **Still missing before release:** Go module notices for 379 modules (several commonly MPL-2.0: source offer); a full Armor scan of the 120 MB+ binary; a curated nuclei-templates subset (MIT) — nuclei is not useful without templates
- **Stageable today:** single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `9fb7ad7a96685bf10562750ab1b0657a4f8721d2f8f3903771fccfc73dcd64cf` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend holding until the module notices and a curated template set exist. Signing the acknowledgement accepts a binary that was never fully analysed.

## hashcat 8.0.0

- **Upstream:** https://hashcat.net/hashcat/ — artifact https://hashcat.net/files/hashcat-8.0.0.tar.gz
- **Artifact sha256:** `d6a7533e1e250a236a8b99d0b725cdd76d8fdce744c7eeacb2bf42210fe4761b` (not present locally)
- **Provenance:** checksum verified against https://hashcat.net/files/hashcat-8.0.0.tar.gz.asc verified with key A70833229D040B4199CC00523C17DA8B8A16544F; signatures: openpgp: verified (publisher signs) — Hashcat signing key <signing@hashcat.net>. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 157 — critical 11, high 142, info 4. By class: false-positive-fixed 3, unclassified 117, true-capability-expected 32, suspicious-owner-review 5.
- **Critical / owner-review / not-analysed rows (read these):**
  - critical `source-composite-critical` in `hashcat-8.0.0/.appveyor.yml.old` at `.appveyor.yml.old` — false-positive-fixed
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/BinaryPackage.ubuntu20` at `BinaryPackage.ubuntu20` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.amd.ubuntu24.beta` at `runtime.amd.ubuntu24.beta` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.amd.ubuntu24.release` at `runtime.amd.ubuntu24.release` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.amd.ubuntu26.beta` at `runtime.amd.ubuntu26.beta` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.amd.ubuntu26.release` at `runtime.amd.ubuntu26.release` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.cuda.ubuntu24.beta` at `runtime.cuda.ubuntu24.beta` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.cuda.ubuntu24.release` at `runtime.cuda.ubuntu24.release` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.cuda.ubuntu26.beta` at `runtime.cuda.ubuntu26.beta` — true-capability-expected
  - critical `source-composite-critical` in `hashcat-8.0.0/docker/runtime.cuda.ubuntu26.release` at `runtime.cuda.ubuntu26.release` — true-capability-expected
  - high `src-shell-pipe-exec` in `hashcat-8.0.0/tools/install_dependencies.sh` at `install_dependencies.sh:119` — suspicious-owner-review
  - high `src-shell-download` in `hashcat-8.0.0/tools/install_dependencies.sh` at `install_dependencies.sh:95` — suspicious-owner-review
  - high `src-shell-download` in `hashcat-8.0.0/tools/install_dependencies.sh` at `install_dependencies.sh:119` — suspicious-owner-review
  - high `src-shell-download` in `hashcat-8.0.0/tools/install_dependencies.sh` at `install_dependencies.sh:191` — suspicious-owner-review
  - critical `source-composite-critical` in `hashcat-8.0.0/tools/install_dependencies.sh` at `install_dependencies.sh` — suspicious-owner-review
- **Other rows:** 142, e.g. high `src-shell-pipe-exec` @ `.appveyor.yml.old`:`.appveyor.yml.old:40`; high `src-shell-download` @ `.appveyor.yml.old`:`.appveyor.yml.old:40`; info `source-lane-notice` @ `eval.rs`:`eval.rs` — full list in `hashcat/findings.md`.
- **Licence:** MIT (class permissive). Licence matrix: MIT (docs/license.txt); deps: OpenCL-Headers Apache-2.0, litepcie BSD-2, argon2 CC0/Apache-2.0, sse2neon MIT, scrypt-jane / yescrypt / ztex-bitstreams without a licence file found by name — verdict needs-owner-decision.
- **Obligations:** MIT: ship docs/license.txt; bundled deps (deps/: LZMA SDK public domain, zlib, xxHash BSD-2, unrar licence for the optional unrar module) keep their notices. | licence matrix: MIT + every dependency notice
- **Licence evidence the admission binds to (5):** `hashcat-8.0.0/deps/OpenCL-Headers/LICENSE` cfc7749b96f6… (as recorded; bytes not on this Mac); `hashcat-8.0.0/deps/litepcie-2026.08/LICENSE` 3d7ed74ce182… (as recorded; bytes not on this Mac); `hashcat-8.0.0/deps/phc-winner-argon2-20190702/LICENSE` 220f8736a89f… (as recorded; bytes not on this Mac); `hashcat-8.0.0/deps/sse2neon/LICENSE` 0ef2c9e06529… (as recorded; bytes not on this Mac); `hashcat-8.0.0/docs/license.txt` faa58914fe56… (as recorded; bytes not on this Mac)
- **Still missing before release:** a build (Metal backend); licence files for three bundled deps (scrypt-jane, yescrypt, ztex-bitstreams)
- **Stageable today:** SOURCE tree — nothing built
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 5 evidence file(s). Proposal digest `a1adc22575b80f8c09cf17c1485e9cff3b7381308bc52a234a22e3d359e98bd3` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend holding. Source only; 11 critical rows (Docker recipes, CI and tools/install_dependencies.sh — pipe-to-interpreter installers, classified suspicious-owner-review, which must never run); dependency licence evidence incomplete.

## katana 1.8.0

- **Upstream:** https://github.com/projectdiscovery/katana — artifact https://github.com/projectdiscovery/katana/releases/download/v1.8.0/katana_1.8.0_macOS_arm64.zip
- **Artifact sha256:** `52e9802e9f83012a089fe57fb1ac476b936f181ac033c71bfa55f913c07cede6` (not present locally)
- **Provenance:** checksum verified against https://github.com/projectdiscovery/katana/releases/download/v1.8.0/katana-1.8.0-checksums.txt; signatures: gh-attestation: none-published. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 1 — gate 1. By class: gate-fact-not-a-behaviour 1.
- **Critical / owner-review / not-analysed rows (read these):**
  - gate `verdict:unscanned-engine-error` in `katana` at `(whole file)` — gate-fact-not-a-behaviour
- **Licence:** MIT (class permissive). Licence matrix: MIT (tool); 164 linked Go modules — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** MPL-2.0 modules (commonly; verify): github.com/gosimple/slug@v1.15.0, github.com/gosimple/unidecode@v1.0.1, github.com/hashicorp/go-version@v1.8.0, github.com/hashicorp/golang-lru/v2@v2.0.7
- **Linked Go modules:** 164 (go1.26.0; source: go build info parsed from the gated binary on 2026-11-17 (armor-supply-final gomods.json; binary not on this Mac now)). Commonly MPL-2.0 (verify): github.com/gosimple/slug@v1.15.0, github.com/gosimple/unidecode@v1.0.1, github.com/hashicorp/go-version@v1.8.0, github.com/hashicorp/golang-lru/v2@v2.0.7. Full list in licence-proposal.json.
- **Obligations:** MIT: ship katana's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | MIT: ship katana's copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself. | licence matrix: LICENSE.md + module notices | Go: statically linked Go binary: every linked module's licence/notice must ship; modules under MPL-2.0 need their source (or a written offer) made available
- **Licence evidence the admission binds to (1):** `LICENSE.md` 49982116f643… (as recorded; bytes not on this Mac)
- **Still missing before release:** Go module notices (some modules commonly MPL-2.0: source offer); a full Armor scan of the binary
- **Stageable today:** single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `4bb337e90b6e55170a804cee46e60ba0252c638e87b624542dc4c6c4f5f5b0bc` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend holding until the Go module notices exist. Signing the acknowledgement accepts a binary that was never fully analysed.

## node 26.13.1

- **Upstream:** https://nodejs.org — artifact https://nodejs.org/dist/v26.13.1/node-v26.13.1-darwin-arm64.tar.xz
- **Artifact sha256:** `af6202f5370a3a5209e85dc543758dfd9f44c8726626a236730cd603a67a8559` (not present locally)
- **Provenance:** checksum verified against https://nodejs.org/dist/v26.13.1/SHASUMS256.txt; signatures: openpgp: verified (publisher signs) — Antoine du Hamel <duhamelantoine1995@gmail.com>. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 57 — high 18, info 38, gate 1. By class: unclassified 5, file classified, not this rule 34, true-capability-expected 12, false-positive-fixed 2, false-positive-not-fixed 4.
- **Critical / owner-review / not-analysed rows (read these):**
  - gate `verdict:unscanned-engine-error` in `node-v26.13.1-darwin-arm64/bin/node` at `(whole file)`
- **Other rows:** 56, e.g. high `partial:network-exec-capability` @ `node`:`(whole file)`; info `source-lane-notice` @ `oidc.js`:`oidc.js`; info `source-language` @ `oidc.js`:`oidc.js` — full list in `node/findings.md`.
- **Licence:** MIT (class permissive). Licence matrix: MIT (node) + bundled V8/ICU/OpenSSL/libuv/npm (Artistic-2.0)… per LICENSE — verdict needs-owner-decision.
- **Obligations:** MIT + bundled components: ship node's LICENSE file (it aggregates every bundled component's licence). Armor ships ONLY the node binary + LICENSE (npm/corepack are not shipped), so npm's Artistic-2.0 does not apply to the shipped set. No source obligation. | licence matrix: ship LICENSE (157 KB aggregate) unchanged
- **Licence evidence the admission binds to (1):** `node-v26.13.1-darwin-arm64/LICENSE` 8e603aa87c70… (as recorded; bytes not on this Mac)
- **Still missing before release:** reading the GPL-mentioning section of the aggregated LICENSE (expected to be a build-tool notice, not a shipped GPL component); a full Armor scan of bin/node (Ghidra timeout on this host)
- **Stageable today:** runtime — staged by the build through SCRIPTURE_NODE_DIST (runtime-admission.mjs), not the toolkit; bytes NOT on this Mac
- **Drafts:** ack — identical to the existing drafts-2026-11-18/node-darwin-arm64.ack.UNSIGNED.json; admission — draftAdmission() on an inventory COPY with licence 'yes' + 1 evidence file(s). Proposal digest `3967f349fb264af1f491fa04d2812d38fcc390d3e42317849277a2bfb030edcb` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend signing if you accept shipping bin/node without a full analysis: it is the official nodejs.org build, OpenPGP-verified. Armor ships only bin/node + LICENSE (npm/corepack are not shipped).

## temurin-jdk 25.0.5+8

- **Upstream:** https://adoptium.net — artifact https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5%2B8/OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz
- **Artifact sha256:** `36dc14d797aaff6d89aab302cd053fdba6207dfdcf772052fa7b023a94b0e857` (not present locally)
- **Provenance:** checksum verified against https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5%2B8/OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz.sha256.txt; signatures: openpgp: verified (publisher signs) — Adoptium GPG Key (DEB/RPM Signing Key) <temurin-dev@eclipse.org>. Clears the provenance part of the gate.
- **Scan findings to acknowledge:** 406 — critical 5, high 255, medium 119, info 27. By class: true-capability-expected 319, unclassified 15, file classified, not this rule 72.
- **Critical / owner-review / not-analysed rows (read these):**
  - critical `sink-reachability` in `jdk-25.0.5+8/Contents/Home/lib/jspawnhelper` at `entry -> execvp @ 100003880` — true-capability-expected
  - critical `sink-reachability` in `jdk-25.0.5+8/Contents/Home/lib/jspawnhelper` at `entry -> execvp @ 100003ac4` — true-capability-expected
  - critical `sink-reachability` in `jdk-25.0.5+8/Contents/Home/lib/libjava.dylib` at `Java_java_lang_ProcessImpl_forkAndExec -> execvp @ 0000b1ec` — true-capability-expected
  - critical `sink-reachability` in `jdk-25.0.5+8/Contents/Home/lib/libjava.dylib` at `Java_java_lang_ProcessImpl_forkAndExec -> execvp @ 0000b430` — true-capability-expected
  - critical `sink-reachability` in `jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib` at `startTransport -> execvp @ 000194c4` — true-capability-expected
- **Other rows:** 401, e.g. high `sink-reachability` @ `jspawnhelper`:`entry -> execve @ 100003a14`; high `sink-reachability` @ `jspawnhelper`:`entry -> execve @ 100003a70`; high `dangerous-import` @ `libattach.dylib`:`import: connect` — full list in `temurin-jdk/findings.md`.
- **Licence:** GPL-2.0-only WITH Classpath-exception-2.0 (class copyleft-with-exception). Licence matrix: GPL-2.0 WITH Classpath-exception-2.0 (legal/java.base/LICENSE + ASSEMBLY_EXCEPTION); 253 legal/* notices — verdict needs-owner-decision.
- **Source-offer / copyleft duty:** GPL-2.0-only WITH Classpath-exception-2.0: ship legal/ unchanged and offer the corresponding source.
- **Obligations:** GPL-2.0 + Classpath Exception: ship legal/ (all module notices, incl. third-party) and the LICENSE; accompany with corresponding source or a written offer — Adoptium publishes it (OpenJDK25U-jdk-sources_25.0.5_8.tar.gz in the same release). | licence matrix: ship legal/ tree unchanged + source offer | GPL-2.0-only WITH Classpath-exception-2.0: ship legal/ unchanged and offer the corresponding source.
- **Licence evidence the admission binds to (253):** `jdk-25.0.5+8/Contents/Home/NOTICE` c02756bcd9fa… (as recorded; bytes not on this Mac); `jdk-25.0.5+8/Contents/Home/legal/java.base/ADDITIONAL_LICENSE_INFO` a69bce275ba7… (as recorded; bytes not on this Mac); `jdk-25.0.5+8/Contents/Home/legal/java.base/ASSEMBLY_EXCEPTION` 75292f03bf23… (as recorded; bytes not on this Mac); `jdk-25.0.5+8/Contents/Home/legal/java.base/LICENSE` 4b9abebc4338… (as recorded; bytes not on this Mac); `jdk-25.0.5+8/Contents/Home/legal/java.base/aes.md` 45c6d4da4832… (as recorded; bytes not on this Mac); `jdk-25.0.5+8/Contents/Home/legal/java.base/c-libutl.md` bef40679922d… (as recorded; bytes not on this Mac); … 247 more
- **Still missing before release:** a source offer: point to Adoptium's OpenJDK25U-jdk-sources_25.0.5_8.tar.gz (same release); reading the one legal/ file that matched an EULA-like phrase
- **Stageable today:** Armor's own engine JDK (Ghidra) — not a Little Brother toolkit tool; the app build takes it via SCRIPTURE_JDK_HOME
- **Drafts:** ack — draftAck() output; admission — draftAdmission() on an inventory COPY with licence 'yes' + 253 evidence file(s). Proposal digest `c575212c28c110353ddba2a28ce7c49bf3e68f062788ed8fd7dd1cb86e213e3b` (bound into the signed admission's statement).
- **Proposed licence verdict:** needs-owner-decision (the `decision` field is left null for you).
- **Recommendation:** Recommend signing if you accept GPL-2.0+Classpath-exception with Adoptium's published source as the source offer. The critical rows are the JDK's own process-launch code (jspawnhelper, ProcessImpl.forkAndExec, JDWP transport) — expected for a JVM.

## Runtime acknowledgements for the other platforms (existing drafts, acknowledgement only)

| Entry | Version | Findings | Draft |
|---|---|---|---|
| node@darwin-x64 | 26.13.1 | 57 (high 18, info 38, gate 1) | identical to the existing drafts-2026-11-18/node-darwin-x64.ack.UNSIGNED.json |
| node@linux-x64 | 26.13.1 | 56 (high 17, info 38, gate 1) | identical to the existing drafts-2026-11-18/node-linux-x64.ack.UNSIGNED.json |
| node@linux-arm64 | 26.13.1 | 56 (high 17, info 38, gate 1) | identical to the existing drafts-2026-11-18/node-linux-arm64.ack.UNSIGNED.json |
| node@win-x64 | 26.13.1 | 56 (high 17, info 38, gate 1) | identical to the existing drafts-2026-11-18/node-win-x64.ack.UNSIGNED.json |
| python-runtime@darwin-x64 | 3.15.2+20261110 | 763 (critical 4, high 345, medium 91, info 321, gate 2) | identical to the existing drafts-2026-11-18/python-runtime-darwin-x64.ack.UNSIGNED.json |
| python-runtime@linux-x64 | 3.15.2+20261110 | 746 (critical 5, high 317, medium 118, info 304, gate 2) | identical to the existing drafts-2026-11-18/python-runtime-linux-x64.ack.UNSIGNED.json |
| python-runtime@linux-arm64 | 3.15.2+20261110 | 792 (critical 5, high 364, medium 117, info 304, gate 2) | identical to the existing drafts-2026-11-18/python-runtime-linux-arm64.ack.UNSIGNED.json |
| python-runtime@win-x64 | 3.15.2+20261110 | 616 (critical 4, high 230, medium 58, info 323, gate 1) | identical to the existing drafts-2026-11-18/python-runtime-win-x64.ack.UNSIGNED.json |

Signing these releases the scan findings only (state owner-released); without an admission none of them is admitted for packaging.


## PenClaw card package (added 2026-11-18, penclaw-card agent)

**What this is.** The PenClaw engagement setup staged as a card package: the PenClaw tool at its pinned commit, its three engines (Trivy, Semgrep, Nuclei), the headless browser, the `.penclaw.yml` config and the `penclaw-scan` skill. Each new component has a quarantined supply-gate record, a licence proposal with evidence hashes, and UNSIGNED ack + admission drafts — exactly like the other 16 tools. **nuclei is already in this batch and is part of this package; it is not duplicated.** All bytes stay quarantined until you sign.

| # | Component | Version | Provenance | Findings to ack | Licence (SPDX / class) | Admission drafted | Stageable today | Recommendation |
|---|---|---|---|---|---|---|---|---|
| P1 | penclaw | 0.1.0 @6ce1c55 | verified (pinned git commit; archive sha256 e0f6fc72…) | 20 (high 5, info 11, gate 4) | MIT / permissive | yes (1 file) | no — Node app + 114 MB node_modules | sign (ship) after dependency notices are generated |
| P2 | trivy | 0.76.2 | verified (Homebrew bottle digest 976d8d64… in the signed JWS manifest) | 3 (high 1, medium 1, gate 1) | Apache-2.0 / permissive | yes (2 files) | single 211 MB binary (part of a package) | sign (ship); add Go-module notices |
| P3 | semgrep | 1.185.0 | verified (Homebrew bottle digest ece35c37…) | 2 (high 1, gate 1) | **LGPL-2.1-only / weak-copyleft** | yes (2 files) | no — multi-file Python package + semgrep-core | sign WITH LGPL compliance (ship licence + source offer) |
| P4 | chromium-headless-shell | playwright-1208 | **FAILS — bytes not on this host (no origin sha256, no scan)** | 0 | BSD-3-Clause (+ bundled LGPL) / permissive | yes (2 files) | no — binary absent; no browser-staging path | **do not sign yet** — apply-batch will refuse it |

### penclaw 0.1.0 (@6ce1c55)
- **Provenance:** the pinned git commit `6ce1c55071e791df3a9bdaa3c4903ac5ac71c476` is the anchor; origin sha256 = sha256 of `git archive --format=tar <commit>` = `e0f6fc72f4a06b4eedeeeee3452772e0bc3965f729b3b50d7debdb3f96c95a73`. No upstream signatures/tags exist. `dist/` and `node_modules/` are build outputs (gitignored); node_modules is pinned by `package-lock.json` (sha256 978a72fe…).
- **Armor scan (shipped bytes):** `dist/**` + `data/**` + the 4 native `.node` addons = 97 files: **56 pass, 34 not-applicable, 3 warn, 4 unscanned-engine-error**. The 3 warn files are expected for a pentest tool: `dist/crawl/browser-crawler.js` (2× `src-eval-call` = Playwright `page.evaluate`), `dist/triage/providers.js` (1× `behavior-covert-exfiltration` = the AI-provider HTTP POST — the engagement `.penclaw.yml` pins triage to a **local Ollama**, no finding JSON to any cloud), `data/payloads/xss.json` (XSS attack-payload corpus; the eval strings are the payloads). The 4 native addons (fsevents×2, lightningcss, @rolldown) are `unscanned-engine-error` — this 8 GB host cannot finish Ghidra, static-tables partial only (same limit as nuclei/node); full Ghidra decompile is deferred to a larger host. No critical.
- **Licence:** MIT (LICENSE sha256 77fcdc07…, Copyright 2026 Andrei Petcu). The bundled node_modules deps carry their own permissive licences (MIT/Apache-2.0/ISC/BSD); their notices must be generated from package-lock.json before release (`matrixVerdict: needs-owner-decision`).
- **Data files of the package (recorded, hashes pinned):** `.penclaw.yml` (sha256 8131fb98…, engagement config, outside the repo), `penclaw-scan/SKILL.md` (sha256 077dcbbc…, the Kingmaker method file), `.penclawrc.yml` repo default (sha256 79b6c404…). These are recorded in the gate record's `dataFiles`.
- **Recommendation:** sign (ship) the MIT licence after dependency notices are added. **Even signed, today's card cannot carry it** (see "card layout" below).

### trivy 0.76.2
- **Provenance:** Homebrew `homebrew/core` bottle `0.76.2.arm64_tahoe`; bottle sha256 `976d8d64…` taken from the signed JWS manifest (`sh.brew.bottle.digest`) and re-hashed to the cached bottle; installed binary sha256 `f1df5812…`.
- **Armor scan:** `bin/trivy` (211 MB Go binary) = `unscanned-engine-error` (Ghidra cap) + static-tables partial — the partial shows network/exec capability + a `ptrace` import + embedded endpoints, all expected for a scanner. Bottle archive = not-applicable. 3 findings to acknowledge.
- **Licence:** Apache-2.0 (LICENSE c71d239d… + NOTICE aed9bc6d…). Go-module notices must ship (generate from v0.76.2 go.sum).
- **Recommendation:** sign (ship).

### semgrep 1.185.0
- **Provenance:** Homebrew bottle `1.185.0.arm64_tahoe`, bottle sha256 `ece35c37…` (JWS manifest). It is a **multi-file install**: `bin/semgrep` (Python wrapper, scan = pass) + a libexec Python venv + `semgrep-core` (218 MB Mach-O, `unscanned-engine-error` + static partial). 2 findings to acknowledge.
- **Licence:** **LGPL-2.1-only** (LICENSE 20c17d8b… + COPYRIGHT 0f90eaca…; Homebrew manifest annotation `sh.brew.license=LGPL-2.1-only`). Armor runs semgrep as a separate subprocess (not linked) → aggregation, not a derivative; obligation is to ship the LGPL text and offer the corresponding source of this version. Confirm no proprietary Semgrep Pro/Registry components are bundled.
- **Recommendation:** sign only with LGPL-2.1 compliance in place (licence text + written source offer). Not a single binary → not stageable in the one-executable layout.

### chromium-headless-shell (playwright build 1208)
- **Provenance FAILS:** the `headless_shell` binary is **not materialised on this host** — only `ABOUT` and `LICENSE.headless_shell` are present in `~/Library/Caches/ms-playwright/chromium_headless_shell-1208`. The gate records no origin sha256 and no Armor scan, so the record is quarantined-**not-releasable**: **apply-batch WILL REFUSE it** whatever is signed (this is the gate working as designed). AGENT-RULES forbid fetching the binary.
- **Licence:** Chromium core BSD-3-Clause; the build bundles many third-party components (some LGPL, e.g. FFmpeg). LICENSE.headless_shell (sha256 3dd0b721…) is the aggregate.
- **Recommendation:** do not sign for admission yet. To make it admissible: put the pinned revision-1208 darwin-arm64 build on disk, record its sha256, run the Armor scan, then re-draft; and verify bundled-component terms.

### Runtime included or verified
- **penclaw needs a Node runtime** — already a batch entry (`node` 26.13.1, quarantined, acknowledgement + admission drafts present). trivy/semgrep/nuclei/chromium are its engines.
- **Rides as bytes (if ever staged):** penclaw `dist` + a production `node_modules`, trivy binary, semgrep package, nuclei binary — all currently quarantined. **Verified-but-not-present:** nuclei bytes (official release, recorded earlier, not on this Mac) and **chromium-headless-shell** (binary absent). **Size reality:** penclaw node_modules ≈ 114 MB (5945 files, incl. devDependencies a prod install omits), trivy 211 MB, semgrep ≈ 218 MB core, chromium ≈ 150 MB — a single PenClaw package is well over half a gigabyte.

### Card layout — can it carry PenClaw today? **No.**
Card manifest layout v2 (`card/card-manifest.mjs`) stages bytes only two ways: a single **runtime** tree (node/python, copied file-by-file with a `FILES.sha256`, admitted-only) and a darwin **`.dmg`** package. Everything else is a signed **component row** that says "not on the card, here is why" (like `component:littlebrother-toolkit`). There is **no path** to stage a Node CLI app with a 114 MB node_modules, three engine binaries and a browser. A `component:penclaw-toolkit:darwin-arm64` row has been added to COMPONENTS as `quarantined-not-shipped`. **Minimal honest change (no gate weakening):** add a multi-file component-staging path mirroring `stageRuntime` — copy an admitted tool-package tree, write a per-component `FILES.sha256`, sign each file's hash into the manifest, and set the row to `admitted` **only** when `packagingAdmission` admits every constituent (penclaw, trivy, semgrep, nuclei, chromium-headless-shell, node). Until then the row stays quarantined-not-shipped.
