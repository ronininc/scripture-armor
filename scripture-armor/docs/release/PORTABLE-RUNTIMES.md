# Portable runtimes: Node and Python on the Scripture Armor card (2026-11-17)

Branch `build/armor-portable-runtimes` (base e16619c, plus the owner-ack tool from 58e9544).
Nothing in this document is admitted, signed, released or installed. No owner key exists. Every runtime examined here is
**QUARANTINED** and was never executed.

## 1. Why the app had "a separate Node launcher file"

There are two different things named "Node":

| | The Mac's installed Node | The app's bundled runtime (1.2.4 test builds) |
|---|---|---|
| Where | `/opt/homebrew/bin/node` → `/opt/homebrew/Cellar/node/26.4.0` | `Scripture Armor.app/Contents/Resources/armor/runtime/node/` |
| What | Homebrew's build of Node 26.4.0 | **A copy of that same Homebrew build** |
| Files | `bin/node` (68 KB launcher) + `lib/libnode.147.dylib` (78 MB) | the same two files: `bin/node` 68,032 B, `lib/libnode.147.dylib` 78,147,648 B |
| Links | 21 dylibs under `/opt/homebrew/opt/…` | **the same 21 `/opt/homebrew` dylibs**, for both the launcher and libnode |

Verified with `otool -L` on the packaged `ScriptureArmor-1.2.4-763f6e8-UNSIGNED.dmg`, mounted read-only (sha256 0fa71c86…f4b9).
The dylibs are llhttp, libuv, ada-url, simdjson, brotlidec, brotlienc, c-ares, hdr_histogram, merve, nbytes, nghttp2,
nghttp3, ngtcp2, sqlite, libffi, uvwasi, zstd, libcrypto 3, libssl 3, icui18n 78 and icuuc 78. `BUNDLE.json` records
`portable:false`.

Nobody wrote a wrapper. Homebrew builds Node as a shared library (`libnode`) plus a tiny launcher. The test build used
`SCRIPTURE_NODE_BIN=/opt/homebrew/bin/node` with `SCRIPTURE_ALLOW_NONPORTABLE_NODE=1`. `stageBundledNode` then
copied the launcher together with the `@rpath` library it loads, and that library is the "separate file". Both files
still need Homebrew at run time.

The **official nodejs.org distribution** is one statically linked `bin/node`. It links only `/usr/lib` and `/System`
libraries (measured below). There is no launcher, no libnode and **no wrapper**, so a wrapper serves no purpose and none
is kept.

### Reproduction: "Homebrew unavailable"

`test/release/no-homebrew.sb` is a `sandbox-exec` profile. It denies reads, mmap and exec of `/opt/homebrew`,
`/usr/local`, `/opt/local`, python.org/CLT/Xcode Python, `/usr/bin/python3` and per-user node/python managers. It
also denies network access, and the profile is run with `PATH=/usr/bin:/bin:/usr/sbin:/sbin`.

This is a **Mac-like** environment, **not a stock Mac**. The macOS build, its caches and `/usr/bin` are this Mac's.

```
$ env -i PATH=/usr/bin:/bin sandbox-exec -f no-homebrew.sb …/runtime/node/bin/node -e 'console.log(process.version)'
dyld: Library not loaded: /opt/homebrew/opt/llhttp/lib/libllhttp.9.4.dylib … (blocked by sandbox)      exit 134
```

The same binary outside the sandbox prints `v26.4.0`. The bundled runtime therefore fails exactly as it would on a Mac
without those Homebrew kegs. The log is `test/release/evidence/2026-11-17-portable-runtimes/repro-homebrew-node.log`.

## 2. Node: version, gate, build

**Version: v26.13.1.**

- It is the current **Active LTS** ("Lithium") and a **security release** (nodejs.org/dist/index.json, 2026-11-10). It
  bundles OpenSSL 3.5.9 and npm 11.20.0.
- Armor's `engines` field is `>=24`. Armor needs `node:sqlite` and ML-KEM-768 / ML-DSA-65 in `node:crypto`, both
  present on the Node 26 line (the build's `probeNode` checks the PQ APIs before staging). v27 exists only as alpha.
- The previously gated v26.4.0 predates fifteen later 26.x releases, including three security releases (26.5.1, 26.12.1, 26.13.1).
- `node-runtime.mjs` `PINNED_NODE_VERSION` is now `v26.13.1`.

### Gate results (2026-11-18, existing gate: lb-supply-run.mjs, scan-rules/3)

Each artifact was checked the same way:
- **Origin:** fetched from `https://nodejs.org/dist/v26.13.1/`, an allow-listed official origin.
- **Checksum:** sha256 matched `SHASUMS256.txt`.
- **Signature:** **OpenPGP signature over SHASUMS256.txt verified** against the 8 Node release keys
  (nodejs/release-keys), signer `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356` (Antoine du Hamel).
- **Extraction:** inside the gate sandbox.
- **Scan:** every file scanned. `bin/node`/`node.exe` is 100–150 MB. A same-size Node binary hit the 900 s Ghidra
  timeout on this 8 GB Mac, so the gate's new size cap (16 MB) did **not** hand it to Ghidra. It is recorded as
  `unscanned-engine-error` (`ENGINE_NOT_ATTEMPTED`) with the labelled scan-rules/3 **static-table partial** beside it.
  That partial stays `partial` and is never a pass.

| Platform | Artifact (sha256) | Bytes | Scan (files) | Partial on the binary | Findings to acknowledge | Gate |
|---|---|---|---|---|---|---|
| darwin-arm64 | node-v26.13.1-darwin-arm64.tar.xz (af6202f5…a8559) | 30,638,176 | 1184 pass, 12 warn, 1 unscanned, 1 n/a | partial: 1 high `network-exec-capability` (a runtime can do both), 31 info | 57 | **quarantined** |
| darwin-x64 | …-darwin-x64.tar.xz (2693310b…0716f) | 32,743,416 | same | same | 57 | **quarantined** |
| linux-x64 | …-linux-x64.tar.xz (5c063e46…bc864) | 34,093,052 | 1184 pass, 12 warn, 1 unscanned | partial: 26 info (see note) | 56 | **quarantined** |
| linux-arm64 | …-linux-arm64.tar.xz (89e18531…aae92d5dd) | 33,053,848 | same | partial: 26 info | 56 | **quarantined** |
| win-x64 | node-v26.13.1-win-x64.zip (e2edda75…f1f7) | 41,166,246 | 1182 pass, 12 warn, 1 unscanned | partial: 24 info | 56 | **quarantined** |

- **All 12 warns per platform are inside npm** (`lib/node_modules/npm/…`: oidc.js, glob, node-gyp's gyp Python,
  tuf-js). Armor does not ship npm; the shipped set is `bin/node` (or `node.exe`) plus `LICENSE`. They are still on
  the acknowledgement list, because the gate judges the whole artifact.
- **Partial on ELF/PE is weaker than on Mach-O.** `llvm-nm -u` exposes few import symbols on those formats, so the
  partial found only strings and info rows there. That proves nothing either way.
- **Linkage of the shipped binary** (`otool -L` / `objdump -p`, read-only in a sandbox; never executed):
  - darwin arm64 and x64: `/usr/lib/libc++`, `/usr/lib/libSystem`, CoreFoundation and Security only. minos 13.5. No
    `/opt/homebrew`.
  - linux: glibc ≥ 2.28 (`libc`, `libm`, `libdl`, `libpthread`, `libstdc++`, `libgcc_s`, `libatomic`).
  - win-x64: Windows system DLLs only.
- **Card space** (shipped subset): darwin-arm64 147,522,562 B; darwin-x64 150,263,762; linux-x64 150,505,258;
  linux-arm64 150,486,426; win-x64 100,248,469. Total for all five is **699,026,477 B (≈ 667 MiB)**. The largest file is
  150 MB, so it fits the FAT32 4 GiB limit.
- **Licence:** recorded `needs-owner-decision` with evidence (the LICENSE sha256: 8e603aa8… unix, cbc91dba… win; CRLF).
  The aggregate LICENSE contains a GPL-mentioning section, which the owner/legal must read.
- **v26.4.0 superseded:** the darwin-arm64 inventory record now holds 26.13.1. The 26.4.0 record (298 findings,
  scan-rules/1) is in git history and CLEARANCE-REPORT.md.

Per-platform measurements are in `test/release/evidence/2026-11-17-portable-runtimes/measure-node-*.json`. The run log
is `gate-chain.log`. Downloads and extractions were deleted after measurement; nothing quarantined was kept or run.

### Build changes

- **Release builds require `SCRIPTURE_NODE_DIST`** (`--node-dist`) with an **admitted** distribution.
  `runtime-admission.mjs` `assertAdmittedNodeDist` re-verifies four things before anything executes the candidate:
  - the gate record `tools.node[<platform>]`;
  - that `bin/node` (or `node.exe`) has exactly the bytes the gate scanned, at the gated path;
  - that `LICENSE` is the gated notice;
  - `packagingAdmission`: security, provenance, licence `yes`, and the owner-signed admission under the pinned key.

  Any failure means `release refused: … not ADMITTED …`. The version must equal the pin.
- **The Homebrew flag is test-only.** `SCRIPTURE_NODE_BIN` (`--node-bin`) is refused unless
  `SCRIPTURE_ALLOW_NONPORTABLE_NODE=1` (`--allow-nonportable-node`) is also set. Such a build is marked `testOnly:true`
  and `releaseEligible:false`, and `mac/build-native-app.sh` prints a TEST-ONLY warning.
- **Mach-O linkage check.** `machoLinkage` / `assertPortableMachO` walk every Mach-O in the staged bundle (`otool -l`:
  LC_LOAD_DYLIB / WEAK / REEXPORT / LAZY / UPWARD, LC_RPATH, LC_ID_DYLIB). They allow only:
  - `/usr/lib/…` and `/System/Library/…`;
  - `@rpath`, `@loader_path` and `@executable_path` paths that resolve inside the bundle.

  An absolute LC_RPATH outside the bundle is refused. A release build fails closed, and a test-only build records the
  result in `BUNDLE.json` `machoLinkage`.
- **Tests** (`test/runtime-admission.test.mjs`):
  - the check rejects the Homebrew node laid out as in the 1.2.4 bundle: 42 foreign loads, 21 each for the launcher and
    libnode, with the `@rpath` libnode itself resolved inside;
  - `/bin/ls` passes;
  - a launcher without its libnode fails;
  - admission passes only for gate-admitted bytes under a TEST owner key, and fails for quarantined state, a missing
    admission, licence `needs-owner-decision`, a wrong signer, changed bytes or unreadable gate state;
  - `build-standalone.mjs` refuses `--node-bin`, a missing dist and a non-admitted dist **without ever executing the
    candidate** (a marker file proves it).

**Not done, and blocked on the owner key:** a release build with the official node, and running the official node inside
the no-Homebrew sandbox. Both require the node to be admitted, and running it before admission is forbidden.

## 3. Python

### Who needs Python (inventory, read-only)

| Component | Python? | Constraint | Dependencies | Needed for the portable Armor card session |
|---|---|---|---|---|
| Armor card session (`card/start`, armor, armor-tools, scan, vaultd, incidents, launch) | **no** | — | — | **no**. Node only; "python" appears only in detection rules |
| Armor Ghidra script `ghidra-scripts/ScriptureScan.java` | no (Java; Jython/PyGhidra never loaded, `ghidra-prune-manifest.json`) | — | JDK | no |
| `firewall/netns/probe.py` | test bench only, root Docker | stdlib | — | no |
| LB **sqlmap** 1.10.11 (quarantined) | yes | "2.7 and 3.x" (README; no `python_requires`) | none (vendors `thirdparty/`) | no (LB is refused without an entitlement and an admitted toolkit) |
| LB **ssh-audit** 3.9.0 (quarantined) | yes | `>=3.10,<4`, classifiers 3.10–3.14 (`setup.cfg`) | none (stdlib) | no |
| LB fallback (wapiti, bbot, netexec, responder, setoolkit, …) | inside the Kali/artex Linux images only | the image's own Python 3.14 | Debian packages | no (container fallback, never native) |
| Kingmaker TradingAgents / MoneyPrinterTurbo / CLI hub / SearXNG | yes | 3.12 / exactly 3.11 / 3.x / 3.10+ | uv-managed venvs | no |
| Kingmaker film / Blender, voice producers, Kronos, abliterate | Blender's Python / system python3 | — | bpy, faster_whisper, torch, heretic | no |
| Solomon workers (blender, comfy, ltx/wan, open3d/dimos, fabrication, kokoro, faster-whisper, wake, nemo, pipecat, florence, triposr, kronos) | yes, in per-engine venvs | mostly **3.12** (`venv-*.txt`); nemo/pipecat 3.13; fabrication 3.11–3.13; Blender/ComfyUI bring their own | open3d==0.19.0 (cp312 wheels at most), torch, mediapipe, onnxruntime, … (heavy, often GPU) | no |

Armor first: **the portable Armor session needs no Python at all.** Python matters only once Little Brother's Python tools
are admitted. Those tools are sqlmap and ssh-audit, both pure standard library with no wheels, so **no third-party
wheels are needed for Armor** and none were downloaded.

No single CPython serves everything in Kingmaker/Solomon. Their heavy stacks pin 3.12, the open3d cp312 ceiling blocks
newer versions, and Blender and ComfyUI ship their own Python. They are context for later work, not part of the card.

### Source: python.org vs python-build-standalone

| | python.org | python-build-standalone (astral-sh) |
|---|---|---|
| Publisher | the CPython release managers (official) | Astral, built from python.org sources |
| macOS | universal2 `.pkg`, Developer-ID signed and notarized; a **framework install** under `/Library/Frameworks` with absolute install names, so **not relocatable** onto a card without rewriting binaries (which would void the signature) | `install_only[_stripped]` tarball, relocatable (`@executable_path`), per-arch |
| Linux | **no binaries published** (source only) | glibc builds for x86_64 / aarch64, relocatable |
| Windows | embeddable zip (relocatable, Authenticode-signed) and installer | relocatable tarball |
| Integrity | Sigstore bundles per file (3.14+ dropped PGP, PEP 761) | `SHA256SUMS` + GitHub SLSA build-provenance attestation from `release.yml` |

**Recommendation: python-build-standalone for every desktop platform.** It is the only relocatable option on macOS
and Linux. Using it on Windows too gives one layout and one verification path everywhere. The python.org Windows
embeddable zip is a valid official alternative for windows-x64, but it was not gated in this pass. The trade-off is that
pbs is not python.org: trust rests on Astral's GitHub release workflow, which the SLSA attestation pins, and on the
SHA256SUMS. The `_stripped` variants are used because they are smaller (linux-x64 is 38 MB instead of 83 MB), and the
gate scans exactly what would ship.

**Version: CPython 3.15.2**, the latest stable on python.org (3.16.0 is alpha), from pbs release `20261110`.
- Armor's only consumers are pure stdlib, so nothing forces an older version. The one caveat is that ssh-audit's classifiers stop at 3.14 (its
  `python_requires` allows `<4`), so ssh-audit on 3.15 is untested upstream. That can only be checked behaviourally
  **after** admission. If it fails, 3.14.10 from the same pbs release is the fallback.
- The previously gated 3.13.18 is superseded.

### Gate results (2026-11-18)

Each artifact was checked the same way:
- **Origin:** the pbs GitHub release `20261110`.
- **Checksum:** sha256 matched `SHA256SUMS`.
- **Attestation:** GitHub **SLSA build-provenance attestation verified**. The signer workflow is
  `astral-sh/python-build-standalone/.github/workflows/release.yml@refs/heads/main`. The Keychain hold forbids a gh
  login, so it was verified **without one**: the Sigstore bundle was fetched from the public attestation API
  (allow-listed origin `github-attestations`) and checked with `gh attestation verify --bundle` offline, under a scratch
  HOME/GH_CONFIG_DIR and a placeholder token.
- **Extraction:** inside the sandbox.
- **Scan:** Ghidra ran on every binary of 16 MB or less. `bin/python3.15` and `libpython3.15` (20–36 MB) are
  `unscanned-engine-error` + static partial.

| Platform | Artifact (sha256) | Bytes | Tree on card | Scan | Findings to ack | Gate |
|---|---|---|---|---|---|---|
| darwin-arm64 | cpython-3.15.2+20261110-aarch64-apple-darwin-install_only_stripped.tar.gz (7e586076…065e) | 27,940,828 | 1,796 files, 72,720,687 B | 1081 pass, 82 warn, 5 critical, 2 unscanned (+partial: 1 high each) | 740 | **quarantined** |
| darwin-x64 | …x86_64-apple-darwin… (11143c2a…7aad1154e49) | 28,081,859 | 1,793 files, 73,443,482 B | 1081 pass, 83 warn, 4 critical, 2 unscanned | 763 | **quarantined** |
| linux-x64 | …x86_64-unknown-linux-gnu… (ad23d1b7…ae43) | 38,360,323 | 3,627 files, 108,095,831 B | 1081 pass, 81 warn, 5 critical, 2 unscanned | 746 | **quarantined** |
| linux-arm64 | …aarch64-unknown-linux-gnu… (d1367a6c…9047) | 31,988,503 | 3,627 files, 86,680,922 B | 1081 pass, 81 warn, 5 critical, 2 unscanned | 792 | **quarantined** |
| win-x64 | …x86_64-pc-windows-msvc… (ecd90d78…e2561b71df6) | 24,838,361 | 2,346 files, 66,904,036 B | 1120 pass, 91 warn, 4 critical, 1 unscanned: `DLLs/libcrypto-3-x64.dll` **Ghidra JVM out-of-memory, twice** (partial: 2 info) | 616 | **quarantined** |

- **Criticals are the same stdlib/runtime capabilities seen on 3.13:** `pydoc.py`, `trace.py`, `_pyrepl/pager.py`
  (eval/exec/os.system), the vendored `d3.min.js` in `profiling/sampling`, and `libtcl9.0` (Tcl's network+exec,
  Ghidra). Armor's Python consumers need neither Tcl/Tk nor the profiler UI.
  - The owner could admit a **subset** without `tkinter`/Tcl/Tk and `profiling/sampling/_vendor` to cut findings and
    size. That would be a new gated artifact definition, not done here.
- **Linkage:**
  - darwin: `/usr/lib` (libSystem, libz, libedit, libncurses, libpanel), CoreFoundation and SystemConfiguration only;
    minos 11.0 (arm64) / 10.15 (x64);
  - linux: glibc only (`libc`, `libm`, `libdl`, `libpthread`, `librt`, `libutil`, `libgcc_s`). No Homebrew, no host
    Python.
- **Card space** (whole `python/` tree): 407,844,958 B (≈ 389 MiB) for all five platforms. With Node's 667 MiB the
  runtimes need **≈ 1.03 GiB of the 32 GB card**.
- **Wheels/dependencies:** none. Armor's Python consumers (sqlmap, ssh-audit) are standard library only, so there is
  nothing to pin or hash.
- **Licence:** `needs-owner-decision`, evidence `python/lib/python3.15/LICENSE.txt` (b0e25a78…; win-x64 `python/LICENSE.txt` e745807d…).
- **python win-x64:** two runs.
  - The first was stopped by the gate's own disk guard (`only 3.4 GiB free (< 5)`; leftover test temp dirs from other
    suite runs, since removed by the lead).
  - The retry completed. Both runs hit a **Ghidra JVM out-of-memory on `DLLs/libcrypto-3-x64.dll`** (7.9 MB).
  - It was not retried with a larger heap, so as not to raise risk on this 8 GB host. It is recorded as
    `unscanned-engine-error` plus static partial, which never passes.
  - `python315.dll` (7.3 MB) was analysed by Ghidra. `python.exe` links `python315.dll`, `VCRUNTIME140.dll` (pbs documents
    bundling it in the tree; not re-checked here) and the Windows UCRT/kernel32 only.
- During the python darwin-arm64 run, another job held the heavy lock concurrently for about 65 s (07:19:46–07:20:51),
  after the shared lock wrapper's stale-lock bug, which the lead has since fixed. One Ghidra scan (libtcl9.0.dylib,
  critical) fell in that window. It did not time out, and its verdict class matches the earlier 3.13 gate.

## 4. Host selector (card)

The card layout adds `runtimes/node/<os>-<arch>/` and `runtimes/python/<os>-<arch>/` for `darwin-arm64`, `darwin-x64`,
`linux-x64`, `linux-arm64` and `windows-x64`. A `windows-arm64` row is always `not-built`.

- **Manifest.** Every kind × platform gets one signed manifest row `runtime:<kind>:<id>` with status `admitted`,
  `quarantined-awaiting-ack` or `not-built`, the gate's exact reason, and what the owner must do.
- **Staging.** `card-manifest.mjs assemble --runtime node:<id>=<archive>` copies a runtime **only if**
  `packagingAdmission` admits it. The archive's sha256 must also equal the gated artifact. Extraction runs in the gate
  sandbox. Symlinks are stored as bytes, because FAT32 and exFAT hold none. `FILES.sha256` lists every file, and its
  own sha256, file count and total size go into the signed row.
- **`./start runtimes`** (also part of `check`):
  - picks exactly `runtime:{node,python}:$H_OS-$H_ARCH`;
  - verifies `FILES.sha256` against the signed row, then every file;
  - on any other status, prints *Why* / *What is needed* and states that it never falls back to host Node, host Python
    or Homebrew;
  - exits 67 when Node is not available. Python is optional, because only LB tools need it.
- **Verifier bootstrap (new).** The card's Ed25519 check needed an OpenSSL ≥ 1.1.1, and **stock macOS ships LibreSSL
  3.3.6 without Ed25519**. The card's `start` even probed `/opt/homebrew/bin/openssl`, so on a Mac the card depended on
  Homebrew. Now:
  - `assemble` stamps `PINNED_RUNTIME_VERIFIERS` (`<id>=<sha256 of the admitted runtimes/node/<id>/bin/node>`) into
    `start`, beside the pinned key;
  - with no usable openssl, `start` hashes that file with the host's `/usr/bin/shasum` (stock) or `sha256sum`;
  - it then runs the known-answer test (accept good, reject wrong) and verifies the manifest with it;
  - a swapped binary is refused before it runs (72). With no pin, it refuses (68) and says so.

  Since nothing is admitted, **no card can pin one today**.

### Selector tests

All run on disposable images only; the real SD card was never touched.

- **`test/card-runtimes.test.mjs` (5/5 pass):**
  - the real gate state gives 12 rows, each `quarantined-awaiting-ack` or `not-built` with reasons;
  - staging a quarantined runtime is refused and nothing is copied;
  - today's card: `./start runtimes` → 67, never mentions host node/python;
  - a TEST-admitted pair is selected and every file verified (FILES.sha256, signed row; symlinks stored as bytes);
  - a tampered runtime file → 72, and a tampered FILES list → 72;
  - staging refuses non-gated archive bytes, unknown platforms and the no-owner-key case;
  - LibreSSL-only host: the pinned card Node verifies the manifest; a forged manifest → 65 through it; a swapped runtime
    → 72; no pin → 68.
- **`test/card-v2.test.mjs` 17/17**, **`runtime-admission.test.mjs` 7/7**, **`runtime-gate.test.mjs` 3/3**,
  **`node-runtime.test.mjs` 4/4**, **`owner-ack.test.mjs` 6/6**, **`scan-calibration.test.mjs` 87/87**, **`lb-supply-gate.test.mjs` 18 pass, 1 skip (needs `LB_SUPPLY_OPENPGP_MODULE`), 1 todo, 0 fail.** All ran under the keychain
  tripwire with the fake `security` first on PATH.
- **FAT32 image** (`test/release/portable-runtimes-fat32.mjs`, 64 MB `MS-DOS FAT32` image, msdos mount). Evidence is
  in `fat32-selector-mac.json`, all expected:

| Scenario | Exit | Result |
|---|---|---|
| this Mac, card A (real gate state) | 67 | node 26.13.1 / python 3.15.2 `quarantined-awaiting-ack` with exact reasons; "never falls back … Homebrew" |
| this Mac, card B (TEST-admitted fixture) | 0 | node and python for darwin-arm64 selected; all files sha256-verified |
| no-homebrew sandbox: `node`, `python3`, `/usr/bin/python3`, `/opt/homebrew/bin/node` | 1 | all absent or denied |
| no-homebrew sandbox, card A | 68 | **no Ed25519 verifier**: LibreSSL 3.3.6 has none, Homebrew openssl is hidden, and no admitted card Node is pinned |
| no-homebrew sandbox, card B (TEST wrapper around a Homebrew node) | 70 | "the card's verified Node runtime … does not run on this host": the Homebrew-dependent runtime fails exactly as the bundled one did |

- **Linux containers (linux-arm64 detection)**, run through heavy-run.sh. They used the same FAT32 image, bind-mounted
  read-only into `docker run --network none`. Evidence is in `fat32-selector-mac-and-linux-arm64.json`; all 7
  scenarios were as expected:

| Scenario | Exit | Result |
|---|---|---|
| artex (Debian 12, OpenSSL 3.0.22, host `/usr/local/bin/node` present) | 67 | host identified as `linux-arm64`; node 26.13.1 / python 3.15.2 linux-arm64 `quarantined-awaiting-ack` with reasons; the host's `/usr/local/bin/node` was **not** used |
| postgres:16-alpine (no openssl, node or python) | 68 | no Ed25519 verifier on `linux-arm64`, and no admitted card Node is pinned |

**Consequence today:** with Homebrew unavailable, no Mac can verify a card at all until a Node runtime is admitted and
pinned. Linux hosts need a distribution openssl, and minimal images lack one.

## 5. Mobile (plan only: no phone tests, no claims)

- **Android.** Apps install only from Play or with the owner's explicit side-load permission. Storage is mounted
  `noexec`, so code on removable or shared storage cannot be executed, and apps see the card only through the Storage
  Access Framework after the owner grants a folder. So:
  - a companion app (Kotlin) would read the card's signed manifest and session evidence via SAF and verify Ed25519 with
    platform crypto;
  - it would carry no Node or Python from the card, because any runtime must be inside the APK (e.g. Node via
    nodejs-mobile, Python via Chaquopy/BeeWare);
  - each such runtime would be a new supply-chain decision of its own;
  - W^X and the targetSdk exec restrictions (API 29+) forbid executing downloaded or extracted binaries from app data.
- **iOS/iPadOS.** There is no execution from external storage and no JIT or downloaded code (App Store Review 2.5.2).
  Interpreters must be embedded in the app and may run only bundled code. A companion app (App Store or TestFlight)
  could open the card via the Files document picker and read and verify evidence. It cannot run the desktop packages or
  these runtimes.
- The card's manifest already marks `android-arm64` and `ios-arm64` as `not-built` with these reasons, and `start`
  refuses on Android.

## 6. Owner actions (exact)

Nothing below was done by an agent. No owner key exists, and none was created.

1. **Owner key** (once): `node littlebrother/supply/owner-ack.mjs keygen --private <owner-only path>`. Review, then
   install the printed `.pub.pem` as `littlebrother/supply/owner-ack-key.pub.pem` and commit it. Only the owner does this.
2. **Partial-scan policy** (owner decision). `bin/node` (all 5 platforms) and `bin/python3.15` / `libpython3.15`
   (python, 4 platforms) carry `verdict:unscanned-engine-error` plus a static partial. Either:
   - run the full Ghidra scan on a host with more memory and re-gate; or
   - decide that acknowledging those rows (which the drafts list) is acceptable.

   The gate never turns a partial into a pass.
3. **Licence decisions.** The records say `needs-owner-decision` with LICENSE evidence. Admission requires the owner
   to record `yes` (node: the aggregate LICENSE incl. its GPL-mentioning section; python: PSF + bundled notices, and
   certifi MPL-2.0 if pip ships).
4. **Acknowledgements.** The unsigned drafts are already generated by the owner-ack tool in
   `littlebrother/supply/drafts-2026-11-18/`:
   - node: 57 / 57 / 56 / 56 / 56 findings;
   - python: 740 / 763 / 746 / 792 / 616 (win-x64).

   For each `<tool> <platform>`:
   ```
   node littlebrother/supply/owner-ack.mjs draft-ack --tool node --platform darwin-arm64 --out node-darwin-arm64.ack.json   # (or use the draft)
   node littlebrother/supply/owner-ack.mjs sign --draft node-darwin-arm64.ack.json --private <owner key> --by "<owner>" --statement "<what was reviewed>" --out node-darwin-arm64.ack.signed.json
   node littlebrother/supply/owner-ack.mjs apply --tool node --platform darwin-arm64 --ack node-darwin-arm64.ack.signed.json
   node littlebrother/supply/owner-ack.mjs draft-admission --tool node --platform darwin-arm64 --out node-darwin-arm64.adm.json   # after licence 'yes'
   node littlebrother/supply/owner-ack.mjs sign --draft node-darwin-arm64.adm.json --private <owner key> --by "<owner>" --statement "<…>" --out node-darwin-arm64.adm.signed.json
   node littlebrother/supply/owner-ack.mjs apply --tool node --platform darwin-arm64 --admission node-darwin-arm64.adm.signed.json
   node littlebrother/supply/owner-ack.mjs status --tool node --platform darwin-arm64
   ```
   The drafts' `draft-admission` currently refuses (`LICENCE_NOT_CLEARED`) until step 3.
5. **Then (agent work, after admission):**
   - re-download the exact gated archives, whose sha256 values are in the inventory;
   - `SCRIPTURE_NODE_DIST=<extracted node-v26.13.1-darwin-arm64> sh mac/build-native-app.sh …` (release build; the
     Mach-O check must pass);
   - run the official node in `no-homebrew.sb`;
   - `card-manifest.mjs assemble --runtime node:<id>=<archive> --runtime python:<id>=<archive>`;
   - rerun the FAT32/Docker selector evidence;
   - behavioural check of sqlmap/ssh-audit on CPython 3.15.

   Plus: a full Ghidra scan of `libcrypto-3-x64.dll` on a larger host (or acknowledge it under the partial policy),
   and consider gating the python.org Windows embeddable zip as the official alternative.
