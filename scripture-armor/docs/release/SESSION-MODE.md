# Card session mode

This page describes the portable Scripture Armor session on a card (layout v2, branch `build/armor-portable-session`).
The sequence is: connect the card, identify the host, select the matching build, verify it, launch it, work inside a
session, end the session, and disconnect the card.

Armor does not bind itself to the host, does not install itself, and leaves no service behind. It cleans up its own
processes and temp files. It never touches the host's logs.

A session is **not** traceless. [`card/SESSION-TRACES.txt`](../../card/SESSION-TRACES.txt) lists, with measurements,
what the host still records. Platform coverage is in [PLATFORM-SUPPORT.md](PLATFORM-SUPPORT.md).

## Card layout v2

```
<card>/ScriptureArmor/start                 POSIX sh entry (macOS, Linux) — verifier key pinned inside
<card>/ScriptureArmor/start.cmd             Windows: explains what is needed (no Windows build)
<card>/ScriptureArmor/START-HERE.txt        per-OS user steps
<card>/ScriptureArmor/SESSION-TRACES.txt    what a session can still leave on a host
<card>/ScriptureArmor/host-capabilities.mjs deep probe, run with the verified runtime
<card>/ScriptureArmor/manifest.json/.sig    signed package list (Ed25519)
<card>/ScriptureArmor/platform/<os>-<arch>/<package>      one folder per platform
<card>/ScriptureArmor/platform/SHA256SUMS   feeds the v1 loader (backward compatibility)
<card>/ScriptureArmor/armor, README-v1.txt  the v1 loader, unchanged
<card>/ScriptureArmor/portable/CARD-ID      binds the portable data to this card's signed manifest
<card>/ScriptureArmor/portable/identity/    the session identity (Armor identity dir: keys, logs, incidents)
<card>/ScriptureArmor/portable/sessions/<id>/  session.json, capabilities.json, evidence/NNN-*.txt, end.json
<card>/ScriptureArmor/portable/ACTIVE-SESSION  present only while a session is open
<card>/Kingmaker/<install id>/armor-palace/    the librarian's palace — same path as before (unchanged)
```

The palace stays exactly where the librarian and Kingmaker expect it. `host-capabilities.mjs` reports it, and the
sudden-removal test ran the librarian on a card that has both the palace and `ScriptureArmor/portable/` side by side.

Build a card with `node card/card-manifest.mjs keygen|assemble|sign|verify` (see that file's header).

## Commands

| Command | What it does |
|---|---|
| `./start check` | Runs the host probe, verifies the signature and the package sha256 and size, and selects a package. Writes nothing and works on a read-only card. |
| `./start begin [--label L]` | Runs `check`, then creates the runtime dir (`mktemp -d /private/tmp/armor.XXXXXXXX`, 0700). Attaches the package read-only there (`-nobrowse -mountpoint`, not in `/Volumes`). Writes `CARD-ID`, the session folder and `ACTIVE-SESSION` to the card. Probes capabilities and starts the session watchdog. |
| `./start identity` | Creates the portable identity on the card, or shows it if it already exists. |
| `./start protect` | Starts the protection daemon. Allowed only if the package has `session-runtime-dir` and the host is tier ≥ 2. |
| `./start scan /abs/file` | Scans the file the owner names. The result is saved as evidence. |
| `./start incidents` | Collects and lists incidents, then shows a redacted export **preview**. Nothing is saved or sent. |
| `./start status` | Runs the `status` group: protection status, log-chain verification, Little Brother access, incidents. |
| `./start scope` | Lists the owner-approved signed assessment scopes held by the portable identity. |
| `./start tools …` | Runs Armor's tool-call dispatcher inside the session. |
| `./start end` | Stops every Armor process of the session, detaches the package (including an orphaned device), removes the runtime dir, writes `end.json` and removes `ACTIVE-SESSION`. Prints how to eject the card. |
| `./start recover` | Closes a session that was not ended. On the same host with its runtime dir still present, it does a normal `end`. Otherwise it records the session as interrupted and states what may remain on the other host. |

Every in-session command re-verifies the manifest signature. The tier measured at `begin` stands for the rest of the
session.

Exit codes:

| Code | Meaning |
|---|---|
| 64 | usage, or a session is open or unfinished |
| 65 | signature or manifest problem |
| 66 | missing file |
| 67 | incompatible host or package |
| 68 | no Ed25519 verifier |
| 69 | card is read-only |
| 70 | launch failure |
| 71 | wrong card or wrong host |
| 72 | sha256 or size mismatch |

### Where things live during a session

- **On the card:** identity, keys, `vaultd.log`, the incident store and all evidence.
- **On the host, in the runtime dir:**
  - `r/`: the daemon's requester and owner sockets, the owner token and the dispatcher's pid file. They are moved
    there by `ARMOR_RUNTIME_DIR` in `daemon-transport.mjs`, which requires an absolute, non-symlink directory owned by
    the user with mode 0700.
  - `home/`: Armor's `HOME`, so any default path lands in the session and never in the host's `~/.scripture-armor`.
  - `tmp/`: `TMPDIR`.
  - `m/`: the package mount.
  - `watchdog.sh`.
- **Why the sockets are on the host:** FAT32 cannot hold Unix sockets (`listen()` returns ENOTSUP, measured). The
  owner token should not persist on a card that leaves with the owner.
- **Changes in this branch:**
  - The dispatcher's `incidents.list` and `incidents.export_preview` now pass the identity dir. Before, they read the
    host's default store.
  - With `ARMOR_RUNTIME_DIR` unset, the layout is exactly as before.

### Session watchdog

`begin` starts a small `sh` loop from the runtime dir. If `ACTIVE-SESSION` disappears for about 3 s (the card was
pulled), the watchdog:
1. sends TERM, then KILL, to the session's processes;
2. force-detaches the package and any orphaned disk device;
3. removes the runtime dir;
4. exits.

It writes nothing else. `end` stops it like any other session process.

This matters because `vaultd` does **not** exit by itself when its identity dir vanishes. K1 measured the daemon still
running after the card was pulled.

### Scoped work

- **Remote work against an authorized link:** the scope is an lb-scope record. The owner approves it, it is signed by
  the portable identity's device key, it expires, and it lists exact origins (`lb-scope.mjs`). Nothing else widens it.
- **A file:** it is assessed with `./start scan /absolute/path`. There is no signed scope record for files in this
  build; the owner naming the path is the authorization.
- **Little Brother** (active assessment) stays refused without an entitlement and an admitted toolkit. Every toolkit
  tool is quarantined. Under the keychain tripwire, `lb.access` returned exit 5: `lb-host` refuses module-loading
  flags, and the tripwire is loaded through `NODE_OPTIONS`. Either way, it is refused.

## Tests and measurements (2026-11-17)

**Device:**
- Mac15,3 (MacBook Air, Apple M3, 8 cores, 8 GiB), macOS 26.6.2 (25G83), Homebrew OpenSSL 4.0.3.
- Second host: Docker Desktop 29.6.1's Linux VM (linux-arm64, kernel 6.12.76-linuxkit, 3918 MiB visible).
- Disposable "MS-DOS FAT32" (MBR) disk images:
  - 700 MB `ARMORE2E` with a copy of `ScriptureArmor-1.2.4-763f6e8-UNSIGNED.dmg`;
  - 200 MB `ARMORE2B` with the 31 MB session build;
  - 96 MB `ARMORPAL` for the palace.
- macOS mounted the images as `msdos (fskit), noowners`.
- **A disk image measures this Mac's SSD, not an SD card reader.** Real card numbers will be slower, especially
  writes.
- Keys: generated in the test and labelled `TEST KEY — NOT PRODUCTION`. Data: synthetic only. The real card was not
  touched.

All runs used `NODE_OPTIONS=--import=…/keychain-tripwire.mjs` with the fake `security` first on `PATH`. The tripwire
never fired.

| Suite | Result |
|---|---|
| `node --test test/card-v2.test.mjs` | 17/17 |
| `npm test` (includes card-v2) | 279 pass, 0 fail, 2 skip, 1 todo (282) + the legacy harness, "ALL TESTS PASSED" |
| `npm run test:vault` | 58/58 |
| `test/release/card-session-e2e.sh ALMBKFP` | 130 checks ok, 0 FAIL (re-run of A, B, K and F after the `main()` fix: 113 ok, 0 FAIL) |
| palace-removal driver | 3/3 kill points recovered |

### Flow results (e2e)

| Step | 763f6e8 card (A) | session-build card (B) |
|---|---|---|
| copy package to card | 487 MB in 1.42 s | (copied by assemble) |
| assemble + sign | 5.0 s | 4.9 s |
| `check`, freshly re-inserted card | 2.54 s | 1.91 s |
| `begin`, cold | 3.01 s, peak RSS 133 MiB | 2.60 s, 133 MiB |
| `begin`, warm (second session) | 2.94 s | 2.54 s |
| `identity` | 0.37 s, 55 MiB | 0.43 s, 55 MiB |
| `protect` | refused, exit 67: no `session-runtime-dir` | 0.75 s, 57 MiB; vaultd RSS about 45–58 MiB |
| `scan` synthetic suspicious JS | 0.35 s, 54 MiB (`src-eval-call` high, among others) | 0.36 s |
| `scan` 64 MiB synthetic source | 1.64 s, 313 MiB peak | 1.64 s, 313 MiB |
| `incidents` (collect, list, export preview) | 0.42 s | 0.44 s; 0 incidents, preview says so |
| `status` | 0.50 s | 0.46 s; protection.status ok |
| `end` | 0.81 s | 0.99 s; daemon stopped |

How to read the timings:
- `check` and `begin` include 1 s of `openssl speed` and about 0.3 s of `system_profiler`.
- The 763f6e8 sha256 runs at about 300+ MB/s from the image file in the page cache.
- An earlier run measured 11.5 s for the first `end` of the 763f6e8 session. The package detach was slow; later ends
  took 0.6–0.9 s.

Throughput:
- The source-lane scan ran at about 60 MB/s on 16 MiB.
- The 64 MiB run includes process start: 64 MiB in about 1.3 s.

**Linux host (L):** the card was mounted on the Mac and bind-mounted into the container with `--network none` and the
user's uid.
- Stock Kali, which has no openssl: exit 68, "no Ed25519 verifier", and it lists what is needed.
- Void Linux (`searxng` image, OpenSSL 3.6.5): the signature verified. It identified Linux arm64 at tier 1, because
  the VM has 3.9 GiB. It refused `linux-arm64: not-built` with exit 67, listed every package's status, and did not run
  the darwin build.
- The card's portable data was byte-identical afterwards. The card showed up as `fakeowner`, which is Docker's file
  sharing, not a block device.

**Back on the Mac (M):** the same portable identity loaded ("identity loaded"), and status and end were ok. The card now
held 3 sessions.

The FAT check after M reported the volume **left marked dirty**. M's disconnect falls back to `hdiutil detach -force`
when a normal detach fails. That fallback is the likely cause, after Docker's file sharing had held the volume during
L; this is not confirmed. `fsck_msdos -n` found no other damage. Every other `fsck_msdos -n` run in the e2e exited 0
with no errors.

### Refusals on the FAT32 card (F, and the unit tests)

| Case | Exit | Message (abridged) |
|---|---|---|
| tampered manifest | 65 | signature does NOT verify against the pinned key |
| unsigned manifest (no `.sig`) | 65 | manifest.sig is missing |
| truncated signature | 65 | not a 64-byte Ed25519 signature |
| forged signature (another key) | 65 | signed by a different key |
| missing package | 66 | listed but missing; exact file, sha256 and size to restore; nothing will be downloaded |
| damaged package (byte flip or size change) | 72 | sha256 or size does not match the signed manifest |
| wrong architecture (card has only darwin-x64) | 67 | darwin-arm64 is "not-built"; will not run another platform's build |
| wrong card (portable data from another card) | 71 | belongs to card X, manifest is card Y |
| no verifier (`ARMOR_OPENSSL=/usr/bin/openssl`, LibreSSL 3.3.6) | 68 | lists the candidate and what is needed |
| fake `openssl` that accepts everything | 68 | ACCEPTS A WRONG SIGNATURE (not used) |
| read-only card (`hdiutil attach -readonly`) | 69 on `begin` | `check` still 0 |
| changed `host-capabilities.mjs` | 72 | does not match the signed manifest |
| missing host libraries, higher tier, quarantine attribute | 67 | names the libraries, the tier, and the owner's `xattr -d` command |
| unstamped template `start` | 68 | never stamped |
| v1 card given to `start` | 65 | explains the v1 layout and `./armor load` |
| v1 loader `./armor load` on a v2 card | — | finds `platform/darwin-arm64/…` via SHA256SUMS, checks its sha256, refuses a damaged one |

### Sudden removal (`hdiutil detach -force`)

For every kill point the e2e checked the following:
- what was left 9 s later;
- that nothing appeared at `/Volumes/<card>` on the internal disk;
- `fsck_msdos -n` on the raw device;
- that every JSON file under `portable/` parses;
- that `begin` refuses the unfinished session with exit 64;
- that `recover` closes it;
- a fresh `begin`, `identity` and `end`.

Armor's own stores are JSON, not SQLite. SQLite exists only in the palace.

| Kill point | Observed |
|---|---|
| K1: daemon running, writing its log to the card | vaultd still running at removal. The watchdog stopped it and removed the runtime dir and package. fsck clean, JSON ok, recover ok, the identity reloaded. |
| K2: in the middle of a 64 MiB scan | the scan was killed (exit 137, by the watchdog). Its partial evidence file remains without an `# exit` line. Everything else as K1. |
| K3: in the middle of `begin` on the 487 MB package | First run (before the fix below): `begin` ended **silently with exit 0**. Re-run after the fix: `begin` refused visibly (exit 66, the package vanished with the card; `die` now also says the card itself is gone). No session was started, no runtime dir was left, and fsck was clean. |
| K4: idle session, package attached from the card | the package device stayed attached with no volume ("orphaned"). The watchdog and `end` now detach it by image path; before that change this check failed. Then as K1. |

**Fix found by K3:** the shell reads `start` from the card line by line. Pulling the card made it hit end-of-file and
exit 0 partway through. The script now runs inside `main()`, which is parsed before it runs. A unit test truncates
`start` while it is running: the new script completes, and the old one fails the test (verified).

**Librarian ingest (P), via `test/release/card-palace-removal.drive.ts`:** the store is
`Kingmaker/<id>/armor-palace/sqlite/solomon.db` on the FAT32 image, beside `ScriptureArmor/portable/`. There were 60
synthetic sources, a baseline ingest, then three kill points:

| Kill point | Records appended at kill | Daemon reported | Store on card after re-insert | `integrity_check` (copy) | Recovery |
|---|---|---|---|---|---|
| early | 2 | card missing, restart required, writes refused | db + `-wal` + `-shm` | ok | restarted: ingest re-recorded the 58 unfinished files; status read-write, store single-file again |
| mid | 12 | same | db + `-wal` + `-shm` | ok | 56 re-recorded |
| late | 29 | same | db + `-wal` + `-shm` | ok | 50 re-recorded |

In every case nothing was created at the mount path on the internal disk, and `fsck_msdos -n` exited 0. The
librarian's peak RSS was 119 MiB.

### What remained after sessions

See `SESSION-TRACES.txt` for the full list.

Nothing of Armor's own remained after `end`, `recover` or a watchdog cleanup: no runtime dir, no process, no attached
image. The host Armor stores were not touched (mtime unchanged).

The host recorded the following:
- **Unified log:** about 80 lines naming the card, from Finder, storagekitd, Image Capture and the Simulator host,
  plus about 1,750 lines from disk-image and disk-arbitration services in the test window.
- **On the card:** `.fseventsd/`, and `._<package>.dmg` holding `com.apple.diskimages.recentcksum`.
- **Shell history and crash reports:** none from the test, which ran non-interactive shells. A person typing in
  Terminal adds history lines.

## Untested and open

- **Hardware and platforms:**
  - No real SD card or SD reader; all numbers come from disk images on the SSD.
  - No Intel Mac.
  - No real Linux machine: only a container, with the card via file sharing.
  - No Windows: `start.cmd` never ran.
  - No Android or iOS device; the companion apps are not built.
  - No other macOS versions.
- **Packages:**
  - No Linux or Windows package: the Node runtime is not admitted by the gate.
  - The darwin packages are TEST builds: unsigned, not notarized, non-portable (they need 21 Homebrew libraries).
- **Verifier:** a stock Mac cannot verify the card. LibreSSL has no Ed25519, so the owner needs an OpenSSL 1.1.1+
  command line.
- **Trust root:**
  - The verifier key lives in `start` on the card. A complete card replacement is not detected unless the owner
    compares the printed fingerprint with a copy kept elsewhere.
  - The production key is the owner's decision.
- **Possible improvements, not done:**
  - Adding `hdiutil -noverify` would avoid DiskImages writing `recentcksum` to the card; Armor's sha256 is the
    stronger check.
  - vaultd could exit by itself when its identity dir disappears. The watchdog covers this in about 6 s.
- **Not exercised:**
  - Binary analysis with the 763f6e8 package's Ghidra: the probe enabled it ("enabled here: identity,scan,binary-analysis,incidents"), but no binary was scanned.
  - The firewall, which is never available from a session.
  - Little Brother runs, which are refused.
  - An incident export with real incidents. The scan CLI does not record incidents, so the preview was empty.
- **FAT32:** it has no permissions. Anyone holding the card can read the portable identity's files. Keys in the vault
  stay encrypted, but the identity's signing keys are files.
