# Scripture Armor on a card: platform support

Status of 2026-11-17, branch `build/armor-portable-session`. This page covers the card entry points (`card/start`,
`card/start.cmd`), the packages a card can carry, and what each operating system lets a user do with removable media.
Session behaviour is in [SESSION-MODE.md](SESSION-MODE.md).

**Labels used below**
- **built-and-tested**: the code exists and ran on that platform in this pass.
- **built-untested**: the code exists, but it never ran on that platform.
- **plan-only**: there is no code, only the flow and the blocker.

Nothing on any platform starts automatically when a card is inserted. Every flow below begins with a user action that
the operating system requires: opening a terminal, double-clicking a file, or installing and opening an app.

## Summary

| Host | Entry point | Package on the card | Status | Blocker |
|---|---|---|---|---|
| macOS, Apple silicon (arm64) | `start` (POSIX sh) | `platform/darwin-arm64/*.dmg` | **built-and-tested** with two TEST builds: 763f6e8 (unsigned candidate) and the session build of this branch | builds are unsigned, not notarized and not portable (see below) |
| macOS, Intel (x64) | `start` | none (`not-built`) | entry built-untested on x64; package plan-only | no admitted x64 Node runtime; no x64 build |
| Linux arm64 | `start` | none (`not-built`) | entry **built-and-tested** in Docker Desktop's Linux VM: it identifies the host and refuses to run, explaining why; package plan-only | runtime not admitted; no Linux launch path (`tar` package kind) |
| Linux x64 | `start` | none (`not-built`) | entry built-untested; package plan-only | same as Linux arm64 |
| Windows x64 / arm64 | `start.cmd` (explains only) | none (`not-built`) | explainer built-untested; package plan-only | runtime not admitted; no Windows build; no Windows session launcher |
| Android | none (companion app) | none (`not-built`) | plan-only | the companion app is not built |
| iOS / iPadOS | none (companion app) | none (`not-built`) | plan-only | the companion app is not built |
| Closed systems (Toast POS, kiosks, payment terminals, consoles) | — | — | **unsupported** | see below |

The signed manifest lists every row. Each row has a status: `verified` (present on the card, with its sha256 and size
signed), `quarantined-not-shipped` (held by the supply-chain gate, not on the card) or `not-built`. Each row also
carries the exact `reason` and `needs`, which the entry points print. Little Brother's darwin-arm64 toolkit is listed as
`quarantined-not-shipped`.

## How a host is identified and a package selected (macOS and Linux)

`start` runs with no Node and no installed tools beyond a POSIX shell and the host's `openssl`.

**1. Host.** It records:
- OS and version (`sw_vers` or `/etc/os-release`) and the kernel;
- CPU architecture (`uname -m`, normalised to arm64 / x64; under Rosetta it reports the arm64 hardware);
- model, CPU, cores, RAM (the cgroup limit when one is lower), GPU;
- free space in the host temp dir and on the card;
- the card's filesystem and mount options, and whether the card is writable (a probe file);
- whether the account is admin-capable (it never elevates);
- Gatekeeper status (`spctl --status`, read-only).

**2. Verifier, first.** It looks for an `openssl` with working Ed25519, in this order:
- `$ARMOR_OPENSSL`, which, when set, is the only verifier tried;
- `openssl` on `PATH`;
- `/usr/bin`, `/opt/homebrew/bin`, `/usr/local/bin`.

Each candidate must pass a known-answer self-test against the key pinned in `start`: a good signature verifies and a
wrong one is rejected. A fake `openssl` that accepts everything is refused (tested).

The manifest's signature is then checked against that pinned key. The manifest never supplies its own key. If no
candidate works, `start` refuses and lists each candidate with its version and why it failed. Measured:
- macOS 26.6.2's own `/usr/bin/openssl` is LibreSSL 3.3.6 with no Ed25519, so it is refused. A stock Mac therefore
  cannot verify a card until the owner installs an OpenSSL 1.1.1+ command line.
- The tested Mac verified with Homebrew's OpenSSL 4.0.3.

**3. Tier.** It measures `openssl speed sha256` for 1 s on one core, then combines that with RAM, cores and free temp
space:

| Tier | Requires | Enables |
|---|---|---|
| 0 | below tier 1 | nothing runs |
| 1 basic | ≥ 2 GiB RAM, ≥ 256 MiB free temp | identity, scan (source rules), incidents, status |
| 2 standard | tier 1 + ≥ 4 GiB RAM, ≥ 2 cores, sha256 ≥ 200 MB/s | + protection daemon |
| 3 full | tier 2 + ≥ 8000 MiB RAM, ≥ 4 cores, sha256 ≥ 1000 MB/s, ≥ 2 GiB free temp | + binary analysis, if the package carries Ghidra |

The test Mac (Mac15,3, Apple M3, 8 cores, 8 GiB) measured 2826–2908 MB/s and reached tier 3.

`host-capabilities.mjs` then runs under the verified runtime and refines the result per capability. It measures
in-process sha256, process spawn time, card write+fsync and read-back, and Unix sockets in the runtime dir and on the
card. It also reads the GPU and checks for the palace. Each capability is enabled only when both the host and the
package support it, and each decision is recorded with its reason in the session's `capabilities.json`.

**4. Selection.**
- Only the row whose id equals the host's `<os>-<arch>` is considered. Its status must be `verified`.
- The package's tier, host-library needs and quarantine attribute must all fit this host.
- Then its size and sha256 must match the signed manifest. Only then is it launched.
- It never falls back to another platform's build and never downloads anything (the Linux test ran with
  `--network none`).

## Per platform

### macOS, Apple silicon: built-and-tested

User steps:
1. Insert the card. macOS mounts it. Nothing runs.
2. Open Terminal yourself.
3. Run `"/Volumes/<card>/ScriptureArmor/start" check`, then `… begin`.
4. Use `./start identity | protect | scan /abs/file | incidents | status | scope` as needed.
5. Run `./start end`.
6. Eject the card in Finder (or `diskutil eject "/Volumes/<card>"`) and remove it.

No admin rights are requested or used.

OS-enforced limits and what `start` does about them:
- **Gatekeeper.** The test builds are unsigned and not notarized. If the package carries `com.apple.quarantine` (it was
  downloaded), `start` stops. It prints the single `xattr -d` command the owner would run on that exact file, and never
  runs it itself (tested). A card filled from a local build carries no quarantine attribute.
- **Removable media and FAT32.**
  - FAT32 has no Unix permissions. On macOS 26 (msdos via fskit) every file shows as `rwx------` for the mounting user,
    and anyone holding the card can read it.
  - FAT32 cannot hold Unix sockets: `listen()` there returns ENOTSUP (measured). This is why the daemon's endpoints
    move to the host runtime dir.
- **Non-portable runtime.** Both TEST builds bundle a Node that loads 21 libraries from `/opt/homebrew/opt/…`
  (`BUNDLE.json` records `portable:false, releaseEligible:false`). The manifest lists them, and `start` refuses on a
  Mac that lacks any of them, naming each one (tested with a synthetic missing library). A release build must bundle
  a self-contained runtime.
- **Firewall.** It changes host network settings and needs an installed, admin-approved service, so it is never part
  of a card session.

Capability tier: the test Mac reached tier 3. With the 763f6e8 build (which carries Ghidra), the probe enables binary
analysis, but no binary was scanned in this pass. The session build has no Ghidra, so it stays off there.

Package status:
- **763f6e8 DMG (487 MB):** everything except `protect` works from the card. Its daemon keeps its sockets inside the
  identity dir, which is on the card, so `start` refuses `protect` with that reason.
- **Session build of this branch (31 MB DMG, built with `build-standalone.mjs --flavor small` at 7b3de40):** it carries
  `ARMOR_RUNTIME_DIR` support, so `protect` runs.

### macOS, Intel: entry built-untested, package plan-only

`start` is the same script. On x64 it would select the `darwin-x64` row, which is `not-built`, and refuse. What is
needed:
- an admitted `node-v26.4.0-darwin-x64` runtime (see "Admitting a runtime");
- an x64 build tested on an Intel Mac;
- the manifest re-signed.

### Linux: entry built-and-tested (arm64, in a container), package plan-only

User steps:
1. Mount the card (the desktop usually does this).
2. Open a terminal.
3. Run `sh /media/<user>/<card>/ScriptureArmor/start check`. Use `sh …`, because many desktops mount removable media
   `noexec`.

No root is needed. The script never uses sudo.

Tested in Docker Desktop's Linux VM (linux-arm64). The FAT32 card image was mounted on the Mac and bind-mounted into
the container, so the container sees it through Docker's file sharing, not as a block device. Results:
- In a stock Kali container with no `openssl`, it refuses with exit 68, "no Ed25519 verifier", and says what is
  needed.
- In a container that has OpenSSL ≥ 1.1.1, it verifies the signature, identifies `linux-arm64`, refuses the
  `not-built` package with exit 67, and prints the reason and needs. It does not run the darwin build.
- The card's portable data is byte-identical before and after.

The exact images and numbers are in SESSION-MODE.md.

What is needed for a Linux package:
- an admitted `node-v26.4.0-linux-<arch>` runtime;
- a Linux build;
- a Linux launch path in `start` (package kind `tar`, extracted into the session runtime dir, which must not be
  `noexec`). It is not written.
- the manifest re-signed.

Linux distributions also differ in their vfat mount options (`uid`, `umask`, `noexec`). `start` reads them from
`/proc/mounts` and records them.

### Windows: explainer built-untested, package plan-only

User steps: open the card in File Explorer and double-click `start.cmd`. Windows disables AutoRun for removable drives,
so it never starts by itself.

`start.cmd` reports:
- the Windows version and CPU architecture (`PROCESSOR_ARCHITECTURE` and `PROCESSOR_ARCHITEW6432`);
- the manifest row for `windows-<arch>`. It reads that row WITHOUT verification and says so: stock Windows has no
  Ed25519 command-line verifier, since `certutil` does not verify Ed25519.

It then refuses with exit 67 and lists what is needed:
- an admitted `node-v26.4.0-win-<arch>` runtime;
- a Windows build;
- a Windows session launcher. The daemon uses named pipes, and `vaultd` refuses to serve an identity store outside the
  user profile on win32, so a card identity needs a design decision.
- a verifier strategy.

The file has CRLF line endings. It was never run on Windows.

### Android: plan-only (companion app, not built)

Android does not execute programs from removable storage, and an SD card or USB drive is mounted without execute
permission for apps. The flow would be:
1. The owner installs the Scripture Armor companion app, from Play or by side-loading. That is an explicit install the
   owner approves.
2. The owner opens it and taps "Open card".
3. The owner grants the `ScriptureArmor` folder through the system folder picker (Storage Access Framework).
4. The app verifies the signed manifest with its own code and works on `portable/` data only.

Capability tier: it would be limited to what the app implements. No `vaultd` or desktop package runs on Android.

Blocker: the app does not exist. A Pixel is one test device, not the definition of Android support. No Android device
was attached in this pass, and nothing was installed on any phone.

### iOS / iPadOS: plan-only (companion app, not built)

iOS and iPadOS never execute code from external storage. Apps run only from the App Store, TestFlight or a
developer-signed install. The flow would be:
1. The owner installs a companion app from the App Store or TestFlight.
2. The owner opens it and picks the card in the Files document picker.
3. The app reads session evidence and reports.

It could not run the desktop builds or a daemon.

Blocker: the app does not exist. The iPhone 16 Pro Max known to this Mac reported "unavailable". iOS simulators exist
but are not real-device tests and were not used. Nothing was installed on a phone.

### Closed systems: unsupported

Toast POS terminals, payment terminals, kiosks and game consoles are unsupported. These are vendor-managed devices that:
- run only software their vendor signs and provisions;
- expose no user shell and no way to run a program from removable media;
- are covered by operator agreements that do not allow third-party tools to run on them.

Armor cannot run there and will not try. Such systems can be assessed only through an authorized link (inside a
signed scope) or an exported file, on a supported host.

## Admitting a runtime (what unblocks Linux, Windows and Intel Mac packages)

Armor's supply-chain gate has examined one Node 26.4.0 distribution, darwin-arm64. It is **quarantined**, per
`littlebrother/supply/inventory.json`:
- 298 findings await an owner-signed acknowledgement;
- `bin/node` is unscanned after the 900 s Ghidra timeout on this 8 GB Mac.

The other distributions have not been fetched or gated. The test builds on the card bundle a Homebrew Node and are
marked non-release.

To admit a runtime for a platform:
1. Fetch the official `node-v26.4.0-<platform>` archive with `SHASUMS256.txt` and `SHASUMS256.txt.sig`.
2. OpenPGP-verify it against the Node release keys.
3. Gate-scan it to a releasable result. `bin/node` needs a host that can finish Ghidra analysis (16–24 GB), or an owner
   policy for partial scans.
4. Have the owner sign an acknowledgement of every finding. No owner acknowledgement key exists, and none was created.
5. Build the package for that platform.
6. Re-assemble and re-sign the card manifest.

Nothing here bypasses the gate.

## The signing key

The manifest is signed with Ed25519. Its public key is stamped into `start` when the card is assembled.

Every test used a key generated in the test and labelled `TEST KEY — NOT PRODUCTION`. `card-manifest.mjs` refuses a
label that says neither TEST KEY nor PRODUCTION KEY. Which key signs a production card is the owner's decision.

Because the verifier key lives in `start` on the same card, the signature protects against changes to the manifest and
packages. It does not protect against someone replacing the whole card, including `start`. `start` prints the key
fingerprint on every run, so the owner can compare it with a copy kept off the card.
