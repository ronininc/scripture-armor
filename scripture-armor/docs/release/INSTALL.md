# Installing Scripture Armor 1.2.4 (candidate)

Status of this document: written against branch `build/armor-local-vault` at `0c144ec` (package.json `1.2.4`), 2026-11-17.
1.2.4 is a **candidate**. It is not signed with the release identity, not notarized, not published and not released.
Every step below that mentions a signed or notarized app describes a build that **does not exist yet**. It needs the
owner to sign and notarize it. Nothing here claims release readiness.

Evidence cited here:
- `proofs/release-readiness-2026-11-17/FINAL-REPORT-2026-11-17.md` (called "final report" below);
- `proofs/release-readiness-2026-11-17/security/SECURITY-TEST-REPORT-2026-11-17.md` (called "security report").

## 1. Supported platforms and requirements

| Platform | What 1.2.4 provides | What was actually tested | Not provided / not tested |
|---|---|---|---|
| **macOS, Apple silicon (arm64)** | Native app (`mac/build-native-app.sh`, Swift, deployment target macOS 14.0 for the build machine's architecture). It bundles a verified Node v26.4.0 runtime (`runtime/node`, pinned in `BUNDLE.json`), the CLI, `vaultd`, the v5 vault modules, the firewall modules (status only), Little Brother (LB) and the Ghidra/JDK scanner. | Only **macOS 26.6.2 on an Apple M3** (8 GB). Source tree, plus **unsigned / ad-hoc** test packages that were built, tested and deleted. Packaged checks: BUNDLE.json hashes, bundled-node vectors, vault/airlock/LB e2e, dashboard replay, a real Ghidra scan. | No signed or notarized build. No clean-device install, no disposable macOS VM, no launchd/LaunchDaemon run, no Keychain-backed checkpoint, no Touch ID / user-presence approval. Older macOS versions (14, 15) were not tested. |
| **macOS, Intel (x86_64)** | Nothing built. | Nothing. | Not supported by this candidate. |
| **macOS device firewall** | The pf anchor generator and status view. | pf rules are **parse-checked only** (`pfctl -nvf`). | **Not attached and not enforced on any real Mac.** No Network Extension, no system extension. Packaged status reads "Inactive / Native firewall: not attached". |
| **Linux** | Source modules. Installer scripts (`linux/install-armor.sh`, systemd units). Firewall netfilter adapter. LB opt-in container fallback. | Firewall adapter: real-packet enforcement **only inside disposable network namespaces in a Docker container** (168/168 probes; bench re-runs 108/108 and 60/60 after reboot). LB container boundary: 40/40 (Docker, linuxkit kernel). Vault software tier: unit and e2e tests (run on the Mac). | No Linux release package was built. The installers were **not run on a real Linux host** in this pass. No native Linux LB boundary (not built). No TPM / NV counter. Firewall coverage on a real Linux device is unproven. |
| **Windows** | `windows/install-armor.ps1` and the per-version build manifest. WFP firewall: **plan only**. Vault: **design only**. | Static review only. | Never run on Windows. `vaultd` uses a Unix-domain socket; Windows behaviour is unverified. |
| **Android** | VpnService firewall: **plan only**. Vault: **design only**. | Nothing. | Nothing ships. |
| **iOS** | Declaration only. Full coverage would need supervised (MDM) devices. Vault: **design only**. | Nothing. | Nothing ships. |

**No platform has universal coverage.** These are never controlled anywhere: traffic before the daemon or adapter starts
at boot, OS-exempt traffic, other VPN profiles, plaintext inside authorised apps, and a restore of vault + checkpoint
together (there is no hardware monotonic counter).

### Requirements (macOS arm64 app)
- An Apple-silicon Mac. Only macOS 26.6.2 was tested. The binary declares a macOS 14.0 minimum.
- About 1 GB of disk for the app. The unsigned test build was 938 MB apparent size, because it includes Ghidra, a JDK and Node.
- No separate Node install. The app runs **only** its bundled, hash-verified Node and refuses any other.
  A source checkout still needs Node ≥ 24 on `PATH`.
- Account, network and payment are **not** needed for the local vault or the CLI. They **are** needed for dashboard
  activation and for paid features (see §4).

## 2. Installing a signed and notarized build (future build; does not exist yet)

> These steps assume an owner-signed (Developer ID, team `W9DZM3W6QC`), notarized and stapled `Scripture Armor.app`
> 1.2.4. No such build exists today. The installed app on the owner's Mac is 1.2.3: Developer ID signed, **not
> notarized**, and its seal is currently broken by Ghidra lock files (final report §7).

1. **Check the download before opening it.**
   ```sh
   codesign --verify --deep --strict --verbose=2 "Scripture Armor.app"
   spctl --assess --type execute --verbose=4 "Scripture Armor.app"   # expect: accepted, source=Notarized Developer ID
   codesign -dv "Scripture Armor.app" 2>&1 | grep TeamIdentifier    # expect: W9DZM3W6QC
   ```
   Do not run it if any check fails.
2. **Move it to `/Applications`.** Replace any older copy (see `UPGRADE-FROM-1.2.3.md` first if 1.2.3 is installed).
3. **Open it once.** The app checks every file of its Node runtime against `BUNDLE.json` before it starts anything.
   A mismatch stops with "…failed verification… Reinstall". 1.2.4 no longer lets Ghidra write into the app: scans
   run Ghidra from a hash-verified per-user copy, so the signature should stay valid after scanning.
4. **Optional: the always-on vault daemon.** The bundle carries `Contents/Resources/armor/mac/install-armor.sh`.
   Run it as your normal user, **not** with sudo. It creates or loads the identity, then asks for sudo only to
   install `vaultd` as a LaunchDaemon (`org.ronininc.scripture-vaultd`). It prints every system change.
   `--user-agent` installs a per-user LaunchAgent instead. `--no-daemon` skips service installation.
   **Not tested in this release pass:** launchd behaviour and the LaunchDaemon install were never run (no
   disposable Mac). `--designated-host` changes the system sleep policy (`pmset -a disablesleep 1`) and prints the
   revert. Use it only on a dedicated host.

## 3. First run

### 3.1 Identity
The standalone build keeps the identity store at `~/.scripture-armor/`. It refuses the Kingmaker-bundled store and
the reverse. `node armor.mjs identity`, `install-armor.sh` or dashboard activation creates
`identity.json` (mode 0600, directory 0700). That file holds X25519, Ed25519, ML-KEM-768 and ML-DSA-65 **private
keys in plaintext JSON**, with a same-file HMAC tag. **Back it up cold and sealed.** If you lose it, every package
sealed to it is lost.

### 3.2 Vault creation and recovery words (first run)
The v5 vault (`vault/vault.mjs`) holds an Argon2id passphrase wrap, 24 recovery words and hybrid Ed25519 + ML-DSA-65
owner keys. The owner creates it **once**, from a terminal, with the daemon stopped or running:
```sh
node vaultd.mjs vault-create          # new passphrase twice (no echo); the 24 words are shown ONCE; type them back
```
(use the bundled Node: `Contents/Resources/armor/runtime/node/bin/node`, from `Contents/Resources/armor/`).
- **Passphrase:** at least 12 characters after NFKC normalisation, and at least 5 distinct characters. It is read
  without echo and entered twice. The software tier is open to offline guessing if the vault files are stolen.
  Measured cost: about 0.64 s per guess per core (Argon2id, 256 MiB, t=3, p=1, M3). The CLI always uses this profile.
- **Recovery words:** 24 words from the `armor-cvcv-v1` list (256-bit secret plus an 8-bit checksum). They are shown
  **once** on the terminal. Write them on paper, press Enter (the screen is cleared), then type them back. The vault
  is committed **only** if they match. A wrong or cancelled confirmation commits nothing; run the command again (you
  get new words). The words and the passphrase are never written to `vaultd.log` or to any file.
- **A vault already there is refused** (`vault-exists`). To replace a lost passphrase use `vault-recover`
  (`RECOVERY.md` §1).
- **Interrupted creation** (power loss, kill): the vault reports `interrupted` and `vault-create` refuses until you
  rerun it with `--discard-interrupted`, which moves the leftovers aside (`RECOVERY.md` §3).
- **Scripted use:** `--passphrase-stdin` reads each answer as one line of stdin (passphrase, then the words typed
  back) and shows the words as one JSON line on stdout (`{"state":"recovery-words",...}`). Whatever captures that
  stdout now holds the recovery words.
- Dashboard "activation" does **not** create the v5 vault. It creates `identity.json` and, only when the Launcher
  supplies a migration manifest, imports the listed credentials as v4 packages (`credential-vault.mjs`). The
  dashboard's "POST-QUANTUM VAULT ACTIVE" label refers to that, not to the v5 vault. See `CLAIMS-AUDIT.md`. There is
  no dashboard or native-app screen for the v5 vault yet: creation, recovery and rotation are CLI only.
- After creating the vault, bind the identity to it (§3.3).

### 3.3 Vault binding (dock approval)
Once `<identity>/vault` exists (§3.2), bind the identity to it once, with `vaultd` running:
```sh
node vaultd.mjs vault-bind            # prompts for the vault passphrase (no echo), or --passphrase-stdin
```
- The binding is an owner signature (Ed25519 + ML-DSA-65) over {identity signing fingerprint, vault id, owner keys,
  approval provider, daemon nonce}. It is stored in `<identity>/vault-binding.json` and pinned in `vaultd`'s memory
  at start.
- Approving a dock on a bound identity then needs `vaultd.mjs approve`, which prompts for the passphrase and signs
  that exact request. The passphrase stays in the CLI process and never reaches the daemon.
- Approval provider: `owner-signature` is the only implemented provider. `macos-user-presence` and `peer-codesign`
  are declared but **not built**. Selecting either one refuses every dock approval.
- Identities **without** a vault still use the legacy token-only dock approval in 1.2.4. Requiring a bound vault for
  docks is planned (see `UPGRADE-FROM-1.2.3.md` §3.6, **pending merge**).

### 3.4 Membership and paid features
The dashboard asks for your account password and an eight-digit email code. Activation, Scan, Clean, file review and
Little Brother need a **signed, install-bound entitlement receipt** verified against a pinned issuer key. **The
production issuer key set in this candidate is empty.** So every verification currently returns
`issuer-key-not-provisioned`, and those features stay locked on every install until the owner pins the production
key and the CRM issues the new receipt format (`ronin.armor-entitlement/v2`). The local CLI, `vaultd`, packages and
the vault do not depend on membership.
