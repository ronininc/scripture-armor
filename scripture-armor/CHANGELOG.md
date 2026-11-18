# Scripture Armor changelog

## 1.2.4 (candidate, 2026-11-17; not signed, not notarized, not published)

This section is incomplete. It does not list:
- the 2026-11-17 security-review fixes (F-1 … F-12; F-4 only partially fixed);
- signed entitlements;
- Little Brother ownership and its gates;
- incidents;
- the intentional compatibility breaks (v1–v3 packages refused, flow v2, unsigned receipts refused).

See `docs/release/RELEASE-NOTES-1.2.4.md` and `docs/release/UPGRADE-FROM-1.2.3.md`.

Version sources: `package.json` `version` (BUNDLE.json `version` and the
native app's `CFBundleShortVersionString`/`CFBundleVersion` are now derived
from it by `build-standalone.mjs` and `mac/build-native-app.sh`).

### OroSolu demo gaps (2026-11-17, branch build/armor-demo-gaps)
- **Scanner `scan-rules/4`.**
  - New rule `hardcoded-credential`. Its token shapes are shared with the incident redactor through
    `shield-packs/credential-shapes.json`. It also matches a secret-name assignment holding a long, high-entropy
    literal, and it reassembles concatenated, array-joined and base64-wrapped tokens.
  - A value marked as a placeholder is info. This covers AWS's documented example keys.
  - Test fixtures and templates are capped at low.
  - The value itself is never copied into a scan record.
  - Config-shaped data files (`.env`, JSON, YAML, INI) are checked too. They keep the unchanged not-applicable record
    unless a credential scores.
- **Scanner: `install-script-exec-network` (high).** Applies when a `package.json` preinstall, install, postinstall or
  prepare script combines process execution with a network channel. The check covers the script's command, its
  target file, and the relative modules that file imports inside the package.
- **Incidents.** The collector now also turns these into incidents:
  - vaultd `refused:` log records, which were already written but never mapped;
  - dashboard scan and device findings;
  - warn and critical scan records. `scan.mjs --identity-dir` and the wrap path now write these to the ledger.
  - guarded-install refusals;
  - the v5 vault's new refusal journal: wrong passphrase, forged, replayed or mismatched grants, and a summary when
    5 or more guesses land within 10 minutes. The journal is unauthenticated, and the vault has no lockout.
  Owner-gate refusals in vaultd are still not logged; changing that would touch the approval path.
- **Guarded npm install** (`guarded-install.mjs`, tool `install.npm`). See `docs/GUARDED-NPM-INSTALL.md`. A plain
  `npm install` outside Armor is not intercepted.

### Security fixes carried since 1.2.3
- **Dashboard F02 replay (fafa008, caf9ab9).** A harvested session cookie
  replayed as `x-scripture-armor-token` no longer skips the native per-launch
  proof; a packaged dashboard refuses to start without the native launch proof.
- **Daemon socket paths (ecf2d45).** `vaultd serve` checks both Unix socket
  endpoints against `sun_path` (104 bytes on macOS, 107 on Linux) before binding
  or logging and exits 78 (EX_CONFIG) by name, instead of crashing with an
  unhandled `EINVAL` after logging "started".
- **Little Brother ownership (595c45d).** Armor owns the governed LB module at
  `littlebrother/` (provenance in `LB-OWNERSHIP.md`), ships it in the bundle and
  npm files, and resolves it through the versioned `lb-host` entry point.
- **Vault integration (ef59c78 and earlier vault commits).** Vault-held firewall
  device key, policy rollback anchor, owner-signed dock profiles, and explicit
  identity/device-key migration (`vault/migrate-cli.mjs`).

### New in 1.2.4
- **Ghidra never writes into the signed app.** Ghidra 12.2 creates
  `<lang>.sla.lock` beside every `.sla` in a writable install tree while it
  builds its language list (whether or not the `.sla` is stale), which added 135
  unsealed files to the installed 1.2.3 app and broke
  `codesign --verify --strict`. Every scan path (vaultd, CLI, airlock, review,
  policy or environment pins) now runs a packaged engine only from the
  hash-verified per-user copy (`analysis-runtime.mjs`); an engine inside an
  `.app` with no `BUNDLE.json` is refused. Release builds drop `.sla.lock` litter
  from the staged Ghidra. Proven on an APFS clone of the installed app: a real
  Ghidra-backed scan left the clone byte-for-byte and metadata unchanged and its
  signature valid, while the 1.2.3 code added 135 lock files and invalidated it.
- **Bundled Node runtime.** The app carries Node v26.4.0 in `runtime/node`
  (binary, LICENSE, any `@rpath` library), pinned in `BUNDLE.json`
  (`runtime.node`: version and sha256 per file, license sha256, portability).
  `prerequisites.requiresExternalNode` is now `false`. The native app, `launch.mjs`,
  `dashboard.mjs`, `vaultd.mjs serve` and the mac installers run only the verified
  bundled runtime and refuse any other. A Node that loads libraries from outside the
  bundle (Homebrew's) is refused for release builds; `--allow-nonportable-node`
  exists for local test builds only and is recorded as `releaseEligible: false`.
- **Packaging.** `vault/` and `firewall/` are now in the standalone bundle and npm
  `files` as runtime-only trees (no tests, evidence, netns bench, native-extension
  sources or reports). Builds refuse test trees, identity stores and private-key
  material in Armor's own files. `SCRIPTURE_NO_SIGN=1` builds a fully unsigned app
  for local verification.

### Known gaps
- A release build needs an official, self-contained Node v26.4.0 distribution
  (`SCRIPTURE_NODE_DIST`); none is on the build Mac and nothing was downloaded.
- Signing and notarization are unchanged and were not run.
