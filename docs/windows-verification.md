# Windows preview verification — 2026-11-02

## Provenance and scope

- Private repository: `ronininc/scripture-armor`.
- Source commit: `039986637fd4dab7cc0d7c6b3fe82abe0fa68035`.
- Verified baseline tree: `7c04a3f03de4dccdaf7723f3af2aa27bc7c36701`.
- All 148 baseline source files were verified against their Git blob SHA-1s.
- Separate cloud-only checkout; no changes to Mac dirty work, PR #12, remote
  branches, licenses, registry publications, keys or other devices.
- Preview version: `1.1.1-windows-preview.1` (not a published release).
- Executor: Linux, Node 24.22.1, npm 11.9.0. No Windows/PowerShell executor.

## Passed

`npm run test:windows`: **43 passed, 0 failed, 3 explicitly skipped**.

Coverage: deterministic/rejecting Windows paths; fixed non-interpolated
PowerShell arguments; ACL error handling, UTF-8 and private-ancestor checks;
real TLS-PSK authenticated encrypted protocol over ephemeral test-loopback
sockets; wrong keys/identities/plaintext/fake-server failures; CLI identity
creation and exact preservation on repeated invocation; npm-style symlink
entry; missing-identity/daemon refusal; platform-mocked explicit Windows
approver refusal; read-only identity integrity and key-pair validation;
mocked task install/status/health/uninstall, repeated install, collisions,
failed-start rollback, observation errors and rollback failure reporting.

`node test/run-tests-v4-pq.mjs`: **22/22 checks passed** including actual
hybrid X25519 + ML-KEM-768 sealing/opening, Ed25519 + ML-DSA-65 verification,
wrong-identity/downgrade/tamper refusal and identity migration invariants.

Local npm artifact smoke: `npm pack --ignore-scripts`, install into an isolated
Linux temporary prefix, actual npm bin help/identity invocation, expected
non-healthy status without a daemon, and npm uninstall preserving fixture
identity data all passed. This validates packaging, not Windows task execution.

Syntax checks for modified/new JavaScript and `git diff --check`: passed.
Independent code review: three findings fixed (UTF-8 paths, private ancestors,
health timeout); no remaining concrete high-severity issue found in preview
scope. Review is not a Windows-native security certification.

## Explicit skips and incomplete regression coverage

Focused skips:
1. Unix-domain-socket adapter: cloud sandbox returns `listen EPERM`.
2. Windows-native profile/ACL guards: no Windows executor.
3. Windows-native NTFS ACL + named-pipe TLS round-trip: no Windows executor.

The repository's `npm test` aggregate was attempted and **did not pass**. It
encountered Unix socket `EPERM` failures and missing Ghidra, then reached the
180-second harness deadline while in the estate suite. No allowlist or tests
were weakened to mask this. Remaining phase4, Gemini, Codex-gap and licensing
suites were attempted separately and fail at daemon/socket startup. The
separate-account approval suite exits with an explicit skip because
passwordless sudo is unavailable; this is not a pass. The PQ suite was run
separately to completion as above. Full regression-green status is unestablished.

## Unsupported / unverified

- Native Windows Task Scheduler registration, script policy, logon restarts,
  rollback, account isolation, ACL enforcement and named-pipe behavior.
- Windows separate-account approver integration: explicitly **not implemented**.
  Approval-dependent operations fail closed; installed/healthy means liveness
  only, not a usable protected-unwrapping workflow.
- Windows sandboxed execution cells/airlocks; device-wide malware immunity;
  firewall/DNS/VPN changes; any whole-device security guarantee.
- Real roommate-machine installation/activation, entitlement issuance,
  license changes, public/private npm publication and remote push: not performed.

Use the native acceptance checklist in `windows-install.md` on an explicitly
consenting Windows test machine before relying on this preview. Existing
PowerShell/enterprise policy may block it and is never bypassed or changed.
