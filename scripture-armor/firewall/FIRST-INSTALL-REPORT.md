# Scripture Armor: first install + device-wide firewall (code and isolated tests only)

> **Superseded in part (2026-11-16 continuation):** see [FIREWALL-REPORT.md](FIREWALL-REPORT.md) for the owner decisions (lapse, revocation, local-first), signed receipts and enrollment, policy schema v2 and the [baseline policy](BASELINE-POLICY.md), the Linux adapter's real-packet netns evidence (`evidence/linux-netns/`), the macOS pf anchor, and the first-install UI. Statements below about `degraded` on lapse, revocation as an open decision, and enrollment blocking attach are outdated.

Date: 2026-11-16. Branch `build/armor-first-install-firewall`, based on `7525fd5`. Local commits only. Nothing was pushed.

**Nothing in this branch protects any device.** No native adapter exists or was attached. A real run with production ports ends in `blocked`. The only `protected` results come from the simulation tests. Those results always carry `simulated: true` and `deviceProtected: false`, and their text starts with "SIMULATION ONLY".

No OS, firewall, pf, network-extension, system-extension or security setting was changed. Nothing was signed, notarized, installed or deployed. No credentials or secrets were read. No LLM, Docker or Swift/Xcode build was run.

## Added and changed files (all under `scripture-armor/`)

| Path | Purpose |
|---|---|
| `firewall/foundation/**` (36 files) | Dot's outbound foundation, copied byte-for-byte (see Provenance) |
| `firewall/PROVENANCE.sha256` | sha256 of every copied foundation file; checked by a test |
| `firewall/coverage.mjs` | Coverage model: per platform, per direction, per traffic class. The registry reuses Dot's adapter ids and adds inbound declarations |
| `firewall/entitlement.mjs` | Firewall entitlement built on Dot's `createMembershipGate`, fed only by `account-session.verifyEntitlement()`. Also lapse-doctrine permissions |
| `firewall/status.mjs` | Status model: inactive / incomplete / blocked / degraded / protected, plus reasons and user-facing text |
| `firewall/first-install.mjs` | First-install coordinator: a state machine persisted per profile, idempotent and resumable, using injectable ports |
| `firewall/ports.mjs` | Production port wiring. It uses the real account session and installation metadata. Every port that doesn't exist yet reports honestly that it is unavailable |
| `firewall/test/fakes.mjs` | Simulation fakes: temp profiles, fake ports, simulated process death |
| `firewall/test/first-install.test.mjs`, `entitlement.test.mjs`, `coverage-and-production.test.mjs` | 35 isolated tests |
| `firewall/FIRST-INSTALL-REPORT.md` | This report |
| `package.json` | Adds the `test:firewall` script only. The `files` list and the existing scripts are unchanged |

No existing Armor module was modified.

## Provenance (Dot's outbound foundation)

- The source is `~/Documents/Codex/2026-11-16/grok-handoff/proofs/outbound-firewall-v1/`.
- `shasum -a 256 -c SHA256SUMS` passes for all 6 top-level files and all 15 entries in `native-macos/SHA256SUMS`.
- The whole tree (36 files) was copied to `firewall/foundation/`. A sha256 of every file was compared against the source and was **identical**.
- The original `SHA256SUMS` files are kept as-is; they contain absolute source paths. `PROVENANCE.sha256` holds branch-relative sums.
- The top-level `SHA256SUMS` does not cover `REPORT.md`, `platform-adapters/*` or the result text files. For those files, provenance is only the copy-time comparison.
- `foundation/entitlement-client.mjs` is byte-identical to `scripture-armor/entitlement-client.mjs`. A test fails if the two drift apart. New code imports the canonical module through `account-session.mjs`.

## Not retrieved

Dot's cloud first-install coordinator (`/workspace/shared/armor-first-install-20261117/`, reported as 14/14 tests) does not exist on this Mac. It was **not retrieved**. `first-install.mjs` is an independent implementation written from the requirements, and its behavior has not been compared with Dot's version.

## Architecture

Each state below is separate and keeps its own evidence in `first-install-state.json` (mode 0600, profile dir 0700, written atomically by temp file + rename).

1. **login**: an MFA-verified session from `account-session.ensureAuthenticated()`. Only `authenticated:true` is stored; no cookie or email.
2. **account-link**: `reserveInstallation()` (Ronin Armor installations API).
   - Recorded as `quotaReservationOnly:true, deviceAdmissionGranted:false`.
   - A response that claims device admission is refused.
   - After a crash mid-reservation or a failed reserve, the retry uses `resumeInstallation()`, never a second reserve.
3. **entitlement**: Dot's bounded in-memory lease, capped at min(term, 24h).
   - It is fed by `account.verifyEntitlement()`, which runs the installation `/check` and then `entitlement-client.mjs`.
   - It is never persisted as authority; a restart re-verifies.
   - There is no `paid=true` input. `paid-activation.json` is never read: `hasPaidActivation()` checks a signature, not term expiry.
   - Possible states: unverified, active, offline-within-lease, offline-lease-expired, lapsed, revoked, clock-skew, clock-invalid, invalid.
4. **enrollment**: a separate `enrollment` port that must return a `deviceBinding`. **No server-side trusted-device enrollment exists**, so the production port returns `enrollment-unavailable`.
5. **os-consent**: one record per required permission, re-checked on every run.
   - macOS: `system-extension-approval`, `network-filter-configuration`
   - Windows: `administrator-service-install`
   - Linux: `root-net-admin`
   - Android: `vpn-consent`
   - iOS: `supervised-device-mdm-profile`
   - A denial is respected; the user is not re-prompted unless they choose retry (`run({retryConsent:true})`).
   - Production consent ports return `unavailable`, never `granted`.
6. **firewall-attach**: the `firewall` port receives a policy compiled with Dot's `compilePolicy`, with directions `['inbound','outbound']`.
   - The adapter must report what it actually attached and whether it is native or simulation.
   - The coordinator checks `firewall.status()` before attaching, so a crash after an OS-side attach never double-attaches.
   - Production: no signed policy is available (the issuer is not deployed) and `attach()` returns `native-adapter-unimplemented`.
7. **probes**: the `probes` port runs only the candidate classes for each direction. Results are recorded as `native` or `simulation`.

Status rules (`status.mjs`):

- **Not attached:**
  - `inactive` if setup has not started.
  - `blocked` if any stage is blocked, denied or failed.
  - `incomplete` otherwise (for example, waiting on sign-in or a consent decision).
- **Attached:** `protected` only if all of the following hold. Otherwise `degraded`, with reasons listed.
  - The firewall is healthy.
  - The entitlement is current.
  - Every consent is still granted.
  - The device is enrolled.
  - Probe evidence exists.
  - Both inbound and outbound are **complete**: every candidate class is verified, **and no class the OS provides is left unimplemented**. Only classes the OS does not provide (declared "excluded") may remain, and they are always listed.
- `deviceProtected` and `wholeDeviceCoverageVerified` are true only when the state is `protected`, the adapter is native and the probes are native. The production ports can never produce that.

## Lapse doctrine: findings and implementation

- `scripture-armor/product.json` `pricing.licenceRule`: **"A lapse locks improvements only, never the service."** The source is cited there as "Owner ruling 2026-10-30 18:14 MST".
- `scripture-armor/README.md:864-866`: "Membership covers improvements: if a membership lapses, the version you already hold keeps working in full; only future upgrades stop."
- `test/activation-flow.test.mjs:35` ("an already-active owner vault remains locally accessible without re-verifying") follows the same rule.
- Dot's REPORT.md recommends the same thing: expiry disables paid updates and management with an explicit notice, and never silently removes last-known-good rules or locks the user offline.
- No conflicting text was found in the Armor tree. `kingmaker-local-brain/docs` has nothing on lapse.

What the code does (`entitlementPermissions`):

- **Lapse after activation:**
  - The firewall is never detached, re-attached or switched to block-all for billing reasons.
  - Last-known-good rules keep running, and updates and management are paused.
  - The user sees an explicit notice.
- **Before first activation:** a non-current entitlement means no activation (`blocked`).
- **Offline:** within the 24h lease nothing changes. After the lease expires, the state is `degraded` with updates paused and rules kept.

**Owner decisions:**

1. Lapsed but still running is currently labelled `degraded`, the conservative choice. It could instead be shown as "protected" with a notice.
2. The doctrine says nothing about **revocation** (a revoked installation, a signed-out session, chargebacks). The code treats revocation the same as lapse: rules are kept, management is disabled, and the notice says the owner decision is pending.
3. The default content of the initial policy is not decided. No policy is fabricated, and the signed issuer is not deployed.
4. Durable offline entitlement would need a server-signed receipt. That does not exist.

## Platform limitations and excluded traffic

Every adapter's implementation status is `unimplemented` for both directions. "Candidate" means a design exists; it does not mean anything is covered.

- **macOS** (`macos-networkextension`)
  - Outbound candidates: IPv4/IPv6 TCP and UDP, DNS (as flows, no name identity), QUIC (as UDP/443).
  - Outbound unimplemented: ICMP and raw IP (need `NEFilterPacketProvider`; Dot's code sets `filterPackets=false`), loopback (needs explicit NE rules), and VPN interaction.
  - Inbound: all unimplemented. Dot's `FilterDataProvider.swift:42` returns `.allow()` for every non-outbound flow.
  - Excluded: forwarded (Internet Sharing), containers/VMs.
  - The macOS Application Firewall is OS-owned; Armor does not touch it.
- **Windows** (`windows-wfp`)
  - Outbound candidates: ALE_AUTH_CONNECT v4/v6 for TCP, UDP, ICMP, DNS and QUIC (plan compiler only; no service or binary).
  - Inbound: ALE_AUTH_RECV_ACCEPT v4/v6 (and ALE_AUTH_LISTEN) are unimplemented.
  - Unimplemented: loopback, forwarded (IPFORWARD), raw IP, VPN.
  - Excluded: WSL2/Hyper-V guest traffic.
- **Linux** (`linux-netfilter`)
  - Outbound candidates: nftables inet `output` chain in the host namespace (batch compiler only; `nft` never run).
  - Inbound: `input` chain unimplemented.
  - Unimplemented: `forward` chain, loopback, raw IP, VPN.
  - Excluded: other network namespaces (containers).
- **Android** (`android-vpnservice`)
  - Outbound: unimplemented.
  - Excluded: all inbound (VpnService is not an inbound host firewall), loopback, raw IP, coexisting VPNs (only one VPN per user/profile), tethering, and other profiles/users.
- **iOS** (`ios-networkextension`)
  - Everything is excluded for consumer devices. System-wide content filtering needs supervised/MDM devices (TN3134), and a packet tunnel is not a permitted workaround (TN3120).
  - There is no inbound capability.

## Unfinished adapters and pieces

- All five native adapters, in both directions.
- Inbound policy schema: Dot's policy v1 has no direction field, and `decideFlow` rejects inbound flows. A v2 schema is needed.
- The trusted-device enrollment service and API.
- The signed policy issuer deployment and the native policy store bootstrap.
- Real OS-consent ports.
- The native probe runner.
- UI wiring: the dashboard does not call the coordinator yet.
- Classifying failures from `account-session`:
  - Session-ended errors with the account signed out are treated as `revoked`. The client cannot tell a revoked installation from an expired session.
  - Installation-capacity failures that aren't revocations are treated as "offline".

## Tests run (memory pressure checked before each run; disk 12 GiB free)

- `npm run -s test:firewall`: **66/66 pass**. This is 35 new tests plus Dot's 20 core, 5 issuer and 6 adapter-compiler tests, run from their new location.
  - Covered: the simulated happy path, idempotency, resume after simulated process death (in reservation, in enrollment, after attach), denial of each consent, pending consent, consent revoked after setup, attach failure and recovery, probe failure and partial coverage and recovery, the real macOS declarations never reaching protected, an unhealthy adapter, entitlement states (active, lapsed before/after install, local term end, revoked before/after, explicit revoke, offline within/after lease, restart while offline, clock skew, clock rollback), no `paid=true` or marker activation, enrollment ≠ billing, a refused admission claim, coverage per platform and direction, and persistence privacy plus quarantine of an unreadable state file.
  - The production-port tests use the **real** `account-session.mjs` and `entitlement-client.mjs` against an in-process fake fetch (no sockets). They end `blocked` with `enrollment-unavailable` or `os-consent-unavailable`.
- Dot's original suites at their source location: 31/31 (`firewall-core` 20, `policy-issuer` 5, `compile` 6). The same 31 also pass from `firewall/foundation/`.
- Existing Armor suites that touch my imports: `node --test test/account-session.test.mjs test/account-session-persistence.test.mjs test/entitlement-client.test.mjs test/activation-flow.test.mjs test/paid-activation.test.mjs test/installation-quota.test.mjs test/protection-status.test.mjs test/product-boundaries.test.mjs`: **54/54 pass**.
- `node test/run-tests.mjs`, run on both this branch and the untouched `7525fd5` worktree: **identical result** on both, 12 PASS and 3 FAIL, then the harness aborts.
  - Failures: `vaultd (identity B) serving`, `wrap-repo registers its issuances with the daemon`, `daemon B refuses package sealed to C`.
  - The abort is `ENOENT daemon-out/note-back.txt` at run-tests.mjs:256.
  - The brief said 2 vaultd failures; here there are 3 FAIL lines plus the abort, but they are identical on both trees. They are pre-existing and unrelated, and were not fixed.

## What real testing needs (none of it done here)

- **macOS:**
  - An Apple Developer team with Network Extension (content/packet filter) entitlements and provisioning profiles.
  - A host app plus a system extension target, built, signed and notarized in an approved release pass.
  - User approval of the system extension and filter configuration on a disposable test Mac.
  - Real IPv4/IPv6 TCP/UDP/DNS/QUIC/ICMP/loopback/VPN/reboot/existing-flow probes, an inbound flow implementation, and authenticated XPC peers.
- **Windows:** a signed service (and an EV-signed driver if callouts are added), admin consent, Windows 10/11 test hosts, and WFP coexistence tests with Defender Firewall and VPN clients.
- **Linux:** root/CAP_NET_ADMIN on disposable VMs with nft. Never this Mac's firewall. Container/namespace and forward-chain tests.
- **Android:** physical devices or emulators, VpnService consent, always-on/lockdown, and work-profile coverage.
- **iOS:** supervised devices under MDM to get any system-wide filter.
- **All platforms:** a server-side trusted-device enrollment API, a deployed signed policy issuer with keys held server-side, independent probe hardware/network fixtures, and latency/CPU/memory measurements.
