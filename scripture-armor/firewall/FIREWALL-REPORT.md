# Scripture Armor device firewall: status report (NOT complete)

Date: 2026-11-16. Branch `build/armor-first-install-firewall`. Commits are local only; nothing was pushed. This report continues [FIRST-INSTALL-REPORT.md](FIRST-INSTALL-REPORT.md). The policy itself is described in [BASELINE-POLICY.md](BASELINE-POLICY.md).

**The firewall is not complete, and no real user device is protected by anything in this branch.**

The only real-packet enforcement shown is the Linux adapter running in Linux network namespaces inside a disposable container: 168 of 168 probes passed. That result says nothing about any Mac, PC or phone. macOS, Windows, Android and iOS have generators or declarations only.

Nothing was signed, notarized, installed or deployed. No system or network extension was loaded. pf, the macOS application firewall and host network settings were not changed. No secrets or credentials were read, and no account or merchant site was touched.

## Owner decisions, as implemented

1. **Lapse with verified enforcement.** The status is `protected`, with the label `lapsed-protected` and the notice "improvements/updates paused". Enforcement keeps running. A lapse **without** verified enforcement is `degraded`, never protected. Tests:
   - `entitlement.test.mjs`: "lapse after install with VERIFIED enforcement…" and "lapse WITHOUT verified enforcement…"
   - bench `lapse-*`
2. **Security revocation is not nonpayment.**
   - Revocation has its own state, `revoked`, with `alert: security-revocation` and recovery text (re-authenticate, re-enroll, owner/support path).
   - A revoked credential, device, enrollment or policy cannot authorize a new enrollment, a new policy or an update.
   - The last **verified** policy keeps enforcing. A revoked *current* policy falls back to the previous verified one.
   - Tests: `trust.test.mjs`, `policy-and-store.test.mjs`, bench `revoked-*` and `revocation-*`.
3. **Signed, device-bound receipts.** Implemented in `trust.mjs` and `signing.mjs`:
   - Ed25519 over canonical JSON. Fields: account, device key fingerprint, product, plan, issuedAt, notBefore, expiresAt, receipt id, issuer key id, revocation epoch.
   - Checked against a pinned issuer key set, with device binding, ±5 min skew and a persisted backward-clock high-water mark.
   - Revocation lists are signed and their epochs only move forward; an older list is refused as a rollback.
   - **Production key set: not provisioned.** Everything that needs it reports `issuer-key-not-provisioned`. There is no unsigned fallback.
   - TEST keys are generated in-process by `test/mock-issuer.mjs`, which is labelled "MOCK ISSUER - NOT PRODUCTION". A TEST key set is refused in production mode.
4. **Trusted-device enrollment** (`enrollment.mjs`).
   - The device key (Ed25519) is generated locally and stored 0600 in the profile. It is **not hardware-backed**; production should use the Secure Enclave, TPM or Android Keystore, which is not implemented.
   - The device signs the enrollment request. The mock issuer verifies proof of possession and returns a signed certificate bound to the key fingerprint.
   - Enrollment is separate from the billing `installations` reservation.
   - A revoked or expired enrollment blocks updates, new policy and re-enrollment.
5. **Baseline policy.** `policy/baseline-policy.v2.json` plus BASELINE-POLICY.md.
   - Schema v2 adds `direction`, CIDR, every IP protocol by number, ports and port ranges, ICMP type, and hop limit. It also has a `scope` block, `inspection: "none"`, defaults per direction, a stateful flag, loopback handling and a signed feed reference.
   - Validation is strict: unknown fields are rejected and CIDRs must be canonical.
   - Updates are atomic, revisions only increase, and a failed update rolls back to the last-known-good policy.
   - Bundles are signed and verified before they are applied.
6. **One shared policy and status architecture.** Each native adapter compiles the same effective policy. Linux was the priority platform and has been demonstrated on real packets (below).
7. **macOS.**
   - pf anchor `com.ronininc.scripture-armor`: quick rules, both directions, all protocols, all interfaces. `pfctl -nvf` **parsed it without root** (exit 0). The `-n` flag means it was never loaded. Evidence: `evidence/macos-pf/`.
   - Dot's Network Extension FilterDataProvider is kept, for per-app identity at the flow level. `swiftc -typecheck` passed (warnings only): `evidence/macos-swift-typecheck.txt`.
   - **Real enforcement on macOS: NOT demonstrated.**
8. **Windows, Android and iOS.** Plans and declarations only (`adapters/other-platforms.mjs`), status "not implemented / not tested".
9. **First-install UI and persistent status.**
   - `status-view.mjs` renders a terminal and HTML view. Every state is covered (inactive, incomplete, blocked, degraded, protected, lapsed-protected, revoked) with reasons, recovery actions, guidance for each permission on each platform, and coverage per class.
   - The coordinator persists the view to `firewall-status.json` (0600) and resumes from it after a restart.
   - The Armor dashboard has a read-only DEVICE FIREWALL panel, rendered with `textContent` only. `status-cli.mjs` is the terminal view.
10. **Coverage truth.**
    - A class shows `verified` only when probes on *that* device verified it.
    - Linux classes are `candidate` (implemented, bench-tested). They never show `verified` on a user device without probes on that device; a test checks this.
    - No output says "all packets protected", and a test checks that too.

## Owner correction: local-first protection

Owner correction received during the work: the vault and the protection must operate locally **without any maintenance server**. Existing protection must never require an online check, a server-signed receipt or a reachable issuer.

| Concern | Before the correction | Now |
|---|---|---|
| Enforcing the existing policy (restart, offline, lapse, missing or expired receipt) | Already independent of the receipt (`policy-store.restore`) | Unchanged; bench `reboot-*` covers all 7 receipt cases, including `no-production-key` |
| First install after the account link | Entitlement had to be current, and enrollment plus a signed policy were required to attach | After the first account link, sign-out, offline, lapse, clock skew or an invalid receipt no longer stop setup. The **bundled baseline** (`baseline.mjs`, sha256 pinned) is applied with no server, receipt, enrollment or issuer key. Only a *security revocation* stops new setup. |
| Signed receipt | Gated updates | Now an **optional** credential. It gates only paid improvements: vendor updates and new signed policy bundles (product.json: "A lapse locks improvements only, never the service.") |
| Enrollment | Required before attach | Required only for vendor-signed bundles. Status reports it but never makes verified local enforcement "unprotected". |
| Status when the server is unreachable or the lease has expired | `degraded` | `protected` (if probes verified enforcement), with `updatesPaused` and a notice |
| Owner edits | none | `policy-store.applyLocal({source:'owner-edit'})`: offline, needs local owner authorization, revisions keep increasing, stored signed with the device key so tampering is detected at boot. Works while lapsed or revoked (it is the owner's own device). Bench: `local-owner-edit-*` and `reboot-local-only-*` |
| Revocation learned (signed list from an update, or held locally) | — | Still blocks new enrollment, updates and vendor policy. Enforcement keeps the last verified policy and raises an alert. |

Tests that encoded the old behaviour were changed on purpose: "lapsed before install", "offline at first install", "clock skew", "enrollment is not billing", the lease-expiry degradation, and the paid-flag test, which now uses `revoked`.

The vault was not touched (armor.mjs, vaultd.mjs, credential-vault.mjs, vault-paths.mjs, mac/*.swift and linux/*.service are unmodified). The parent is integrating it.

## Files (all under `scripture-armor/`)

**Added**

- `firewall/signing.mjs`, `trust.mjs`, `enrollment.mjs`, `profile-store.mjs`
- `firewall/policy-v2.mjs`, `policy-store.mjs`, `baseline.mjs`, `policy/baseline-policy.v2.json`, `policy/test-blocklist-feed.json`
- `firewall/adapters/linux-netfilter.mjs`, `adapters/macos-pf.mjs`, `adapters/other-platforms.mjs`
- `firewall/status-view.mjs`, `status-cli.mjs`
- `firewall/netns/harness.mjs`, `netns/probe.py`
- `firewall/evidence/linux-netns/*`: raw probe logs, summaries, `probe-table.md`, iptables-save output, image id, runner script
- `firewall/evidence/macos-pf/*`, `evidence/macos-swift-typecheck.txt`
- `firewall/test/mock-issuer.mjs`, `trust.test.mjs`, `policy-and-store.test.mjs`, `platform-adapters.test.mjs`, `status-view.test.mjs`
- `firewall/BASELINE-POLICY.md`, `FIREWALL-REPORT.md`

**Changed**

- `firewall/entitlement.mjs`, `status.mjs`, `first-install.mjs`, `coverage.mjs`
- `firewall/test/{fakes,entitlement,coverage-and-production}.test.mjs` / `fakes.mjs`
- `firewall/FIRST-INSTALL-REPORT.md` (link only)
- `package.json` (`test:firewall` list)
- `dashboard.mjs` (read-only `firewallStatus()`), `dashboard-view.mjs` (panel)

`firewall/foundation/**` (Dot's files) is unchanged, and its provenance test still passes.

## Tests

| Command | Result |
|---|---|
| `npm --prefix scripture-armor run -s test:firewall` | **102/102** (was 66; 6 earlier expectations changed by the owner decisions) |
| `node --test test/account-session.test.mjs test/account-session-persistence.test.mjs test/entitlement-client.test.mjs test/activation-flow.test.mjs test/paid-activation.test.mjs test/installation-quota.test.mjs test/protection-status.test.mjs test/product-boundaries.test.mjs test/dashboard-render-hardening.test.mjs test/dashboard-boundary.test.mjs test/dashboard-checkout.test.mjs test/dashboard-account.test.mjs test/device-dashboard-lifecycle.test.mjs test/standalone-package.test.mjs` | **74/74** |
| `node test/run-tests.mjs` | Same as at 7525fd5 and ab1d8ac: 3 FAIL (`vaultd (identity B) serving`, `wrap-repo registers its issuances with the daemon`, `daemon B refuses package sealed to C`), then the ENOENT `daemon-out/note-back.txt` abort. Pre-existing and not fixed. |
| Container bench, `main` phase | **108/108** |
| Container bench, `reboot` phase (each scenario in fresh namespaces) | **60/60** |

### Bench method

- **Image:** `ronin-kali-bench:latest` (local, `--pull=never`).
- **Container flags:** `--network none`, NET_ADMIN, SYS_ADMIN, NET_RAW, `/dev/net/tun`, `--memory 512m`, `--rm`, one container at a time. Memory pressure and disk were checked before every run (pressure 1, 11 GiB free).
- **Environment:** kernel 6.12.76-linuxkit, iptables 1.8.13 (nf_tables backend), node 24.21, python 3.14.
- **/proc/sys:** remounted read-write *inside the container's own mount namespace*, so per-netns `net.*` sysctls could be set in the namespaces the bench created.
- **Topology:** namespaces `dev` (the device), `inet` (normal, DNS and malicious servers), `alt` (a second NIC) and `lan` (routed through `dev`), connected by veth pairs, plus a `tun` device whose userspace reader stands in for a VPN client.
- **Measurement:** "reached" is measured on the **peer side** (counters in the peer's raw PREROUTING chain, or the tun reader), never only from the sender's error.
- **Expected values:** computed by the policy evaluator `decide()`, except for the control rows and the documented-gap rows.
- **Controls:** a control pass with no firewall first shows that every probe *can* reach its target.
- **Evidence:** full table in `evidence/linux-netns/probe-table.md`; raw logs in `probe-log-*.txt`.

### Real-packet probe table (condensed; all rows pass)

| Probe | Expected | Observed |
|---|---|---|
| Control, no firewall: outbound TCP/UDP/ICMP/GRE/proto 253 to 203.0.113.66 and 2001:db8::66 (10 probes) | reaches peer | reached |
| Control: unsolicited inbound TCP/UDP/ICMP/GRE over v4 and v6 (8 probes), tun, forward | delivered | delivered |
| Normal outbound TCP/UDP/ICMP over v4 and v6 (6 probes), plus GRE (v4) and proto 253 (v6) to a normal host | allowed | allowed |
| DNS to the stub 198.51.100.53 and fd00:beef::53 | answered | answered |
| DNS to the blocklisted resolver 203.0.113.53 and 2001:db8::53 | blocked, 0 packets at peer | blocked |
| Malicious outbound TCP/UDP/ICMP/GRE(47)/253 over v4 and v6 (10 probes) | blocked, 0 packets at peer | blocked |
| Unsolicited inbound TCP/UDP/ICMP/GRE over v4 and v6 (8 probes) | not delivered to the device socket | not delivered; ARMOR-IN default-drop counter went up |
| Replies to outbound traffic (TCP echo, UDP echo, ICMP echo reply, DNS answer) | allowed | allowed |
| Loopback 127.0.0.1 and ::1, TCP and UDP | allowed | allowed |
| Alternate interface (second veth): normal v4/v6 allowed; malicious TCP v4 and UDP v6 blocked; unsolicited inbound TCP v4 and UDP v6 blocked | as stated | as stated |
| tun (VPN-like): normal UDP v4/v6 reaches the tun reader; malicious UDP v4 and TCP v6 do not | as stated | as stated |
| VPN conflict: foreign `-I OUTPUT 1 -o tun -j ACCEPT` placed above Armor | **bypass** (documented) | malicious UDP reached the tun; `verify()` reported `hook-present-not-first`; dev0 still blocked |
| Forward, baseline (unmanaged): lan to malicious | reaches (documented gap) | reached |
| Forward, r2 (`forward: blocklist`): normal TCP v4 and UDP v6 allowed; malicious TCP v4 and UDP v6 blocked | as stated | as stated |
| Update r3 breaks DNS, so the health check fails | rolled back to r2 in both families | `health-check-failed-rolled-back`, markers p2/p2 |
| Kernel refuses the ip6tables-restore ruleset | v4 rolled back, v6 untouched | `apply-failed`, p2/p2 |
| SIGKILL of iptables-restore at 5, 20, 60, 150 and 400 ms (4,000-entry ruleset) | old or new ruleset complete, never empty or partial | old ruleset complete in all 5 (every kill landed before the commit; the "new" outcome was not observed) |
| Adapter process killed between the v4 and v6 transactions | window observed, then the boot path restores LKG | p4/p2 observed, journal `interrupted`, restored to p2/p2 |
| Revoked policy bundle | refused, kernel unchanged | `policy-revoked`, p2 |
| Lapse (expired receipt) | update refused, malicious and inbound still blocked | as stated |
| Revoked credential (device on the signed list) | update refused, alert, enforcement kept | `updates-not-permitted:revoked`, `security-revocation`, p2 |
| Uninstall | only Armor chains removed; foreign rule and chain kept | as stated |
| Local-first: bundled baseline with the production key set, no receipt, no server | applied; malicious and inbound blocked | as stated |
| Owner edit without authorization, then with it (open TCP 7070) | refused, then applied; 7070 delivered, UDP still blocked | as stated |
| Reboot (new namespaces, empty netfilter) plus LKG restore, for receipts valid / expired / revoked / tampered / wrong-device / clock-back / no-production-key | LKG enforced in every case; update allowed only for `valid` | as stated (56 checks) |
| Reboot, local-only profile (production key set) | owner-edit r2 restored offline | as stated |

**Scope:** these probes prove the Linux adapter in a Linux network namespace inside Docker Desktop's VM. They do **not** prove anything about a real user device, a real VPN client, or a host running ufw, firewalld or docker alongside it.

## Platform coverage and exclusions

Key:

- **R** = implemented and tested on real packets (Linux netns bench only).
- **G** = generated from the policy, never loaded.
- **P** = plan or declaration only.
- **U** = unimplemented.
- **X** = excluded, or bypass possible by OS design.

The **Encrypted** column is the same for every platform, so it is shown once here: no platform inspects encrypted traffic. Encrypted traffic is filtered by address, port and protocol only, with no TLS interception.

| Platform | Inbound v4/v6 TCP/UDP | Outbound v4/v6 TCP/UDP | ICMP | Other IP protocols | DNS | Loopback | VPN / tun | Alternate interfaces | Forward / containers |
|---|---|---|---|---|---|---|---|---|---|
| **Linux** (iptables) | R | R | R both directions | R (47, 253) | R by address; no names | R (allowed) | R; a foreign rule above Armor's hook bypasses it (detected) | R | Forward: R (opt-in). Containers: X (own netns) |
| **macOS** pf anchor | G (parse-checked) | G | G | G | G by address | G (pass on lo0) | G; a VPN's earlier quick rules win | G | X Internet Sharing / VMs |
| **macOS** NE filter (Dot) | U (allows all inbound flows) | P (TCP/UDP flows with app identity; typechecked only) | X (NE does not see ICMP) | X | as flows | U | U | P | X |
| **Windows** WFP | P (ALE_AUTH_RECV_ACCEPT) | P (ALE_AUTH_CONNECT) | P | P (IP-packet layers) | P | P (loopback flag) | U | P | U (IPFORWARD) / X WSL2/Hyper-V |
| **Android** VpnService | X (not an inbound firewall) | P; bypassable | P | X | P | X | X (only one VPN) | P | X tethering, other users and profiles |
| **iOS** | X | X unless supervised (MDM) | X | X | X | X | X (per-VPN) | X | X |

Android bypasses include:

- excluded apps (allowed/disallowed app lists),
- another VPN taking over (always-on and lockdown settings decide which wins),
- LAN and local traffic when routes exclude it,
- tethering,
- some system and carrier (IMS) traffic,
- IPv6 when `::/0` is not routed,
- sockets protected with `VpnService.protect()`.

macOS split:

- **pf** covers packets: ICMP, other protocols and inbound, but has no app identity.
- **The NE content filter** covers TCP/UDP flows with app identity, but no ICMP or other protocols.
- **Plan:** a privileged helper loads both, only after explicit user approval.

Windows needs a privileged service with its own WFP provider and sublayer, transactions, and no hard-permit filters.

## Approvals needed for a real device test (not done)

**macOS**, on a disposable test Mac:

- **Prerequisites:**
  - an Apple Developer team with the Network Extension content-filter entitlement and provisioning profiles for the host app and the system extension,
  - a Developer ID signing and notarization pass,
  - user approval of the system extension (System Settings > Login Items & Extensions) and of the filter configuration.
- **pf anchor:**
  - Admin authorization for a privileged helper.
  - The helper would run, as root:
    1. `pfctl -nvf armor.pf.conf`
    2. `pfctl -a com.ronininc.scripture-armor -f armor.pf.conf`
    3. Load the main ruleset with `anchor "com.ronininc.scripture-armor"` added after the `com.apple` anchors: `pfctl -f <generated main ruleset>`
    4. `pfctl -E`
    5. Verify with `pfctl -a com.ronininc.scripture-armor -sr`
    6. Roll back with `pfctl -a com.ronininc.scripture-armor -F all` and `pfctl -X <token>`
- **Then:** run the probe matrix from a second machine as the "internet" peer.

**Linux real host** (disposable VM, never this Mac):

- root or CAP_NET_ADMIN for a privileged Armor service,
- the same harness pointed at real interfaces,
- coexistence tests with ufw, firewalld and docker.

**Windows:**

- a signed service and an admin (UAC) install,
- Windows 10/11 test VMs,
- a Windows SDK toolchain,
- coexistence with Defender Firewall and VPN clients.

**Android:** a test device or emulator, VpnService consent, and always-on/lockdown and work-profile tests.

**iOS:** supervised devices under MDM.

**All platforms:**

- a production issuer: HSM- or KMS-held Ed25519 key, published public key set, revocation-list publishing,
- a server enrollment API,
- hardware-backed device keys,
- a real threat feed and the decision on who maintains it.

## Not done / limitations

- No native adapter is installed or loaded anywhere.
- The production `firewall` and `probes` ports still report `unavailable`. A real run on a Mac ends `blocked` at `os-consent-unavailable`. Now that local-first is in place, it no longer stops at enrollment.
- The macOS NE inbound handling, a packet provider and authenticated XPC remain Dot's open items (see `foundation/native-macos/RELEASE-BLOCKERS.md`).
- The Linux adapter has no production service wrapper. The two address families are separate transactions; a journal and the boot path close the gap between them, and the bench shows this.
- Large feeds would need ipset or nft sets. Today there is one rule per CIDR, which was tested at 4,000 entries.
- `account-session` still cannot tell an expired session from a revoked installation. Being signed out is still treated as `revoked` on the online path. A signed revocation list is the precise signal.
- The bundled blocklist is a TEST feed (documentation ranges only).
- The ZIP `~/Downloads/armor-first-install-20261117.zip` was **absent** at the start and again before the final commit, so nothing was integrated from it.

## Addendum 2026-11-16: vault integration (branch build/armor-local-vault)

Two optional additions. Existing behaviour is unchanged when they are not configured, and the 102 tests above still pass.

**`createPolicyStore({ verifyOwnerAuthorization, fallbackBaseline })`**
- With `verifyOwnerAuthorization`, an `owner-edit` must carry a vault owner hybrid signature (Ed25519 + ML-DSA-65; `vault/firewall-owner.mjs`).
- That signature is re-verified at every `restore()`, using the owner public keys pinned by the vault checkpoint, so this works while the vault is locked.
- A revoked owner key makes the stored edit untrusted.

**Revoked vendor signing keys** (`revokedIssuerKeys`, optional in a signed revocation list)
- Bundles and feeds signed by a revoked key are refused (`issuer-key-revoked`).
- `restore()` then uses an older bundle signed by an unrevoked key. If none exists and `fallbackBaseline` is set, it enforces the bundled baseline (`slot: bundled-baseline-fallback`, alert `stored-policy-not-trusted-baseline-enforced`).

Tests are in `vault/test/vault-firewall.test.mjs`. See `vault/VAULT-REPORT.md`.

## Addendum 2026-11-17: firewall keys and rollback anchor in the v5 vault (branch build/armor-vault-integration)

Everything here is optional. Without a vault binding, `createPolicyStore` / `createEnrollmentPort` behave as before, and the 102 tests above still pass unchanged. Details and the full rollback table are in `vault/VAULT-REPORT.md` §9; the inventory is in `vault/INTEGRATION-MAP.md`.

**Implemented and tested** (`firewall/test/vault-binding.test.mjs`, 7/7; software tier, TEST keys, fake adapter)

**Device-key custody** (`device-key-custody.mjs`)
- `file` is the legacy custody (unchanged).
- With `vault` custody, the Ed25519 device key is a vault entry. Signing a stored local policy or an enrollment request then needs an unlocked vault plus a fresh, purpose-bound, single-use grant.
- Verification at boot uses the public key pinned in the vault manifest, with the vault locked.
- With vault custody, no key file exists in the profile (tested).
- An existing PEM moves only through the explicit `vault/migrate-cli.mjs firewall-device-key` (dry-run / apply / retire / rollback). It keeps the same key, so the enrollment certificate and device-bound bundles stay valid.

**`createVaultFirewallBinding()`** (`vault-binding.mjs`) gives one vault for the store:
- device key;
- owner-edit verifier;
- policy anchor.

**Policy anchor** (revision + digest + revocation epoch in the vault manifest)
- **Detected:**
  - policy files rolled back alone, or `trust-state.json` rolled back alone → `policy-rollback-detected` / `revocation-rollback-detected`. The policy still enforces and an alert is raised. Older candidates are refused (`stale-revision-anchored`);
  - vault files rolled back alone → `anchor-unavailable`, and the bundled baseline is enforced.
- **Not detected on the software tier:** a restore of policy files, vault files and the checkpoint file together.
- A **simulated** monotonic counter detects that last case. It is a protocol test only, not a TPM.

**Tamper** of each stored object is detected and enforcement falls back (never open). The objects tested:
- current and previous policy slots;
- the device-key record;
- the device-key entry;
- the anchor record.

**Denied access** refuses, and neither the adapter nor the store changes, for:
- no grant;
- wrong purpose;
- wrong requester;
- a replayed grant;
- an expired grant;
- a locked session;
- an enrollment request while locked.

**Lapse vs revocation**
- **Lapse:**
  - status is `lapsed-protected` with updates paused;
  - vault unlock, owner edits and restore are unaffected;
  - vendor updates are refused.
- **Revocation:**
  - status is `revoked` with `alert: security-revocation`;
  - the last verified safe policy is kept (a revoked current bundle → the previous verified policy, with the below-anchor state reported).
- Status runs use the SIMULATION coordinator (`deviceProtected:false`).

**Offline restart:** a separate node process with network denied by `sandbox-exec` restores the vault-anchored owner edit with the vault locked, no server, and an empty production issuer keyset.

**Design-only / not done**
- No hardware-backed device key: the SE / TPM / StrongBox gap above remains. The vault custody is Argon2id-passphrase software tier.
- The anchor is not updated automatically after unattended vendor updates. It lags (`anchor-behind`) until the owner unlocks.
- Nothing is wired into a shipped app: `vault/` and `firewall/` are not in the package `files`.
