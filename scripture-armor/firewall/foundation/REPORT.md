# Scripture Armor outbound firewall foundation
2026-11-16. Isolated prototype, NOT an installed firewall or release candidate.

## Verified result
20/20 local Node tests pass. No OS network changes, no signing, deployment, credential reads, live entitlement calls, downloads or changes to Claude's work. No new pricing. Included under the existing $99/month Scripture Armor subscription, using product `scripture-armor`.

Files: firewall-core.mjs (pure decision/policy/adapter/entitlement contract), firewall-core.test.mjs, test-results.txt, armor-membership.mjs (bridge), entitlement-client.mjs (unchanged snapshot from 7525fd5).

## Architecture evidence
Read Armor worktree 7525fd5. lib/armor-egress.mjs is the engine's governed outbound request path, not a device-wide interception point. scripture-armor/device-protection.mjs is static local inspection and explicitly reports wholeDeviceCoverageVerified:false. scripture-armor/entitlement-client.mjs performs the existing authenticated membership check. paid-activation.mjs signs a local record but its hasPaidActivation() checks existence/signature rather than term expiry: that marker alone must not activate the new firewall. No changes to these originals.

## Implemented foundation
- Immutable versioned policies with explicit defaults, exact address/app/protocol/port predicates, deny-overrides-allow and strict unknown-field rejection. Invalid flows block. No implicit DNS, loopback or payment bypass.
- Existing authenticated membership integration. No caller `paid=true` switch. In-memory offline lease bounded by both membership term and max 24 hours, invalidated on backward clock movement or explicit revocation. Restart requires refresh; persistent offline authority not implemented. Network errors preserve only the prior bounded lease. Client gate is not a tamper-proof OS security boundary.
- OS-neutral declarations for five prospective adapters. ALL honestly marked unimplemented. No dynamically loaded arbitrary plugin code.
- Readiness separately requires native enforcement, coverage, active membership, owner opt-in, OS approval, install and health. Even readiness never reports whole-device protection: live attachment and probes are still needed.
- Decision results contain reason/rule/revision, not traffic bodies or credentials. No model in the per-flow hot path.

## Agnostic integration contract
Independent adapters share policy format and normalized flow metadata. Native providers authenticate their controller locally, derive process identity from OS credentials/signature rather than request fields, and perform evaluation inside the enforcement boundary. The JS reference evaluator is not a per-packet IPC service. Extensions must declare actual protocols, address families, traffic scope, platform and evidence. Unsupported predicates or stale versions must reject an update, never silently broaden access. Future CIDR/DNS rules, transports and integrations need schema versions and contract tests. Current exact-IP contract requires OS-canonical strings; DNS identity and encrypted content inspection are NOT implemented.

Policy replacement must be verified, version-monotonic and atomic with a last-known-good rollback; no executable expressions. Hosted APIs/third-party integrations may propose rules only through the authenticated control plane; they never get OS authority directly. Signed policy transport, trusted identities, native IPC and rollback are still implementation work.

## Native adapter plan and honest limitations
- macOS: Network Extension content/packet filtering packaged as signed system extension with matching team and required provisioning; OS approval through host app. Need both connection and packet coverage assessment for UDP/QUIC, IPv6, raw traffic, VPNs, loopback, reboot and existing flows. Current Node engine wrapper is insufficient.
- Windows: Windows Filtering Platform ALE v4/v6 for outbound connection authorization; supplement where needed for raw/protocol coverage. Privileged service, narrow ACLs, atomic filter transactions and genuine Windows tests needed. No Windows code executed here.
- Linux: dedicated nftables inet output chains for local-origin IPv4/IPv6; forwarded/container/network-namespace traffic needs separate coverage. Never flush another firewall's rules. No Linux enforcement written or executed.
- Android: VpnService needs device-owner/user consent as applicable; coexistence with another active VPN and always-on behavior must be disclosed. Not equivalent to unrestricted kernel hooks.
- iOS: system-wide content filtering has managed/supervised-device constraints. Do not advertise universal consumer-device parity; packet tunnel is not a blanket license to bypass deployment rules.

## Required user-visible behavior before release
Once initially authorized through the OS, automatic start is reasonable. Payment alone never grants OS approval. Expose active/degraded/offline/paused status and coverage honestly, plus stop/uninstall/recovery. Do not MITM HTTPS, add interception certificates, capture payloads, or send browsing histories to fleet learning by default. A firewall does not automatically make third-party servers post-quantum; encrypted peer wrapping and ordinary internet traffic are different capabilities.

Recommended billing/failure distinction (not activated): term expiry disables paid updates/management with an explicit notice, never silently removes last-known-good protective rules or locks the user out of the whole internet. Outage within a valid bounded lease should not toggle protection. Native crash behavior and strict block-all mode require explicit setup choice and verified recovery path. Existing authenticated membership responses are transport-verified, not server-signed offline receipts; durable offline entitlement would need a signed receipt protocol and secure persistence, not the existing device-self-signed activation marker. These lifecycle choices need implementation and product acceptance before shipping.

## Release gates still outstanding
1. Native macOS provider/host target and authenticated IPC; build with correct Apple provisioning, sign/notarize only in approved release pass.
2. Native trusted policy persistence, transaction/rollback, lease handling and bounded metadata logs.
3. Paid activation/deactivation UI and disclosures, rescue path and uninstall. No secret or persistent entitlement material in public files.
4. Independent real-device IPv4/IPv6 TCP/UDP/DNS/QUIC/raw/loopback/VPN/reconnect/reboot tests, app identity spoof tests, endpoint outage/clock/expiry/revocation/tamper tests, latency/CPU/memory evidence.
5. Cross-platform adapters built and tested separately. Simulation tests are not interception evidence.

## Official sources checked
- Apple Network Extension / deployment / system extensions:
  https://developer.apple.com/documentation/networkextension
  https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment
  https://developer.apple.com/system-extensions/
  https://developer.apple.com/videos/play/wwdc2025/234/
- Microsoft WFP ALE:
  https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-
  https://learn.microsoft.com/en-us/windows/win32/fwp/best-practices
- Netfilter hooks:
  https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks
- Android VPN lifecycle/consent:
  https://developer.android.com/develop/connectivity/vpn

These documents support choosing native adapters, not a claim that those adapters have been built.

## Native macOS continuation
See native-macos/RELEASE-BLOCKERS.md. Swift Network Extension provider scaffold and host configuration preparation now typecheck; 11/11 native policy checks pass. Native enforcement remains uninstalled and unverified.

## Secure control continuation
See native-macos/SECURE-CONTROL-CONTINUATION.md: signed issuer reference, native persistent policy store, XPC control scaffolding and audit-token identity resolver added. 25/25 Node and 21/21 Swift checks pass; no live provider/control activation.

## Reload and bootstrap pass
Native pure tests increased to 29/29; typecheck passes. Anonymous XPC test is BLOCKED by interpreter Objective-C metadata, not passed. See native-macos/RELOAD-BOOTSTRAP-RESULT.md.

## Cross-platform contract pass
Linux nftables batch and Windows WFP plan compilers added with 6/6 tests. Native backend execution blocked by absent nft in existing container and absent Windows SDK/compiler. Mobile restrictions freshly verified; see platform-adapters/REPORT.md.
