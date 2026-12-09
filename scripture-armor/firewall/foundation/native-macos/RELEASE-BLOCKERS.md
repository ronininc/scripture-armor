# Native macOS continuation, 2026-11-16

## Actually completed
- Swift policy parser/evaluator with canonical IPv4/IPv6 matching, deny precedence, strict known fields, signed policy-envelope verification, subscriber/device binding, current membership term and monotonic revision check.
- NEFilterDataProvider subclass handling outbound socket-flow callbacks and allow/drop verdicts. It is intentionally unprovisioned and refuses startup without trust material. Unknown outbound endpoints drop; inbound flows are outside this component's scope.
- Host configuration preparation builds an NEFilterProviderConfiguration but never calls saveToPreferences, enable, extension activation or any network-setting API. Explicit filterPackets=false avoids suggesting packet coverage exists.
- Native source typechecked successfully against installed Xcode macOS SDK. Deprecation warnings remain for backward-compatible NWHostEndpoint access; no error.
- 11/11 executable Swift policy checks passed via interpreter. Ephemeral test signing keys stayed in memory. No app/extension binary was signed, built for installation or activated.

## Cannot claim done
This is a typechecked implementation scaffold, not a loadable release extension or proof traffic was intercepted. No host target, extension entrypoint, provisioning profile, entitlements or user-approved activation was installed. No app UI was modified. App identity predicates are deliberately rejected by this adapter pending OS audit-token/signing-identity implementation; unrecognized conditions must never be dropped silently.

Signed policy channel is a proposed secure handoff, not a deployed issuer. Existing entitlement-client JSON is authenticated over HTTPS but NOT this signed policy envelope. Need a trusted host/controller bridge and issuer integration under the existing subscription, not a new paid product. Production verification keys and secure device binding are nil intentionally; do not paste secrets into source. Public key provisioning is not enough: authenticated local management, protected monotonic revision storage, atomic update, restart rollback defense and key rotation are still required. Current provider minimumRevision=0 is a deliberately marked scaffold and MUST be replaced by secure persistence before activation.

The current app build script unconditionally ad-hoc signs and does not package Network Extensions. It was inspected only, not invoked. Integration needs an explicit extension target and host entitlements, a signing/provisioning pass and system-extension approval. The Network Extension data provider cannot use unrestricted outbound IPC/logging like a normal Node service; maintain Apple's privacy separation. Avoid TLS interception and payload export.

Resource usage: sequential typecheck and policy interpreter only, no models, downloads or build bundles. Existing app, Claude worktree, identity and OS/network state untouched.

## Required tests before user activation
Controlled real-device validation of allowed and denied TCP/UDP IPv4/IPv6 connections, unknown endpoints, DNS/QUIC, existing flows/policy replacement, crashes/reboot, VPN/coexistence, captive portal/recovery, loopback and application identity. Packet/raw-flow interception requires a separate assessed provider. Need bounded memory/latency measurements. A socket-flow prototype does not fulfill 'every outgoing packet'. No iOS/Windows/Linux implementation exists.

## Files
FirewallPolicy.swift, FilterDataProvider.swift, HostConfiguration.swift
PolicyTests.swift + generated PolicyTestsCombined.swift
native-test-results.txt, typecheck.txt
