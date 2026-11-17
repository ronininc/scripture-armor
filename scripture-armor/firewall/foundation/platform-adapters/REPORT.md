# Cross-platform adapter continuation
2026-11-16. Isolated, non-enforcing contract implementation.

## Added and tested
compile.mjs produces Linux nftables candidate batches and Windows WFP ALE candidate filter plans from the existing core policy schema. 6/6 tests pass. Unknown fields, per-app predicates not implemented by these backends, and undefined other-protocol semantics are rejected rather than silently widened. Linux rules place denies before permits. Windows plans emit separate v4/v6 layers and higher deny weights. Neither compiler invokes a command or claims activation/coverage.

Linux candidate uses a dedicated inet output table for local processes in the host network namespace. It does not flush existing firewall rules. Initial application only; transactional replacement/rollback and table ownership detection remain future native work. Namespace/container/forwarded traffic needs separate design. Kernel policy acceptance and real packet behavior are UNTESTED.

Windows candidate plans cover outbound connection authorization, not every packet. A native service must validate/translate plan types, create its own provider/sublayer, use WFP transactions and enforce protected service ACLs. Do not set hard-permit flags that defeat another firewall. Collision/priority and policy-change reauthorization must be measured on Windows. No Windows SDK/cross-compiler is installed here; no Windows binary was built or executed.

## Real safe probe
The existing ronin-kali-bench image was attempted with --pull=never --network none --cap-drop ALL --security-opt no-new-privileges and nft --version. Container runtime reported nft executable absent. It was automatically removed, no image downloaded, no volume mounted, no network access and no host firewall changed. Consequently no nft native parse/load test is claimed.

## Mobile restrictions verified from official sources
Apple TN3134: system-wide content filtering on iOS uses supervised devices, with separate managed per-app and child/Family Controls cases. The Screen Time exception is for child devices with parent/guardian authorization, not general adult consumer parity. macOS content and packet filters are system extensions. iOS URL filters are a distinct capability, not an all-protocol firewall. Packet tunnel use must meet Apple's documented intended uses and is not a blanket workaround.
https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment
https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers

Android VpnService requires first-use OS approval and visible lifecycle controls. Only one VPN service can be active for a user/profile, so enabling Armor can displace another VPN. Work profiles and bypass/always-on behavior must be declared. No Android app or traffic interception has been implemented.
https://developer.android.com/develop/connectivity/vpn

Microsoft WFP orders filters within sublayers by weight and arbitrates among sublayers. The default filter permit is soft; default filter block is hard. Our plan needs native coexistence tests, not an assumption of sole ownership.
https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration

Netfilter's output path covers locally generated traffic. It is not synonymous with forwarding or every container namespace.
https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks

## Exact next signed action, not performed
Build native macOS test peers with Clang/Swift Objective-C protocol metadata, then sign disposable controller/service test binaries with the existing authorized Developer ID and expected Team ID/bundle identifiers. Use an isolated anonymous XPC endpoint, verify expected peer accepted, wrong peer denied, and no privileged production service installation. This is separate from signing or activating the firewall itself. User's leave-signing instruction is respected; no signing invoked.

After those tests: separately approve the concrete Network Extension install/enable security-setting change and its signed identity/configuration. Provisioning/issuer keys must never be fabricated or silently generated. Windows and Linux execution requires suitable isolated hosts/toolchains, not host firewall modifications on this Mac.
