# Reload / bootstrap pass
2026-11-16. Still not a finished or active firewall.

Completed safely:
- Exclusive signed initial policy bootstrap, installer-only and not exposed over XPC; existing policy cannot be overwritten through bootstrap.
- Transactional in-process PolicyRuntime snapshot. Invalid/stale/busy updates refuse; failed apply keeps prior policy; stop cancels pending completion so an asynchronous callback cannot resurrect protection state. Acknowledgment explicitly covers new flows only.
- Native provider now calls Apple's applySettings from its start/reload implementation and uses atomic policy snapshots. This code was TYPECHECKED, never instantiated/activated.
- 29/29 pure Swift checks now pass (11 policy, 10 store/control, 8 bootstrap/reload). Node tests remain 25/25.

Genuine blocker encountered:
An anonymous local XPC negative-authentication test was attempted without any registered service or OS/network changes. Swift's interpreter aborted constructing NSXPCInterface because it lacked the extended Objective-C method signature metadata. A second attempt importing a Clang protocol header also failed before any message/peer-authentication test could run. Both failure logs are preserved as xpc-interpreter-blocker.txt and xpc-clang-test-results.txt. They are NOT passing XPC tests.

The next real XPC milestone needs a normally compiled native harness with appropriate signing identities. Positive release-code-requirement testing necessarily needs signed peer binaries. No binary was signed, no production key was created, and no exception was added to bypass the real peer requirement. No installed Armor/Claude work was touched. Failure is confined to isolated interpreter test processes.

Additional platform coverage finding from the installed Apple SDK:
NEFilterSettings.h says the default filtering action applies to non-loopback traffic; loopback defaults to allow unless explicit matching filterData rules are added. Current candidate settings use an empty rule list. Therefore loopback coverage is NOT present even if the candidate were loaded. Raw/packet/all-device coverage and existing-flow revocation are also still unproved. Do not advertise all outgoing traffic protection from this scaffold.

Remaining production work: protected installer/bootstrap packaging and sandbox/App Group access, live signed controller-to-provider IPC and reload acknowledgments, current-flow policy application, explicit loopback and packet coverage, deployment issuer/enrollment, OS consent/signing/provisioning and real security/load/recovery tests. The control service still correctly reports persistence rather than claiming provider activation.
