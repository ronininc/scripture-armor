# One-flow local authority-to-output proof

Synthetic only. This test extends the existing platform-authority bridge proof without editing any production module, live store or key.

For BOTH paid and fleet:
1. Actual local Miniflare D1 stores signed authority snapshots.
2. Actual CRM adapter reads current bindings/evidence/revocations.
3. Real update-host worker validates synthetic install certificate and bearer binding, issues ES256 grant/status.
4. Actual Kingmaker generated-output composition checks signed grant/status before and after operation.
5. Actual standalone Armor daemon, using synthetic separate product/home, authenticates owner socket and hybrid possession proof.
6. Actual generated-output sealing endpoint encrypts and dual-signs receipt.
7. Independent Kingmaker consumer validates receipt; separate synthetic recipient decrypts byte-for-byte.

Negative checks: missing signed grant denied, fleet local withdrawal denied, authoritative D1 revocation denies fresh status and protected output. Existing harness also checks wrong binding/key/tamper, all six revocation classes, bridge caller auth, challenge replay, wrong audience and unconfigured denial.

Run:
```
PLATFORM_AUTHORITY_CHECKOUT=/path/to/platform-entitlement-review \
CAPABILITY_HOST_CHECKOUT=/path/to/kingmaker-release-source \
ARMOR_PROVIDER_ROOT=/path/to/armor-output-seal \
node scripture-armor/test/trio-authority-output-proof.mjs
```

Verified 2026-11-16 using the local Nov15 checkouts. Result: all assertions passed, process exit0. Requires platform checkout's existing esbuild/Miniflare dependencies. Test uses disposable local D1, ephemeral service keys, temporary daemon identity, ephemeral recipient keys and a synthetic installation; all keys remain local. Cleanup stops daemon and disposes DB.

Limits: not a production payment/webhook proof, real owner enrollment, real grant, deployed host/CRM request, Launcher webview UI flow, or installer/package test. The account/device/provider evidence is deliberately signed fixture evidence. No live services, billing, installation or publication occurred.
