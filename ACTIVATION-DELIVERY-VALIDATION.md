# Armor 1.2.2 activation and delivery validation

Local base: a4bc9f5 (isolated Armor hardening snapshot). No production credentials, user keys, installations, or deployed files changed.

## Verified

Nine serial Node test suites: entitlement-client, activation-flow, paid-activation, account-session, account-session-persistence, dashboard-account, dashboard-checkout, installation-quota, product-boundaries. **56 passed, 0 failed, 0 skipped.** Log: activation-validation-final.log.

Added two regression cases proving the production default refuses absent/malformed account sessions before network access and sends only the validated session, not caller-supplied credentials, to the fixed Ronin entitlement endpoint. Existing suites cover denied/expired/stale receipts, redirects, malformed and oversized responses, deadlines, first-activation mutation ordering, signed identity-bound marker tampering, account/quota and product boundaries. All network interactions in these tests are synthetic/local.

The durable paid activation marker preserves access to an existing owner's vault. It is not a current subscription proof or a server-issued license: it is signed by the local owner identity. Paid dashboard review and device lease paths separately verify current server entitlement. Do not replace those checks with marker presence.

## Delivery limits

Website worker reports the public Armor 1.2.2 macOS ZIP link resolves, while the legacy authenticated worker download route still references 1.1.1 R2 release objects. That worker owns resolving the mismatch after confirming actual bytes; changing a version string alone is insufficient.

The published ZIP has not been downloaded or inspected here. These local tests do not prove its contents match the hardened candidate, that its signature/notarization is valid, or that a fresh paid member can activate the deployed service. No real purchase or entitlement creation was performed.

The source package manifest lists executable JavaScript including armor.mjs, scan.mjs, and vaultd.mjs. Dashboard access controls are not evidence that shipped implementation cannot be inspected by a recipient. Do not claim paid-core secrecy or publish this candidate based solely on this test result. Distribution contents and paid-core boundary need separate inspection before release.
