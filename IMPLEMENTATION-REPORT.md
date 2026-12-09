# Scripture Armor targeted hardening, 2026-11-15

## Baseline and scope
Local source `/Users/robbiebrown/armor-122-build`, git4e909ad4e0965fed3099cc02bb4b02b57086393f, package1.2.2. Isolated source snapshot with parent `lib/` retained so account-session keychain-seal imports resolve. Original checkout and installed apps unchanged. No live keys read or migrated; test keys were synthetic and temporary. No publication or release.

## Implemented
- Strict canonical lowercase64-character SHA256-hex MAC validation before decoding and `crypto.timingSafeEqual`; rejects malformed/truncated hex rather than accepting Node's permissive hex decoding.
- Applied helper to identity, protected record, address book, registry, testimony log HMAC, and plaintext commitment comparisons.
- Clear derived wrap-key Buffers in finally on successful and failed sealing/unsealing. This is best-effort Buffer clearing, not guaranteed JavaScript heap erasure.
- Fixed existing product-boundaries test fixture to copy its required daemon-transport dependency. Original source reproduces the missing-module failure; fixed fixture tests real isolation instead of failing at import.
- Five new regression tests: strict hex rejection; identity tamper refusal; disk integrity; signed v4 round-trip; buffer clearing on success and injected cipher errors.

## Proof
Node v26.4.0. Syntax checks and `git diff --check` pass. Serial targeted command:

```
cd scripture-armor
node --test --test-concurrency=1 test/crypto-hardening-regression.test.mjs test/credential-vault.test.mjs test/dashboard-checkout.test.mjs test/entitlement-client.test.mjs test/activation-flow.test.mjs test/paid-activation.test.mjs test/account-session.test.mjs test/dashboard-account.test.mjs test/product-boundaries.test.mjs test/installation-quota.test.mjs
```

56 passed,0 failed,0 skipped in1.95s. `targeted-tests.log` holds results. Correct tree layout allows both dashboard-account and installation-quota suites to pass. `baseline-product-boundaries.log` records original fixture failure.

## Limits
Not a full scan, full daemon E2E battery, native packaged test or production deployment. No cryptographic format, key custody, entitlement policy, algorithm parameters or live identity changes. NDJSON bounding, identity confidentiality, v5 and metadata padding remain separate work. Constant-time primitive use is established, not whole-program timing immunity.
