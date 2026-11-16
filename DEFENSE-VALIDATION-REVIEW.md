# Defensive validation and human application boundary

2026-11-16. Isolated local evidence, not production certification.

## Independently reproduced
- Armor source 46f081b, Kingmaker consumer c5a51c9: 18 targeted tests pass, zero skips. Actual temporary owner Unix socket auth; hybrid possession and dual signatures; receipt replay/tamper; wrong recipient; bounded framing/UTF8; error-path derived-key cleanup; byte-exact recovery.
- Additional comparative script in ../armor-defense-validation: 13 assertions pass. Plaintext control reveals synthetic canary; sealed output does not; wrong identity cannot unwrap; correct identity recovers every byte. Altered package, missing/forged signature, audience/input/recipient mismatch, wrong provider and expired receipts denied.
- Host Node26.4.0. No external scanners, production attacks, customer secrets, live credentials, or deployments. Initial restricted socket EPERM was environment restriction, not Armor defect.

## Found and patched
shield-loop.runCycle automatically applied generated state after machine regression approval. There was no human application authorization at this function boundary. Added fail-closed host authorization callback after regression gate, before active configuration writes. Approval binds exact candidate plus active configuration digest and explicit scan roots. Missing approval leaves awaiting-human-approval. Relative/traversal/root scope rejected; mutation/state drift invalidates approval. Five new isolated tests pass, no skips.

The callback is a TRUSTED HOST boundary, not an authenticator. Host must authenticate a real user request or scoped standing authorization. Paid managed operation may use previously authorized policy within its limits; free operation may use an explicit request. A payment alone is not target authorization. Fleet managed-service equivalence is not inferred. No entitlement changes made. Do not pass untrusted JSON booleans as this callback. Scope path symlink resolution and runtime isolation remain responsibilities of the execution boundary. No new production runner is wired; source search finds runCycle only in tests.

## Not established / limited-production gates
- Full shield gate cycle tests both skipped because evidence stores absent. No claim complete autonomous loop runs end-to-end.
- No Artex/Strix-class full attack run, no superiority comparison, no blanket unhackability proof. Original Artex broader execution boundaries require containment before such a demonstration.
- This run does not prove production account enrollment, real billing/fleet authority, key recovery/rotation drill, live revocation propagation, Windows/Linux packaging, notarization, or external security audit.
- Encryption protects sealed bytes, not plaintext already open in an authorized process, compromised OS/admin, stolen private keys, memory scraping, application logic flaws, or denial of service generally. Absence of canary is not by itself encryption proof.
- Generated-output endpoint is bounded to 256KiB; no claim all project sizes flow through it unchanged.
- Paid-core client code confidentiality is not guaranteed by encryption or packaging.

Safe claim: “In isolated tests against this candidate, unauthorized key access and the enumerated tamper/replay cases were rejected, while the authorized recipient recovered the original bytes.”
Unsafe claim: “Artex cannot hack Armor,” “unbreachable,” or “prevents every attacker technique.”

No third-party tools acquired, installed or incorporated. Future comparison must pin official source/version/license, isolate owned targets, preserve equivalent control conditions, record attempted actions and outcomes, and distinguish scanner detection from exploitation and cryptographic confidentiality.

Follow-up: repeated all 18 targeted tests against exact review candidate armor-review-123 eca2f1909f512bcfeb80ec722ea58c7557ab5196 with actual current Kingmaker consumer: 18 pass, zero skips, exit0. This verifies candidate source, not installed packaged executable behavior.
