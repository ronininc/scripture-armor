# Scripture Armor security review (2026-11-15)

## Staged fix

Based on crypto hardening commit a4bc9f5, this change closes a confirmed inbound NDJSON frame-limit bypass in both local requester/owner and mesh server sockets. Previously an oversized frame ending in a newline escaped the limit; JavaScript character length also undercounted multibyte payloads. Chunk-by-chunk UTF-8 decoding could corrupt valid Unicode.

The shared parser now enforces the byte limit before buffering each fragment, strictly decodes only complete UTF-8 frames, and closes a failed stream. A batch with an invalid later frame is rejected as a whole before application dispatch. Both standalone packaging source and required manifest include the new module.

## Verification

- vaultd syntax check and git diff --check passed.
- 38/38 focused tests passed: framing, crypto regression, entitlement client, account session, paid activation, installation quota.
- 4/4 actual standalone source-closure/runtime-copy tests passed.
- No installed app, live daemon, real identity, credentials, or production service changed.

## Entitlement review

Licensed scan/review routes use fresh account entitlement checks. The signed identity-bound paid activation marker is historical activation evidence, not an ongoing subscription authorization token. Owner-local unlock/display and paid licensed actions must remain distinct. No speculative expiry or launcher offline-owner gate change was made.

Launcher downstream shim authorization was not fully traced in this pass, so no claim of a bypass or complete paid-launch proof is made.

## Other observed blocker

Earlier disposable dashboard lifecycle fixture failed closed at device inspection (checked=0, blocked=4). Direct inert sandbox review reproduced `Low-priority review could not start` at the child priority setup. This is not evidence of entitlement failure; the isolation/priority boundary was not weakened to force a passing result. Requires separate runtime startup diagnosis before end-to-end deployment proof.
