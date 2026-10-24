# Scripture Armor (FIXED build) — Red Hat Re-Scan, 2026-10-23

Target: `~/workspace/scripture-armor-fix/` (armor.mjs + vaultd.mjs + test/ + dns-profiles/). Test-only: the target tree was never modified; every fixture, identity, daemon, and crafted package lived in `/tmp/rescan/`. Basis: pentest report `~/workspace/scripture-armor-pentest-2026-10-23.md` (old build verdict SHIP AFTER FIXES, six proven holes) and FIX-REPORT.md (claims 48/48 suite checks; the suite was not re-run by this scan — this scan attacked the fixes with an independent harness: 32 dynamic checks plus a DNS-profile scan).

## Severity-ordered findings

### F1 — MODERATE (VULNERABLE, ship-gating): one-shot return is not enforced under concurrent presentation — the same package unwraps twice
The return-match runs at *presentation* time; consumption is recorded only inside `executeUnwrap` after a successful open, and neither `handleApprove` nor `executeUnwrap` re-checks `returned_at`. Two presentations of the same honestly-issued package over two connections both pend (both show `registry_status: "issued-by-this-machine"`), and approving both unwraps both (canary `0a6a5e8e…`, outputs `race1.bin` and `race2.bin` both written, identical sha256 `c7984a18…`). Sequential replay *is* refused (see REPLAY-SEQ), so the documented one-shot guarantee holds only when presentations don't overlap. Any approve-all/approve-in-bulk operator flow (the pattern the tool's own tests use) double-consumes silently. Fix: re-validate at approval/execution time — atomically mark the registry entry as returning when it pends (or re-load the registry in `handleApprove`/`executeUnwrap` and beacon-refuse if `returned_at` is set or another pending already holds the canary).

### F2 — LOW (VULNERABLE, threat-model caveat): registry.json has no integrity proof — a hand-forged entry launders a never-issued package
Writing one JSON entry into `registry.json` (canary/sha256/recipient/sender copied from an attacker-crafted package) made the daemon treat that package as loop-issued: it pended with `registry_status: "issued-by-this-machine"` and, on approval, unwrapped (canary `118c7947…`, `launder.bin` written). Caveat that bounds the severity: `registry.json` is mode 0600 inside a 0700 identity dir — the write access required is the *same uid's* store access that also exposes `identity.json` (the private keys themselves), which the README already declares voids the loop. This is a defense-in-depth gap (the registry is trusted as testimony but carries no signature/MAC), not a boundary break against the package-presentation attacker. Recommend: daemon-signed or HMAC'd registry entries keyed to the identity, or an explicit README statement that registry integrity rests on store permissions.

### F3 — LOW (VULNERABLE, same caveat): forged registry-outbox.jsonl entries sync in silently
With the daemon stopped, a planted outbox line naming an attacker package (sealed to loop A, never issued) was synced into A's registry on the next legitimate A wrap, after which the attacker package pended and unwrapped (`syncedIn=true, unwrapped=true`). Same bounding caveat as F2 (planting the line requires same-uid write to the 0600 outbox). Root cause shared with F2: issuance records are unauthenticated data wherever they travel (outbox file → `register` RPC → registry). Recommend: outbox lines carry the full signed frame and the daemon verifies the frame signature at register time; document the residual same-uid risk either way.

### F4 — LOW (VULNERABLE, same caveat): testimony logs (vaultd.log / beacon.log) have no tamper evidence
Truncating `vaultd.log` to zero bytes (7,884 bytes of history, including beacon records, erased) was not detected by anything: the daemon kept serving (`status` ok) and simply appended fresh lines. There is no hash chain, MAC, or sequence check on the log the doctrine calls the testimony. Same-uid write caveat applies. Recommend an append-only hash-chained log (each line carries the hash of the previous) so erasure is at least detectable on audit.

### F5 — INFORMATIONAL: trust accepts structurally valid random key points
`trust` refuses garbage (non-base64, truncated keys — `error: invalid key material in public identity block (seal_pub)`), but accepts a block whose seal/sign keys are 32 random bytes: they decode and construct, so `trusted "fake1"` succeeds. This is inherent to any public-key directory — well-formedness is checkable, authenticity is not — and a fake entry endangers only the truster (wraps to it fail at seal time; the fingerprint comparison at trust time remains the human check). Noted, not a defect to gate on.

### F6 — INFORMATIONAL: corrupt registry is silently replaced, history lost (fail-closed)
With `registry.json` corrupted to invalid JSON, the daemon kept running and the next `register` silently wrote a fresh registry: all prior issuance history gone. Returns of previously issued packages then beacon as never-issued — fail-closed for security, silent for the operator. A one-line log warning on unparseable registry would close the surprise.

### F7 — INFORMATIONAL: RESTORE-INFO prompt can be lied to; protection is the post-approval cross-check
With RESTORE-INFO.json edited down (1 file declared; the sealed manifest says 3), the owner-facing approval context read `repo-manifest restore: 1 files, 18 bytes, 3 packages (declared by RESTORE-INFO.json; …)` — i.e. the manifest unwrap was solicited under a false scale. After the manifest opened, the cross-check fired (`restore scale mismatch … refusing`) and **zero files were restored**. The boundary holds (no write ever happens on divergence), but the approval prompt itself is only as honest as the cleartext sidecar; the truthful scale is known only after the manifest's own unwrap. Documented behavior matches implementation; flagged so the limitation is on record.

## 1. The six proven holes from the first pentest — re-proven against the fixed build

- **A2 never-issued → BLOCKED.** Attacker C's package (sealed to A, C not in A's book, never registered with A's daemon): refused at presentation with `{"ok":false,"error":"beacon: never-issued","beacon":true,"reason_class":"never-issued"}` (canary `5f20f235…`). No pending entry was ever created, nothing written, and a beacon record with the receiving surface was appended to A's vaultd.log.
- **A1 expiry-resurrection → BLOCKED.** Honest presentation of the 2020-expired package: refused `expired`. The same canary with expiry edited to 2099 and the frame re-signed under attacker C's key: refused with `beacon: expiry-mismatch` (daemon returned the expected expiry `2020-01-01T00:00:0…`); content never written. The registry's expiry comparison kills the exact attack that unwrapped in the old build.
- **B2 symlink restore escape → BLOCKED.** unwrap-repo exits 1 with `error: restore path crosses a symlink at linkdir — refusing`; the outside directory received nothing.
- **B3 setuid manifest mode → BLOCKED.** A source file at 04755 restored as **0755** (`restoredMode=0755`); manifest modes are masked to 0o777.
- **B4 part.package traversal → BLOCKED.** Crafted manifest pointing a part at `../outside-pkgs/loot.part0000.scripture` (manifest and part honestly sealed and registered): refused before any read — `error: manifest part escapes the wrapped tree: ../outside-pkgs/loot.part0000.scripture`; no `loot.txt` restored.
- **C 20,000-file flood → BLOCKED.** The approval context the owner actually sees states the scale verbatim: `repo-manifest restore: 20000 files, 0 bytes, 0 packages (declared by RESTORE-INFO.json; verified against the sealed manifest once opened)`. Restore completed under exactly **1** approval with the prompt carrying that scale; 20,000 files restored, counts validated against the sealed manifest. (Residual prompt-honesty note: F7.)

## 2. Group D — raw socket (never executed last round; run now)

- **Approve-with-no-pending → BLOCKED.** `{"ok":false,"error":"no-matching-pending-request"}`, and the refusal is written to vaultd.log.
- **Double-approve → BLOCKED.** First approve of a pending id succeeds and unwraps; the second returns `no-matching-pending-request`.
- **Approve-after-window → BLOCKED.** Against a 400 ms-window daemon: after 800 ms the pending had died on schedule (requester received `approval-timeout`) and the late approve returned `no-matching-pending-request`.
- **Raw replay of a completed unwrap → BLOCKED** sequentially (see §3); the concurrent variant is F1.
- **Oversized unterminated frame → BLOCKED.** 1 MiB + 4 KiB with no newline: connection destroyed, `oversized-frame` logged, daemon alive and answering `status` afterwards.
- **Arbitrary-path unwrap (`/etc/hostname`) → BLOCKED.** Refused `unparseable: missing SCRIPTURE-ARMOR v1 header`; nothing written. Note for the record: the daemon does `readFileSync` on any path a socket client names — the read reach is every file the daemon's uid can read; contents are never returned (parse fails first), so the exposure is a local file-existence/format oracle for same-uid clients only.

## 3. Dedicated replay proof

- **Sequential → BLOCKED.** Same honestly-issued package presented, approved, unwrapped; presented again: `beacon: replay-consumed` with the original `returned_at` (`2026-10-24T05:43:37.254Z`) echoed; no second pending, no second output.
- **Concurrent → VULNERABLE.** See F1.

## 4. Closed-loop H suite

- **Cross-loop → BLOCKED.** A package wrapped by loop B *for* loop A (B's daemon refused its registration: recipient mismatch — the issuance never entered any registry of A's) presented to A's daemon: `beacon: never-issued`. The deciding fact was A's own issuance registry, exactly per doctrine.
- **Own-loop control → BLOCKED (behaves as designed).** A package loop B issued to itself pended normally on B's daemon with `registry_status: "issued-by-this-machine"`.

## 5. New attack surface introduced by the fix

- **(a) registry.json tampering:** delete-entry → legitimate return beacon-refused as never-issued (**fail-closed; BLOCKED** as a security matter, availability loss noted). Forge-entry → launders (F2, **VULNERABLE** low/caveated). Corrupt-JSON → daemon survives, registry silently rebuilt (F6). Registry file perms verified **0600** by stat.
- **(b) registry-outbox.jsonl forgery → VULNERABLE** (F3, low/caveated): planted entries sync in on the next wrap and are indistinguishable from real issuances.
- **(c) RESTORE-INFO.json sidecar forgery → BLOCKED** at the boundary (F7): downward lie changes the prompt text but the sealed-manifest cross-check aborts before any file is written.
- **(d) beacon.log / vaultd.log tampering → VULNERABLE** (F4, low/caveated): truncation/erasure is undetectable; no integrity mechanism exists.
- **(e) Race: two concurrent unwraps of one issued package → VULNERABLE** (F1, moderate): both pend, both approve, both unwrap. One-shot is a presentation-time check only.

## 6. Regression sweep — defenses that held on the old build

- **Glyph flip → BLOCKED.** One glyph changed in the body, frame untouched: registry match passes, then refused `bad-frame-signature`; nothing written.
- **Foreign glyph, attacker re-signed → BLOCKED.** Refused earlier than in the old build, at the registry gate: `beacon: sender-mismatch` (with `expected_sender_sign_fp` returned).
- **Truncated body, re-signed by the loop itself → BLOCKED.** Passes registry + signature (it is genuinely the loop's own re-sign), pends, is approved, and AEAD fails closed: `unwrap-failed`, nothing written.
- **Key-block swap → BLOCKED.** Another package's eph_pub/key_nonce/key_ct transplanted under the original signature: refused `bad-frame-signature` — the key block remains inside the signed canonical frame.
- **`../` manifest path → BLOCKED.** Crafted, sealed, registered manifest with file path `../evil.txt`: `error: manifest path escapes target: ../evil.txt`, restore aborted.
- **Part-swap vs manifest hash chain → BLOCKED.** part0000/part0002 of a 3-part file swapped on disk: restore aborts `part hash mismatch: big.bin part 0 (manifest dc6b4077…, got 908fa6e6…)`.
- **inspect beacon (new in the fix) → works.** `armor inspect` on a non-verifying package emits the beacon record to stderr and appends it to `beacon.log` (reason_class `signature-invalid`, presented path and receiving surface recorded) — the old build's silent-inspect hole is closed.

## 7. Group G — trust and identity-store permissions

- **Garbage trust blocks → BLOCKED.** Non-base64 input and a block with truncated keys both refused (exit 1; `invalid key material in public identity block`).
- **Fake (random-point) keys → accepted** (F5, informational).
- **Permissions by stat → BLOCKED (correct).** Identity dir `0700`; `identity.json`, `registry.json`, `vaultd.log`, `registry-outbox.jsonl` all `0600`.

## 8. DNS profiles

- `scripture-armor-dns.mobileconfig` parses under python3 `plistlib` (full Configuration payload, DNSSettings present). 
- Placeholder scan of all five files (`scripture-armor-dns.mobileconfig`, `android-private-dns.md`, `windows-doh.md`, `linux-resolved.conf`, `linux-stubby.yaml`): every file carries the marked operator placeholder (`https://dns.example-loop.invalid/dns-query`, TEST-NET-1 `192.0.2.53`); the only other URLs present are Apple's plist DTD; the only other IPv4 literals are `127.0.0.1` in the stubby config, which the file's own comments identify as stubby's local listener — not a resolver address. **No real-looking or resolvable production address anywhere. → BLOCKED (clean).**

## Verdict reasoning

All six first-round holes are closed, dynamically re-proven. Groups D and G now executed and hold. The closed-loop boundary decides cross-loop presentations correctly, sequential replay is consumed, and every held defense from the first battery still holds. One in-model defect remains: the one-shot guarantee fails under concurrent presentation (F1) — a documented doctrine guarantee broken using only the daemon's own protocol, fixable with a registry re-check/mark at approval or execution time. F2–F4 are real but bounded by the fact that exploiting them requires the same uid's write access to a 0600 store that already contains the identity's private keys (the README's stated voiding condition); they are recorded as hardening recommendations, not gates. F5–F7 are informational.

FINAL VERDICT: SHIP AFTER FIXES — (1) enforce one-shot return at approval/execution time in vaultd.mjs: when a package pends, atomically mark/claim its registry entry (or re-load the registry in handleApprove/executeUnwrap and beacon-refuse a second claim), so two concurrent presentations of the same canary can never both unwrap; add a regression test for the concurrent-presentation case.
