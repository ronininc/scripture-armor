# LOCAL TWIN — NOT A NIST ISSUANCE

# NIST/FIPS Test-Apparatus Digital Twin — Report

Built and run by Muse, 2026-10-28, on Robbie's order (2026-10-28 03:55 MST):
reconstruct NIST's ACVP server and the FIPS 140-3 self-test battery locally,
run them against the same Node/OpenSSL PQ stack Scripture Armor invokes, and
report the numbers. Every artifact the twin emits carries the marker line
**"LOCAL TWIN — NOT A NIST ISSUANCE"** — provenance travels with the artifact.
Runtime: Node v24.22.1 / OpenSSL 3.5.9.

## The numbers

### Twin 1 — ACVP server twin (usnistgov/ACVP-Server @ `975de31eb83d87039ec88934fdc47d8c312b892d`, HEAD verified)

**Replay — the full published census, re-graded through the twin:**

| measure | count |
|---|---|
| cases | 1,770 |
| gradeable on this platform | 534 |
| **passed** | **534** |
| **failed** | **0** |
| not gradeable (interface) | 1,236 |
| byte-exact passes | 240 |

The twin's session driver asserts this census on every run and exits non-zero
if it ever differs — it reproduces NIST-CHECK §10 exactly.

Per set (cases / gradeable / passed / failed / not-gradeable / byte-exact):
KEM keyGen 75/75/75/0/0/75 · KEM encapDecap base 165/165/165/0/0/30 ·
KEM encapDecap tr1 195/195/195/0/0/60 · DSA keyGen 75/75/75/0/0/75 ·
DSA sigGen base 360/8/8/0/352/0 · DSA sigGen tr1 720/13/13/0/707/0 ·
DSA sigVer 180/3/3/0/177/0.

**Fresh — 375 twin-generated vector sets' cases (twin vsIds 910001–910005),
expected values computed by the independent pure-Python reference
implementations (kyber-py 1.2.0, dilithium-py 1.5.1), never by the stack
under test:**

| measure | count |
|---|---|
| cases | 375 |
| gradeable | 345 |
| **passed** | **345** |
| **failed** | **0** |
| not gradeable | 30 |
| byte-exact passes | 225 |

Composition: KEM keyGen 75 (byte-exact) · KEM encapDecap 105 (75 byte-exact
decapsulations including 15 corrupted-ciphertext implicit-rejection cases +
30 interop encapsulations) · DSA keyGen 75 (byte-exact) · DSA sigGen 60
(30 gradeable validity passes; 30 internal-interface cases counted
not-gradeable, each carrying a recorded reference `_verify_internal`
self-check) · DSA sigVer 60 verdict matches (30 valid / 15 corrupted
signature / 15 wrong message). Fresh key-check cases were deliberately not
generated: their acceptance semantics are implementation-defined, and the
published key-check cases are already covered by the replay.

### Twin 2 — FIPS 140-3 self-test twin (boundary: `scripture-armor-v2/armor.mjs`, sha256 `d5365c48…`, v1.1.1)

**19 of 19 battery tests pass; final state OPERATIONAL; the gated service
probe is served only in that state.**

- Pre-operational: HMAC-SHA-256 integrity test over the boundary file — pass.
- CASTs (known-answer tests) for every algorithm in the boundary — all pass:
  SHA-256 ×2 (FIPS 180-4 examples), HMAC-SHA-256 ×2 (RFC 4231), HKDF-SHA-256
  (RFC 5869), ChaCha20-Poly1305 (RFC 8439 App. A.5, byte-exact incl. tag),
  X25519 (RFC 7748 §6.1, 4 checks), Ed25519 (RFC 8032 TEST 1, 3 checks),
  ML-KEM-768 + ML-DSA-65 (values extracted at runtime from the pinned ACVP
  tree, tg/tc recorded; the tree's only gradeable ML-DSA-65 sigVer case is a
  *negative* case, expected verdict false — the battery compares equality,
  never assumes true).
- Conditional: pairwise-consistency tests for X25519, Ed25519, ML-KEM-768,
  ML-DSA-65 — pass, plus a PCT negative control (mismatched keypair is
  caught) — pass.
- Entropy health (SP 800-90B form, over 1 MiB of CSPRNG output): repetition
  count test (cutoff C=6) and adaptive proportion test (window 512, cutoff
  C=13) — pass; both negative controls (constant stream, 50%-biased stream)
  alarm as required — pass.

**Error-state demonstrations (the battery can fail, and fails closed):**
- Demo A — one byte flipped in a scratch copy of `armor.mjs`: integrity test
  fails, battery halts at test 1 (KATs never run), state ERROR, service
  probe refused.
- Demo B — one hex digit flipped in the HKDF KAT's expected value (boundary
  intact): CAST fails, state ERROR, service probe refused.

## Fidelity statement

**Byte-for-byte / rule-for-rule:** the vector-set, prompt, expected-results,
response, and validation schemas and field shapes (taken from the pinned
gen-val artifacts themselves); the generation structure (test-group/case
composition, per-set case counts, seed handling for keyGen, implicit-rejection
cases); the grading rules and the gradeability gate order (externalMu →
preHash → internal interface → non-empty context), identical to NIST-CHECK
run 1 — the module under test sees prompts only, the grader alone holds
expected results; KEM keyGen/decapsulation and DSA keyGen graded byte-exact,
KEM encapsulation graded by server-held decapsulation interop, DSA sigGen by
produced-signature validity, DSA sigVer by verdict match. FIPS side: the
§4.10 state machine (pre-operational integrity + CASTs before any service,
conditional tests on events, ERROR state inhibits data output).

**Not byte-for-byte, and cannot be:** NIST's own entropy draws are
unrepeatable by anyone — fresh-vector entropy here is the OS CSPRNG, and
reproducibility comes from the recorded artifacts, not from matching NIST's
draws. The registration capability block is a protocol-shape reconstruction:
the pinned checkout materializes gen-val artifacts and docs, not the C#
server source, so registration shapes were taken from the artifacts. The
FIPS twin's integrity key is twin-provisioned at seal time (a validated
module provisions it inside the boundary at build). The FIPS standard's text
is paywalled; section citations (§4.10, §4.10.1, §4.10.2; SP 800-140F CAST;
SP 800-90B §4.4.1/§4.4.2) follow NIST's public CMVP documentation and public
summaries of the derived test requirements. FIPS 140-3 also removed the
140-2 continuous RNG test as such — the SP 800-90B health tests occupy that
role now, and that is what the twin implements.

**Not reconstructable in a software-only local twin (stated, not skipped):**
§4.7 physical security; §4.6 operational-environment testing; §4.4
roles/services/authentication as a validated module enforces them; §4.9 SSP
zeroisation (JavaScript exposes no hooks into OpenSSL memory); ESV entropy
validation (requires an accredited lab and the raw noise source — Node
exposes only CSPRNG output); EMI/EMC; the security-policy document set; and
CMVP lab review itself.

**Finding, stated plainly:** `armor.mjs` as shipped embeds no FIPS state
machine and runs no self-tests; the twin supplies the wrapper gate around
it. That is a gap between the module and the FIPS shape, recorded here as a
finding — not a defect claim about the cryptography, which passed every
test both apparatuses could execute.

## Exact claim wording these numbers support

> "We rebuilt NIST's own test setups locally and ran them ourselves.
> Against NIST's published ACVP test files for ML-KEM and ML-DSA, every
> case our platform can execute passes — 534 of 534, zero failures. On 375
> brand-new vectors generated the way NIST's server generates them and
> checked against independent reference implementations, 345 of 345
> gradeable cases pass. A local reconstruction of the FIPS 140-3 self-test
> battery passes 19 of 19 against Scripture Armor v2 and fails closed when
> the code or a test value is corrupted."

**Not supported — do not use:** "NIST-validated", "NIST-certified", "FIPS
validated/approved", "100% of NIST's official test vectors" (1,236 of the
1,770 published cases exercise ML-DSA modes — context, pre-hash, external-μ,
internal interface — that the Node/OpenSSL API does not expose; they are
not gradeable on this platform: neither passed nor failed), and any wording
that drops the LOCAL TWIN marker. A twin issues no certificate; official
validation exists only through NIST's server via an accredited lab.

## Files

- `acvp/` — server twin (`acvp-lib.mjs` grader, `ref-generate.py` fresh
  generation, `session.mjs` session driver, `fresh-src/` twin vector sets,
  `out/` registration, transcripts, per-set responses/validations,
  `session-summary.json`).
- `fips/` — self-test twin (`fips-kats.mjs`, `fips-selftest.mjs`,
  `boundary.json`, `integrity.json`, `out/` battery results +
  error-state transcripts).
- `summary.json` — headline numbers, regenerated by `run-all.mjs`.
- Prompt/expected split files under `acvp/out/` are git-ignored: they are
  deterministic splits of the pinned gen-val sources (each source's sha256
  is recorded in `session-summary.json`) and regenerate on every run.
