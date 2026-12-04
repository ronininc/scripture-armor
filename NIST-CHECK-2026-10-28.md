# NIST CHECK — Scripture Armor post-quantum claims, verified independently

**Date:** 2026-10-28 · **Run by:** Muse (no Grok artifacts, reports, or numbers used as evidence — every result below is first-hand, from official vector sources and the local code)
**Runtime measured:** Node v24.22.1, OpenSSL 3.5.9

---

## VERDICT

The claim **"Scripture Armor passes NIST's official test vectors"** is **true only in a narrow sense, and false as stated by Grok.**

- **True:** the post-quantum implementation Scripture Armor v4 actually calls — ML-KEM-768 and ML-DSA-65 from Node ≥24's standard library (OpenSSL 3.5) — passes **every ACVP vector that can be graded through that interface**: ML-KEM-768 key generation **25/25 byte-exact**, decapsulation **10/10 byte-exact**, ML-DSA-65 key generation **25/25 byte-exact**, plus all gradeable signature and key-check cases (details §5). Armor's own production functions were also run end-to-end on keys derived from official ACVP vector seeds and worked correctly (§6).
- **False / unsupported:** the specific numbers Grok reported ("ACVP 525/525", "ML-KEM-768 105/105", "315 and 210 across all parameter sets") match nothing in NIST's published vector sets and are **not reproducible**; no ACVP harness exists anywhere in the estate; the estate's own "v4-pq 22/22" battery contains **zero** official vectors (it is a self-consistency battery — §3); our code **never invokes ML-KEM-512, ML-KEM-1024, ML-DSA-44, or ML-DSA-87 anywhere**, so no all-parameter-set result can describe Scripture Armor; and the majority of ACVP's ML-DSA signature vectors exercise modes (non-empty contexts, pre-hash, external-μ, internal interface) that the Node/OpenSSL boundary our code uses **cannot reach at all** — untested, not passed (§5).

**Claim wording the evidence supports** (and nothing stronger):

> "Scripture Armor v4's post-quantum layer (ML-KEM-768 + ML-DSA-65, via Node/OpenSSL) was independently tested on 2026-10-28 against NIST's published ACVP vector sets. Every vector gradeable through that interface passed, including ML-KEM-768 key generation 25/25 and decapsulation 10/10 byte-exact, and ML-DSA-65 key generation 25/25 byte-exact."

**Wording the evidence does NOT support:** "passes 100% of NIST's official test vectors" · "525/525" · "NIST-validated / NIST-certified / ACVP-tested" (ACVP validation is a CMVP program for submitted modules; nothing here was submitted) · any coverage claim for ML-KEM-512/1024 or ML-DSA-44/87 · any broad claim about ML-DSA signature generation/verification coverage (gradeable subset: 3 of 180 ML-DSA-65 sigGen+sigVer vectors — see §5 for why, and why armor's own usage sits inside the gradeable class).

---

## 1. What our PQ implementation actually is

There is **no hand-written ML-KEM or ML-DSA code** in the estate. `scripture-armor-v2/armor.mjs` (the v4 line) delegates entirely to Node's standard library:

- `pqGen()` → `crypto.generateKeyPairSync('ml-kem-768')` / `('ml-dsa-65')`; keys stored as base64 DER (SPKI public / PKCS#8 private) — armor.mjs:121–143.
- Seal: `crypto.encapsulate(recipientKemPub)` combined with X25519 via HKDF-SHA256 (`scripture-wrap/file-key/v2`) — armor.mjs:388–413. Unseal: `crypto.decapsulate(kemPriv, kem_ct)` — armor.mjs:437.
- Frame signature: dual Ed25519 + ML-DSA-65, `crypto.sign(null, …, mldsaPriv)` / verify — armor.mjs:632–638, 790.
- Fail-closed: v4 refuses to mint or load a classical-only identity when the runtime lacks PQ (`pqAvailable()`), and refuses to seal to a peer with no ML-KEM key — armor.mjs:203–205, 261, 396–399.

**Parameter sets used: ML-KEM-768 and ML-DSA-65 only** (grep audit §7). This is the identity layer: `createIdentity`/`loadIdentity` in armor.mjs; `vaultd.mjs` reaches it through `loadIdentity`.

## 2. Scope note — which trees even contain this code

| Tree | PQ present? |
|---|---|
| `scripture-armor-v2/` (armor.mjs sha256 `d5365c48…`) | **Yes** — v4 hybrid seal + dual signature |
| `kingmaker-4.4/work/merged-tree/scripture-armor/armor.mjs` (sha256 `ea2ff10e…`, different bytes, identical PQ surface) | **Yes** |
| `scripture-armor-standalone/` v1.0.0 (the tree the VM vaultd runs) | **No** — classical only, zero ML-KEM/ML-DSA references |
| `kingmaker-engine-build/src-private/scripture-armor/armor.mjs` (4.3-shipped line) | **No** — classical only |
| `sol-ghost/lib/armor-native.mjs` (Kingmaker served-request layer) | **No** |

Any PQ claim therefore describes **the v4 armor line only**, not every running surface.

## 3. What the existing "v4-pq 22/22" battery actually tests

`scripture-armor-v2/test/run-tests-v4-pq.mjs`, re-run this session: **22/22 passed**. Read line by line, it is a **self-consistency and misuse-resistance battery**: it generates fresh random identities each run and checks round-trips, ciphertext length (1088 B for ML-KEM-768), tamper refusal, downgrade refusal (stripped KEM block / stripped PQ signature), wrong-identity refusal, legacy v3 package compatibility, and identity auto-migration. **It contains no NIST/ACVP vectors, no known-answer tests, and no external provenance of any kind.** It proves the armor wiring is coherent; it proves nothing about FIPS 203/204 conformance. Any use of "22/22" as evidence of standards conformance is a category error.

## 4. Official vectors — provenance

Downloaded fresh this run from NIST's ACVP-Server repository (master @ `975de31eb83d87039ec88934fdc47d8c312b892d`), `gen-val/json-files/*/internalProjection.json` (vsId 42 in each file):

| File | sha256 | Tests contained |
|---|---|---|
| ML-KEM-keyGen-FIPS203 | `d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b` | 75 (25 × 3 sets) |
| ML-KEM-encapDecap-FIPS203 | `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f` | 165 (per set: 25 encap, 10 decap, 10+10 key checks) |
| ML-DSA-keyGen-FIPS204 | `e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf` | 75 (25 × 3 sets) |
| ML-DSA-sigGen-FIPS204 | `72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22` | 360 (120 × 3 sets) |
| ML-DSA-sigVer-FIPS204 | `47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437` | 180 (60 × 3 sets) |

These are NIST's published ACVP vector sets (the internal-projection form ACVP-Server itself validates against). Production ACVP sets are delivered per-registration through the ACVP API and were not used; nothing in this run is an ACVP submission or validation.

## 5. Method and raw counts

**Harness:** `harness/run-nist-check.mjs` (raw output: `harness/results.json`). Keys were carried in exactly armor.mjs's formats. ACVP seed material was spliced into the DER templates Node itself exports (ML-KEM seed = d‖z, 64 B; ML-DSA seed = ξ, 32 B); ACVP expanded private keys were imported via the RFC 9629/9881 expanded-key PKCS#8 form. Both splices were verified byte-exact against vector public keys before grading.

**Gradeability rules (the honest boundary):**
- ML-KEM **encapsulation** vectors are not byte-gradeable: Node's `encapsulate()` takes no randomness input, so the vector's `m` cannot be supplied. Instead each vector got an **interop round-trip**: encapsulate to the vector `ek`, decapsulate with the vector `dk`, require the same shared secret.
- ML-KEM **key-check** groups were graded at the key-import boundary armor itself uses (SPKI / PKCS#8 import accepted ⇔ ACVP `testPassed`) — a proxy, labeled as such.
- ML-DSA vectors requiring a **context string**, **pre-hash (HashML-DSA)**, **external μ**, or the **internal interface** are **not gradeable** through Node's API: `sign`/`verify` expose no context parameter, the provider rejects digest-named calls for ML-DSA, there is no μ input, and Node exposes only the FIPS 204 *external* interface. The internal-interface limitation is proven, not assumed: ACVP's internal groups sign the raw message as M′ (no `0x00‖|ctx|` prefix), and a reference implementation (dilithium-py `_verify_internal`) confirms those exact signatures verify under that formatting while failing under the external one — and agrees with Node on external empty-context cases (`harness/probe.mjs`, `harness/probe2.mjs`).
- ML-DSA **sigGen** gradeable cases were graded the way ACVP grades produced signatures: sign the vector message with the vector secret key, require validity under the vector public key (hedged signatures cannot byte-match by construction).

**ML-KEM (all sets — our code uses only 768; others measured to bound the claim):**

| Set | keyGen (byte-exact) | decaps (byte-exact) | encap interop | encapKeyCheck proxy | decapsKeyCheck proxy |
|---|---|---|---|---|---|
| ML-KEM-512 | 25/25 | 10/10 | 25/25 | 10/10 | 10/10 |
| **ML-KEM-768** | **25/25** | **10/10** | **25/25** | **10/10** | **10/10** |
| ML-KEM-1024 | 25/25 | 10/10 | 25/25 | 10/10 | 10/10 |

**ML-DSA (per set — our code uses only 65):**

| Set | keyGen (byte-exact) | sigVer gradeable | sigVer not gradeable | sigGen gradeable | sigGen not gradeable |
|---|---|---|---|---|---|
| ML-DSA-44 | 25/25 | 1/1 | 59 | 3/3 | 117 |
| **ML-DSA-65** | **25/25** | **1/1** | **59** | **2/2** | **118** |
| ML-DSA-87 | 25/25 | 1/1 | 59 | 3/3 | 117 |

ML-DSA-65 not-gradeable breakdown — sigVer (of 60): context 14, pre-hash 15, external-μ 15, internal interface 15. sigGen (of 120): context 28, pre-hash 30, external-μ 30, internal interface 30. **Zero gradeable vectors failed, in any set, in any family.**

One mitigating fact, stated precisely: armor's own signature usage — pure ML-DSA, external interface, **empty context** (armor.mjs calls `crypto.sign(null, …)` with no context) — sits **inside** the gradeable class. The ungradeable modes are modes armor never uses.

## 6. Armor-boundary test (armor.mjs's own functions, ACVP-derived keys)

`harness/armor-boundary.mjs`: identities were constructed in armor's `identity.json` format with PQ keys derived from ACVP keyGen vector seeds (ML-KEM-768 tc26/tc27, ML-DSA-65 tc26/tc27), then armor's production path ran untouched: `loadIdentity` accepted both identities → `sealPlaintext` produced a v4 frame (`kem_alg: ML-KEM-768`) → `verifyFrameSignature` (dual Ed25519 + ML-DSA-65) **true** → `unsealFileKey` (hybrid decapsulation) recovered the file key → plaintext round-tripped byte-for-byte. **Passed.** The armor layer correctly carries standards-derived key material end to end.

## 7. Production parameter-set audit (grep, this run)

`ml-kem-768` / `ml-dsa-65`: present in `scripture-armor-v2/armor.mjs` (6 + 6) and the 4.4 merged-tree copy (6 + 6). `ml-kem-512`, `ml-kem-1024`, `ml-dsa-44`, `ml-dsa-87`: **zero occurrences in every tree checked** (v2 armor + vaultd, standalone, merged tree, engine-build). The estate's PQ surface is exactly two parameter sets.

## 8. Grok's numbers, against the record

Grok's handoff claimed ACVP 525/525 (ML-KEM-768 105/105, ML-DSA-65 70/70; 315 + 210 across all sets). Findings:

1. The per-set sizes in NIST's published sets are **80** (ML-KEM keyGen + encapDecap) and **205** (ML-DSA keyGen + sigGen + sigVer) — not 105 and 70. The claimed totals match no published set I could download, and no Grok harness, log, or raw output was available to audit.
2. "Across all parameter sets" cannot describe Scripture Armor: the code invokes only ML-KEM-768 and ML-DSA-65 (§1, §7). At most it could describe a library — and the library result he would have needed is the one measured here, which is **partial by interface**, not 525/525.
3. Nothing in the estate runs ACVP vectors: the only PQ battery is the 22-check self-consistency suite (§3). Whatever produced Grok's numbers, it was not a test of this codebase that left any artifact in it.

## 9. Bottom line

The cryptography Scripture Armor v4 stands on is genuinely standards-conformant **where it can be measured**: byte-exact against NIST's published ACVP key-generation and decapsulation vectors for the exact parameter sets it uses, with zero failures in any gradeable case, and armor's own seal/verify path proven on ACVP-derived keys. The honest claim is a strong one. It is just a smaller, more specific claim than the one Grok sold — bounded to ML-KEM-768 + ML-DSA-65, to the external-interface modes armor actually uses, and to "tested against NIST's published vectors," never "NIST-validated."

*Artifacts: `vectors/` (official files, hashes in §4), `harness/run-nist-check.mjs` + `harness/results.json`, `harness/armor-boundary.mjs`, `harness/probe.mjs` / `probe2.mjs` (boundary diagnosis). The dilithium-py reference venv (`.venv-ref/`) was diagnostic only and is excluded from the commit.*

---

## 10. ADJUDICATION — the 525 dispute, settled by enumeration (appended 2026-10-28)

Robbie asked for the arithmetic to be settled first-hand, because Grok's recount holds that his 525 came from these same files (ACVP-Server @ commit `975de31`), merely under a larger set selection than §4–§5 used. This section enumerates **every** ML-KEM and ML-DSA file in that tree and grades **everything**, so both brains' numbers can be checked against the files themselves.

**Provenance.** Fresh sparse checkout of `usnistgov/ACVP-Server`, `HEAD` verified == `975de31eb83d87039ec88934fdc47d8c312b892d`, subtree `gen-val/json-files`. The five files §4 downloaded are byte-identical to this tree (sha256 match, §4). Enumeration: `harness/enumerate-acvp.mjs` → `harness/enumeration.json` (per-file sha256, group-by-group counts). Grading: `harness/grade-files.mjs`, same interface and gradeability rules as §5, run over every set and registration.

### 10.1 The complete census

`gen-val/json-files` at this commit contains exactly **7 ML-KEM/ML-DSA directories**, each with 5 files — `prompt.json`, `expectedResults.json`, `internalProjection.json`, `validation.json`, `registration.json` — all labeled **vsId 42**. The five forms are *renderings of one registration's cases* (inputs only / outputs only / merged / NIST's own result record / capability registration), **not additive sets**. Two directories (`-tr1`) are second registrations whose vectors are **entirely disjoint** from the base ones — zero shared cryptographic material, verified by hashing every case's key/ciphertext/message fields. Case counts below are from `internalProjection.json` (the merged rendering; the other forms enumerate the same cases per directory):

| Directory | Per parameter set | Total |
|---|---|---|
| ML-KEM-keyGen-FIPS203 | 25 keyGen ×3 sets | 75 |
| ML-KEM-encapDecap-FIPS203 | 55/set (25 encap, 10 decap, 10 encapKeyCheck, 10 decapKeyCheck) | 165 |
| ML-KEM-encapDecap-FIPS203-tr1 | 65/set (25 encap, **20 decap** in two groups, 10 + 10 key checks) | 195 |
| ML-DSA-keyGen-FIPS204 | 25 keyGen ×3 sets | 75 |
| ML-DSA-sigGen-FIPS204 | 120/set (24 groups) | 360 |
| ML-DSA-sigGen-FIPS204-tr1 | 240/set (48 groups) | 720 |
| ML-DSA-sigVer-FIPS204 | 60/set (4 groups) | 180 |
| **Universe** | **ML-KEM 145/set · ML-DSA 445/set** | **1,770 distinct cases (KEM 435, DSA 1,335)** |

Note the `-tr1` effect on §8, finding 1: run 1's "80 and 205 per set" described the base registration only. The full per-set sizes are **145 (KEM)** and **445 (DSA)** — which makes Grok's 105 and 70 *smaller* than the real sets, not larger.

### 10.2 Grading everything (all sets, both registrations, §5 rules)

Gradeable = gradable through Node's external interface under §5's conventions (KEM encap by interop round-trip, key checks at the import-boundary proxy, DSA sigGen on produced-signature validity). Base-registration grading reproduces §5 **to the cell** (240 KEM passes; 86 DSA passes / 529 ungradeable), which cross-validates both harnesses.

| Family | Cases | Gradeable | Passed | Failed | Ungradeable |
|---|---|---|---|---|---|
| ML-KEM (all sets, both registrations) | 435 | 435 | **435** | 0 | 0 |
| ML-DSA keyGen | 75 | 75 | 75 | 0 | 0 |
| ML-DSA sigGen (both registrations) | 1,080 | 21 | 21 | 0 | 1,059 |
| ML-DSA sigVer | 180 | 3 | 3 | 0 | 177 |
| **Total** | **1,770** | **534** | **534** | **0** | **1,236** |

Per-set gradeable-passed: ML-KEM-512/768/1024 = **145 each**; ML-DSA-44 = 34, ML-DSA-65 = **32**, ML-DSA-87 = 33. Ungradeable by reason (all DSA): non-empty context 291, preHash 315, external-μ 315, internal interface 315. The entire KEM universe is gradeable under §5's conventions; the DSA ceiling is set by the interface, exactly as §5 diagnosed. **The maximum number of ML-KEM+ML-DSA cases that can pass through the Node/OpenSSL interface, summed over every file NIST publishes at this commit, is 534 — and all 534 do pass.**

(For completeness: each directory's `validation.json` marks all of its cases "passed" — 1,770 in total — but that is ACVP-Server's *own reference implementation's* disposition record, not a result for Node, OpenSSL, or Scripture Armor.)

### 10.3 Grok's decomposition, tested

Grok's numbers: ML-KEM-768 = 105, ML-DSA-65 = 70; totals 315 (KEM) + 210 (DSA) = 525.

**(a) Does any defensible counting of these files yield them? No.**
Counting each distinct case once, the attainable per-set sums are KEM-768 ∈ {25, 55, 65, 80, 90, 120, 145} and DSA-65 ∈ {25, 60, 85, 120, 145, 180, 205, 240, 265, 300, 325, 360, 385, 420, 445}; the attainable totals are KEM ∈ {75, 165, 195, 240, 270, 360, 435} and DSA ∈ {75, 180, 255, 360, 435, …, 1,335}. **105, 70, 315, and 210 are none of them attainable.** Widening the search to whole files counted repeatedly (all four renderings of every directory, multiplicity up to 4 — already an indefensible double-count): 105 and 315 become reachable in exactly one way — the keyGen directory's 25 cases per set counted **twice** (two renderings) plus the base encapDecap directory once, omitting `-tr1` entirely; **70 and 210 remain unreachable at any multiplicity**. They can be manufactured only by cherry-picking individual test groups (e.g. 25 + 15 + 30), which is not a file selection. Grok's later recount — "used sets: ML-KEM-768 105 + ML-DSA-65 70 = 175" — fares no better: no pair of per-set counts in the tree sums as (105, 70), and 105 + 70 counts a *single* parameter set from each family while being presented alongside "315 and 210 across all parameter sets" (i.e., 105 × 3 and 70 × 3 — an extrapolation from numbers that are themselves unattainable).

**(b) The maximum gradeable pass total is 534** (§10.2) — split **435 KEM / 99 DSA**, not 315 / 210.

**(c) Does Grok's decomposition count ungradeable or skipped cases as passes? For ML-DSA, necessarily yes.** Only **32** ML-DSA-65 cases are gradeable through the Node interface in any file in this tree; Grok claims **70** passed — at least 38 of the 70 are cases the interface cannot grade (or cases not in the cited source). Across all sets, only **99** DSA cases are gradeable; Grok claims **210** — at least 111 of the 210 must be ungradeable/skipped cases counted as passes, or numbers with no source in these files. For ML-KEM his figures err the other way (105 claimed vs 145 actually gradeable-and-passing per set), and are constructible only by the double-count in (a). The near-coincidence of his total (525) with the true maximum (534) is just that — a coincidence; his is composed of a KEM figure below the real gradeable count and a DSA figure above the possible one, and neither component survives contact with the files.

### 10.4 Final supported total

> Across every ML-KEM and ML-DSA vector file published in NIST's ACVP-Server at commit `975de31` — **1,770 distinct test cases** spanning all parameter sets and both registrations — the maximum gradeable through the Node/OpenSSL interface Scripture Armor v4 uses is **534 cases: ML-KEM 435/435 and ML-DSA 99 of 1,335 (1,236 ungradeable through that interface: context, preHash, external-μ, and internal-interface modes). All 534 gradeable cases pass; zero fail.** Grok's "525/525 (ML-KEM 315, ML-DSA 210; ML-KEM-768 105, ML-DSA-65 70)" is **not reproducible from the cited source under any coherent counting**, and its ML-DSA component exceeds the total number of gradeable ML-DSA cases that exist in that source.

*Adjudication artifacts: `acvp-repo/` sparse checkout @ `975de31e…` (external tree, excluded from this repo's commit; provenance = the recorded commit + per-file sha256 in `harness/enumeration.json`), `harness/enumerate-acvp.mjs` + `harness/enumeration.json`, `harness/grade-files.mjs` + `harness/grade-{all,base,tr1}-internalProjection.json`.*
