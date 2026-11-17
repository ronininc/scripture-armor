# Scripture Armor: package for an independent cryptographic review

**Review status: PENDING.** No independent human cryptographer has reviewed anything below. Every test result in `SECURITY-TEST-REPORT-2026-11-17.md` was produced by an AI agent running scripts it wrote, on one Mac. That evidence is useful, but it is not an independent review, not CAVP validation and not FIPS 140-3.

Prepared 2026-11-17 for the candidate `build/armor-local-vault` at **e58c3f82f9cb20611cc5a451fc0605a568961737** (Armor 1.2.4). Defect fixes and the test harnesses are on `build/armor-security-review` (local only, not pushed), commits `134e6d1..b7fe234`.

## 1. What to review, in priority order

| # | Construction | Source (path @ e58c3f8) | Why it is a priority |
|---|---|---|---|
| 1 | Vault v5 software tier: Argon2id passphrase and recovery-word wraps, committing AEAD, manifest (hybrid owner signature + HMAC), file checkpoint, release log | `scripture-armor/vault/vault.mjs`, `vault/primitives.mjs`, `vault/recovery-words.mjs`, `vault/checkpoint.mjs` | Holds user secrets. F-6 (concurrent writers made the vault unrecoverable) shows that the commit protocol needs a protocol-level review, and not only a primitive-level one. |
| 2 | Committing AEAD (CTX-style: HKDF split into enc + commit keys; HMAC over alg, nonce, H(aad), tag) | `vault/primitives.mjs` `sealCommitted` / `openCommitted` | Custom composition. Its key-commitment claim needs a proof sketch. |
| 3 | se-hybrid-v1 KEM combiner (ML-KEM-768 + P-256, HKDF over ss_mlkem‖ss_ecdh, info = SHA-256(transcript)) | `vault/combiner.mjs`, `mac/vault/SEHybridWrap.swift` | Claimed to be IND-CCA if either component holds. The transcript binds both public keys and both ciphertexts. Not wired into the product yet. |
| 4 | v4 package hybrid seal (X25519 + ML-KEM-768 → HKDF(salt = eph_pub‖kem_ct, info "scripture-wrap/file-key/v2") → ChaCha20-Poly1305 key wrap; payload ChaCha20-Poly1305 without AAD; Ed25519 + ML-DSA-65 dual frame signature; keyed commitment) | `armor.mjs` L399-506 (`aeadSeal`, `sealKeyToRecipient` L420, `unsealFileKey` L455), L561-680 (frame field lists, `verifyFrameSignature` L651), `sealPlaintext` L767 | The headline post-quantum claim. F-3: the ML-DSA key is self-asserted in the frame, and v1-v3 frames are still accepted. Recipient public keys are not bound into the KDF, unlike X-Wing. |
| 5 | refit-net flows (signed hello, X25519 ephemeral DH, HKDF, counter-nonce ChaCha20-Poly1305, hash-chain receipts) | `refit-net.mjs` | F-1 (cross-direction key/nonce reuse) and F-2 (plaintext-hash oracle) were found here. The fixed v2 (`63c1d76`) needs review. There is no transcript MAC and no PQ component. |
| 6 | Dock profile authorization (hybrid owner signature, verified while the vault is locked) | `vault/airlock-profiles.mjs`, `vaultd.mjs` L2546-2620 (dock gate), `openAirlockSession` L2621 | F-4: a same-user vault swap defeats it. Decide what this gate can honestly claim. |
| 7 | Dock possession proof and output sealing | `dock-proof.mjs`, `output-seal.mjs` | Domain separation, transcript binding and freshness. Single-use is the consumer's job. |
| 8 | Signed envelopes: entitlement receipts, revocation lists, policy bundles (Ed25519 over canonical JSON); clock high-water mark | `firewall/signing.mjs`, `firewall/trust.mjs`, `entitlement-client.mjs`, `lb-trust-anchor.mjs` | Canonicalisation, replay and rollback (F-5). The production issuer key set is empty, so everything fails closed today. |
| 9 | Store integrity tags (HKDF from seal_priv → HMAC over identity, address book, registry) | `armor.mjs` `storeIntegrityKey` L164, identity/address-book tags L164-397 | Tamper-evidence only (the key sits in the same file). |

## 2. Threat model (as stated in the code, plus what the tests showed)

Attackers, from weakest to strongest:
- **T1, passive network observer** (captures flows, packages, receipts). It should learn nothing beyond lengths and timing. This was violated by F-1 and F-2 (fixed on the branch).
- **T2, active network attacker / malicious peer**. It should not forge, replay or downgrade. v4 packages held up against every tamper class tested. Flows held up against replay, reorder and injection.
- **T3, holder of stolen files at rest** (backup, lost disk). The software tier is offline-guessable: Argon2id at 256 MiB, t=3, p=1 measured 637 ms per guess per core on an M3. The only bound is a 12-character minimum passphrase. Recovery words carry 256 bits.
- **T4, same-user code while the vault is LOCKED**. It should not obtain secrets or authority. Secrets: none were obtained. Authority: **obtained.** C2 (the owner token is readable by the same user) and F-4 (vault swap) let it open owner-"signed" docks.
- **T5, same-user code while the vault is UNLOCKED, or code that modifies node or Armor**. Explicitly out of scope (C1). Nothing defends against it.
- **T6, a future CRQC**. It breaks X25519, Ed25519 and P-256. v4 package confidentiality relies on ML-KEM-768. v4 sender authentication **does not** rely on ML-DSA-65, because of F-3. Flows, mesh documents, registrations, revocations, entitlement receipts, device keys and the store tags are classical only.
- **T7, a hardware attacker or OS compromise**. Out of scope. The Secure Enclave and TPM tiers are design or scaffolding only.

## 3. Primitive parameters (exact)

| Use | Primitive | Parameters / labels |
|---|---|---|
| Passphrase / recovery KEK | Argon2id (`crypto.argon2Sync`) | interactive: m=262144 KiB, t=3, p=1, 32-byte tag, 16-byte random salt. The test profile (m=8192, t=1) is flagged in the manifest. Then HKDF-SHA256(salt=vaultId bytes, info=SHA-256(T("scripture-armor/vault/wrap-kek/argon2id/v1", vaultId, role, u64 epoch, canonical kdf))) |
| AEAD split | HKDF-SHA256 | info=SHA-256(T("scripture-armor/vault/aead-split/v1", alg)), 64 bytes → enc ‖ commit |
| Commitment | HMAC-SHA256 | T("scripture-armor/vault/aead-commit/v1", alg, nonce, SHA-256(aad), tag) |
| Vault AEAD | AES-256-GCM (default) or ChaCha20-Poly1305 | 96-bit random nonce, 128-bit tag |
| Entry key | HKDF-SHA256 | salt=vaultId, info=SHA-256(T("scripture-armor/vault/entry-key/v5", vaultId, id, u64 version, kind)) |
| Manifest MAC | HMAC-SHA256 | key=HKDF(VK, salt=vaultId, "scripture-armor/vault/manifest-mac/v1") |
| VK commitment | HMAC-SHA256(VK, T("scripture-armor/vault/vk-commit/v1", vaultId, u64 epoch)) | |
| Owner signature | Ed25519 AND ML-DSA-65 (pure, empty context) | M = T("scripture-armor/vault/owner-sig/v1", context, payload) |
| Recovery words | 256-bit entropy + 8-bit SHA-256 checksum, 24 × 11 bits | custom "armor-cvcv-v1" list (2048 CVCV words), not BIP-39 |
| v4 key wrap | X25519 + ML-KEM-768 → HKDF-SHA256 | ikm = x‖k, salt = eph_pub‖kem_ct, info "scripture-wrap/file-key/v2", 32 bytes. ChaCha20-Poly1305 with a 96-bit random nonce |
| v4 payload | ChaCha20-Poly1305 | fresh 32-byte file key per package, 96-bit random nonce, no AAD (frame signed over SHA-256(body)) |
| v4 commitment | HMAC-SHA256 | key = HKDF(fileKey, salt ∅, "scripture-armor/commit/v1") |
| Flow (v1 @ e58c3f8) | X25519 eph → HKDF(salt=flowId, "scripture-armor/flow/v1") | **one key for both directions**, nonce = 0⁴‖u64be(counter) starting at 1 per side (F-1) |
| Flow (v2 @ 63c1d76) | same DH | per-direction keys: info "scripture-armor/flow/v2/direction\n"‖from_eph‖to_eph; chain over SHA-256(sealed frame) |
| SE wrap | ML-KEM-768 + P-256 ECDH | salt "scripture-armor/vault/kem-combiner/v1", info = SHA-256(T(... both pks, both cts, vaultId, role, epoch)) |
| Dock proof | X25519 + ML-KEM-768 → HKDF(salt = SHA-256(transcript), "scripture-armor.dock-possession/1") → HMAC(transcript) | dual-signed, 60-second expiry |
| Envelopes | Ed25519 over canonical JSON | pinned issuer key set (EMPTY in production) |

T(...) is a typed, length-prefixed transcript (0x01 bytes / 0x02 utf8 / 0x03 u64, each with a u32be length).

## 4. Evidence index

All paths are under `proofs/release-readiness-2026-11-17/security/evidence/`:
- `vectors-run.log`, `vectors-results.json`, `vectors-SHA256SUMS.txt`, `vectors-sources.txt`: ACVP and Wycheproof vectors plus RFC KATs through node:crypto (1947 / 0 / 955 skip). `vectors-run1-harness-bug.log` is the first run, which had a harness bug.
- `cryptokit-interop.log`: node:crypto ↔ Apple CryptoKit, 73 / 0, including an independent CryptoKit implementation that opens real v4 packages.
- `se-vault-test-rerun.txt`: Secure Enclave se-hybrid-v1 on real hardware, 24 PASS, plus 1 MEASURED (a foreign binary can use the blobs).
- `armor-level-e58c3f8.log` (17/7) and `armor-level-fixed.log` (20/4): package, flow, vault-primitive and entitlement property tests.
- `vault-e2e-*.log/json`: vault lifecycle, authorisation, tamper and rollback, SIGKILL crash matrix, concurrency and residue.
- `regressions-on-e58c3f8.log` (0/2) and `regressions-fixed.log` (2/2).
- `existing-vault-suites-fixed.log`: the repository's own vault and firewall suites on the fixed tree, 50/50.
- `airlock-e2e.log/json`: real vaultd plus the airlock child (19/2).
- `lb-leak-native.log/json`: Little Brother native boundary data-exfiltration test (5/3).
- `pkg/`: packaged unsigned candidate build, run with the bundled Node (see the report §5).

## 5. Open questions for the reviewer

1. Is the CTX-style committing AEAD sound as composed? In particular, the commit tag covers SHA-256(aad) rather than the aad itself, and the alg string is in both the HKDF split and the commit.
2. v4 seal: should the KDF bind the recipient X25519 and ML-KEM public keys (X-Wing style)? Is HKDF(salt = eph‖ct) an acceptable dual-PRF combiner here?
3. v4 signatures: what is the intended policy for (a) pinning `sender_mldsa_pub` to the enrolled identity and (b) a minimum frame version per peer (F-3/F-3b)?
4. Flow v2 (`63c1d76`): is it enough to bind each direction to (from_eph, to_eph) with salt=flowId? The flow has no key confirmation or transcript MAC, the hello is not bound to the intended responder (`to_seal_fp: null`), and there is no rekey or counter limit.
5. Vault commit protocol: is the lock file + CAS + gc ordering now crash- and concurrency-safe? Residual risks: the stale-lock steal race and PID reuse. Should rotation be two-phase so new words are shown before the commit (F-7)?
6. The software-tier rollback limit, and the vault swap (F-4). What can be claimed without a hardware-held pin (Keychain or Secure Enclave)?
7. The recovery-word list (armor-cvcv-v1) has no usability or typo-distance analysis. Is the 8-bit checksum enough?
8. Store integrity tags are keyed from the same file they protect. Confirm that they are described only as corruption detection.

## 6. CAVP vs FIPS 140-3: what each is, and the artifacts each needs

- **CAVP (Cryptographic Algorithm Validation Program)**: NIST validates algorithm *implementations* through ACVP. An accredited lab (or a vendor with ACVP access) submits the implementation's responses to NIST-generated test vectors over the ACVP protocol, and gets a certificate for each algorithm, mode and parameter set. Our run used the **public demo/sample** JSON from `usnistgov/ACVP-Server`. That is **not** a CAVP submission and produces no certificate. The ML-KEM encapsulation and ML-DSA deterministic signing paths could not even be exercised byte-for-byte, because node:crypto exposes no randomness injection.
- **FIPS 140-3 (CMVP)**: a *cryptographic module* with a defined boundary is tested by an accredited CST lab against ISO/IEC 19790 and 24759, and then validated by CMVP. Its approved algorithms must hold CAVP certificates. Neither Armor nor its bundled Node/OpenSSL build is a validated module. OpenSSL's FIPS provider has its own module certificates, but Armor does not load the FIPS provider, and the bundled build is not that certified build.
- **Artifacts needed** before either claim could be made:
  - a defined module boundary: probably the OpenSSL FIPS provider at a validated version, loaded and enforced, with non-approved algorithms (X25519 and ChaCha20-Poly1305 are not FIPS-approved for key establishment and encryption in that context) disabled or clearly outside the boundary;
  - a security policy document;
  - a finite-state model;
  - key management documentation (generation, entry, output, storage, zeroisation);
  - self-tests (power-up and conditional);
  - an operational environment description;
  - ACVP registrations and certificates for every approved algorithm used (AES-GCM, HMAC, SHA-2, HKDF/KDA, ML-KEM, ML-DSA, ECDH P-256, EdDSA);
  - an entropy source assessment (SP 800-90B);
  - a lab contract, and the queue time.

**Neither CAVP nor FIPS 140-3 is claimed.**

## 7. Comparison criteria vs named products (criteria and evidence only, no ranking)

| Criterion (measurable) | Evidence needed from each product, Armor included | 1Password | Bitwarden | KeePassXC | macOS Keychain | Little Snitch / LuLu | Windows Defender Firewall |
|---|---|---|---|---|---|---|---|
| Independent crypto audit | Published third-party report with date and scope | gather | gather | gather | Apple platform security guide plus certifications | gather | n/a |
| Algorithm validation | CAVP certificate numbers; FIPS 140-3 module certificate | gather | gather | gather | Apple corecrypto certificates | n/a | Windows CNG certificates |
| KDF strength | Algorithm, parameters, measured guesses/s on reference hardware | gather | gather | gather | hardware-bound (Secure Enclave) | n/a | n/a |
| Hardware key binding | SE/TPM use, user-presence gate, tested on a clean device | gather | gather | gather | yes (design) | n/a | n/a |
| Rollback resistance | What is detected with and without a hardware counter | gather | gather | gather | gather | n/a | n/a |
| Concurrency / crash safety | Kill-at-every-write matrix, concurrent-writer test | gather | gather | gather | gather | n/a | n/a |
| Recovery | Mechanism, entropy, device revocation | gather | gather | gather | iCloud Keychain recovery | n/a | n/a |
| Same-user malware resistance | Locked and unlocked states; approval channel (user presence vs token) | gather | gather | gather | gather | gather | gather |
| Egress control coverage | Per-process vs device-wide; boot-time gap; VPN/OS exemptions; DNS handling; IPv6 | n/a | n/a | n/a | n/a | gather (Network Extension) | gather (WFP) |
| PQ status | Which paths are hybrid PQ; is PQ authentication pinned | gather | gather | gather | gather | n/a | n/a |
| Open source / reproducible build | Repo, licence, reproducible build evidence | gather | gather | gather | partial | LuLu open | no |

Each "gather" cell needs a dated, primary-source citation before any comparison is published. No "better than" statement is made here.
