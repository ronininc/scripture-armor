# Scripture Armor 1.2.4: security and cryptography test report (2026-11-17)

**The candidate is not ready to ship as-is.** Two HIGH defects were found:
- the refit-net flows reuse key and nonce across directions, so a passive observer can recover plaintext;
- concurrent vault writers can destroy a vault beyond recovery.

Both are fixed, with regression tests, on a separate local branch. That branch is not merged, not reviewed and not pushed. Separately, the candidate as committed cannot be packaged: its own leak guard refuses the required Little Brother evidence (F-11). The packaged results in §5 come from a build with a one-line test-only exemption. Five MEDIUM findings remain open. Three of them contradict a stated product guarantee:
- PQ sender authentication;
- the signed dock-profile gate;
- the Little Brother "scope" boundary.

The independent cryptographic review is **PENDING**. Nothing here is CAVP validation or FIPS 140-3.

## 0. Identity of what was tested

| Item | Value |
|---|---|
| Candidate | `build/armor-local-vault` @ **e58c3f82f9cb20611cc5a451fc0605a568961737** (package.json 1.2.4). Worktree not modified. |
| Review branch (local only) | `build/armor-security-review`: `134e6d1` tests, `620b567` vault e2e, **`63c1d76` fixes F-1/F-2/F-6**, `f1156ed` airlock e2e, `f8ebe1f` LB leak test, `b7fe234` packaged runner |
| Installed app | `/Applications/Scripture Armor.app` 1.2.3. Read-only listing and hash comparison only; never run. |
| Host | Apple M3, 8 GB, macOS 26.6.2 (25G83). Memory pressure 1–2 during the runs; never 4. Free disk 6.2–6.5 GB. |
| Runtimes | Node v26.4.0, OpenSSL 3.6.4 (Homebrew `/opt/homebrew/bin/node`, which is also the node bundled into the unsigned test package); Swift 6.4.2 / CryptoKit (macOS 26 SDK) |
| Vectors | ACVP-Server master `975de31e…` (internalProjection JSON for ML-KEM keyGen/encapDecap and ML-DSA keyGen/sigGen/sigVer). C2SP/wycheproof main `65ca4947…` (ChaCha20-Poly1305, X25519, Ed25519, HKDF-SHA256, AES-GCM, HMAC-SHA256, ML-KEM-768, ML-DSA-65 verify). File hashes are in `evidence/vectors-SHA256SUMS.txt`. |
| Not available | No Tart, UTM, Parallels or VirtualBox, so there is **no disposable macOS VM**. Docker Desktop 29.6.1 (Linux only) exists. There is no second physical device and no TPM. |

Every artifact cited below is under `proofs/release-readiness-2026-11-17/security/evidence/`.

## 1. Results summary (counts are from runs whose logs are saved)

| Suite | Tree | Pass | Fail | Skip/Info | Evidence |
|---|---|---|---|---|---|
| Official vectors through node:crypto (ACVP + Wycheproof + RFC 8439/5869/7748/8032/9106) | node 26.4.0 / OpenSSL 3.6.4 | **1947** | 0 | 955 skip (other parameter sets or interfaces Armor does not use; ML-KEM encap and ML-DSA sigGen byte-exactness not reproducible, see §3) | `vectors-run.log`, `vectors-results.json` |
| ↳ first run | same | 1705 | 2 | — | `vectors-run1-harness-bug.log`. The 2 failures were **my** harness: it appended a byte to a 255-byte context. Fixed and re-run. |
| node:crypto ↔ Apple CryptoKit interop (incl. real v4 packages opened by an independent CryptoKit implementation) | e58c3f8 armor.mjs | **73** | 0 | — | `cryptokit-interop.log` |
| Secure Enclave se-hybrid-v1 on real hardware (re-run, no Keychain writes) | e58c3f8 | **24** + 5/5 Node KAT | 0 | 1 MEASURED | `se-vault-test-rerun.txt` |
| Armor-level property tests | **e58c3f8** | 17 | **7** | — | `armor-level-e58c3f8.log` (a run-1 log with a vacuous F-5 assertion is kept as `…-run1-harness-bug-F5.log`) |
| ↳ same tests | 63c1d76 (fixes) | 20 | 4 (F-3, F-3b, F-5 ×2: not fixed) | — | `armor-level-fixed.log` |
| Vault e2e (restart, authz, tamper, rollback, SIGKILL matrix, concurrency, residue) | **e58c3f8**, test KDF | 45 | **5** | 8 info | `vault-e2e-test-kdf.log/json` (run-1/run-2 harness bugs kept: `vault-e2e-run1-harness-bug.log`, `vault-e2e-run2-classification-bug.log`) |
| ↳ same, interactive Argon2id (256 MiB) | e58c3f8 | 45 | 5 | — | `vault-e2e-interactive-kdf.log` |
| ↳ same | 63c1d76 | 46 | 4 (F-4, F-7, F-8 ×2: not fixed) | — | `vault-e2e-fixed.log` (an intermediate fix regression, "empty stale lock", is kept as `vault-e2e-fix1-emptylock-regression.log`) |
| Regression tests for the fixes | e58c3f8 → 63c1d76 | 0 → **2** | 2 → 0 | — | `regressions-on-e58c3f8.log`, `regressions-fixed.log` |
| Repository's own vault/firewall/crypto-hardening suites | 63c1d76 | **50** | 0 | — | `existing-vault-suites-fixed.log` |
| Real vaultd + airlock e2e | 63c1d76 (vaultd/airlock/airlock-profiles byte-identical to e58c3f8) | 19 | **2** | 4 info | `airlock-e2e.log/json` (run-1 harness bug kept) |
| Little Brother native boundary data-leak test | e58c3f8 `lb-exec-boundary.mjs` (unchanged) | 5 | **3** | — | `lb-leak-native.log/json` |
| Dashboard 3-process replay | source tree, system node | 8 | 0 | — | `dashboard-replay-3proc-source.json` |
| Packaged unsigned build of e58c3f8 + 1-line leak-guard exemption (bundled node): integrity, vectors, property/e2e/airlock/LB, replay, Ghidra | 405efb3 | 2636 hash OK; 1947 vectors; 17/7; 45/5; 19/2; 5/3; replay 8/8; Ghidra tree identical | same findings as source | | `pkg/` (§5) |

## 2. Findings ranked by severity

### HIGH

**F-1. refit-net flows reuse (key, nonce) across the two directions. A passive observer recovers plaintext, and Poly1305 forgery is possible.**
`refit-net.mjs` (e58c3f8) derives one key per flow from the X25519 shared secret (`HKDF(salt=flowId, "scripture-armor/flow/v1")`). Both sides start their counter nonce at 1. The first frame A→B and the first frame B→A are therefore encrypted with the same ChaCha20 keystream and the same Poly1305 one-time key.

This is not hypothetical:
- the shipped peer server and the proof harnesses (`harness/proof/run-proof.mjs:161`, `harness/two-endpoint/guest-src/peer-server.mjs:120`) answer with `flow.send("echo:"+plaintext)`;
- Kingmaker's `lib/armor-egress.mjs` `flowExchange` reads those replies.

Reproduction: `node --test test/security/armor-level.test.mjs`, test "passive observer must not recover an echoed payload". From the two ciphertexts and the public "echo:" prefix, the observer printed `SYNTHETIC-TEST-SECRET pin=4821 token=ab12cd34`. `refit-net.mjs` is byte-identical in installed 1.2.3 (sha256 `1067bf31…`).

**Fixed on the branch (`63c1d76`)**: one key per direction, bound to (sender eph, receiver eph). The change is wire-incompatible with v1 peers and fails closed (an AEAD error kills the flow). Regression test: `test/security/regressions.test.mjs` F-1 (fails on e58c3f8, passes on 63c1d76).

**F-6. Two processes committing to the same v5 vault destroy it. Recovery from the 24 words also fails.**
`vault/vault.mjs` has no inter-process lock:
1. `commitManifest` removes any same-generation manifest file before writing its own. That file can be the other process's *committed* manifest.
2. The file checkpoint CAS is read-compare-write, and not atomic across processes.
3. `appendLog` rewrites `release.jsonl`.
4. `gc()` deletes every file its own body does not reference.

Result: the vault was bricked in 12/12 trials at e58c3f8, and in 12/12 with interactive parameters. Each run was one of:
- `rollback-or-tamper: manifest bytes do not match the checkpoint digest`;
- `vault-tamper: referenced entries/… is missing`.

`recoverVault` from the words then fails with `vault-tamper` in every trial, because the newest validly signed manifest references a file that was gc'd. All secrets are lost unless an external backup exists. Writers that can overlap include firewall anchor and record writes, `migrate-cli`, the dashboard, and any two CLI invocations.

Reproduction: `vault-e2e.mjs` section 5, or `node --test test/security/regressions.test.mjs`.

**Fixed on the branch (`63c1d76`)**:
- an O_EXCL `.commit.lock` (re-entrant, with stale-owner detection) around every read-modify-commit;
- the checkpoint is re-checked *before* any file is touched;
- the loser of a race gets `vault-stale` and nothing is damaged.

After the fix: 12/12 trials keep an openable vault with every acknowledged write present, and the existing suites pass 50/50.

Residual risks, both documented in code:
- two waiters can steal the same stale lock at the same instant;
- a dead holder's PID can be reused by another process, which keeps the lock until the 15-second timeout.

### MEDIUM

**F-3. v4 "dual signature" gives no post-quantum sender authentication. v1–v3 Ed25519-only frames are still accepted (F-3b).**
`verifyFrameSignature` checks `sig_pq` against `sender_mldsa_pub` *taken from the frame itself*. vaultd identifies the sender by `sender_sign_fp` only (`peerBySignFp`). It never compares the frame's ML-DSA key with the enrolled peer's `mldsa_pub`. Anyone who can forge or steal the Ed25519 key can therefore attach their own ML-DSA key and signature, and the frame verifies as "from A".

In addition:
- frames with `v < 4` (Ed25519 only, X25519 only) are verified and accepted from enrolled peers, with no minimum version per peer;
- mesh documents, signed registrations, revocations, flow hellos and receipts are Ed25519-only.

The code comment's claim that "An attacker must break BOTH" holds for package *confidentiality* (ML-KEM-768 is in the KDF), but not for sender authenticity.

Prerequisite: a CRQC, or theft of the Ed25519 key alone. Reproduction: `armor-level.test.mjs` "v4 signature binding" and "v3 legacy acceptance".

Not fixed. Recommendation: pin `sender_mldsa_pub` to the address-book entry or own identity in every caller, and refuse `v<4` from peers whose enrolled block carries ML-DSA.

**F-4. A same-user vault swap defeats the signed dock-profile gate, with the vault LOCKED and no passphrase.**
vaultd verifies dock profiles against the owner keys of whatever vault and checkpoint pair is on disk at `<identity>/vault` + `vault-checkpoint/` (`openVault` LOCKED). An attacker running as the same user can:
1. move the real vault and checkpoint aside;
2. drop in a vault of its own;
3. sign a permissive profile (`plaintext_code:true`, binary/source classes) with its own owner keys.

vaultd then reports "dock profile authorized by the vault owner signature (Ed25519 + ML-DSA-65)". The required owner approval can be given with the same-uid-readable owner token (C2, reproduced). Moving the real vault back afterwards leaves no trace in it.

Reproduction: `airlock-e2e.mjs` step 8. The library form is in `vault-e2e.mjs` section 3 ("VAULT SWAP").

The software tier cannot stop a same-user writer without a pin held outside same-user write reach, such as a Keychain item with an ACL or a Secure-Enclave-signed checkpoint. At minimum:
- correct INTEGRATION-MAP #10 / airlock-profiles.mjs claims such as "the token alone can no longer define what an airlock admits";
- record the vaultId and ownerFp at enrolment, so a swap is at least *reported*.

Not fixed.

**F-10. The Little Brother native boundary is network-scoped, not data-scoped. The sandboxed tool can read the per-user TMPDIR and /private/tmp, and can post what it reads to the approved target.**
The sandbox profile is `(allow file-read*)` plus `(deny file-read* (subpath "/Users"))`. With local fixtures, the sandboxed tool:
- read a synthetic secret placed in `$(getconf DARWIN_USER_TEMP_DIR)` and one placed in `/private/tmp`;
- sent it to the in-scope fixture by POST and by GET query. The scope proxy logged `ALLOW http …/q?<SECRET>`.

The same tool could not:
- read the secret under /Users;
- reach the out-of-scope listener (directly, through the proxy, from a child process, or with nc);
- reach a UDP/DNS fixture, write outside its run dir, or use osascript or pbcopy.

Armor itself stages plaintext under `os.tmpdir()`: airlock sessions in `sa-airlocks/` (vaultd.mjs:2625), re-seal plaintext in `scripture-reseal-*/payload.bin` (armor.mjs:2398) and dashboard analysis work dirs (dashboard.mjs:80).

Reproduction: `node test/security/lb-leak.mjs <out.json> <dir-under-/Users>`.

Not fixed. Recommendation:
- deny reads of `/private/var/folders`, `/private/tmp`, `/Volumes` and `/Library/Keychains`, or better, switch to a read allow-list;
- document that anything the tool can read can reach any approved target.

**F-2. The refit-net receipt was a plaintext-confirmation oracle.**
Signed receipts travel as clear NDJSON. They carried `head = SHA-256(SHA-256(plaintext))` chains. A passive observer confirmed a random 4-digit payload in at most 10,000 hashes (`armor-level` test F-2). This is the same flaw class FIX 3 removed from package frames.

**Fixed on the branch (`63c1d76`)**: the chain now runs over the sealed frame bytes.

**C2 (known, reproduced). Owner approval is possession of a same-uid-readable token, not user presence.**
A separate same-user process read `owner/vaultd.sock.owner.token` and approved a dock. Reproduction: `airlock-e2e.mjs` step 3. The limitation is already documented in the code; it is listed here because F-4 compounds it.

### LOW

**F-7. VK rotation commits new recovery words before the caller has them.**
`rotateVaultKey` (and the mandatory rotation inside `recoverVault`) commits the new Wrap-2 and then returns the words. SIGKILL at 7 of 39 write points left a vault where the passphrase works, the old words no longer open it, and the new words were never delivered. The recovery path is silently lost.

Recommendation: two-phase. Show and confirm the words, then commit.

**F-8. A crash during `createVault`, or during `recoverVault` before its first commit, leaves a stuck state.**
The vault files exist and no checkpoint exists. Every open then fails closed with `checkpoint-missing`, and create/recover refuse until a human deletes the directory. Counts: 19 of 25 kill points for create, 20 of 62 for recover. For create, the words were never shown. No secret is at risk, but the user experience is broken.

**F-5. The offline entitlement trust state can be rolled back by deleting `trust-state.json`.**
After the file is deleted:
- a receipt revoked by a signed revocation list verifies as `valid` again;
- a clock moved back 2 days is accepted.

`verifyReceipt` treats a missing or corrupt state as fresh. Same-user or owner action is needed, and it only affects paid-feature gating.

**F-9. SIGKILL of vaultd leaves the airlock child running unsupervised.**
The child was still running 6 seconds later. The SIGTERM path does clean up. The child holds no keys.

**F-11. The candidate e58c3f8 cannot be packaged.**
`build-standalone.mjs` requires `littlebrother/boundary/evidence/*.json`, because `boundaryProven()` reads it. Its own `LEAK_PATH` guard then refuses to ship anything under an `evidence/` directory. The result is that no 1.2.4 package can be built from the candidate. This is fail-closed, so there is no security exposure, but it blocks the release.

If the evidence were simply dropped instead, every Little Brother platform would report not-proven and real targets would be refused. Fix: exempt exactly the bound evidence files, as in test-build commit `405efb3`, or move them out of `evidence/`.

**F-12. `vault/migrate-cli.mjs identity status` crashes when no vault exists.**
The error is `vault.record is not a function`, from `legacy-migration.mjs:125`, because the absent-vault handle has no `record()`. It fails closed and changes nothing.

### INFO

- **Installed 1.2.3 differs materially from the candidate:**
  - no `vault/`, `firewall/` or Little Brother boundary;
  - `requiresExternalNode: true`;
  - its entitlement check trusts unsigned `ronin.armor-entitlement/v1` JSON over TLS;
  - `armor.mjs`, `vaultd.mjs`, `airlock.mjs` and `entitlement-client.mjs` differ from the candidate;
  - `refit-net.mjs` (F-1), `dock-proof.mjs`, `output-seal.mjs` and `credential-vault.mjs` are byte-identical to the candidate.
- **v4 seal KDF** (`HKDF(x‖k, salt=eph‖kem_ct)`) does not bind the recipient public keys (unlike X-Wing). Refer to the reviewer.
- **The payload AEAD has no AAD.** The frame's Ed25519 + ML-DSA signature covers SHA-256(body) instead. Tamper tests: every signed field, the body and both signatures were refused.
- **Node accepts small-order and mixed-order Ed25519 public keys** (Wycheproof "acceptable", 29 cases). Armor pins fingerprints, so this is not exploitable as tested.
- **X25519 all-zero shared secrets are rejected** by OpenSSL (all 31 Wycheproof ZeroSharedSecret cases).
- **Output-seal receipts carry the raw `inputHash`**. This is documented in OUTPUT-SEAL.md.
- **Software-tier passphrase cost:** 637 ms per guess per core at 256 MiB, t=3, p=1 on the M3. The only bound is the 12-character minimum.
- **SE blobs are usable by any same-user binary**, because the keys carry no `.userPresence` (MEASURED). The SE tier is not wired into the Node vault (design only). The `.userPresence` variant was never called.
- **Rollback with checkpoint restore:** restoring older vault files *together with* the older checkpoint is **not detected**. That is expected for the software tier, which has no hardware counter. Restoring the vault files *alone* is detected (`rollback-detected`).
- **Recovery cannot revoke the old device:** the original device still opens with the old passphrase and words (no server, by design).
- **`dock-close`** is served on the requester socket without the owner token, so a same-user process can close another's dock (denial of service).

## 3. Cryptographic inventory: source vs test result vs installed

| Area | Source @ e58c3f8 (algorithms, libraries, parameters) | Tested here | Installed 1.2.3 |
|---|---|---|---|
| Vault enrollment / secret storage | `vault/vault.mjs` format v5, software tier only. Argon2id m=256 MiB, t=3, p=1 (test profile m=8 MiB, t=1, flagged). Committing AEAD (AES-256-GCM default, ChaCha20-Poly1305 allowed; random 96-bit nonce). Hybrid owner signature Ed25519 + ML-DSA-65. HMAC manifest. File checkpoint. Chained release log. All node:crypto (OpenSSL 3.6). See the review package §3 for every label. | e2e, crash, concurrency, tamper, residue (§1); F-4, F-6, F-7, F-8 | **absent** |
| Airlock approval / release | `vault/airlock-profiles.mjs` (owner-signed profile, verified while the vault is LOCKED). vaultd `dock-open` → pending → owner token approval → `airlock.mjs` child (no keys; enforces content classes and limits). **Vault secrets are not released through the airlock**: `session.release()` is a library call needing a passphrase grant. | airlock e2e (§1); C2, F-4, F-9 | airlock present, no vault gate |
| v4 packages | X25519 + ML-KEM-768 hybrid key wrap, ChaCha20-Poly1305, Ed25519 + ML-DSA-65 frame signatures, keyed HMAC commitment, glyph skin (encoding only) | vectors, CryptoKit interop, tamper/truncation/downgrade/wrong-key; F-3 | present (armor.mjs differs; same v4 seal) |
| refit-net flows | X25519 eph, HKDF, ChaCha20-Poly1305 counter nonce, Ed25519 hellos and receipts. **No PQ.** | F-1, F-2 (fixed on the branch), replay/reorder/inject OK | present, **F-1 identical** |
| Dock proof / output seal | X25519 + ML-KEM-768 → HKDF → HMAC possession commitment; dual-signed receipts | malformed and oversize input refused | present (identical) |
| Key storage / recovery | 24-word "armor-cvcv-v1" (256-bit + 8-bit checksum). `checkpoint.mjs` (file = weak; monotonic = simulated; TPM = detection only). `mac/vault/*` SE helpers (test binaries; not wired). `identity.json` plaintext 0600 with a same-file HMAC tag; migration into the vault is optional and explicit. Firewall device key: PEM 0600 or a vault entry. | words: checksum 98%+ of substitutions; recover/rotate; SE on hardware | `identity.json` plaintext; no vault |
| Entitlement | Ed25519 signed envelope over canonical JSON. Pinned issuer key set is **empty**, so every verification reports `issuer-key-not-provisioned`. 5-minute skew, clock high-water mark, signed revocation list. | tamper, rogue, wrong device/SKU/production refused; F-5 | unsigned TLS-trusted JSON |
| Platform hardware | SE: tested via helper test binaries only. TPM: absent. Keychain: account cookie via `/usr/bin/security` (not touched). `ProtectedIdentityVault.swift` / `ProtectedGenerationStore.swift` compiled into the app but not wired (INTEGRATION-MAP #15). | SE only | — |

**What Armor controls:**
- bytes it seals;
- the vault files it writes;
- the releases it logs;
- docks it brokers;
- Little Brother tool network egress on macOS (sandbox + proxy), and on Linux only via the container gate.

**What Armor cannot control:**
- a secret after `release()` returns it;
- plaintext inside the requesting app;
- same-user code while the vault is unlocked (C1);
- files and swap outside its directories;
- APFS snapshots, Time Machine and SSD remapping (no secure-deletion claim);
- traffic of other apps. The device firewall is not attached: macOS pf rules are parse-checked only, and the Linux adapter is proven only in a container network namespace.

## 4. Vault + airlock end-to-end details (software tier, synthetic data, disposable HOME/TMPDIR)

**Lifecycle**

Each step ran in a fresh process:
1. create;
2. seal (add);
3. release after restart;
4. lock;
5. recover onto a "new device" with words (no network or receipt), which re-anchors, rotates the VK and issues new words.

Afterwards the old words and the old passphrase are refused on the recovered vault. Re-recovering the old generation over it is refused.

**Authorisation attacks (all refused)**
- no grant;
- a grant for another requester, purpose or action;
- a replayed grant;
- an expired grant;
- a wrong passphrase;
- a TTL above 120 seconds;
- a grant from another session;
- a call after lock.

The requester name is caller-asserted. The vault cannot authenticate which process is asking.

**Tamper (all detected)**
- an entry, wrap-1, wrap-2 or the owner-key entry;
- manifest metadata or its MAC;
- release-log truncation or an edit to it;
- checkpoint corruption (hard error, never treated as "fresh");
- a deleted checkpoint;
- a deleted entry;
- a manifest replaced by a symlink.

An injected unreferenced file is ignored.

**Rollback**
- Vault files restored alone: detected.
- Vault files and checkpoint restored together: not detected (expected; no hardware counter).
- Vault swap: not detected while locked (F-4).

**Crash matrix**

SIGKILL was sent immediately before each mutating fs call. Results at e58c3f8, then at 63c1d76:

| Operation | Kill points | Consistent afterwards | Not consistent |
|---|---|---|---|
| release | 15 → 19 | all | — |
| set-record | 15 → 19 | all | — |
| rotate-owner | 20 → 24 | all | — |
| add | 19 | all (pre-add generation or added) | — |
| rotate-vk | 35 → 39 | the rest | 6–7 with stale words (F-7) |
| create | 21 → 25 | the rest | 19 stuck (F-8) |
| recover | 58 → 62 | the rest | 20 stuck (F-8) |

**Concurrency**: F-6, above.

**Residue**: no synthetic secret or passphrase bytes (raw, base64 or hex) in any vault file, `.tmp` leftover, log or airlock dir under the disposable roots.

Not verified, because it is not inspectable without root and not technically guaranteed:
- swap, the hibernation image, core dumps, APFS snapshots and SSD remapping;
- Node strings and GC copies, which `wipe()` cannot clear.

**Secure Enclave, TPM and user presence: UNTESTED in the vault.** The SE helper test ran on hardware (§1), but the vault does not use it.

## 5. Packaged product and boundaries

Runner: `test/security/pkg-run.sh` (takes `heavy.lock` for the whole run, then deletes the app and releases the lock).

**Build attempts**

| Attempt | What | Result | Evidence |
|---|---|---|---|
| 1 | — | Aborted by my own free-disk guard before building | `pkg/run-attempt1-aborted-disk-guard.log` |
| 2 | Candidate **e58c3f8**, unmodified | **The build is refused by the candidate itself** (F-11): `release refused: test, fixture or key material would ship: littlebrother/boundary/evidence/container-linux.json` | `pkg/run-attempt2-e58c3f8-build-refused.log`, `pkg/build-attempt2-e58c3f8-refused.log` |
| 3 | e58c3f8 plus a one-line TEST-BUILD-ONLY exemption for `littlebrother/boundary/evidence/*.json` (branch `build/armor-security-review-pkgfix`, commit `405efb3`; no other change) | Built unsigned (ad-hoc), 938 MB apparent size (runtimes are APFS clones). App and scratch worktree deleted afterwards. Lock held 13:13:35–13:16:06Z. | `pkg/run.log` |

**Packaged results.** Everything below ran from the attempt-3 package with the BUNDLED node (v26.4.0 / OpenSSL 3.6.4).

| Check | Result | Evidence |
|---|---|---|
| BUNDLE.json integrity | 2636 regular files hash-match, 205 recorded symlinks, 0 mismatches | `pkg/bundle-inventory.json` |
| Security modules present | `vault/*`, `airlock.mjs`, `refit-net.mjs`, `dock-proof.mjs`, `output-seal.mjs`, `entitlement-client.mjs`, `firewall/{trust,signing,device-key-custody}.mjs`, `lb-exec-boundary.mjs`, `lb-trust-anchor.mjs`, `credential-vault.mjs` all present | `pkg/bundle-inventory.json` |
| Leaked key material | No private-key material in any shipped file | `pkg/bundle-inventory.json` |
| Shipped evidence directory | Only `littlebrother/boundary/evidence` (required by `boundaryProven`) | `pkg/bundle-inventory.json` |
| Official vectors, bundled node | 1947 / 0 / 955 skip, identical to the source run | `pkg/vectors-bundled-node.log` |
| Armor-level properties, packaged tree | 17 / 7. The same 7 findings reproduce in the package: F-1, F-2, F-3, F-3b, F-5 ×2. | `pkg/armor-level-packaged.log` |
| Vault e2e, packaged tree | 45 / 5. The same failures reproduce: F-4, F-6 (concurrency bricks the vault), F-7, F-8 ×2. | `pkg/vault-e2e-packaged.log` |
| Airlock e2e (real packaged vaultd and airlock) | 19 / 2: F-4 (vault swap accepted) and F-9 | `pkg/airlock-e2e-packaged.log` |
| Little Brother leak test, packaged `lb-exec-boundary.mjs` | 5 / 3 (F-10) | `pkg/lb-leak-packaged.log` |
| Dashboard 3-process replay, bundled node | 8 / 8. The legitimate shell gets 200. Stolen cookie, token header, guessed proof and no credentials from a separate process all get 403. The page served holds no secret, and the launch nonce is single-use. | `pkg/dashboard-replay-3proc-packaged.json` |
| Ghidra integrity: real scan of a freshly compiled Mach-O, fresh HOME with `Library/Application Support` | **App tree byte-identical before and after** (2845 entries). Lock files in the app: 0. Lock files in the per-user copy: 135. Scan exit 0. | `pkg/ghidra-integrity.txt`, `pkg/ghidra-scan.txt` |
| `lb-host access` on a fresh identity | Refused: `no-device-key`, exit 3 | `pkg/packaged-surfaces.txt` |
| Firewall status | "Inactive / Native firewall: not attached", with no protection claims | `pkg/packaged-surfaces.txt` |
| `vault/migrate-cli identity status` with no vault | **Crashes**: `vault.record is not a function`, exit 1 (F-12). It fails closed and changes nothing. | `pkg/packaged-surfaces.txt` |


**Boundaries (from code and existing evidence, not re-run here)**
- **Little Brother.** The scoped boundary is proven by machine-written evidence bound to the source bytes: native-darwin 30/30 cases (2026-11-17T11:02Z, macOS 26.6.2) and container-linux 40/40 (Docker 29.6.1 linuxkit). `boundaryProven()` re-checked here: `lb-boundary-proven-status.txt`. native-linux is not built.
- **Device-wide firewall.** Not attached on macOS: pf rules are parse-checked (`pfctl -nvf`) only, and there is no Network Extension and no system extension. The Linux netfilter adapter is proven only inside a container network namespace.
- **Gaps:**
  - boot-time gap before the daemon starts;
  - OS-exempt traffic (Apple services, mDNSResponder, softwareupdate);
  - VPN interfaces (utun) and Private Relay;
  - plaintext inside authorised apps;
  - Windows and other platforms, which have no adapter beyond `other-platforms.mjs` stubs.
- **Leak test (F-10).** The approved in-scope connection is an exfiltration channel for anything the tool can read. Child-process, out-of-scope, UDP/DNS-fixture and Apple-event paths were closed in this run.

## 6. Platform coverage and untested risks

**Tested**
- macOS 26.6.2 arm64 (M3), source tree and the packaged unsigned build.
- Real Secure Enclave via helper test binaries.
- CryptoKit as the independent implementation.

**Not tested, and why**
- **Disposable macOS VM, clean-device install, signed and notarised build, launchd/LaunchDaemon behaviour, Keychain-backed checkpoint, user-presence (Touch ID) approval, real Keychain migration.** There is no VM tool, and real-Keychain writes and installs are forbidden.
- **TPM/NV counter.** No hardware and no swtpm. The checkpoint has detection code only.
- **Linux native, Windows, Android/iOS.** No hosts available. The Linux container gate was not re-run here (needs the lock and Docker), and the existing evidence is cited instead.
- **Swap and memory forensics.** Needs root.
- **Long-running or flaky concurrency beyond 12 trials per configuration.**
- **Cross-version flow interop** (v1 peer ↔ v2 peer) after the F-1 fix. It fails closed by construction; the failure itself was not run.
- **Python `cryptography` interop.** Not installed. CryptoKit was used as the independent implementation instead.

## 7. CAVP, FIPS 140-3, independent review

All three are claimed as **not done**. The self-run ACVP sample vectors are not CAVP (no lab submission, no certificate). Armor is not a FIPS 140-3 module, and it does not load the OpenSSL FIPS provider.

The review package, with source pointers, threat model, constructions, evidence index, open questions, the artifacts CAVP and CMVP would need, and comparison criteria against 1Password, Bitwarden, KeePassXC, macOS Keychain, Little Snitch/LuLu and Windows Defender Firewall, is `INDEPENDENT-REVIEW-PACKAGE.md`. **Review status: PENDING.**

## 8. Next steps that need approval or hardware

0. **Release blocker F-11:** decide how the Little Brother boundary evidence ships, then rebuild.
1. **Owner decision:** merge or review the fixes in `63c1d76` (F-1, F-2, F-6). The flow v2 change is wire-incompatible: every flow peer (Kingmaker `armor-egress`, peer servers, guest bundles) must be updated together.
2. **Owner decision and engineering:** F-3 (pin ML-DSA and set a minimum version), F-4 (a pin outside same-user write reach, or a corrected claim), F-10 (a read allow-list), F-7 (two-phase rotation).
3. **Hardware and approval:**
   - a disposable Mac or VM (Tart/UTM image) for the signed install, launchd, Keychain checkpoint and user-presence tests;
   - a Linux host with a TPM 2.0 (or swtpm) for the NV counter;
   - a Windows host for any firewall claim.
4. **People and money:** an independent cryptographer engagement (scope = the review package). A CAVP/CMVP lab only if FIPS is a product goal.

## 9. Commands

```
cd worktrees/armor-security-review/scripture-armor
node test/security/vectors.mjs <vector-dir> --json out.json             # vectors (downloaded JSON, see vectors-sources.txt)
swiftc -O -o ck test/security/cryptokit-interop.swift && node test/security/cryptokit-interop.mjs ./ck <workdir>
bash mac/vault/run-se-vault-test.sh                                       # Secure Enclave (no Keychain)
node --test test/security/armor-level.test.mjs test/security/regressions.test.mjs
TMPDIR=<scratch>/ node test/security/vault-e2e.mjs out.json [--interactive]
node test/security/airlock-e2e.mjs out.json
node test/security/lb-leak.mjs out.json <dir-under-/Users>
node --test vault/test/*.test.mjs firewall/test/vault-binding.test.mjs test/crypto-hardening-regression.test.mjs
bash test/security/pkg-run.sh <scratchpad> <evidence-dir> <review-worktree> e58c3f8   # takes heavy.lock
```
