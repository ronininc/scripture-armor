# Scripture Armor local vault: report

2026-11-16. Branch `build/armor-local-vault` (base 8aaf9be). Written for the owner and for whoever reviews this next.

**Bottom line**
- This is a working, unit-tested **software-tier vault core** plus a **measured Secure Enclave wrap prototype**.
- It is **not** production, it is **not** a complete protection, and its constructions have **not** been reviewed by a human cryptographer.
- The legacy identity store (`identity.json`, plaintext private keys at mode 0600) is still in place. Until the migration in design §9 is built, **no at-rest or post-quantum claim may be made for Armor's existing keys or credentials.**

Labels:
- **[INSPECTED]**, **[MEASURED]**, **[IMPLEMENTED+TESTED]**, **[DESIGN]**, **[BLOCKED]**, **[ASSUMPTION]**: as defined in `KEY-CUSTODY-DESIGN-v2.md`.
- Evidence files are in `vault/evidence/`.

## 1. What exists, what is design, what is scaffolding

| Component | State | Files |
|---|---|---|
| **v5 vault core, software tier.** Explicit add, per-purpose release with fresh single-use grants, committing AEAD entries, Argon2id passphrase and recovery wraps, signed+MACed checkpointed manifest, rollback and tamper detection, chained release log, owner hybrid keys, owner-key and VK rotation, recovery with re-anchor rules. | **[IMPLEMENTED+TESTED]** | `vault/vault.mjs`, `primitives.mjs`, `recovery-words.mjs`, `checkpoint.mjs` |
| **se-hybrid-v1 combiner: Node reference** | **[IMPLEMENTED+TESTED]**, cross-checked against Swift | `vault/combiner.mjs` |
| **se-hybrid-v1 on the real Secure Enclave (Swift)** | **[MEASURED]** in a test executable. **Not** in a signed helper, and not wired to Node or the app. | `mac/vault/SEHybridWrap.swift`, `SEVaultTestMain.swift`, `SEForeignReaderMain.swift`, `run-se-vault-test.sh` |
| **Firewall integration** | **[IMPLEMENTED+TESTED]** | `firewall/policy-store.mjs`, `firewall/trust.mjs`, `vault/firewall-owner.mjs` |
| ↳ owner policy edits need a vault owner signature; re-verified at boot while the vault is locked | | |
| ↳ revoked vendor key falls back to the bundled baseline | | |
| ↳ payment lapse does not affect unlock or enforcement | | |
| **Daemon hardening of existing code** | **[IMPLEMENTED+TESTED]** | `mac/org.ronininc.scripture-vaultd.plist`, `linux/*.service`, `*/install-daemon.sh`, `daemon-hardening.mjs` |
| ↳ `--disable-sigusr1`, core limit 0, absolute node path, ownership warning | | |
| ↳ constant-time owner token | | |
| ↳ re-scan temp cleanup | | |
| Simulated monotonic counter (TPM protocol logic) | **[IMPLEMENTED+TESTED]**, simulation only | `vault/checkpoint.mjs` |
| TPM NV counter | **Detection only** (reports unavailable here). Commands specified, untested. | `vault/checkpoint.mjs` |
| macOS signed native helper and XPC boundary (VK never in Node) | **[DESIGN]** / **[BLOCKED]** | design §3.1 |
| Keychain checkpoint for the vault | **[DESIGN]** / **[BLOCKED]** | design §3.1, §7 below |
| Linux TPM sealing, PCR policy, DA, NV | **[DESIGN]** / **[BLOCKED]** | design §3.2 |
| Legacy identity / credential-vault migration (C3) | **[DESIGN]** only | design §9 |
| Pre-existing native scaffolding: `ProtectedIdentityVault.swift`, `ProtectedGenerationStore.swift`, `LocalKeyAuthorization.swift` | Still scaffolding: compiled by `build-native-app.sh`, not called by the app **[INSPECTED]**. Untouched on this branch. | `mac/` |
| `vaultd` (Node) | Unchanged in behaviour apart from the fixes above. It does **not** use the v5 vault yet. | `vaultd.mjs` |

## 2. Algorithms and versions

All of the following is **[MEASURED]** in `evidence/node-env-measurements.txt` and `evidence/se-vault-test-output.txt`.

**Platform**
- Node v26.4.0 with OpenSSL 3.6.4.
- macOS 26.6.2 (25G83), Apple M3, 8 GiB.
- Swift 6.4.2, SDK 27.2.

**Primitives**

| Use | Algorithm | Implementation |
|---|---|---|
| Entry and wrap encryption | AES-256-GCM (default) or ChaCha20-Poly1305, 96-bit random nonce, plus an HMAC-SHA256 key commitment (CTX-style) | OpenSSL; CryptoKit `AES.GCM` |
| KDF | HKDF-SHA256 with `info = SHA-256(typed length-prefixed transcript)`. Node rejects info over 1024 bytes **[MEASURED]**. | OpenSSL; CryptoKit `HKDF<SHA256>` |
| Passphrase / recovery KDF | Argon2id, RFC 9106. Interactive: 256 MiB, t=3, p=1, about 445 ms here. Test profile: 8 MiB, t=1 (flagged). | `crypto.argon2Sync` |
| macOS Wrap-1 KEM | SecureEnclave.MLKEM768 (FIPS 203) plus SecureEnclave.P256.KeyAgreement, concat-KDF combiner | CryptoKit (SE); Node reference uses OpenSSL ML-KEM-768 and P-256 |
| Owner signatures | Ed25519 **and** ML-DSA-65 (FIPS 204); both must verify | OpenSSL |
| Measured for design §9 | SecureEnclave.MLDSA65 sign, verified by OpenSSL ML-DSA-65 | CryptoKit + OpenSSL |
| Integrity | SHA-256 digests, HMAC-SHA256 manifest MAC and release-log MAC | OpenSSL |
| Recovery words | 24 words: 256-bit entropy plus an 8-bit SHA-256 checksum, `armor-cvcv-v1` list | **Not BIP-39** (no vetted list offline) |

## 3. Which operations are post-quantum: precisely and conditionally

**Post-quantum (PQ) components**

1. **macOS Wrap-1 (se-hybrid-v1) confidentiality against an offline adversary**
   - **Claim:** a party holding the wrap file (for example a harvested backup), who cannot make *this device's* Secure Enclave decapsulate, learns nothing about KEK.
   - **Conditions:**
     - ML-KEM-768 is IND-CCA secure **or** P-256 ECDH is hard;
     - HKDF-SHA256 acts as a dual-PRF / random oracle over `ss_mlkem || ss_ecdh` (the TLS-hybrid-draft assumption);
     - Apple's SE ML-KEM implementation is correct **[ASSUMPTION]**.
   - The PQ part comes **only** from ML-KEM-768.
   - **Status:** measured in a test executable, not deployed.
2. **Owner signatures** (manifests, firewall owner edits)
   - **Claim:** forging requires breaking ML-DSA-65 **and** Ed25519.
   - The PQ part is ML-DSA-65.
3. **Legacy Armor-to-Armor v4 packages in transit**
   - X25519 + ML-KEM-768 hybrid KEM, and Ed25519 + ML-DSA-65.
   - At rest they are only as strong as the recipient's 0600 `identity.json`.

**Not post-quantum.** These are symmetric (Grover-bounded, about 128-bit margin) or classical. None is called PQ:
- Entry AEAD, HKDF, HMAC, Argon2id.
- The software-tier passphrase wrap and the recovery wrap.
- TPM sealing.
- The legacy SE P-256 rotation authority (M5).
- The firewall device key (Ed25519, file-held).
- The firewall vendor bundle signatures (Ed25519 only).
- Anything a "second secret" adds.
- Third-party TLS.

## 4. Threat model in one table

The full model is in design §2.

| Adversary | Software tier | macOS SE tier (measured parts) | Legacy store |
|---|---|---|---|
| Offline disk/backup copy | Argon2id passphrase. Offline-guessable. | Needs this Mac's SE | **0600 file only** |
| Harvest now, decrypt later | Symmetric only | Conditional PQ via ML-KEM-768 | v4 packages are PQ/T in transit; keys at rest are plaintext |
| Other local user | File modes | File modes + SE | File modes |
| Same-user malware, vault **locked** | Can steal ciphertext plus checkpoint; must guess the passphrase | **[MEASURED]** Can use SE key blobs **unless** a presence flag is set. The design mandates presence on the P-256 half (not measured: prompt). | **Full access** |
| Same-user malware, vault **unlocked** | **Out of scope.** Node code and node are user-writable. | Out of scope until the signed helper exists | Full access |
| Rollback | Files alone: detected. Files + checkpoint: **not detected**. | Keychain behaviour unmeasured | Not detected |
| Tamper | Detected (signature + MAC + digests + AEAD) | Detected (AEAD + pins + VK commitment) | Store tag bypassable by deleting it |
| Device loss | Recovery words (tested offline, no receipt) | Same | Lost unless backed up (plaintext) |
| Root / kernel / firmware / coercion | Out of scope | Out of scope | Out of scope |

## 5. Platform limits and realistic bypasses

**Same-user malware against the shipped design** (C1, out of scope; listed so nobody claims otherwise)
- It can edit `vaultd.mjs` or anything under the repo, or replace `/opt/homebrew/bin/node` (user-owned on this Mac). The installers now print this.
- It can wait for the user to unlock, then read memory or call the session.
- It can read `owner_token` and approve legacy vaultd requests (C2, legacy path).
- `--disable-sigusr1` closes only the inspector-by-signal vector **[MEASURED]**.

**SE blobs without presence are usable by any same-user process** **[MEASURED]**
- A second, different ad-hoc binary unwrapped VK from the blobs.
- Presence (`.userPresence`) is therefore required. It equals "knows the login password" (M9), unless `.biometryCurrentSet` is chosen.

**The software tier's file checkpoint is weak** **[TESTED]**
- Restoring vault files and the checkpoint file together rolls the vault back undetected.

**Released secrets are outside Armor**
- After `release()` (or a legacy `out/` file), Armor controls nothing: not memory, not disk, not logs, not network.
- The firewall sees destinations, not contents. There is no TLS interception, by policy.

**Backups and snapshots keep old copies**
- GC deletes old generations locally. Time Machine, APFS snapshots and sync keep them.
- After a VK rotation, old backups still open with the old words plus the old VK.

**The macOS boot window** (design §3.1)
- Before the first unlock after boot, policy rollback cannot be checked against the Keychain.
- An older, validly signed policy (or the baseline) is enforced. It never fails open.

**Linux, once the TPM tier exists**
- Same-user code can drive the TPM. The PIN plus DA lockout is the only barrier, and an X11 keylogger defeats it.
- PCR 7 changes on firmware/dbx updates and forces Wrap-2 or a pre-update reseal.

**Revocation needs a second key**
- A vendor with a single signing key cannot revoke it through the signed revocation list. Ship at least two pinned keys (design §8).

**Legacy plaintext stays until the owner removes it**
- `identity.json`, `migration-backups/`, `out/`.

## 6. Tests: commands and results (this branch, this Mac)

| Command | Result |
|---|---|
| `npm run -s test:vault` | **29 tests, 29 pass, 0 fail.** Covers `vault/test/vault.test.mjs` (15), `vault-firewall.test.mjs` (4), `combiner.test.mjs` (5, incl. the Swift/SE KAT, Node→SE interop and SE ML-DSA verification) and `test/daemon-hardening.test.mjs` (5). |
| `npm run -s test:firewall` | **102 tests, 102 pass, 0 fail**: unchanged from the base commit. |
| `node --test` list in `npm test` (credential-vault, activation-flow, paid-activation, standalone-package, product-boundaries, …) | **70 tests: 69 pass, 0 fail, 1 skipped.** |
| `node --test test/dock-proof-interop.test.mjs test/output-seal-interop.test.mjs test/owner-read-auth.test.mjs` (spawn vaultd) | **4 tests: 1 pass, 0 fail, 3 skipped** (their own skip conditions). |
| `node test/run-tests.mjs` | **Pre-existing failures, unchanged.** Exit 1, 12 PASS and 3 FAIL ("vaultd (identity B) serving", "wrap-repo registers its issuances with the daemon", "daemon B refuses package sealed to C"), then a harness ENOENT. The PASS/FAIL lines are **identical** to the base-commit run. Cause **[MEASURED]**: unix socket paths under macOS `$TMPDIR` exceed 104 bytes (`connect EINVAL`). **Fixed 2026-11-17:** the product now refuses an over-long endpoint by name (vaultd exit 78; clients say "socket path too long") instead of crashing on an unhandled `listen EINVAL`; the harness picks a temp base short enough (`test/socket-tmp.mjs`), restarts the primary daemon after a second daemon on the same identity takes and removes the owner channel, and matches the renamed frame-refusal log line. Now **53/53 pass, exit 0**. |
| `node test/run-tests-gemini-fix.mjs` | **Pre-existing failure, unchanged.** Exit 1, 4 PASS, then a `TypeError` at line 193. Identical to the base commit. |
| `bash vault/test/vaultd-owner-gate-smoke.sh` | A real vaultd under a short temp HOME: the real token is accepted; empty, short, 48-zero and token+1 are refused. Output: `evidence/vaultd-owner-gate-smoke.txt`. |
| `bash mac/vault/run-se-vault-test.sh` | **All checks pass** (24 PASS lines, 0 FAIL). Output: `evidence/se-vault-test-output.txt`; details in §6.1. |
| `bash vault/test/measure-node-env.sh` | `evidence/node-env-measurements.txt` |

### 6.1 Secure Enclave results [MEASURED]

Run on M3 / macOS 26.6.2:
- unsigned build (linker ad-hoc signature only);
- keys created in-test with `[.privateKeyUsage]` only, so no prompt;
- blobs written to a `mktemp` directory and removed by the run (leftover check: 0);
- no Keychain writes.

**Key creation and use**
- `SecureEnclave.MLKEM768.PrivateKey(accessControl:)` is **accepted** with `[.privateKeyUsage]`, `WhenUnlockedThisDeviceOnly`. The SE P-256 KeyAgreement key is likewise accepted.
- Sizes: ML-KEM-768 public key 1184 B; blobs: ML-KEM 1489 B, P-256 324 B.

**Restart persistence and cost**
- **Process-restart persistence:** a second process reloads both blobs and unwraps the same VK (SHA-256 match).
- Cost: about 6 ms per unwrap (ML-KEM decapsulation plus ECDH in the SE).

**Refusals (13)**

| Category | Refused cases |
|---|---|
| Tamper | ML-KEM ciphertext; ephemeral point; AEAD ciphertext; commitment |
| Binding | epoch; role |
| Downgrade | P-256-only `se-p256-v1`; missing `kem` |
| Wrong key | swapped blobs; wrong keys with a matching pin; wrap re-labelled to other keys |
| H2 substitution | attacker VK' wrapped to our public keys (`vk-commitment-mismatch`); a pin that does not match the handles |

**Cross-checks and other measurements**
- **Interop:** a wrap made by Node (`vault/combiner.mjs`) to the SE public keys opens in the SE.
- **KAT:** Node recomputes the transcript hash and KEK from the SE run and opens the same box.
- **SE ML-DSA-65:** generate, sign and verify work; OpenSSL verifies the SE signature.
- **Foreign binary** (different code hash, same user) handed the blobs: **can unwrap VK** when no presence flag is set.
- `.userPresence` variant: **compiles only** (`neverCalledUserPresenceVariant`). It was not run.

**Not measured**
- Presence **enforcement** on SE ML-KEM.
- Reboot / OS-update / password-change persistence.
- Behaviour after "Erase All Content".

## 7. Blockers, and the exact steps to clear them

**1. Signed native helper, App Group and Keychain access group (H1, C1, M4)**
- **Needs:** an Apple Developer ID team, a provisioning profile with `keychain-access-groups` = `<TEAMID>.org.ronininc.scripture-armor.vault` and an App Group, a hardened-runtime build, and notarization.
- All of that is forbidden here (no signing or notarization).
- **Steps:**
  1. Create the `ScriptureArmorVaultHelper` target (XPC service + LaunchAgent).
  2. Move `SEHybridWrap.swift` into it, add the XPC protocol from design §3.1, and set `xpc_connection_set_peer_code_signing_requirement`.
  3. Add Node-client tests that a non-matching client is refused.

**2. Keychain checkpoint persistence and restore (M4; review (c) items 4–6)**
- **Needs:** the signed helper (1), plus a **disposable Mac**. Not the owner's machine: the owner forbids real Keychain writes there.
- Note: Apple-silicon VMs do not expose the Secure Enclave to guests, so the SE parts need real hardware **[ASSUMPTION]**.
- **Steps:**
  1. With the signed helper, `SecItemAdd` a uniquely named test item `{vaultId, generation:1, digest}` (`kSecUseDataProtectionKeychain`, `kSecAttrAccessGroup` = the team group, `AfterFirstUnlockThisDeviceOnly`).
  2. Read it back; restart the helper; read again.
  3. Reboot. Read from a LaunchDaemon before login (record the OSStatus: -25308 expected or not), then after login, and with the screen locked.
  4. Read the same item from:
     - an ad-hoc binary with an explicit `kSecAttrAccessGroup`;
     - a different-team binary;
     - a same-team binary without the group.
     Record each status (-34018 / -25300 / -25291).
  5. Advance to generation 3. Restore the vault files alone from a `tmutil localsnapshot`. Expect `rollback-detected`.
  6. Take a full-disk image (`asr`) at generation 1, advance to 3, restore the image to the same Mac, and record whether the `ThisDeviceOnly` item comes back at 1 (rollback undetectable) or is gone (`checkpoint-missing`).
  7. Kill the helper (`kill -9`) between `SecItemUpdate` and read-back, and also do a hard power-off. Record which generation is in force.
  8. "Erase All Content and Settings". Confirm the SE blobs and the item are unusable and that recovery words restore.
  9. `SecItemDelete` every test item; wipe the Mac.

**3. Presence enforcement on SE ML-KEM decapsulation (M2d)**
- **Needs:** the owner at the keyboard to answer and cancel a Touch ID / password prompt.
- **Steps:** call `neverCalledUserPresenceVariant`, decapsulate, and record whether a prompt appears and whether cancelling refuses.

**4. Linux TPM tier (H7, M5)**
- **Needs:** `swtpm` + `tpm2-tools`, which are not installed and cannot be downloaded here, or Linux hardware with a TPM.
- **Steps (swtpm, in a disposable VM):**
  1. Run `swtpm socket --tpm2`, then `tpm2_startup -c`.
  2. Run `tpm2_createprimary` (ECC P-256, owner) and `tpm2_create` a sealed VK with PolicyAuthValue + PolicyPCR(7). Unseal with the right PIN, the wrong PIN and a changed PCR 7.
  3. Exercise DA lockout with `tpm2_dictionarylockout`.
  4. Define a non-orderly NV counter with a VK-derived auth. Run the `checkpoint.mjs` protocol against it: increment ordering, a crash before increment, an unauthorized increment (refused without auth), and an orderly-index jump giving `counter-ahead`.
  5. Write-lock the owner-pin index.
  6. Salted sessions; a PCR 11 PolicyAuthorize with `systemd-pcrlock`.

**5. Human cryptographer review**
- **Scope:**
  - se-hybrid-v1 (combiner, transcript, AAD, SP 800-227 / 800-56C conformance);
  - the committing AEAD wrapper;
  - the transcript encoding;
  - Argon2id parameters;
  - manifest / MAC / signature composition;
  - the recovery-word scheme;
  - the TPM protocol.
- **No production or marketing claim before this review.**

**6. Legacy migration (C3)**
- **Needs:** owner decisions on the unattended-operation split (design §9), then implementation and tests of "no plaintext or file-permission-only copy remains".

**7. Lowest-spec device Argon2id cost**
- **Needs:** the target hardware list.

## 8. Unsafe or unresolved: read before shipping anything

- **The legacy identity store is still plaintext at mode 0600.** Every legacy credential and identity key is protected only by file permissions, and the store tag can be bypassed by deleting it. Not changed on this branch, because an existing test requires the legacy re-tag behaviour.
- **Legacy plaintext release files remain.** `vaultd unwrap` still writes plaintext into `<identity-dir>/out`, and the legacy approval is the same-uid-readable `owner_token`.
- **vaultd and node are user-writable.** The hardening added here is real but small. The installers warn about this; they do not fix it.
- **The v5 vault is not wired into vaultd, the app or the CLI.** It is a tested library.
- **Recovery words use a non-standard generated wordlist.** It has not had a usability review.
- **Software-tier rollback protection is weak by design.** This is documented and tested.
- **macOS boot window.** Policy rollback before the first unlock is unchecked (documented design choice).
- **The KAT and probe files are test-only.** `vault/evidence/se-kat-vector.json` and `se-mldsa65-probe.json` contain shared secrets, a test VK and public keys from **throwaway keys deleted after the run**, labelled TEST-ONLY. They protect nothing and must never be reused.
