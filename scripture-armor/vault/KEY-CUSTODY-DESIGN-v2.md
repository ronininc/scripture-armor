# Scripture Armor vault — key custody design v2

2026-11-16. Branch `build/armor-local-vault` (from 8aaf9be). This replaces
`proofs/armor-vault-design/KEY-CUSTODY-DESIGN.md` (v1). It answers every finding of
`REVIEW-INDEPENDENT-1.md` (§12 is the point-by-point table).

**Status: not production.** Not reviewed by a human cryptographer. Not externally audited.
Nothing here claims complete protection.

Labels used on every claim:

| Label | Meaning |
|---|---|
| **[INSPECTED]** | Read in code on this branch. File and line are given. |
| **[MEASURED]** | Produced by a command whose output is committed under `vault/evidence/`. |
| **[IMPLEMENTED+TESTED]** | Code on this branch with unit tests that pass (`npm run test:vault`). It is still unreviewed, and it is not a measurement of a real attack. |
| **[DESIGN]** | Specified here, not built. |
| **[BLOCKED: X]** | Cannot be built or measured here without X. |
| **[ASSUMPTION]** | Rests on vendor documentation that has not been verified. |

---

## 0. Owner requirements, and how v2 meets them

| Requirement | v2 answer |
|---|---|
| Unlock and enforcement are local and offline | **No server, receipt or network** appears anywhere in vault code. **[IMPLEMENTED+TESTED]** with a static check plus a run under `sandbox-exec (deny network*)`. |
| A payment lapse pauses improvements only | **Unlock, release, recovery, owner policy edits and restore** do not read entitlement state. **Vendor updates** stop. **[IMPLEMENTED+TESTED]** in `vault-firewall.test.mjs` ("payment lapse"). |
| Security revocation is distinct from nonpayment | **Revoked vendor key:** its bundles are refused and the firewall falls back to the bundled baseline. **Revoked owner key:** its edits are refused. **Lapse:** nothing is refused. See §8. |
| Only secrets the user explicitly authorizes | `addEntry` takes bytes plus purposes plus a fresh grant. It has no path, discovery or import API, and existing data is never migrated silently. See §9. |
| Every path is mapped, and every boundary we control is authorized and authenticated | See `vault/SECRET-PATHS.md`. |
| Established crypto only | **Node 26.4 / OpenSSL 3.6.4:** ML-KEM-768, ML-DSA-65, Ed25519, AES-256-GCM, ChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256, Argon2id. **CryptoKit:** SecureEnclave.MLKEM768, SecureEnclave.P256, HKDF, AES-GCM. **[MEASURED]** in `evidence/node-env-measurements.txt`. |
| Post-quantum claims only via ML-KEM/ML-DSA, stated conditionally | See §4.2 and the "PQ statement" lines. HKDF, Argon2id and a second secret are never called post-quantum. |
| Strongest practical platform anchor, with no boot-chain modification | **macOS:** Secure Enclave keys. **Linux:** TPM2 where present. A service starting at boot is **not** called boot-chain protection (§3). |

---

## 1. Corrections to v1 (review M1, L3, L5, M5)

**`writeSecret` location** **[INSPECTED]**
- `writeSecret` is defined at `armor.mjs:89-92`. Line 272 is a caller, in `createIdentity`.
- It writes in place, so a crash can leave a truncated identity file, and it follows symlinks on write.

**The "store tag" claim was overstated** **[INSPECTED]**
- `loadIdentity` accepts an identity with **no** `integrity` field and re-tags it in place (`armor.mjs:200-221`). The address book does the same (`armor.mjs:361-367`).
- So **deleting** the tag bypasses it. The tag detects only edits that leave the tag present.
- This is not fixed on this branch. An existing test (`test/run-tests-gemini-fix.mjs`, "fix6") requires exactly this legacy migration behaviour.
- Fixing it with a marker file would not add real protection either. Any party able to delete the tag can delete a marker, and the tag key sits in the same file anyway.
- The real fix is to move these keys under the vault (§9).

**Library versions** are now **[MEASURED]** in `vault/evidence/node-env-measurements.txt`:
- Node v26.4.0, OpenSSL 3.6.4;
- ML-KEM-768 / ML-DSA-65 available;
- `hkdfSync` accepts 1024 bytes of info and rejects 1025;
- Argon2id at 256 MiB, t=3 takes 445 ms on the M3 (8 GiB).

macOS 26.6.2 (25G83) and Swift 6.4.2 are recorded in `evidence/se-vault-test-output.txt`.

**What v1's M3 measurement actually showed (L3)**
- An ad-hoc binary's Keychain query **without an access group** returned -25300.
- That shows only that "not entitled" may not surface as -34018.
- It says nothing about reading another app's access group.

**SE ML-KEM evidence was weak (L5).** It is superseded by `evidence/se-vault-test-output.txt` **[MEASURED]**:
- keys are created with `init(accessControl:)`;
- the blobs are persisted to a temp directory;
- a **second process** reloads them and unwraps;
- 13 negative cases (tamper, binding, downgrade, wrong key, substitution) are refused;
- Node and Swift agree on a known-answer vector;
- a Node-made wrap opens in the Secure Enclave.
- Still **not** measured: reboot persistence, and presence enforcement.

**Rotation authority is classical (M5)** **[INSPECTED]**
- `key-transition.mjs` / `ProtectedIdentityVault` rotation authority is an **SE P-256 ECDSA** signature, not Ed25519 + ML-DSA-65.
- v2's owner keys (§4.6) are hybrid. The legacy rotation authority stays classical until it is migrated, and is labelled "classical (P-256 ECDSA)".

---

## 2. Threat model v2

**In scope, with the protection each case gets:**

| # | Adversary | Protection (tier-dependent; see §5 for rollback) |
|---|---|---|
| A | Offline copy of disk, backup or sync | **SE tier:** wraps need this device's Secure Enclave. **TPM tier:** wraps need this TPM plus a PIN. **Software tier:** Argon2id passphrase, which is offline-guessable (L6). Entries are AEAD under VK. |
| B | Harvest now, decrypt later with a future quantum computer | **SE tier Wrap-1:** conditional PQ via ML-KEM-768 (§4.2). **Recovery wrap:** symmetric, Grover margin. **Software Wrap-1:** symmetric, Grover margin. |
| C | Another local user account | File modes 0700/0600. SE/TPM keys are per user/device. |
| E | Rollback of vault or policy files | A checkpointed manifest covering entries, wraps and the log head. Strength depends on the tier (§5). |
| F | Tampering with ciphertexts, wraps, manifest or log | Digest pins, an owner hybrid signature, a VK MAC, and AEAD with commitment. **[IMPLEMENTED+TESTED]** |
| G | Device loss or theft | Same as (A) plus the user-presence or PIN gate. Legacy `identity.json` is **not** protected until §9 lands. |
| H | Loss of one recovery factor | 24-word recovery, or the device. Losing **both** is unrecoverable by design. |

**(D) Same-user malware: honest scope (review C1, C2).** Split into what we can and cannot do.

**D-at-rest: in scope, SE/TPM tiers only.**
- Same-user code that copies our files cannot open Wrap-1 **without the device**. That alone is not enough, because the malware is on the device.
- **[MEASURED]** A **different** binary that holds the SE key blobs **can** use keys created without a presence flag: `MEASURED foreign-binary-can-use-SE-blobs=true` in `evidence/se-vault-test-output.txt`.
- Therefore at least one Wrap-1 half **must** carry `.userPresence` / `.biometryCurrentSet` (§3.1).
- Then (D) cannot unwrap without the user approving a prompt. That holds if the prompt's enforcement for SE keys is as Apple documents **[ASSUMPTION]**. Enforcement was not measured, because measuring it would prompt the owner.

**D-while-unlocked: OUT OF SCOPE on the current deployment.**
- vaultd is Node, owned and writable by the user, and so is `node` (`/opt/homebrew/bin/node`).
- The installers now print this as a warning **[IMPLEMENTED+TESTED]**.
- Same-user code can modify vaultd or node, or attach a debugger where the OS allows it.
- It can read any secret vaultd holds, and any secret released to it.
- `--disable-sigusr1` removes **one** vector only: **[MEASURED]** that SIGUSR1 opens the inspector without the flag and does not with it.

**D-at-release: partly in scope (C2).**
- A release requires a fresh local authorization bound to (action, entry, purpose, requester), single-use, with a TTL of at most 120 s.
- The `owner_token` file is **not** an authorization for vault releases.
- It does **not** stop (D) from asking the user to approve something misleading, or from reading a secret after a legitimate release (K).

Out of scope, and documented as bypasses in `VAULT-REPORT.md`:
- (I) memory of an unlocked process;
- (J) root, admin or kernel;
- (K) secrets after release, including third-party TLS;
- (L) compromised OS or firmware;
- (M) physical attacks on the SE or TPM;
- (N) coercion.

Notes:
- **Swap and core dumps (M10).** The launch templates now set core limit 0 **[IMPLEMENTED+TESTED]**.
- **Node memory.** Node cannot reliably zeroize memory. `wipe()` is best effort only.
- **Linux.** Use encrypted swap. This is user guidance and is not enforced.

---

## 3. Tiers

The tier is fixed per vault in the signed manifest as `tier` and `wrap1Alg`. Downgrade is refused at unlock: the wrap's alg must equal `wrap1Alg` **[IMPLEMENTED+TESTED]**.

### 3.1 macOS native tier: signed helper (H1)

**[DESIGN]** The process boundary:

```
 Node vaultd (user-writable, UNTRUSTED for VK)          ScriptureArmorVaultHelper (native)
 ─────────────────────────────────────────────         ──────────────────────────────────
  requests: status, release(entry,purpose,requester),   Developer-ID signed, hardened runtime, no get-task-allow,
            owner-sign(context,payload), add(bytes)     library validation; installed root-owned in the app
  never receives VK                     ──XPC──►        bundle; Mach service in the user's GUI session
                                                        (LaunchAgent); holds VK only while unlocked;
                                                        performs every unwrap/encrypt/decrypt/sign itself
```

**Peer authentication, in both directions**

| Direction | Mechanism |
|---|---|
| Helper checks the client | `xpc_connection_set_peer_code_signing_requirement` (macOS 12+) against our team ID and the Armor app's designated requirement. A Node process cannot meet a code requirement, so: |
| Node requests | Go through the signed app (also a requester), **or** are accepted as an "unsigned requester". Every unsigned-requester operation needs a fresh LocalAuthentication prompt whose text names the entry, purpose and requester. |
| Node checks the helper | Node gets the helper's audit token through the app and checks it against the pinned requirement. Node is only a client, so this authenticates the helper, not Node. |

**Where VK lives and how releases work**
- VK never crosses the boundary. It lives in helper memory. The helper's process is protected by hardened runtime: same-user `task_for_pid` is denied without the debugger entitlement **[ASSUMPTION]**.
- Releases go to the requester as an XPC reply over an authenticated connection, **not** as files.
- The existing `out/` files (`vaultd.mjs:1001, 1173, 1227`) remain a **legacy release medium**, listed in SECRET-PATHS.

**Wrap-1 keys** **[MEASURED (creation and use without presence); DESIGN (presence policy)]**
- `SecureEnclave.MLKEM768.PrivateKey(accessControl:)` and `SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl:)`. The SDK takes an access-control object for ML-KEM keys, and it worked at runtime with `[.privateKeyUsage]`.
- **Policy:** the P-256 half gets `[.privateKeyUsage, .userPresence]`, or `.biometryCurrentSet` where the owner chooses it (M9).
- **M9 trade-off:**
  - `.userPresence` falls back to the login password, so presence equals "knows the password".
  - `.biometryCurrentSet` refuses after a biometric change, which forces Wrap-2 recovery.
  - The default is `.userPresence`, with the trade-off shown in the UI.
- **The ML-KEM half** also gets `.userPresence` **if** enforcement on decapsulation is verified. Otherwise it gets `[.privateKeyUsage]`, and presence rests on the P-256 half.
  - **[BLOCKED: owner at the keyboard]** Measuring enforcement prompts the user.
  - The compile-only proof is `neverCalledUserPresenceVariant` in `mac/vault/SEVaultTestMain.swift`.
- **Blobs** (`dataRepresentation`) live in the helper's App Group container.
  - They are device-bound: Apple says an SE blob opens only on the SE that made it **[ASSUMPTION]**.
  - They are usable by any same-user process that can read them **[MEASURED]**. That is why the presence flag is mandatory.

**Checkpoint**
- A data-protection Keychain item in the helper's access group, with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
- That is v1's `WhenUnlockedThisDeviceOnly` changed (H4): the daemon must work while the screen is locked after login.
- It holds {vaultId, generation, manifest digest, ownerFp, epoch}, which is the same record as `vault/checkpoint.mjs`.
- **[BLOCKED: real Keychain writes are forbidden here; needs a signed helper (team ID, keychain-access-groups entitlement) and a disposable Mac for restore tests]**. Steps are in `VAULT-REPORT.md` §7.

**Boot and locked states (H4)**
- Before the first unlock after boot, the helper cannot read the checkpoint or use presence-gated keys, so the vault is **locked**.
- The firewall must keep enforcing. Its LaunchDaemon (or system extension) restores the last stored policy.
- The vendor-bundle signature is verified against the pinned vendor keys, and owner edits against the **owner public keys pinned in a root-owned file**. The privileged installer writes that file on each owner-key change and signs it with the owner keys.
- **Rollback window (accepted, documented):** between boot and the first unlock, policy *rollback* (an older but validly signed policy) cannot be checked against the Keychain checkpoint. Enforcement never fails open: some validly signed policy, or the bundled baseline, is always enforced.
- At the first unlock, the helper compares policy generation with the checkpoint. On mismatch it alerts and re-applies the newest verified policy.

**Errors are never "fresh" (H4)** **[IMPLEMENTED+TESTED in Node; DESIGN for the Keychain]**

| Condition | Treatment |
|---|---|
| `errSecItemNotFound` while any vault file exists | `checkpoint-missing`, a hard, user-visible error. Recovery is the only way forward. |
| `errSecInteractionNotAllowed` (-25308) | "locked", never "fresh" |
| `errSecMissingEntitlement` (-34018) | "helper misconfigured", never "fresh" |
| Any other status | "unavailable", never "fresh" |

A fresh vault requires **no files AND no checkpoint record**.

### 3.2 Linux TPM tier (H7)

**[DESIGN; detection only is IMPLEMENTED; BLOCKED: swtpm or TPM hardware]**

**Wrap-1**
- VK is sealed (TPM2_Create, sealed data object) under the SRK, a persistent ECC P-256 primary in the owner hierarchy.
- Policy = PolicyAuthValue (PIN) AND PolicyPCR(7), plus, optionally, `PolicyAuthorize` over a signed PCR-11 policy (`systemd-pcrlock` / `systemd-measure`). **Never a literal PCR 11.**
- Not PQC: the protection is TPM storage protection.

**Sessions**
- Use salted, parameter-encrypted HMAC sessions, against bus sniffing on discrete TPMs.

**Dictionary-attack lockout**
- The object must **not** set `noDA`, so DA lockout applies to PIN guessing.
- Same-user (D) can reach `/dev/tpmrm0`, so the **PIN plus DA lockout is the only barrier**. A keylogged PIN under X11 defeats it, which is documented.

**PCR 7 changes**
- Every firmware or `dbx` update changes PCR 7. Expect Wrap-1 to fail after such updates.
- **Pre-update reseal:** while unlocked, before a known update, reseal to the predicted PCR values (`systemd-pcrlock predict`). Otherwise use Wrap-2.
- This is a recurring user burden, stated in the UI.

**NV counter protocol** (`vault/checkpoint.mjs` comment, protocol-tested with a simulation)
- **Definition:** an NV index with `TPMA_NV_COUNTER`, **not** `TPMA_NV_ORDERLY`.
  - Its authValue is derived from VK (`HKDF(VK, "tpm-nv-auth")`), so (D) without VK cannot increment it. That prevents increment DoS.
  - A second NV index, write-once (`TPMA_NV_WRITEDEFINE` + `TPM2_NV_WriteLock`), pins `ownerFp || vaultId`. This answers the "monotonic counter holds no owner pin" warning the code emits.
- **Commit:**
  1. write the manifest for N+1 (which records counter value N+1 under the owner signature);
  2. fsync;
  3. `TPM2_NV_Increment`.
- **Crash handling:**
  - A crash before step 3 leaves N+1 unreferenced, so the generation stays at N (a lost write, not a rollback).
  - Counter > newest manifest means `counter-ahead`, a hard error that needs recovery re-anchor. It arises from an orderly-index jump or an unauthorized increment.
- **NV wear:** release-log anchoring is batched on this tier. At most one increment per minute; unanchored releases are flushed at lock or shutdown. Releases between anchors can be truncated, and that window is documented.
- **Tested here:** the protocol logic only, with `createSimulatedMonotonicCounter()`. It refuses restored files where the counter cannot go back, and it refuses counter-ahead. The hardware is untested.

### 3.3 Software tier

**[IMPLEMENTED+TESTED]**
- Wrap-1 = Argon2id(passphrase), 256 MiB, t=3, p=1 by default.
- Passphrase rule: at least 12 characters and at least 5 distinct characters.
- Labels: "offline-guessable (L6)" and checkpoint strength `weak`.
- Used on Linux without a TPM, and in tests (with `kdfProfile:'test'`, flagged in status).
- Per-purpose release needs the passphrase re-entered (§6).

---

## 4. Exact formats [IMPLEMENTED+TESTED; Swift mirror MEASURED]

### 4.1 Transcript encoding (M2)

Each item is encoded as `type(1) || u32be(len) || value`:

| Type byte | Item |
|---|---|
| `0x02` | label, and string fields (UTF-8) |
| `0x01` | raw bytes |
| `0x03` | u64 (8 bytes, big-endian) |

Rules:
- The label comes first.
- Every KDF uses `info = SHA-256(T)`, because Node's `hkdfSync` caps info at 1024 bytes (**[MEASURED]**) and the hybrid transcript is about 2.4 KB.
- The code is `vault/primitives.mjs` `transcript()`, mirrored in `mac/vault/SEHybridWrap.swift` `transcript()`.

### 4.2 se-hybrid-v1 (macOS Wrap-1) (B.1, M2, H2)

```
T   = T("scripture-armor/vault/wrap/se-hybrid/v1", vaultId(hex str), role("wrap-1"), u64(1), u64(epoch),
        "ML-KEM-768", "P-256", ct_mlkem[1088], eph_pub[65 SEC1 uncompressed], pk_mlkem[1184], pk_p256[65])
ikm = ss_mlkem[32] || ss_ecdh[32 = raw x-coordinate]
KEK = HKDF-SHA256(ikm, salt="scripture-armor/vault/kem-combiner/v1", info=SHA-256(T), L=32)
box = committing AEAD(KEK, AAD = SHA-256(T), VK)
```

**What has been checked** **[MEASURED]**
- Node and Swift produce the same transcript hash and KEK, and open the same box (KAT).
- A wrap made by Node opens in the Secure Enclave.

**Input validation**
- Lengths and SEC1 form are asserted.
- Compressed points are refused.

**H2: public keys and VK identity**
- Public keys come from the SE key **handles** at wrap and unwrap time and must match the hashes pinned in the signed manifest. A wrap file never supplies them.
- The unwrapped VK must match `vkCommit = HMAC(VK, T("vk-commit/v1", vaultId, u64(epoch)))`, which is pinned in the manifest. **[MEASURED]**: an attacker wrap of VK' to our public keys is refused with `vk-commitment-mismatch`.

**PQ statement (conditional)**
- An adversary holding Wrap-1 but unable to make this device's Secure Enclave decapsulate learns nothing about KEK, provided that:
  - ML-KEM-768 is IND-CCA secure **or** P-256 gap-DH is hard;
  - HKDF-SHA256 behaves as a dual-PRF / random oracle over the concatenation (the draft-ietf-tls-hybrid-design assumption);
  - Apple's SE implementation of FIPS 203 is correct **[ASSUMPTION]**.
- The PQ part comes **only** from ML-KEM-768.
- It covers Wrap-1 confidentiality against offline adversaries. It covers nothing after unwrap, nothing for anyone who can drive the SE, and nothing for other wraps.

**Not done**
- A formal sign-off of the construction (SP 800-227 / 800-56C conformance) **[BLOCKED: human cryptographer]**.
- Why not X-Wing: X-Wing cannot use an SE-resident ML-KEM key, which is why this combiner exists. It is the same concat-KDF family.

### 4.3 Committing AEAD, nonces and keys (M3)

```
(encKey, comKey) = HKDF(key, info=SHA-256(T("aead-split/v1", alg)), 64)
ct, tag = AES-256-GCM | ChaCha20-Poly1305 (encKey, nonce = 96 random bits, AAD)
com = HMAC-SHA256(comKey, T("aead-commit/v1", alg, nonce, SHA-256(AAD), tag))   -- checked before decrypt
```

**Nonces and key commitment**
- Nonces are always random, never derived, so retry after a crash is safe.
- Key commitment: a box opens under at most one key, except with negligible probability (CTX-style). Plain GCM does not give that.

**Per-entry keys**
- `K_e = HKDF(VK, salt=vaultId, info=SHA-256(T("entry-key/v5", vaultId, id, u64(version), kind)))`.
- `version` is the **generation in which the entry was written**, which is unique per write. Every write uses a fresh key and a fresh nonce.

**Entry AAD**
- `SHA-256(T("entry/v5", vaultId, id, u64(version), kind, canonicalJson(purposes), label))`.

**Tests** **[IMPLEMENTED+TESTED]**
- Wrong key, AAD, nonce or alg is refused.
- Two entries swapped is refused.
- Concatenation ambiguity: `("a1","23") ≠ ("a12","3")`.

### 4.4 Argon2id wraps (software Wrap-1, recovery Wrap-2) (L1, L6)

```
KEK = HKDF(Argon2id(secret, salt16, m, t, p, 32), salt=vaultId, info=SHA-256(T("wrap-kek/argon2id/v1", vaultId, role, u64(epoch), canonicalJson(kdf))))
AAD = SHA-256(T("wrap/argon2id/v1", vaultId, role, u64(epoch), canonicalJson(kdf), salt))
```

- **Parameters** are stored in the wrap and bound into the AAD and KEK info. The wrap's digest is pinned in the signed manifest. A test that lowers the parameters is refused.
- **Recovery secret:** 256 random bits, Argon2id kept for defence in depth (L1). It adds partial-exposure resistance only; a full guess is already 2^256.

### 4.5 Manifest (H3) and checkpoint

`manifests/<generation>.json` = `{ body, sig, mac }`.

**`body` fields**

| Field | Contents |
|---|---|
| Identity and tier | `format`, `vaultId`, `tier`, `kdfProfile`, `wrap1Alg` |
| Generation | `epoch`, `generation`, `createdAtMs`, `prevDigest` |
| Owner keys | `ownerKeys{ed25519, mldsa65}`, `ownerFp`, `revokedOwnerFps[]` |
| VK | `vkCommit` |
| Wraps | `wraps{ "wrap-1": {alg, name, sha256}, "wrap-2": {...} }` |
| Owner entry | `ownerEntry{name, sha256, version}` |
| Entries | `entries{ id: {name, sha256, version, purposes, label} }` |
| Policy | `policy` (reserved) |
| Release log | `log{count, head}` |
| Recovery | `reanchor` |

**Signature and MAC**
- `sig` is Ed25519 **and** ML-DSA-65 over `T("owner-sig/v1", "manifest", canonicalJson(body))`. Both must verify.
- `mac` is `HMAC(HKDF(VK, "manifest-mac/v1"), canonicalJson(body))`, verified at unlock.

**Checkpoint record**
- `{vaultId, generation, digest = SHA-256(manifest file), ownerFp, epoch}`.
- Commit is a CAS: `expected = current generation`, and next = +1 except for the first record on a device (recovery re-anchors at N+1).

### 4.6 Owner keys and the release log (L2)

**Owner keys**
- Owner signing keys (Ed25519 + ML-DSA-65) and a random 32-byte log-MAC key live in the internal entry `_owner-signing`, encrypted under VK.
- The manifest checks that the private keys match `ownerFp` at unlock.

**Release log** (`log/release.jsonl`)
- Each record is `{seq, atMs, prev, event, entryId, purpose, requester, mac}`.
- `link = SHA-256(canonicalJson(record minus mac))`.
- The chain is verifiable **while locked** against the signed `log{count, head}`. MACs are verified when unlocked.
- Truncation, edits and a broken chain are refused **[IMPLEMENTED+TESTED]**.
- Records past the anchor (a crash) are reported as `unanchored-log-records` and dropped at the next append.

---

## 5. Rollback: what each tier actually guarantees (H3, H4, H7)

The manifest pins **every** entry, both wraps, the owner entry and the log head. Consequences:
- Mix-and-match, entry resurrection and wrap rollback are refused.
- A resurrected file is reported `unreferenced-files-ignored` and never listed.

**Garbage collection**
- Unreferenced files and old manifests are deleted after each commit (H3). Old copies in backups, APFS snapshots and Time Machine are outside our control.

**Commit order**
1. Write the new entry/wrap files (new names, `O_EXCL`, fsync).
2. Write the manifest (`O_EXCL`, fsync, dir fsync).
3. **Checkpoint CAS: the commit point.**
4. Garbage-collect.

Callers must not act on a generation before step 3 returns. `release()` anchors its log record **before** it returns the secret.

| Attack | Software (file checkpoint) | macOS (Keychain item) [DESIGN/BLOCKED] | Linux TPM NV counter [DESIGN/BLOCKED] |
|---|---|---|---|
| Restore older vault files only | refused, `rollback-detected` **[TESTED]** | refused (same logic) | refused **[TESTED with simulation]** |
| Restore files + checkpoint together | **NOT detected** **[TESTED: documented limit]** | Not detected if the keybag/Keychain DB is restored with the disk (§5 v1 assumption; unmeasured) **[BLOCKED: disposable Mac]** | refused: the counter cannot go back |
| Delete the checkpoint, files present | `checkpoint-missing` **[TESTED]** | same rule | `counter-ahead`/missing → hard error |
| Delete the files, checkpoint present | `vault-files-missing` **[TESTED]** | same | same |
| Crash between manifest and checkpoint | previous generation in force, the new one ignored **[TESTED]** | same; `SecItemUpdate` durability unmeasured | same |

---

## 6. Use and release: authorization at the boundary (C2)

**[IMPLEMENTED+TESTED]**

**Grants**
- `authorize({action, entryId, purpose, requester, ttlMs ≤ 120 s, passphrase | recoveryWords})` re-derives the Wrap-1 or Wrap-2 KEK. That is a *fresh* local authorization, not a cached unlock.
- It returns a **single-use** grant bound to (action, entry, purpose, requester).
- `release`, `addEntry`, `deleteEntry`, `ownerSign` and the rotations each consume a matching grant.
- A failed attempt also burns the grant.
- Tested refusals: no grant, replay, wrong requester, wrong purpose, expired, cross-session, and a grant for a different action.

**Per tier**

| Tier | Authorization |
|---|---|
| macOS [DESIGN] | `LAContext.evaluateAccessControl` per operation, with reason text naming the entry, purpose and requester. The SE key operation itself is gated. |
| Linux TPM [DESIGN] | TPM PolicyAuthValue (PIN) per release |
| Software | Passphrase |

The `owner_token` stays as vaultd's legacy owner-channel gate. It is now compared in constant time (L4), and it is **not** a release authorization.

**Release medium**
- The vault returns a Buffer to the caller.
- The legacy vaultd `out/` plaintext files are listed in SECRET-PATHS as an uncontrolled-at-rest path. Migrating `unwrap` to a pipe or XPC reply is **[DESIGN]**.

---

## 7. Recovery (M7, H5, H6, B.4)

**[IMPLEMENTED+TESTED]**

**The recovery secret**
- 24 words over the `armor-cvcv-v1` list: 256-bit entropy plus an 8-bit SHA-256 checksum, BIP-39-shaped.
- **It is not BIP-39.** No vetted wordlist was available offline. The list is generated, cannot be confused with a wallet seed, and is still awaiting usability review.
- Input is NFKD-normalised and case-insensitive, with any separators.
- Typos are caught by the checksum (255/256) before the Argon2id run.

**`recoverVault`: what it does and refuses**
- It reads a backup, verifies every manifest signature and pinned digest, and **shows the generation and time** through `confirm()`. A refusal aborts.
- It refuses `recovery-would-roll-back` when the device's checkpoint already holds this vault at another generation (M7).
- It re-anchors as a **new** generation that carries `reanchor{fromGeneration, fromDigest, atMs, reason, confirmedByUser}` and logs `recovery-reanchor`.
- **By default** it then rotates VK and issues new words. The lost device's Wrap-1 opens only the old VK, and the old words no longer open the vault.

**Payment and network**
- No receipt, entitlement, network or vendor is consulted (H6).
- A static test plus the `sandbox-exec (deny network*)` run show recovery working offline.
- **Integration rule [DESIGN]:** re-provisioning a lost device must use `recoverVault`, never `activateArmor`, because `activation-flow.mjs:4` verifies entitlement first. That code is unchanged on this branch: it governs *paid activation*, not recovery.

**Lost words and lost device**
- With both lost, contents are unrecoverable by design. There is no escrow. **[TESTED: random valid words → `unlock-failed`]**

**Second-device recovery seal (H5): removed from v2**
- It would rest on device 2's plaintext `identity.json`.
- It returns only once device 2's keys are themselves vault-protected (§9). Revoking device 2 must then rotate VK.

**Word exposure**
- `rotateVaultKey({newRecovery:true})` re-encrypts every entry and rewraps both wraps.
- Ciphertexts in **pre-rotation backups** stay readable with the old VK plus the old words. This is stated to the user.

---

## 8. Revocation vs nonpayment (M8)

**[IMPLEMENTED+TESTED]**

| Event | Effect |
|---|---|
| Receipt expired (lapse) | Vendor updates pause. Vault, owner edits, restore and recovery are unaffected. |
| Vendor signing key revoked (`revokedIssuerKeys` in a signed revocation list) | Bundles and feeds signed by it are refused (`issuer-key-revoked`). `restore()` uses an older bundle by an unrevoked key, else the **bundled baseline** (`slot: bundled-baseline-fallback`, `alert: stored-policy-not-trusted-baseline-enforced`). Enforcement stays offline. |
| Owner key revoked (`rotateOwnerKeys`) | Old fingerprint added to `revokedOwnerFps`. Stored owner edits signed by it fail re-verification at restore. The store falls back to the previous verified policy or the baseline. A replayed old authorization is refused. |
| Device revoked / receipt revoked (existing firewall) | Unchanged: no new enrollment or updates; last verified policy enforced. |

**Limits**
- The revocation list must itself be signed by an **unrevoked** vendor key. A vendor with a single key cannot revoke it this way.
- **[DESIGN]:** ship at least two pinned vendor keys, one kept offline.

---

## 9. Legacy store migration (C3) and the unattended-boot tension

**Today [INSPECTED]**
- vaultd loads `identity.json` at start (`vaultd.mjs:290`). It holds X25519, Ed25519, ML-KEM-768 and ML-DSA-65 private keys in a 0600 file.
- It uses them unattended for:
  - unwrap;
  - mesh signing;
  - `seal-output` / `dock-proof`;
  - the log key (`vaultd.mjs:378`).
- `credential-vault/*.scripture` packages are sealed to those keys.
- Migration leaves the plaintext originals, or moves them to `migration-backups/` unencrypted (`credential-vault.mjs:101-114`).

**Plan [DESIGN]**, with no silent step at any point:

1. **Inventory.** On first vault creation, list (never read) every legacy secret path: `identity.json`, `credential-vault/*`, `migration-backups/*`, `out/*`, and the migration receipts. Show it to the owner.
2. **Explicit per-item migration.** For each item the owner ticks, the existing credential vault opens it with the legacy keys and `addEntry` stores it under VK with owner-chosen purposes. It is then verified by round trip.
3. **Destroy the legacy copies** only after an explicit owner confirmation that names each file. Overwrite plus unlink is best effort: APFS and SSDs do not guarantee erasure, and snapshots and backups keep copies. Say so.
4. **Split the identity keys by need:**
   - **Interactive** keys (package unwrap for the owner, recovery, owner policy signing) move into the vault. They are usable only while unlocked.
   - **Unattended** operations (mesh response signing, dock-proof at boot) get a **device key in hardware**:
     - SE P-256 for the classical half, plus **SE ML-DSA-65**. **[MEASURED]**: `SecureEnclave.MLDSA65` generate, sign and verify works on this M3, with access control `[.privateKeyUsage]`, and OpenSSL verifies the SE signature (`evidence/se-mldsa65-probe.json`).
     - These keys carry no presence flag, by necessity, so they are **usable by same-user code on the device** (§2 D). They can only sign as "this device", never decrypt the vault.
     - The tension is explicit: **unattended operation and protection from same-user malware are mutually exclusive for those keys**.
   - **Package decryption at boot without the owner is dropped.** Packages addressed to this identity queue until unlock.
5. **Rotate the peer-visible identity** through `key-transition` once the new keys exist. The legacy rotation authority is P-256 (M5), so this step is classical-signed. That is stated.

---

## 10. Memory and process hardening (M10, C1)

**[IMPLEMENTED+TESTED]**
- `--disable-sigusr1` on every service start. Installers refuse a node without it, and refuse a relative node path.
- Core limit 0: launchd `SoftResourceLimits/HardResourceLimits Core=0`, systemd `LimitCORE=0`.
- A warning when vaultd or node is owned by the owner user.
- `wipe()` on derived keys. **Best effort**: Node strings and GC copies are not wiped.

**[MEASURED]** SIGUSR1 behaviour:
- without the flag, SIGUSR1 starts the inspector;
- with the flag, it does not, and the process keeps running.

**[DESIGN]** For the native helper: hardened runtime, `PR_SET_DUMPABLE 0` on the Linux equivalent, and encrypted-swap guidance. Root-owned install of vaultd and node for the Node tier.

---

## 11. Measurements (v1 §10, updated)

| # | Test | Status |
|---|---|---|
| M1 | SDK declares SE ML-KEM / ML-DSA | **[MEASURED]** interface grep: SDK 27.2 declares `SecureEnclave.MLKEM768/1024` and `MLDSA65/87`, each with `init(accessControl:)` |
| M2 | SE ML-KEM generate/encap/decap | **[MEASURED]** v1 probe, plus this branch's run |
| M2b | SE blob reload in a **second process** + full se-hybrid-v1 unwrap | **[MEASURED]** pass |
| M2c | `init(accessControl:)` with `[.privateKeyUsage]` for SE ML-KEM-768 | **[MEASURED]** accepted, no prompt |
| M2d | `.userPresence` **enforcement** on SE ML-KEM decapsulation | **[BLOCKED: owner at the keyboard]** compile-only proof |
| M2e | Foreign binary holding the blobs | **[MEASURED]** can use them when no presence flag is set |
| M2f | SE ML-DSA-65 sign; OpenSSL verify | **[MEASURED]** pass |
| M2g | Reboot persistence of SE blobs | **[BLOCKED: no reboot of the owner's machine]** |
| M3 | Ad-hoc Keychain read | v1 result. Inference narrowed (L3). |
| M4 | Keychain checkpoint persistence, cross-signer read, locked behaviour, restore | **[BLOCKED: signed helper + disposable Mac]**; steps in VAULT-REPORT §7 |
| M5 | Linux TPM2 seal / PCR / NV counter / DA | **[BLOCKED: swtpm not installed (no downloads) / no hardware]**; protocol simulated |
| M6 | Implementation tests | **[IMPLEMENTED+TESTED]** `npm run test:vault` |
| M7 | SIGUSR1 / inspector on the installed node | **[MEASURED]** |
| M8 | Argon2id cost on this machine | **[MEASURED]** 445 ms at 256 MiB, t=3. The lowest-spec target device is unmeasured. |

---

## 12. Review findings, point by point

| ID | Status | Where |
|---|---|---|
| **C1** same-user malware vs Node vaultd | **Design-changed + partly fixed.** (D) while unlocked is declared **out of scope** for the Node deployment (§2). The design moves VK into a signed native helper (§3.1). Fixed: `--disable-sigusr1`, core 0, absolute node path, ownership warning. **Remaining:** vaultd and node are user-writable until a root-owned install; the signed helper is BLOCKED. | `daemon-hardening.test.mjs` |
| **C2** release boundary = owner_token; plaintext out/ | **Fixed in the vault core**: fresh, single-use, bound grants; owner_token is not a release authorization. **Remaining:** legacy vaultd `unwrap` still writes `out/`; migrating it is DESIGN (§6). | `vault.test.mjs` "unauthorized" |
| **C3** identity.json + v4 packages untouched | **Design-changed (§9)**: explicit per-item migration, destruction of copies, split of unattended device keys (SE ML-DSA-65 measured). **Not implemented.** No PQ or at-rest product claim may be made until it is. | §9 |
| **H1** process/session boundary | **Design-changed (§3.1)**: VK never leaves the helper; XPC with code-signing requirements. **BLOCKED**: Developer ID, App Group, entitlements. | §3.1 |
| **H2** wrap / public-key substitution, downgrade | **Fixed**: public keys from handles + pinned hashes; VK commitment; `wrap1Alg` pinned; P-256-only refused. | **[MEASURED]** SE run; combiner and vault tests |
| **H3** rollback scope / no GC | **Fixed**: the manifest pins entries, wraps, owner entry and log head; GC after commit. Backups/snapshots stay out of our control. | §5 |
| **H4** locked/boot, missing ≠ fresh | **Fixed in Node** (hard errors); **design** for Keychain (`AfterFirstUnlock`, boot window documented). | §3.1, §5 |
| **H5** second-device seal on plaintext identity | **Removed** from v2 until §9 lands. | §7 |
| **H6** lapse blocks recovery | **Fixed in the vault** (no entitlement dependency, tested offline). The `activateArmor` path is unchanged and must not be used for re-provisioning (rule in §7). | `vault.test.mjs`, `vault-firewall.test.mjs` |
| **H7** TPM under-specified | **Design-changed (§3.2)**: crash-safe protocol, non-orderly index, VK-derived increment auth, owner-pin index, PolicyAuthorize for PCR 11, DA, salted sessions. Protocol simulated; hardware **BLOCKED**. | `checkpoint.mjs` |
| **M1** mislabeled claims | **Fixed** (§1); versions recorded. | `evidence/node-env-measurements.txt` |
| **M2** combiner encoding / 1024-byte info | **Fixed**: TLV transcript, hashed info, fixed SEC1 lengths, vault id / role / version / epoch bound. KAT across Node/Swift **[MEASURED]**. | §4.1–4.2 |
| **M3** AEAD details, commitment | **Fixed**: random nonces, CTX-style commitment, canonical per-entry KDF, VK check value. | §4.3 |
| **M4** SE ML-KEM access control; blob location | **Measured**: `init(accessControl:)` works; a foreign binary can use blobs without presence. Policy: presence on the P-256 half is mandatory. Enforcement measurement BLOCKED. | §3.1 |
| **M5** rotation authority is P-256 | **Accepted, labelled.** The new owner keys are hybrid; legacy rotation is classical until migrated. | §1, §9 |
| **M6** plaintext on disk outside §4 | **Partly fixed**: re-scan temp now removed in `finally` (tested). Others mapped in SECRET-PATHS (out/, migration-backups/, logs). | `daemon-hardening.test.mjs` |
| **M7** recovery as a rollback channel | **Fixed**: user confirmation of the shown generation; refuses re-anchoring an existing device checkpoint to another generation; re-anchor logged and recorded. | `vault.test.mjs` |
| **M8** revoked vendor key keeps enforcing its policy | **Fixed**: `revokedIssuerKeys` plus baseline fallback. | `vault-firewall.test.mjs` |
| **M9** userPresence = password | **Accepted with an option**: `.biometryCurrentSet` selectable; trade-off documented. | §3.1 |
| **M10** VK in Node heap, swap, core | **Partly fixed** (core 0, best-effort wipe); the remainder is the native helper (DESIGN). | §10 |
| **L1** Argon2id vs HKDF | **Accepted with rationale**: kept for partial exposure; parameters stored and authenticated. | §4.4 |
| **L2** log chain head not anchored | **Fixed**: anchored in the signed manifest, verifiable while locked, MAC key survives VK rotation. | §4.6 |
| **L3** M3 inference too strong | **Corrected.** | §1 |
| **L4** non-constant-time token compare | **Fixed** (hash + `timingSafeEqual`), tested. | `daemon-hardening.mjs` |
| **L5** weak SE evidence | **Superseded** by the restart, negative and interop run. Reboot and presence still BLOCKED. | evidence |
| **L6** offline-guessable passphrase | **Accepted, labelled**: minimum-length rule, `weak` label in status, TPM/SE tiers preferred. | §3.3 |
