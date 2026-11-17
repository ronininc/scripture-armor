# Secret paths: where secrets are stored, unlocked, used, transmitted, backed up, logged and staged

2026-11-16, branch `build/armor-local-vault`. Labels follow `KEY-CUSTODY-DESIGN-v2.md`:
- **[INSPECTED]** means read in code (line numbers are for this branch).
- **[IMPLEMENTED+TESTED]**, **[DESIGN]** and **[BLOCKED]** are as defined there.

"Boundary control" is what Armor enforces at that point. "Not controlled" is what Armor cannot enforce, stated plainly.

## 1. New vault (v5): software tier implemented; SE and TPM tiers as noted

| # | Path / medium | Phase | Boundary control | Not controlled |
|---|---|---|---|---|
| V1 | Secret bytes handed to `session.addEntry()` | store | **[IMPLEMENTED+TESTED]** Bytes only, at most 1 MiB, with at least one purpose and a fresh single-use `add` grant (passphrase re-entry). There is no path, discovery or import API, and existing data is never migrated silently. | Where the caller got the bytes, and any copy the caller keeps. |
| V2 | `vault/entries/<id>-v<gen>-*.json` | store, at rest | **[IMPLEMENTED+TESTED]** Committing AEAD under a per-entry key from VK. The AAD binds vault id, entry id, version, kind, purposes and label. The SHA-256 is pinned in the signed manifest. Mode 0600, dir 0700. | Old copies in Time Machine, APFS snapshots, cloud sync or backups (ciphertext; still opened by the *old* VK plus old wraps). |
| V3 | `vault/wraps/wrap-1-*.json` (software: Argon2id(passphrase)) | unlock | **[IMPLEMENTED+TESTED]** Argon2id parameters are stored and authenticated; KEK is bound to vault id, role and epoch; committing AEAD; digest pinned. | Offline guessing of weak passphrases (L6). The rule is a minimum of 12 characters and 5 distinct ones; status shows `weak`. |
| V3-SE | `wrap-se` (se-hybrid-v1) + SE key blobs in the helper container | unlock | **[MEASURED]** Unwrap needs this device's SE (ML-KEM-768 + P-256); public keys are pinned; VK commitment; no downgrade. **[DESIGN]** A presence flag is required on at least one half. | **[MEASURED]** Any same-user binary that holds the blobs can use the keys if no presence flag is set. The SE implementation itself is an [ASSUMPTION]. |
| V3-TPM | TPM sealed object + NV counter | unlock | **[DESIGN]** PIN (PolicyAuthValue) + PCR 7 / signed PCR 11, DA lockout, salted sessions. | Same-user access to `/dev/tpmrm0`: the PIN is the only barrier. PCR churn on firmware/dbx updates. |
| V4 | `vault/wraps/wrap-2-*.json` (recovery) | recovery | **[IMPLEMENTED+TESTED]** Argon2id over a 256-bit secret; parameters authenticated; digest pinned. | The 24 words once written down: photographed, typed on an untrusted machine, stored in the cloud. |
| V5 | 24 recovery words (display) | recovery | **[IMPLEMENTED]** Returned once by `createVault` / `rotateVaultKey` / `recoverVault`; never stored by the vault. | The screen, terminal scrollback, screenshots and the user's paper. |
| V6 | VK, owner private keys, log-MAC key in process memory | unlock/use | **[IMPLEMENTED]** Held only in an unlocked session; `lock()` wipes Buffers (best effort). **[IMPLEMENTED+TESTED]** Service templates disable the SIGUSR1 inspector and core dumps. | Node heap copies and GC; swap (Linux without encrypted swap); same-user debugging or code modification (C1); root. |
| V7 | Grant (single use, TTL ≤ 120 s) | use | **[IMPLEMENTED+TESTED]** Bound to action, entry, purpose and requester; replay, expiry and mismatch refused; burned on failure. | A user who approves a misleading request. |
| V8 | `session.release()` return value | use, transmit | **[IMPLEMENTED+TESTED]** Requires the entry's allowed purpose plus a matching grant; the log record is anchored **before** the secret is returned. | **Everything after return**: the requester's memory, its files, its logs, and its network use, including TLS by third-party software. |
| V9 | `vault/log/release.jsonl` | logs | **[IMPLEMENTED+TESTED]** Holds metadata only (event, entry id, purpose, requester, time) and never the secret (tested). Hash-chained, MACed, head anchored in the signed manifest; truncation and edits refused. | Metadata leaks to anyone who can read the file (0600): which entries exist and when they were used. |
| V10 | `vault/manifests/<gen>.json` | integrity | **[IMPLEMENTED+TESTED]** Ed25519 **and** ML-DSA-65 owner signature; VK MAC; named by the checkpoint. Holds entry ids, labels and purposes (metadata, not secrets). | The same metadata exposure as V9. |
| V11 | Checkpoint (software: `checkpoint/vault-checkpoint.json`; macOS: Keychain item; Linux: NV counter) | rollback | **[IMPLEMENTED+TESTED]** for the file kind; missing or corrupt means a hard error. Keychain is **[BLOCKED]**; TPM is **[DESIGN]**. | Software tier: a consistent restore of files plus checkpoint (tested, documented). macOS: a Keychain DB restore with the disk (unmeasured). |
| V12 | Owner signature over a firewall policy edit (`vault/firewall-owner.mjs`) | use | **[IMPLEMENTED+TESTED]** Fresh `owner-sign` grant; the payload binds the policy and feed hashes plus the revision; verified at apply and again at every restore with pinned public keys (works while locked); revoked keys refused. | A user approving an edit they did not read. |
| V13 | Recovery source (a backup copy of the vault dir) | recovery, backup | **[IMPLEMENTED+TESTED]** Every manifest signature and pinned digest is verified; the user confirms the shown generation; re-anchoring an existing device checkpoint to another generation is refused; VK is rotated by default. | Old backups stay decryptable with the old words plus the old VK. That is stated to the user. |
| V14 | Temp files | — | The vault writes none: atomic writes use `<file>.<pid>.<rand>.tmp` in the same 0600/0700 directory, renamed on success. A crash can leave a `.tmp` holding **ciphertext or metadata** (never plaintext secrets); these are ignored by readers. | — |

**Network:** none. **[IMPLEMENTED+TESTED]** No `net`, `http`, `https`, `dns`, `tls` or `fetch` in `vault/*.mjs`; the release and recovery test runs under `sandbox-exec (deny network*)`.

## 2. Legacy Armor paths (exist today; NOT protected by the v5 vault until migration, design §9)

| # | Path | Phase | Boundary control today [INSPECTED] | Not controlled / gap |
|---|---|---|---|---|
| L1 | `<identity-dir>/identity.json`: X25519, Ed25519, ML-KEM-768 and ML-DSA-65 **private keys** in plaintext JSON | store, unlock | Mode 0600 (`armor.mjs:89-92`); lstat single-link check on read (`armor.mjs:196-197`); HMAC "store tag" keyed from a key **in the same file** (`armor.mjs:164-181`). | **File permissions only.** The tag is bypassed by deleting it (untagged files are re-tagged, `armor.mjs:200-221`). Readable by same-user code; included in backups. **No PQ or at-rest claim is possible for these keys.** |
| L2 | `addressbook.json`, `registry.json` | store | Same store-tag scheme (`armor.mjs:358-373`). | Same deletion bypass. |
| L3 | `<identity-dir>/credential-vault/<id>.scripture` (v4 packages sealed to L1) | store | X25519 + ML-KEM-768 hybrid, ChaCha20-Poly1305, Ed25519 + ML-DSA-65 signatures (`credential-vault.mjs`). | At-rest strength collapses to L1's file permissions. |
| L4 | Migration originals left in place; `migration-backups/*.bak` (plaintext, kept "until-owner-explicitly-removes") | store, backup | Created only from an owner-built manifest; never silent (`credential-vault.mjs:79-125`). | **Plaintext at rest**, and in every backup. |
| L5 | `credential-migration-*.json` receipts | logs | Metadata only (ids, labels, file names). | Metadata exposure. |
| L6 | `<identity-dir>/out/<name>`: `unwrap` / `verify-open` / owner recovery outputs (`vaultd.mjs:1001-1002, 1173-1174, 1227-1228`) | use (release medium) | Requester socket; owner approval through `approve` (owner token). Mode 0600. | **Plaintext files at rest** that persist and are backed up. The approval is the same-uid-readable `owner_token` (C2). **[DESIGN]** Replace with a pipe/XPC reply. |
| L7 | `owner_token` (`vaultd.mjs:3265-3267`) | authorization | 0600, rotated on every serve; **[IMPLEMENTED+TESTED]** now compared in constant time. | Readable by every same-uid process, so it is no defence against (D). It is not used by the v5 vault. |
| L8 | `cells/rescan-*/<name>`: activate freshness re-scan plaintext | temp | **[IMPLEMENTED+TESTED]** Now removed in `finally`, also when the scan throws (`daemon-hardening.mjs`). | A crash (SIGKILL or power loss) during the scan can still leave it. The directory is under the 0700 identity dir. |
| L9 | Candidate scan temp (`vaultd.mjs:2476`) | temp | Already removed in `finally` (review A.8). | Same crash caveat. |
| L10 | Activated cell contents (`cells/`, `materializeParts`, `vaultd.mjs:2091`) | use | Owner-approved activation; scan gate. | Plaintext inside the cell while it runs; the cell's own egress. |
| L11 | Dock sessions: `dock.dir/xfer/out-N.bin` (`vaultd.mjs:2779-2781`), session `config.json` / `policy.json` | use, transmit | Sealed to self when the profile is not `plaintext_code`; airlock crossing records. | Plaintext transfers when the profile allows them; the program on the other side. |
| L12 | `emissions/*.scripture`, `candidates/*.scripture` (`vaultd.mjs:2440, 2505-2506`) | store | Sealed packages. | Sealed to L1 keys, so they inherit L1's strength. |
| L13 | `vaultd.log` (`vaultd.mjs:305`), HMAC-chained with a key from `seal_priv` (`vaultd.mjs:378`) | logs | Metadata: canaries, paths, digests. | The log key derives from L1, so same-user code can forge it. Paths and canaries leak metadata. |
| L14 | launchd/systemd stdout/stderr log (`~/Library/Logs/<service>.launchd.log`, `~/.local/state/<service>/vaultd.log`) | logs | Owner-only directories. | Anything vaultd prints, including error messages. Not designed to hold secrets, but not audited line by line. |
| L15 | Mesh sync / mesh responses signed with L1 keys (`vaultd.mjs:3022-3073`) | transmit | Signed frames; owner channel. | Unattended use of L1 keys (C3). |
| L16 | Armor-to-Armor v4 packages in transit | transmit | X25519 + ML-KEM-768 hybrid KEM (PQ/T: confidentiality holds if ML-KEM-768 **or** X25519 holds, under the HKDF combiner assumption), Ed25519 + ML-DSA-65 signatures. The combiner does not bind recipient static public keys (review A.1); the `key_ct` AEAD has no AAD. | At rest at the recipient: L1/L3 of that device. |

## 3. Firewall paths that carry key material

| # | Path | Boundary control | Not controlled |
|---|---|---|---|
| F1 | `<profile>/device-key/device-ed25519.pem` | 0600; refuses symlinks and loose modes (`firewall/enrollment.mjs`). | **Not hardware-backed** (stated in the file). Same-user readable. Signs local policies. |
| F1-V | *(2026-11-17)* vault entry `firewall-device-key` + public record `firewall.device-key` (vault custody, `firewall/device-key-custody.mjs`) | **[IMPLEMENTED+TESTED]** Committing AEAD under VK; release only for `firewall:sign:<kind>` to requester `firewall` with a fresh grant; public key pinned in the signed checkpointed manifest; no PEM in the profile. Moving an existing PEM: explicit `vault/migrate-cli.mjs firewall-device-key`. | Software tier (Argon2id passphrase wrap), not hardware-backed; in Node memory while signing. |
| F2 | `<profile>/policy/{current,previous}.json` | Re-verified on every restore: vendor signature against the pinned keys, or device signature; **[IMPLEMENTED+TESTED]** plus the vault owner signature and the revoked-issuer-key check when configured. | Contains policy, not secrets. |
| F3 | `entitlement-receipt.json`, `trust-state.json` | Signed by the issuer; epoch-monotonic revocation; clock high-water mark. | No secrets. **Never consulted by vault unlock, release or recovery** (tested). |
| F4 | Enrollment request to the issuer | Device-signed; contains a public key and fingerprint only. | Network path. It is the only firewall flow that needs a server, and it is optional. |

## 3a. 2026-11-17 additions (branch build/armor-vault-integration)

- **L1 `identity.json`:** an explicit, owner-approved migration into the vault now exists (`vault/migrate-cli.mjs identity`: plan / apply / retire / rollback; see `INTEGRATION-MAP.md`). It is **not run** on any real store. Until the owner runs `retire`, L1 stays exactly as described above. After `retire`, the plaintext copies left in snapshots and backups remain (best-effort erasure).
- **Migration journal and marker files** (`identity.migration-journal.json`, `identity.vault-migrated.json`, `device-key/migration-journal.json`, `device-key/MOVED-TO-VAULT.json`) hold metadata only: public fingerprints, vault id and state. **No secrets.**
- **Airlock session `config.json`** may now carry the dock-profile owner signature and the owner **public** keys. **No secrets.**

## 4. Paths Armor does not control at all

- **Secrets after release.** Anything the requesting program does with a secret after `release()` returns, or after reading an `out/` file: memory, disk, logs, clipboard, crash reports.
- **TLS by other software.** The firewall sees connection metadata (addresses, ports, protocol, and the process on platforms that report it). It never sees content: there is no TLS interception, by policy. It cannot tell whether a secret is inside an encrypted stream. It can only allow or deny destinations and processes.
- **OS backups and sync.** Time Machine, APFS local snapshots, iCloud/Dropbox/other sync of the home directory, and Linux backup tools. They copy everything in §1 to §3, including legacy plaintext (L1, L4, L6). Deleting or GC'ing a file does not remove those copies.
- **Swap, hibernation images and kernel crash dumps.** Core dumps of vaultd are disabled by the templates. Swap and hibernation are not.
- **Adjacent bundled code.** The standalone bundle includes `lib/keychain-seal.mjs` (Kingmaker's voiceprint sealer). It keeps a key in the **login** Keychain through `/usr/bin/security`, which any same-user program can query (its own header says so). It is not part of the vault and is out of this scope.
- **Root, admin, kernel, firmware, coercion** (threats J, L, M, N).
