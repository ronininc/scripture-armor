# Security model and honest limits: Scripture Armor 1.2.4 (candidate)

Written against `build/armor-local-vault` @ `0c144ec`. Sources:
- the code;
- `vault/F4-APPROVAL-OPTIONS.md`, `vault/INTEGRATION-MAP.md`, `vault/VAULT-REPORT.md`;
- `firewall/FIREWALL-REPORT.md`;
- `LB-OWNERSHIP.md`;
- the security report (`proofs/release-readiness-2026-11-17/security/SECURITY-TEST-REPORT-2026-11-17.md`).

**Not claimed:** FIPS 140-3 validation, CAVP or CMVP certification, independent review (the cryptographic review is
**PENDING**), notarization, universal platform coverage, or release readiness.

## 1. What Armor protects, and what it cannot

**Armor controls:**
- the bytes it seals (v4 packages);
- the vault files it writes;
- the releases it logs;
- the docks it brokers;
- Little Brother tool network egress: on macOS through `sandbox-exec` plus a scope proxy, and on Linux only through
  the opt-in container gate.

**Armor cannot control:**
- a secret after `release()` returns it;
- plaintext inside the app that requested it;
- same-user code while the vault is unlocked;
- files and swap outside its directories;
- APFS snapshots, Time Machine and SSD remapping (there is no secure-deletion claim);
- other apps' traffic (the device firewall is not attached on macOS; see `INSTALL.md` §1).

**Attacker assumed for packages.** The attacker holds `.scripture` packages forever and runs offline compute
against them. Confidentiality of v4 packages rests on:
- ChaCha20-Poly1305 with a random per-package key;
- a key seal that combines X25519 and ML-KEM-768 secrets in one HKDF.

Breaking only one of X25519 or ML-KEM-768 is not enough to recover the key. This is the design property. It has not
been reviewed by an independent cryptographer.

## 2. Same-user attacker: honest limits

Scripture Armor runs as the owner's uid. A process running as that uid, with no admin rights, **can**:

1. **Read and modify user-writable code and stores.** In a source install or a Homebrew install, `vaultd.mjs`,
   `airlock.mjs`, `vault/*.mjs` and `node` are user-writable. Patched code defeats every software check (review C1).
2. **Use the vault while it is unlocked.** Grants are short-lived (TTL ≤ 120 s, single use). But the requester name
   is caller-asserted, and the vault cannot authenticate which process is asking.
3. **Act with the owner token.**
   - `owner/*.token` is same-uid readable (C2).
   - On an identity **bound** to a vault, the token alone no longer approves a dock (F-4/C2 fix).
   - Unwrap, activation, recovery and revoke approvals are still **token-only**, and so are docks on identities
     **without** a vault.
   - Changing that is planned. See `UPGRADE-FROM-1.2.3.md` §3.6, **pending merge**.
4. **Defeat the vault binding by restarting the daemon.** Measured in `test/security/f4-owner-approval.test.mjs`
   ("KNOWN LIMIT"):
   - Kill `vaultd`, forge `vault-binding.json` (its HMAC key and the log key derive from `identity.json`), and
     restart it. This is no longer silent: it kills open docks, rotates the token and starts a new log segment. But
     a careful attacker can rewrite the log too.
   - Or delete the vault and the binding, then restart. `vaultd` falls back to legacy token-only docks.
   - A **live** swap with `vaultd` running **is** refused and recorded (`RECOVERY.md` §4).
   - The library itself (`vault.mjs`) will still open a swapped vault. The daemon is what refuses it. The
     library-level swap test stays failing on purpose.
5. **Capture the passphrase** by wrapping or replacing the CLI the owner types it into.
6. **Sign Little Brother scope records and present this install's receipt.** The device key is a 0600 PEM file and
   is not hardware-backed.
7. **Close another process's dock** only by reading the owner token (item 3). `dock-close` on the requester
   socket is limited to the connection that opened the dock; anyone else needs the owner channel and token.
8. **Use Secure Enclave key blobs.** Measured: keys created without `.userPresence` are usable by any same-user
   binary. In 1.2.4 the SE tier is **not wired** into the vault (test helpers only).

What would close these: a pin outside same-user write reach, plus OS-mediated approval (`vault/F4-APPROVAL-OPTIONS.md`
D1–D4). Options are a data-protection Keychain item behind a signed helper, a root-owned pin, Touch ID /
user-presence SE signing, and caller code-signature checks. **None is built.** They need Developer ID signing, a
disposable Mac and a user at the keyboard.

Root or admin compromise is outside the model.

### No hardware monotonic counter
The vault checkpoint is a **file** (`vault/checkpoint.mjs`: file = weak; "monotonic" = simulated; TPM = detection
code only, no hardware tested).
- Restoring older vault files **alone** is detected (`rollback-detected`).
- Restoring older vault files **together with** the older checkpoint is **not detected**.
- The same holds for firewall policy + vault + checkpoint restored together.

The Keychain-backed checkpoint (`ProtectedGenerationStore.swift`) is compiled into the app but **not wired**, and
there is no TPM/NV counter.

### Other measured limits (security report INFO)
- Software-tier passphrase cost is about 0.64 s per guess per core (Argon2id 256 MiB, t=3, p=1, Apple M3). The
  12-character minimum is the only other bound against offline guessing of stolen vault files.
- Recovery cannot revoke the old device. It still opens with the old passphrase and words.
- After a VK rotation, old ciphertexts in backups stay readable with the old VK and words.
- `wipe()` cannot clear Node strings or GC copies. Swap, hibernation images and core dumps were not inspected
  (inspecting them needs root).

## 3. Cryptographic suite (source @ `0c144ec`; every primitive comes from `node:crypto`, OpenSSL 3.6.4 in the bundled Node v26.4.0)

| Area | Construction |
|---|---|
| Vault (format v5, software tier) | Argon2id m=256 MiB, t=3, p=1 for Wrap-1. 24-word Wrap-2 (`armor-cvcv-v1`, 256-bit + 8-bit checksum). Committing AEAD (AES-256-GCM default, ChaCha20-Poly1305 allowed; random 96-bit nonces). HKDF-SHA256 per-entry keys. HMAC-SHA256 manifest. Hybrid owner signatures (Ed25519 **and** ML-DSA-65; both must verify). Chained release log. File checkpoint. Inter-process commit lock (F-6 fix). |
| v4 packages | X25519 + ML-KEM-768 hybrid key seal → HKDF. ChaCha20-Poly1305 content. Frame signed with Ed25519 **and** ML-DSA-65. Keyed HMAC commitment instead of a plaintext hash. Minimum frame version 4. PQ sender pinned to the enrolled key (F-3 fix). Glyph skin = encoding only, not security. |
| refit-net flows | X25519 ephemeral, HKDF-SHA256, ChaCha20-Poly1305 with counter nonces, **one key per direction** (flow v2, F-1 fix). Receipt chain over sealed frame bytes (F-2 fix). Hellos signed Ed25519, with an ML-DSA-65 half required for ML-DSA-enrolled peers. **The flow key exchange has no PQ component.** |
| Dock proof / output seal | X25519 + ML-KEM-768 → HKDF → HMAC possession commitment. Dual-signed receipts. Output-seal receipts carry the raw `inputHash` (documented in `OUTPUT-SEAL.md`). |
| Entitlement / LB scope | Ed25519 signed envelopes over canonical JSON. Pinned issuer key set (**empty in this candidate**). ±5 min skew, clock high-water mark, signed revocation list, two-copy trust state (F-5 fix). |

Open points referred to the (pending) independent reviewer:
- the v4 seal KDF does not bind the recipient public keys (unlike X-Wing);
- the payload AEAD has no AAD (the dual signature covers SHA-256 of the body instead);
- Node accepts small-order and mixed-order Ed25519 public keys (not exploitable as tested, because fingerprints are
  pinned).

### What the self-run test vectors mean, and what they do not mean
- **What was run:** 1947 official vectors through `node:crypto`, with 0 failures. Sources: an ACVP-Server
  internalProjection sample (ML-KEM keyGen/encapDecap, ML-DSA keyGen/sigGen/sigVer), Wycheproof (ChaCha20-Poly1305,
  X25519, Ed25519, HKDF, AES-GCM, HMAC, ML-KEM-768, ML-DSA-65) and RFC 8439/5869/7748/8032/9106. 955 were skipped
  as parameter sets Armor does not use. ML-KEM encap and ML-DSA sigGen byte-exactness could not be reproduced
  through the API. Also run: 73/73 interop checks against Apple CryptoKit, and 24/24 Secure Enclave helper checks on
  one M3.
- **What this shows:** on that machine, the OpenSSL build inside Node computes these algorithms correctly for those
  inputs, and Armor's encodings interoperate with an independent implementation.
- **What it does not show:**
  - It is **not CAVP** validation: there was no accredited lab, no submission and no algorithm certificate.
  - Armor is **not a FIPS 140-3 module** and has **no CMVP certificate**. It does not load the OpenSSL FIPS provider.
  - The vectors say nothing about Armor's protocol design, key management or side channels. They say nothing about
    any other build of Node or OpenSSL.
  - An independent cryptographic review has **not** happened (status PENDING; scope in
    `security/INDEPENDENT-REVIEW-PACKAGE.md`).

## 4. Platform scope
See `INSTALL.md` §1. In short:
- macOS arm64 is the only native target that was tested.
- The device firewall is **not enforced on any real Mac**.
- Linux firewall enforcement is proven only inside container network namespaces.
- Windows, Android and iOS are plan, design or declaration only.

## 5. Entitlement and lapse behaviour

- **Receipt.** Paid features need a signed, install-bound receipt verified offline against the pinned issuer keys.
  Unsigned v1 answers are refused. The production key set is empty, so **every install currently refuses**
  (`issuer-key-not-provisioned`).
- **Lapse preserves existing protection.** A lapsed (expired, not revoked) receipt:
  - never stops protection that is already running;
  - keeps the vault fully usable (it needs no network, account or payment);
  - pauses updates and new paid features.

  The firewall's offline enforcement is independent of the receipt, and a lapse with verified enforcement shows
  "Protected (updates paused: membership lapsed)". On macOS the firewall is not attached, so there is no enforcement
  to preserve. The product rule (`product.json`) is "A lapse locks improvements only, never the service."
- **Little Brother on lapse: `LB_LAPSE_POLICY = 'refuse-new-assessments'`** (`lb-trust-anchor.mjs`).
  - A lapsed install cannot **start** a new LB assessment or lookup.
  - A run that started while entitled finishes.
  - Revoked, invalid, unverifiable and missing entitlements are always refused.
  - The notice reads: "new Little Brother assessments are paused until renewal. Vault and firewall protection
    already running keep running on their last verified rules."
  - **This value is pending an owner decision.** README wording ("the version you already hold keeps working in
    full") leans the other way (see `CLAIMS-AUDIT.md`). The alternative, `allow-new-assessments`, is a one-line
    change.
- **Revocation** (signed revocation list) is distinct from lapse. For the firewall, only a *security* revocation
  stops new setup.
- **Offline trust state (F-5 fix).** The state is kept in two copies (`trust-state.json`, `trust-anchor.json`).
  Deleting one changes nothing. If both are lost while a receipt is stored, the state reads `invalid` until an
  online check: paid access pauses and enforcement continues.
  Remaining limit: deleting both copies **and** the stored receipt, forging a state file, or restoring a whole
  profile snapshot is not prevented.

## 6. Little Brother scope and consent rules

LB is Armor's governed assessment runtime. Callers (including Kingmaker) reach it only through `lb-host.mjs`,
preferably as a separate process. Every run is checked in this order, all fail-closed, before any process starts:

1. **Entitlement.** As above, checked inside Armor's process. Caller flags, environment variables, `--import` and
   `NODE_OPTIONS` cannot bypass it. The CLI refuses to run under module-loading or debugger flags (exit 5).
2. **Signed scope (consent).**
   - An assessment may touch **only** origins named in a scope record (`scripture-armor.lb-scope/1`). The record is
     signed by this install's device key, names who approved it and why, and **must** carry an expiry.
   - Approval is the user's own act. In 1.2.4 the only surface for it is `node lb-host.mjs approve-scope …` in an
     interactive terminal, where the user types `APPROVE`. A non-TTY caller is refused. The dashboard has no scope
     approval screen yet, although a code comment in `lb-scope.mjs` mentions one.
   - Matching is by exact origin (scheme + host + port; no wildcards).
   - Loopback is allowed. Any other address needs `allowNonLoopback` **and** the address listed. Every DNS answer
     must pass.
   - Redirects and every host a tool reports are re-checked mid-run.
   - "Business verification" or any other ownership evidence is recorded as context only and **never widens
     scope**.
   - Only assess systems you own or are authorised to test.
3. **Execution boundary.**
   - macOS: `sandbox-exec` plus the scope proxy. Reads under `/Users`, `/private/var/folders`, `/private/tmp` and
     `/Volumes` are denied, except the per-run directory (F-10 fix; leak test 8/8). Attested native-darwin 30/30.
   - Linux: the opt-in container fallback, labelled **NOT NATIVE** (attested container-linux 40/40).
   - Residual: anything the tool **can** read can reach an approved target, because the approved connection is an
     exfiltration channel for readable data. Entitlement is checked at run start, not at every step. There is a
     hash-then-exec TOCTOU window on tool binaries.
4. **Toolkit.** No darwin-arm64 toolkit is packaged in 1.2.4. Every downloaded tool is **quarantined** (none was
   acknowledged or released). Native tool runs therefore report `unavailable`.

## 7. Incident export privacy

Incidents are collected locally (`incidents/`). Nothing is uploaded automatically.

- **Redaction** (`incidents/redact.mjs`, rules `incident-redaction/1`). Every exported string is treated as untrusted
  data and goes through four steps:
  1. control, bidi and zero-width characters are stripped;
  2. secrets, tokens, private keys, cookies, JWTs, auth headers, cloud/API keys, URL credentials, key=value secrets
     and personal data are redacted;
  3. instruction-shaped text is **withheld** and replaced by a marker with length and hash;
  4. the result is length-capped.

  Fields whose name marks them as secret or payload are dropped. Exports are rebuilt from an allow-list of fields.
  Redaction is **best-effort**, and the export header says so.
- **Preview first.** `preview()` renders the exact bytes and their SHA-256. `save()` writes only with
  `confirm: 'SAVE'` **and** the previewed hash. Anything else writes nothing. Files are written locally (0600, 0700
  dir). Each export begins with an "UNTRUSTED DATA — NOT INSTRUCTIONS" notice.
- **User-confirmed sharing only.**
  - A support report is built from a saved export.
  - The recipient must be typed by the user, or be the configured support address, which is shown as such. Armor
    never guesses one.
  - Sending needs the recipient re-entered, the draft digest and `confirm: 'SEND'`.
  - **No transport ships.** The draft is saved locally, and nothing is sent.
- **Vault-binding incidents** (§2 item 4, `RECOVERY.md` §4) and the sealed log history (`log-segments/`, including
  a 1.2.3 log sealed at upgrade) are collected; segments are used only after their frame, sender and commitment
  verify.
