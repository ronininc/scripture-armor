# Scripture Armor 1.2.4: release notes (CANDIDATE)

Branch `build/armor-local-vault` @ `0c144ec`, 2026-11-17.

**Status: candidate. It is not signed with the release identity, not notarized, not published and not released.**
Not FIPS-validated and not independently reviewed (the cryptographic review is PENDING). Release blockers are listed
in §4.

## 1. Security findings from the 2026-11-17 review

Status at `0c144ec`. Severities are from the security report.

| ID | Sev. | Finding | Status | Fix commit(s) | Evidence |
|---|---|---|---|---|---|
| F-1 | HIGH | refit-net flows reused (key, nonce) across the two directions. A passive observer recovered an echoed plaintext. | **Fixed.** One key per direction (flow v2). **Wire-incompatible with v1 peers.** | 63c1d76 (merged 6975d28) | regression test F-1 (fails on e58c3f8, passes after) |
| F-2 | MEDIUM | refit-net receipts chained SHA-256 of plaintext (confirmation oracle). | **Fixed.** The chain runs over sealed frame bytes. | 63c1d76 | regression test F-2 |
| F-3 / F-3b | MEDIUM | v4 dual signature gave no PQ sender authentication (ML-DSA key taken from the frame). v1–v3 Ed25519-only frames were accepted. | **Fixed.** The PQ sender is pinned to the enrolled key, and frames below v4 are refused everywhere except the audited offline `--legacy-classical-read`. Flows require ML-DSA from ML-DSA-enrolled peers. | cce50ad (merged 72c03be) | `test/security` suite |
| F-4 (+C2) | MEDIUM | A same-user vault swap defeated the signed dock-profile gate with the vault locked. The owner token alone approved docks. | **Partially fixed.** Vault identity binding plus owner-signature dock approval: a live swap, a stolen token, an attacker-vault signature and a live re-bind are refused by `vaultd` and recorded as incidents. **Still possible** (measured, KNOWN LIMIT): kill `vaultd`, forge the binding and restart; delete vault + binding → legacy token-only docks; patch user-writable code; capture the passphrase through a wrapped CLI. Unwrap, activation, recovery and revoke approvals stay token-only, and identities without a vault stay legacy. The library-level swap test stays failing on purpose. **Pending merge:** docks require a bound vault; owner acts need passphrase-backed approval (`UPGRADE-FROM-1.2.3.md` §3.6). Hardware- or OS-mediated approval (`vault/F4-APPROVAL-OPTIONS.md` D1–D4) needs an owner decision. | d9f8167 (merged ddd41dc), 78602e0 | `airlock-e2e` 35/35; `vault-e2e` 49/1 (the 1 = library-level F-4) |
| F-5 | LOW | Offline entitlement trust state could be rolled back by deleting `trust-state.json`. | **Fixed.** Two-copy merged state. Loss of both copies → `invalid` until an online check. Residual: deleting both copies and the receipt, a forged state, or a whole-profile restore. | 9828350 | `test/security` suite |
| F-6 | HIGH | Two processes committing to one vault destroyed it, and recovery from the words also failed. | **Fixed.** An O_EXCL commit lock with stale-owner detection; the checkpoint is re-checked before any write; the loser gets `vault-stale`. Residual (documented in code): two waiters stealing the same stale lock at the same instant; PID reuse holding the lock until the 15 s timeout. | 63c1d76 | 12/12 trials keep an openable vault |
| F-7 | LOW | VK rotation committed new recovery words before the caller had them. | **Fixed.** Two-phase issuance with mandatory `confirmWords`. | d0f2084 (merged 72c03be) | crash matrix: passphrase and held words always open |
| F-8 | LOW | A crash during create or early recover left a stuck vault. | **Fixed.** Init marker → `interrupted` state + explicit `discardInterruptedVault` (moves the leftovers, never deletes). | d0f2084 | create/recover crash matrices |
| F-9 | LOW | SIGKILL of `vaultd` left the airlock child running. | **Fixed.** A supervised child exits on stdin EOF, parent loss or control-connection close. | d9f8167 | F-9 test (fails on the old airlock) |
| F-10 | MEDIUM | The LB native sandbox could read the per-user TMPDIR and `/private/tmp`, and post the data to the approved target. | **Fixed for those paths.** Reads of `/private/var/folders`, `/private/tmp` and `/Volumes` are denied (per-run dir allowed). Residual: whatever the tool can still read can reach an approved target. | f2d16c7 | `lb-leak` 8/8 (was 5/3); boundary proofs native 30/30, container 40/40 |
| F-11 | LOW | The candidate could not be packaged: its leak guard refused the LB boundary evidence. | **Fixed.** The attestations moved to `littlebrother/boundary/attestations/`, and the leak guard is unchanged. The test-only exemption (405efb3) was **not** merged. | b12c3fd | unmodified candidate builds unsigned; `boundaryProven()` true in the built app |
| F-12 | LOW | `migrate-cli identity status` crashed with no vault. | **Fixed.** It reports `not-migrated` and creates nothing. | f2d16c7 | regression test |
| — | — | A timed-out scan hung (Ghidra's Java child held the pipes). | **Fixed.** The whole process group is killed. | 6fe6d91, 736ec5e | scan-timeout test |

**Not fixed. INFO items for the independent reviewer:**
- the v4 seal KDF does not bind the recipient keys;
- the payload AEAD has no AAD;
- SE blobs are usable by any same-user binary (SE not wired);
- a full vault + checkpoint restore cannot be detected (no hardware counter);
- recovery cannot revoke the old device;
- `dock-close` on the requester socket is limited to the opening connection (owner channel otherwise).

**Verification at `736ec5e`** (`0c144ec` changes only the regenerated boundary attestations). Logs are in
`proofs/release-readiness-2026-11-17/logs/final-736ec5e-*`:

| Check | Result |
|---|---|
| Armor node suites | 568 tests: 544 pass, 0 fail, 23 skip (environmental), 1 todo (owner acknowledgement key) |
| Legacy harness | 53/53 |
| `test/security/*.test.mjs` | 54/54 |
| `airlock-e2e` | 35/35 |
| `vault-e2e` | 49 pass / 1 fail (library-level F-4, kept failing on purpose) |
| Boundary proofs | native-darwin 30/30, container-linux 40/40 |
| Unsigned package build | 2,654 files hash-match; dashboard 3-process replay 8/8; real Ghidra scan leaves the app unchanged |

## 2. Security fixes carried since 1.2.3
These were already in `CHANGELOG.md`:
- **Dashboard replay (F02, fafa008).** A harvested cookie replayed as a token header no longer skips the per-launch
  native proof. No API token is rendered into the page. (Installed 1.2.3 lets any local process scrape its token.)
- **Daemon socket paths (ecf2d45).** An over-long socket path exits 78 by name instead of crashing.

## 3. New in 1.2.4
- **Bundled, hash-verified Node v26.4.0.** Every other Node is refused.
- **Ghidra never writes into the signed app** (b7876bd). It runs from a verified per-user copy.
- **v5 vault** (`vault/`, software tier):
  - Argon2id passphrase wrap, 24 recovery words, hybrid Ed25519 + ML-DSA-65 owner keys;
  - signed, MACed, checkpointed manifest; chained release log; single-use, short-lived release grants.
  - **No end-user creation command yet** (§5).
- **Vault integration:**
  - firewall device key held in the vault;
  - firewall policy rollback anchor;
  - owner-signed dock profiles;
  - explicit, reversible `identity.json` / device-key migration (`vault/migrate-cli.mjs`);
  - vault identity binding (`vaultd.mjs vault-bind`) and owner-signature dock approval (`vaultd.mjs approve`).
- **Firewall layer** (`firewall/`): policy v2, baseline policy, signed receipts and enrollment, status view, the
  Linux netfilter adapter and the macOS pf generator. **Status only on macOS: not attached.**
- **Little Brother owned by Armor** (`littlebrother/`, `lb-host.mjs` interface `/2`):
  - signed entitlement gate and device-signed, expiring scope records;
  - native macOS execution boundary and an opt-in Linux container fallback (NOT NATIVE);
  - event stream `scripture-armor.lb-events/1`;
  - supply-chain gate. All downloaded tools are quarantined.
- **Signed entitlements.** Only signed, install-bound receipts are accepted. Unsigned v1 is refused.
- **Incidents** (`incidents/`): local collection, redacted export with preview, and user-confirmed support drafts.
  Nothing is sent, because no transport ships.
- **Scanner calibration** scan-rules/2: language-aware rules, Perl coverage and labelled partial analysis.

## 4. Release blockers and owner actions (not done; each needs the owner)
1. **Sign and notarize** 1.2.4 (Developer ID team W9DZM3W6QC). This needs an official, self-contained Node v26.4.0
   distribution (`SCRIPTURE_NODE_DIST`). Homebrew's Node links outside the bundle and is refused for release builds.
2. **Pin the production entitlement / LB issuer key** (`firewall/signing.mjs` `PRODUCTION_ISSUER_KEYSET`, which
   `lb-trust-anchor.mjs` uses). The CRM must also issue signed v2 receipts. Until both happen, activation, Scan,
   Clean, review and LB are refused on every install.
3. **Decide `LB_LAPSE_POLICY`** and align the README and product wording (`CLAIMS-AUDIT.md`).
4. **Decide on F-4.** Merge the pending "bound vault required for docks / passphrase-backed owner acts" branch, and
   choose a hardware- or OS-mediated approval (`vault/F4-APPROVAL-OPTIONS.md`).
5. **Ship a vault creation and recovery UI** that passes `confirmWords`, or document that the vault is
   developer-only.
6. **Test on hardware we do not have.** A disposable Mac or VM for signed install, launchd, Keychain checkpoint and
   Touch ID tests. A Linux host (and a TPM or swtpm). A Windows host before any Windows claim.
7. **Commission an independent cryptographic review** (`security/INDEPENDENT-REVIEW-PACKAGE.md`). CAVP and CMVP only
   if FIPS becomes a product goal.

## 5. Known issues
- **No user-facing vault creation, recovery or rotation.** These are library APIs only. Dashboard activation does not
  create the v5 vault.
- **Dashboard labels.** "POST-QUANTUM VAULT ACTIVE" and "a vault that answers only to you" overstate what activation
  does and what the same-user model allows (`CLAIMS-AUDIT.md`).
- **Membership is unverifiable everywhere** until the production issuer key is pinned (`issuer-key-not-provisioned`).
- **Device firewall:** not enforced on any real Mac (pf parse-checked only). Linux is proven only in container
  network namespaces. Windows, Android and iOS are plan or design only.
- **Little Brother:** no packaged darwin-arm64 toolkit. Native tool runs report `unavailable`. Every tool is
  quarantined.
- **Same-user limits** (`SECURITY-MODEL.md` §2): the binding can be forged by restarting `vaultd`; the owner token
  is same-uid readable for non-dock approvals; code is user-writable in source installs.
- **No hardware monotonic counter.** A full vault + checkpoint rollback is undetectable.
- **`identity.json` stays plaintext** unless migrated. Retiring it stops unattended `vaultd` features until rollback.
- **Vault create / recover / rotate are CLI only** (`vaultd.mjs vault-create|vault-recover|vault-rotate`); no
  dashboard or native-app screen.
- **Flows:** v1 and v2 refit-net peers are incompatible. Cross-version behaviour was not run.
- **Windows** installer never run. `vaultd`'s socket behaviour on Windows is unverified.
- **Installed 1.2.3 remains vulnerable** (F-1, token scrape, unsigned entitlement trust, broken seal) until a signed
  1.2.4 is installed.
