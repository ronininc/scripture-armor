# Upgrading from Scripture Armor 1.2.3 to 1.2.4 (candidate)

Written against `build/armor-local-vault` @ `0c144ec`. 1.2.4 is an unsigned, unreleased candidate. Read `INSTALL.md` §2
for the signed-build assumption.

## 1. What changes

The installed 1.2.3 and the 1.2.4 candidate differ materially (security report §2 INFO; final report §7):

| Area | 1.2.3 (installed) | 1.2.4 candidate |
|---|---|---|
| Node runtime | External Node required (`requiresExternalNode: true`) | Bundled, hash-verified Node v26.4.0. Every other Node is refused. |
| Ghidra inside the app | Writes 135 `*.sla.lock` files into the app and breaks its code signature | Runs only from a hash-verified per-user copy. The app tree stays byte-identical after a scan. |
| Dashboard local API | One per-process token rendered into the page. Any local process can scrape it (`logs/token-scrape-installed-1.2.3.json`). | No token in the page. HttpOnly session cookie plus a per-launch native proof. Replay from a separate process is refused (8/8). |
| v5 vault (`vault/`) | Absent | Present: software tier, Argon2id, recovery words, owner keys. Created by the owner with `vaultd.mjs vault-create` (`INSTALL.md` §3.2); recovered / rotated with `vault-recover` / `vault-rotate` (`RECOVERY.md` §1). CLI only. |
| Firewall (`firewall/`) | Absent | Present. Status shows "not attached" on macOS. |
| Little Brother | Not owned by Armor | Owned by Armor (`littlebrother/`, `lb-host.mjs`, interface `scripture-armor.lb-host/2`). Gated by a signed entitlement and a signed scope. |
| Entitlement | Unsigned `ronin.armor-entitlement/v1` JSON, trusted over TLS | Only signed, install-bound receipts (`ronin.armor-entitlement/v2` envelope). Production issuer key **not provisioned**. |
| refit-net flows | One key for both directions (F-1, plaintext recoverable) | One key per direction (flow v2). Wire-incompatible with v1 peers. |
| Package versions accepted | v1–v4 | v4 only. v1–v3 need an explicit, logged legacy read. |

**Installing 1.2.4 is the only way to get these fixes.** Installed 1.2.3 still has F-1, the dashboard token scrape,
unsigned entitlement trust and the Ghidra seal breakage.

## 2. What you must run

### 2.1 Before replacing the app
1. **Back up the identity store** (`~/.scripture-armor/` for the standalone product). Make a cold, offline copy of
   `identity.json`. 1.2.4 reads the same `identity.json`, and it adds post-quantum keys in place if they are missing.
   Fingerprints and trust relationships do not change.
2. **Re-seal old packages while you still can open them normally (recommended).** If you hold v1–v3 packages, open
   them and re-wrap them as v4 before or after the upgrade (§3.1). After the upgrade they open only through the
   legacy path.
3. **Stop the 1.2.3 daemon** if it runs as a service. Then install 1.2.4 as described in `INSTALL.md` §2.

### 2.2 After installing: optional identity migration into the vault
`identity.json` stays a plaintext 0600 file unless **you** migrate it. Migration is explicit, has no default paths
and is reversible. It needs an existing v5 vault: create it first with `node vaultd.mjs vault-create` (`INSTALL.md` §3.2).

```sh
D=~/.scripture-armor
node vault/migrate-cli.mjs identity status --vault-dir $D/vault --checkpoint $D/vault-checkpoint/vault-checkpoint.json --identity-dir $D
node vault/migrate-cli.mjs identity plan   ...same flags...                 # dry run, writes nothing, prints a plan id
node vault/migrate-cli.mjs identity apply  ...same flags... --plan-id <id>  # passphrase, then type: MIGRATE <id>
node vault/migrate-cli.mjs identity retire ...same flags...                 # passphrase, then type: RETIRE identity
node vault/migrate-cli.mjs identity rollback ...same flags...               # passphrase, then type: ROLLBACK identity
```
(`vault/migrate-cli.mjs` and `vault/legacy-migration.mjs`; run them with the bundled Node at
`Contents/Resources/armor/runtime/node/bin/node` from `Contents/Resources/armor`.)

- **`apply`** stores the bytes in the vault and records only the public fingerprints. It verifies a byte-for-byte
  round trip and **keeps the plaintext file**.
- **`retire`** overwrites and deletes `identity.json` (best effort only: APFS snapshots, Time Machine, sync and SSD
  remapping can keep old copies). It also writes `identity.vault-migrated.json`.
  **Consequence:** `vaultd` and the CLI then **refuse to load the identity**, because they cannot yet use the vault
  copy. Unattended unwrap, mesh signing, `seal-output` and `dock-proof` stop until you roll back. Do not retire
  if you rely on those features.
- **`rollback`** restores `identity.json` byte-for-byte from the vault. It works from any partial state.
- The firewall device key has the same phases: `firewall-device-key` with `--profile-dir`.
- In 1.2.3-era builds, `status` crashed when no vault existed (F-12). In 1.2.4 it reports `not-migrated` and creates
  nothing.

### 2.3 Vault creation and binding
1.2.3 had no v5 vault, so an upgraded store has none. To use one (identity migration, vault-bound docks), create it
once with `node vaultd.mjs vault-create` (`INSTALL.md` §3.2), then run `node vaultd.mjs vault-bind` once with
`vaultd` running (`INSTALL.md` §3.3).

### 2.4 Your 1.2.3 testimony log
At the first 1.2.4 start, `vaultd` seals the existing 1.2.3 `vaultd.log` into `log-segments/vaultd-<time>.scripture`
(a v4 package sealed to and signed by this identity) and starts a new live log chained to it. `incidents collect`
reads those segments too: each one is opened read-only, and only after its frame, sender (this identity) and
commitment verify, so 1.2.3-era refusals become incidents. A segment that fails verification is reported as an
`integrity-mismatch` incident and its records are not used. Segments older than v4 frames are reported as not
verifiable and skipped. `vaultd.mjs log-verify` still checks only the live log.

## 3. Compatibility breaks (intentional)

### 3.1 v1–v3 packages are refused
- v1–v3 frames are classical-only (Ed25519 signature, X25519-only key seal). Every verifier refuses them: `vaultd`,
  flows, imports, rotation, `armor inspect`/`verify`, and `open-standalone.mjs` by default. The refusal reason is
  `legacy-frame-refused`. No flag re-admits them in the daemon or the verification API.
- **The one exception** is an offline, owner-run read of one file:
  ```sh
  node open-standalone.mjs <old.scripture> --identity-dir <abs dir> --legacy-classical-read
  ```
  It appends an audit record to `<identity-dir>/legacy-read.log` **before** opening. If the record cannot be
  written, nothing opens. It prints a warning that authenticity rests on Ed25519 alone. Re-wrap the output with
  `armor.mjs wrap` to get a v4 package.

### 3.2 Post-quantum sender pinning (F-3)
When a sender is pinned (an address-book entry, your own identity, or an expected-sender pair), a v4 frame's ML-DSA-65
key must be **exactly** the enrolled key. Otherwise the frame is refused (`unexpected-pq-signer`). A v4 frame that
carries someone else's ML-DSA key alongside a valid Ed25519 signature no longer verifies as "from" the enrolled peer.
Without a pin, a valid frame means only "self-consistent dual signature".

### 3.3 Classical-only flow peers are refused
- refit-net flows now derive one key per direction (flow v2, F-1). **v1 flow peers cannot talk to 1.2.4 peers.**
  The AEAD fails and the flow is killed.
- A flow hello from a peer enrolled with ML-DSA must carry a valid ML-DSA signature under that key
  (`flow-hello-pq-refused`).
- Every flow peer must be upgraded together, including Kingmaker `armor-egress`, peer servers and guest bundles.
  Cross-version interop after the fix was **not run**. It fails closed by construction.

### 3.4 Recovery-word confirmation (vault API)
- Rotating the vault key with new words (`rotateVaultKey({ newRecovery: true })`) and recovery that rotates
  (`recoverVault`, which rotates by default) now **require** a `confirmWords(words) → true` callback. Without it
  they refuse with `confirmation-required` and write nothing.
- New words are committed only after confirmation (F-7). A crash leaves both the old and the new words working
  until the rotation finishes.
- Interrupted create or recover is a distinct `interrupted` state with an explicit discard (F-8; `RECOVERY.md` §3).
- These are API changes. No 1.2.3 user flow used them. The 1.2.4 owner commands (`vault-create`, `vault-recover`,
  `vault-rotate`) always confirm the words.

### 3.5 Unsigned entitlement receipts are refused
- The unsigned `ronin.armor-entitlement/v1` answer is refused. The HTTPS response is only a transport for a signed
  envelope, and nothing unsigned in it is read.
- Because the production issuer key set is empty, **every** 1.2.4 install currently reports
  `issuer-key-not-provisioned`. Dashboard activation, Scan, Clean, file review and Little Brother stay locked until
  the owner pins the key and the CRM issues signed receipts.
- An existing 1.2.3 activation record does not bypass this, because each paid action re-verifies.
- Running protection is not affected (see `SECURITY-MODEL.md` §5).

### 3.6 Docks: bound vault required, and passphrase-backed owner acts. PENDING MERGE
**Planned, not in `0c144ec`.** A parallel branch is implementing it, and this section describes the intended
behaviour. In the candidate as committed:
- identities **without** a vault still get legacy token-only dock approval;
- unwrap, activation, recovery and revoke approvals are still **owner-token-only** (C2).

When merged, the plan (`vault/F4-APPROVAL-OPTIONS.md` D5) is:
- refuse docks on identities that have no bound vault (this closes the "delete vault + binding → legacy mode"
  downgrade);
- require an owner signature (vault passphrase) for owner acts beyond dock approval.

That breaks no-vault dock users. Each approval will prompt for the passphrase. Check the merged release notes before
you rely on this.

### 3.7 Other changes you may notice
- `vaultd serve` exits 78 (EX_CONFIG) with a named error for an over-long socket path instead of crashing.
- Dashboard API requests from outside the native app's per-launch proof are refused (403).
- `dock-close` on the requester socket is now accepted only from the connection that opened the dock. Any other
  requester gets `dock-close-refused` (the same answer for an unknown session). `vaultd.mjs dock-close --session <id>`
  now closes over the owner channel with the owner token, so it needs `vaultd` running under the same user. Scripts
  that closed docks from a separate requester connection must use the owner channel or keep the opening connection.

## 4. Rollback and downgrade

- **Packages.** 1.2.4 did not change the v4 package format, and the security report found the v4 seal to be the same
  in both versions. 1.2.3 should therefore open v4 packages made by 1.2.4, including packages you re-sealed from
  v1–v3. This was **not tested** in this pass. Keep the originals until you have checked.
- **Flows.** 1.2.3 and 1.2.4 flow peers are wire-incompatible (§3.3). Downgrading one side breaks flows.
- **Identity migration.** Before downgrading, run `migrate-cli identity rollback` if you retired `identity.json`.
  1.2.3 knows nothing about the vault or the marker file, so it may treat the identity as missing.
  **Risk:** a tool that sees "no identity" can create a new one and orphan every package sealed to the old one.
  1.2.4 refuses this because of the marker. 1.2.3 does not.
- **Vault files.** 1.2.3 ignores `vault/`, `vault-checkpoint/` and `vault-binding.json`. Leave them in place. Do not
  copy an older vault + checkpoint pair back over a newer one: the software tier cannot detect a full restore
  (`SECURITY-MODEL.md` §2).
- **Security cost of downgrading.** You get back F-1 (flow plaintext recovery), the dashboard token scrape, unsigned
  entitlement trust and Ghidra breaking the app signature.
- **Re-install of 1.2.3.** Use the original signed 1.2.3 app. It is not notarized, so Gatekeeper may warn.
