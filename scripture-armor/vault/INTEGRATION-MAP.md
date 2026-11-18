# Integration map: secrets and keys of the firewall, airlock, vaultd and dashboard

2026-11-17, branch `build/armor-vault-integration` (base `fafa008`). Read from code on this branch.

Rule: **one vault, no duplicates.** A key lives either in the v5 vault or in its legacy place, never in both, except during an explicit migration (between `apply` and `retire`). The plan states that window.

Labels:
- **[INTEGRATED+TESTED]**: held in or anchored by the v5 vault on this branch, with tests.
- **[MIGRATION AVAILABLE]**: still in its legacy place until the owner runs the explicit migration.
- **[UNCHANGED]**: deliberately left where it is, for the stated reason.

Software tier everywhere. Nothing below is hardware-backed or user-presence-gated.

## Map

| # | Secret / key | Used by | Lives (before) | Protected by (before) | Now (this branch) |
|---|---|---|---|---|---|
| 1 | Firewall **device key**, Ed25519. Signs stored local policies and enrollment requests. | firewall `policy-store`, `enrollment` | `<profile>/device-key/device-ed25519.pem` | 0600 file only | **[INTEGRATED+TESTED]** Vault entry `firewall-device-key`, used through `vaultDeviceKeyCustody`. Purposes: `firewall:sign:local-policy`, `firewall:sign:enrollment-request`, and the migration verify/rollback purposes. Public key and fingerprint are the manifest record `firewall.device-key`, readable while locked. A new profile never gets a PEM (`provisionVaultDeviceKey`). An existing PEM moves only through `migrate-cli firewall-device-key …`. A profile without a vault keeps the file custody, unchanged. |
| 2 | **Owner keys** (Ed25519 + ML-DSA-65). Sign owner policy edits, airlock dock profiles and vault manifests. | vault, firewall owner edits, airlock gate | vault internal entry `_owner-signing` | v5 vault | Unchanged location. Now also signs **dock profiles** (`vault/airlock-profiles.mjs`). |
| 3 | **Policy rollback anchor**: revision, digest and revocation epoch. Not secret. | firewall `policy-store` | none; there was no anchor | none | **[INTEGRATED+TESTED]** Manifest record `firewall.policy-anchor` (signed, MACed, checkpointed). Written with a fresh `record` grant after owner edits, and at unlock after unattended vendor updates. |
| 4 | Vendor **issuer public keys** | firewall `signing` | pinned in code (`PRODUCTION_ISSUER_KEYSET`, empty) | code integrity | **[UNCHANGED]** Public, not secret. The issuer *private* keys never exist on the device. |
| 5 | Enrollment certificate, entitlement receipt, `trust-state.json` (revocation list, clock high-water) | firewall | `<profile>/*.json` | issuer signatures | **[UNCHANGED]** Not secrets. The revocation epoch is now covered by the anchor (#3), so an older restored `trust-state.json` is reported. |
| 6 | **Armor identity** (X25519, Ed25519, ML-KEM-768 and ML-DSA-65 private keys) | vaultd (unwrap, seal, mesh, log key, registry tag), armor CLI, credential-vault, paid-activation signature | `<identity>/identity.json`, plaintext JSON | 0600 file; a store tag keyed from the same file | **[MIGRATION AVAILABLE]** `migrate-cli identity plan / apply / retire / rollback` (see below). After `retire`, `loadIdentity` and `createIdentity` refuse because of the marker, so nothing silently regenerates the identity. vaultd and the CLI cannot yet use the vault copy (design §9). Retiring therefore **stops** unattended vaultd features until rollback, and the plan says so. |
| 7 | vaultd **log key** and **registry/store tag key** | vaultd | derived (HKDF) from `seal_priv` (#6) | as #6 | Follows #6. No separate secret. |
| 8 | `credential-vault/*.scripture` (v4 packages) | credential-vault | identity dir | sealed to #6 | **[UNCHANGED]** At-rest strength = #6. Re-keying them under the vault is design §9 step 2 and is not built. |
| 9 | `migration-backups/*.bak`, `out/*` | credential-vault, vaultd unwrap | identity dir | 0600, **plaintext** | **[UNCHANGED]** Legacy plaintext (SECRET-PATHS L4, L6). Removing it needs a per-file owner decision. Not automated. |
| 10 | vaultd **`owner_token`** | vaultd owner channel (approve, dock approval, and so on) | `<identity>/owner/*.token`, rotated per serve | 0600 (same-uid readable, C2) | **[CHANGED, F-4/C2 fix branch]** Still an ephemeral per-serve authenticator, same-uid readable. On an identity **bound to a vault** (`vault-binding.json`, `vaultd.mjs vault-bind`), the token alone no longer approves a dock: approval also needs an owner signature by the *pinned* owner keys over that request (passphrase; `vaultd.mjs approve` does it), and the vault on disk must be the bound one (a swap is refused and logged as an incident, measured in `test/security/airlock-e2e.mjs` step 8). Correction to the earlier claim that "the token alone can no longer define what an airlock admits": before this fix a same-user vault swap defeated it (F-4). **C2 (OroSolu s5):** unwrap / activation / recovery approvals, revoke, revoke-grant and clear-anomaly now also need a passphrase-backed owner signature + single-use nonce (`test/security/c2-owner-acts.test.mjs`). With no vault, they are refused unless the owner chose the logged legacy mode (`vaultd.mjs owner-acts-legacy --enable`, off by default). Still token-only: supersede, owner register, accept-terms, mesh-sync. **D5 (build/armor-f4-rootpin):** identities without a vault get no docks at all. Without a root pin, a same-user process that reads `identity.json` and restarts vaultd can still forge the binding (measured: `test/security/f4-owner-approval.test.mjs` UNPINNED KNOWN LIMIT). With the admin-installed **root-owned pin** (D1(b), `vault/root-pin.mjs`) on a root-owned install, that is refused (Linux container proof). See `vault/F4-APPROVAL-OPTIONS.md`. |
| 11 | **Airlock** | vaultd → airlock child | session `config.json` in a 0700 temp dir | none (holds no keys by design) | **[INTEGRATED+TESTED]** No keys. Its policy (the dock profile) is authenticated at the vault boundary (#2). The child re-checks the handoff and refuses (exit 3) a profile that is not the signed one. |
| 12 | Dashboard per-launch **API token**, **native proof**, **native review token** | dashboard.mjs | process memory; passed over the stdin pipe from the native app | never on disk | **[UNCHANGED]** Ephemeral launch secrets. Storing them would add exposure. |
| 13 | Dashboard **account session cookie** | account-session-store | login Keychain via `/usr/bin/security` | Keychain ACL (same-user reach) | **[UNCHANGED]** It is a server-session credential for billing/account only, and it is not protection. Moving it would require a vault unlock on every dashboard launch. Not touched (no real Keychain writes). |
| 14 | `paid-activation.json`, installation metadata | dashboard, activation | identity dir | identity signature / 0600 | **[UNCHANGED]** Not secret. |
| 15 | Native scaffolding: `ProtectedIdentityVault.swift`, `ProtectedGenerationStore.swift` (Keychain checkpoint), SE wrap | mac app | Keychain / SE (not called) | — | **[UNCHANGED]** Design and scaffolding only. Needs the signed helper (VAULT-REPORT blocker 1). |

## Commands (no default paths; every location must be named)

```
node vault/migrate-cli.mjs identity status|plan  --vault-dir <abs> --checkpoint <abs> --identity-dir <abs>
node vault/migrate-cli.mjs identity apply --plan-id <id from plan> …   # passphrase, then: MIGRATE <id>
node vault/migrate-cli.mjs identity retire …                           # passphrase, then: RETIRE identity
node vault/migrate-cli.mjs identity rollback …                         # passphrase, then: ROLLBACK identity
node vault/migrate-cli.mjs firewall-device-key <phase> … --profile-dir <abs>
```

What each phase does:
- **`plan`** writes nothing.
- **`apply`** keeps the plaintext. It stores the file in the vault, records only public fingerprints, and verifies a byte-for-byte round trip through a logged release.
- **`retire`** overwrites and unlinks the file. This is best effort: snapshots, backups and SSD remapping can keep older copies.
- **`rollback`** restores the file byte-for-byte from the vault. It works from any partial state and is idempotent.

## What runs offline with no server

Restore and boot verification use only `openVault()` in LOCKED mode: local files plus the local checkpoint. They need no passphrase, network, account or payment state. Specifically:
- the device-key public record;
- the owner-edit signatures;
- the policy anchor;
- the dock-profile gate.

Unlocking needs only the passphrase or the recovery words.

Signing needs an unlocked session and a fresh grant:
- a new local policy;
- an enrollment request;
- an owner edit;
- a dock profile;
- an anchor update.

Enrollment itself is the only flow that needs the vendor, and it is optional (vendor updates only).
