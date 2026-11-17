# Recovery: Scripture Armor 1.2.4 (candidate)

Written against `build/armor-local-vault` @ `0c144ec`.

The owner commands in this document are `vaultd.mjs vault-create`, `vault-recover`, `vault-rotate`, `vault-bind`,
`approve` and `vault/migrate-cli.mjs`. The three vault commands run from a terminal with the daemon **stopped**
(`vault-recover` refuses while `vaultd` runs for the identity). They read secrets without echo, or one line each
from stdin with `--passphrase-stdin`, and never write the passphrase or the words to `vaultd.log` or any file. There
is no dashboard or native-app screen for them yet.

Do not confuse two things named "recovery". `vaultd.mjs recovery` lists **package** recovery candidates (packages
re-read after a failed return-match). It has nothing to do with vault recovery words.

## 1. Lost passphrase

What exists:
- The vault key (VK) is wrapped twice:
  - **Wrap-1** under the passphrase (Argon2id: 256 MiB, t=3, p=1);
  - **Wrap-2** under the 24 recovery words.
- Either one unlocks the vault: `unlock({ passphrase })` or `unlock({ recoveryWords })`.

If you have the recovery words, stop `vaultd` and run:
```sh
node vaultd.mjs vault-recover                       # same device: recovers the vault in <identity>/vault in place
node vaultd.mjs vault-recover --from <vault copy>   # new device / lost files: from a copy of the vault directory
```
- It asks for the 24 words, then a new passphrase (twice).
- It shows the generation it will re-anchor (vault id, generation, date). Type `RESTORE` to accept. Anything newer
  than that generation is not in the copy.
- It rotates the vault key and shows **new** words once; type them back. Only then are they committed. After that
  the old words and the old passphrase are refused on the recovered vault.
- `--from` is a **copy of the vault files**. The words alone recover nothing. A destination that already holds a
  different vault (or the same vault at another generation) is refused.
- It needs no network, no receipt and no entitlement.
- **The binding must be re-confirmed.** If the identity is bound (`vault-binding.json`), recovery records an open
  `vault-recovered` incident there. Docks stay refused until you start `vaultd` and run `node vaultd.mjs vault-bind`
  with the **new** passphrase (§4). If the binding names a different vault, use
  `vault-bind --offline --replace <old vault id>` with the daemon stopped, then `vault-bind` online.
- If the new words are not confirmed, the vault is still recovered (it opens with the new passphrase), but its key
  is not rotated and the **old** words stay valid (`reanchor.vkRotation: 'pending'`). Finish with
  `node vaultd.mjs vault-rotate`.

Rotating the vault key yourself (for example after a suspected exposure of the words):
```sh
node vaultd.mjs vault-rotate                 # passphrase; new words shown once and typed back; old words retired
node vaultd.mjs vault-rotate --keep-words    # passphrase + current words (they must open this vault); words unchanged
```

**If you have neither the passphrase nor the words, the vault cannot be opened.** There is no server-side
escrow, no reset and no support override.

## 2. Recovery words

- 24 words from the `armor-cvcv-v1` list. That is 256 bits of entropy plus an 8-bit checksum. The checksum catches
  98%+ of single-word substitutions.
- **Shown once, never stored by the vault.** They live on your screen, in terminal scrollback, in screenshots and on
  your paper (`vault/SECRET-PATHS.md` V5). Write them on paper. Do not photograph them.
- **Confirmation (F-7 fix).**
  - Rotation with new words (`newRecovery: true`) and recovery are two-phase: the new words are committed only
    after you confirm you have them.
  - If you decline, nothing changes (`recovery-words-not-confirmed`).
  - A crash at any point leaves a vault that opens with the passphrase **and** with whichever words you hold.
  - A vault left between phases reports `pendingRecoveryWords: true`. Finish by rotating again.
  - Recovery that crashed between re-anchor and rotation reports `reanchor.vkRotation: 'pending'`. The old words
    still work. Rotate to finish.
- **Creation.** `vaultd.mjs vault-create` shows the words once and commits nothing until they are typed back
  correctly (`INSTALL.md` §3.2). In the library API (`createVault({ confirmWords })`) the callback is *optional*;
  the CLI always supplies it.

## 3. Interrupted setup (F-8 fix)

A crash during `createVault`, or during `recoverVault` before its first commit, leaves vault files with no
checkpoint. In 1.2.4:
- Create and recover write `.init-in-progress.json` before their first file. Files + that marker + no checkpoint
  is reported as `state: 'interrupted'`. Still fail-closed: nothing in it was ever committed, so it never held a
  secret, and a recovery source is untouched.
- **One explicit action clears it:** `node vaultd.mjs vault-create --discard-interrupted` (or
  `vault-recover --discard-interrupted`). Without the flag both refuse with `vault-interrupted`. Library:
  `discardInterruptedVault({ dir, checkpoint })`, or `discardInterrupted: true` on the next create or recover.
  - It **moves** the leftovers to `<dir>.interrupted-<timestamp>-<random>`. It never deletes them, so a forged
    marker cannot destroy a real vault.
  - You may delete that directory yourself afterwards.
- Files **without** a marker and without a checkpoint are still the hard `checkpoint-missing` error. That state is
  never auto-cleared. Treat it as possible tampering or a restore mistake and investigate before you delete
  anything.
- A crash during creation means the words were never confirmed. Start creation again and use the **new** words.

## 4. Incidents from a vault swap or binding mismatch, and how the owner re-confirms

On an identity bound to its vault (`vaultd.mjs vault-bind`), `vaultd` pins the vault id and owner keys at start.
Every dock-open and every dock approval checks the vault on disk against that pin.

**What raises an incident.** Each of these refuses the dock, logs an `incident` record to `vaultd.log`, records the
incident in `vault-binding.json` and prints `INCIDENT <kind>` on the daemon's stderr:
- a different vault id or owner key (a swap, or an owner-key rotation; by design, a rotation counts as a different
  vault);
- a vanished vault (a downgrade attempt);
- a binding file that fails its tag or signature check (`vault-binding-invalid`). This is treated as **invalid**,
  never as absent;
- a live re-bind to another vault (`vault-rebind-refused`).

The offline owner acts record an open incident in `vault-binding.json` only (no daemon is running to log it):
`vault-bind --offline --replace` (`vault-binding-replaced`) and `vault-recover` (`vault-recovered`).

Docks **stay refused** until the owner re-confirms, even after the real vault is put back. These incidents show in
`vaultd.mjs status` (`vault_binding.open_incidents`) and are collected by the incidents layer
(`node incidents/cli.mjs collect`, dashboard Incidents): from `vaultd.log`, from the sealed log history in
`log-segments/`, and from the verified incident list in `vault-binding.json` (one incident per event; a binding file
that fails verification is itself an incident). Exports redact them like every other incident.

**Re-confirm (vault is back, daemon running):**
1. Put the real vault and checkpoint back in `<identity>/vault` and `<identity>/vault-checkpoint/`.
2. Run `node vaultd.mjs vault-bind`. It prompts for the passphrase and signs a fresh challenge. The response says
   `bound: "re-confirmed"`.

**Binding file invalid, or a legitimate vault replacement or owner-key rotation:**
1. Stop `vaultd`. A running daemon never re-pins to a different vault.
2. Run `node vaultd.mjs vault-bind --offline --replace <old vault id>`, or `--replace unreadable` if the binding
   file is invalid.
3. Start `vaultd`.
4. Run `node vaultd.mjs vault-bind` again. The offline replacement is recorded as an open incident on purpose, so
   that a swap is never silent.

**What this does not stop.** A same-user process can kill `vaultd`, forge the binding (its HMAC key derives from
`identity.json`), and restart it. It can also delete the vault and the binding to fall back to legacy token-only
docks. Both are measured as KNOWN LIMIT in `test/security/f4-owner-approval.test.mjs`. See `SECURITY-MODEL.md` §2.

## 5. Identity (`identity.json`) recovery

- Not migrated: `identity.json` is the only copy of the identity's private keys. Your cold backup is the only
  recovery. Without it, every package sealed to that identity is permanently unreadable.
- Migrated and kept (after `apply`): the vault holds a byte-exact copy.
- Retired (after `retire`): `migrate-cli identity rollback` restores it byte-for-byte. It needs the vault passphrase.
- Store integrity: an `identity.json` whose HMAC tag fails is refused (`store-integrity`). Restore it from backup.

## 6. What cannot be recovered

- A vault without its passphrase **and** without its recovery words.
- Recovery words without a copy of the vault files (there is no server).
- An un-migrated `identity.json` with no backup, and every package sealed to it.
- **Old devices cannot be revoked by recovery.** The original device still opens with the old passphrase and words.
  There is no server to revoke anything.
- Data recovered from backups or snapshots: after a VK rotation, old ciphertexts in backups stay readable with the
  **old** VK and words.
- Secure deletion: retiring `identity.json`, quarantine and file removal are best effort. APFS snapshots, Time
  Machine, sync, swap and SSD remapping can keep old copies.
- A full rollback, where an older vault **and** its checkpoint are restored together: not detected, so there is
  nothing to recover from (`SECURITY-MODEL.md` §2).
