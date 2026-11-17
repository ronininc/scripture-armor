# F-4 / C2 / F-9: what the fix branch does, what it leaves open, and what the owner must decide

Branch `build/armor-fix-f4` (base `6fe6d91`), 2026-11-17. This covers the security review findings F-4 (a same-user vault swap defeats the signed dock-profile gate), C2 (owner approval is a same-uid-readable token) and F-9 (SIGKILL of vaultd orphans the airlock child). Everything below runs in the software tier. Nothing is hardware-backed, code-signed or presence-gated.

## 1. What is implemented and tested

| Change | Where | Evidence |
|---|---|---|
| **Vault identity binding.** The owner binds the Armor identity to one vault once (`vaultd.mjs vault-bind`, passphrase). The binding is an owner signature (Ed25519 + ML-DSA-65) over {identity signFp, vaultId, owner public keys, approval provider, daemon nonce}. It is stored in `<identity>/vault-binding.json` under an HMAC tag keyed from the identity, and **pinned in vaultd's memory at serve start**. | `vault/owner-approval.mjs`, `vaultd.mjs` (dockGate / checkBoundVault / handleVaultBind) | `test/security/f4-owner-approval.test.mjs` (binding file unit test), `airlock-e2e.mjs` step 0 |
| Every dock-open **and** every dock approval checks the on-disk vault (opened LOCKED) against the pin. The following are refused, logged as `incident` and recorded in the binding file: a different vault id or owner key (a swap), and a vanished vault (a downgrade to legacy mode). Docks then **stay refused** until the owner re-confirms with the passphrase, even after the real vault is moved back. | same | `airlock-e2e.mjs` step 8 (7 checks) |
| A **running** vaultd never re-pins to a different vault over its sockets. A token holder that brings its own vault gets `vault-binding-pinned`. Replacing the bound vault needs the daemon **stopped** (`vault-bind --offline --replace <old vault id>`). The replacement is recorded as an open incident, and the next serve refuses docks until the owner re-confirms online. | same | `airlock-e2e.mjs` step 8; `f4-owner-approval.test.mjs` "offline replacement" |
| **Owner-signature dock approval (C2).** On a bound identity, `approve` needs the owner token **and** an owner signature by the **pinned** keys over {request id, daemon challenge, profile name + SHA-256, vault id, owner fp}. `vaultd.mjs approve` reads the passphrase (TTY without echo, or `--passphrase-stdin`), opens the vault in the CLI process and signs. The passphrase never reaches the daemon. | `vaultd.mjs` handleApprove + client `approve` | `airlock-e2e.mjs` step 3 covers the token-only, attacker-vault-signature and wrong-payload cases (all refused) and the real owner (accepted). `vault/test/vaultd-dock-vault.test.mjs` runs the real CLI. |
| **Pluggable providers, fail closed.** The binding names the approval provider: `owner-signature` (implemented), `macos-user-presence` and `peer-codesign` (declared, **not built**). Selecting either unbuilt provider refuses every dock approval. No token-only provider exists for a bound identity, so there is nothing to downgrade to. | `APPROVAL_PROVIDERS` | `f4-owner-approval.test.mjs` (unit test + real vaultd with `--approval macos-user-presence`) |
| A binding file edited outside vaultd (tag mismatch, bad signature, wrong identity) is treated as **invalid**, never as absent. Docks are refused. | `readBindingFile` | `airlock-e2e.mjs` step 8 (last check); binding-file unit test |
| **F-9.** The airlock child runs `--supervised`. Its stdin is a pipe vaultd never writes to. It closes on stdin EOF, when its original parent pid is gone, or when the control connection closes. It then removes its session dir unless that dir holds custody testimony. | `airlock.mjs`, `vaultd.mjs` openAirlockSession | `f4-owner-approval.test.mjs` F-9 (fails on the old airlock.mjs, measured); `airlock-e2e.mjs` step 7 |

## 2. What a same-user attacker can STILL do (macOS same-uid boundary, honest)

The attacker is a process running as the owner's uid, with no admin rights and no user interaction.

1. **Kill vaultd, forge the binding, restart it. Measured: this succeeds** (`f4-owner-approval.test.mjs` "KNOWN LIMIT … forges the binding and RESTARTS"). The binding's HMAC key derives from `identity.json`, which the attacker can read. The attacker can re-sign the binding with its own vault, re-tag the file, restart vaultd, and then approve its own permissive profile with its own passphrase. The attack is no longer **live or silent**: it kills open docks and pending requests, rotates the token and starts a new log segment. But the log's HMAC key also derives from `identity.json`, so a careful attacker can rewrite the log too.
2. **Delete the vault and the binding, then restart vaultd. Measured: this succeeds** (`… downgrades to legacy token-only docks`). With neither file present, vaultd is in legacy unsigned mode and the token approves.
3. **Patch the code** (`vaultd.mjs`, `airlock.mjs`, `vault/*.mjs`, `node`). These are user-writable in a source or Homebrew install (review C1). Any software check can be removed this way.
4. **Capture the passphrase.** The attacker can wrap what the owner types into: a user-writable `vaultd.mjs`, a shell rc file, `PATH`, an alias, or a fake prompt. OS-wide keylogging needs a TCC Input Monitoring or Accessibility grant, which needs user consent. This was not measured.
5. **Read process memory.** This applies to the approving CLI while the vault is unlocked, and to vaultd. On current macOS, same-user `task_for_pid` / debugger attach to a non-hardened process normally needs the Developer Tools authorization or a debugger entitlement. **Not measured here [ASSUMPTION].** Treat it as possible.
6. **Use the token for the other owner acts** (unwrap, activation, recovery, revoke, and so on). These stay **token-only**. This branch did not touch them (C2 remains for them).
7. **Denial of service.** The attacker can swap or delete the vault (docks are refused and an incident is raised), spam refused approvals, or close a dock with its session id (requester socket, INFO in the review).
8. **Identities without a vault** keep token-only dock approval, labelled `legacy-unsigned`.

What it can **no longer** do (measured):
- open a dock with the stolen token alone;
- approve a dock with a signature from its own vault;
- swap the vault under a running vaultd, either before or after dock-open, and have it accepted;
- re-bind a running vaultd to its vault;
- edit the binding file without the identity key.

## 3. Decisions the owner must make

Each of these needs an OS, hardware or code-signing decision. None of them was started on this branch.

### D1. Where does the vault pin live, out of same-user write reach? (closes §2.1, §2.2)

| Option | What it takes | Consequences |
|---|---|---|
| **a. Data-protection Keychain item** in the helper's access group, holding {vaultId, ownerFp} next to the checkpoint (design §3.1) | A **code-signed helper** (Team ID, `keychain-access-groups` entitlement, hardened runtime). vaultd reads the pin through the helper. A disposable Mac is needed for restore tests. | An unsigned same-user process cannot read or write the item. This is the strongest pin that runs in user space. Node cannot reach it directly, so it needs IPC to the helper. It does not fix §2.3 unless vaultd itself runs from the signed, root-owned bundle. |
| **b. Root-owned pin file** written by a privileged installer (design §3.1 already plans root-owned owner public keys for the firewall) | An admin-authorized install step every time the binding changes | Simple, and readable by Node. Every re-bind or replacement needs the admin password. It is useless while `vaultd.mjs` and `node` stay user-writable (§2.3), so it must ship with a root-owned install of the runtime. |
| **c. Legacy login keychain item with an ACL** (`security add-generic-password -T <app>`) | A stable signed app identity for the ACL | It is weaker. The login keychain is same-user reachable, ACL changes prompt the user, and Node has no stable code identity. **Not recommended.** It would also need real Keychain writes, which are forbidden here. |
| **d. Accept and document** | Nothing | The current state. Swaps are refused while vaultd runs and are reported. A restart-and-forge attack is possible. |

### D2. User-presence approval (option b of the task)

- **Implementation:** a Secure Enclave P-256 signing key created with `[.privateKeyUsage, .userPresence]` in a code-signed helper. A dock approval is an SE signature over the same request payload. vaultd verifies it against the SE public key pinned under D1. The provider slot is `macos-user-presence`, and it already fails closed.
- **What it takes:**
  - Developer ID signing, hardened runtime and notarization;
  - a decision between `.userPresence` (falls back to the login password) and `.biometryCurrentSet` (breaks on a biometric change and forces re-enrollment);
  - **a user at the keyboard** to measure enforcement. Measurement was blocked here, the same as M2d in KEY-CUSTODY-DESIGN-v2.
- **Consequences:**
  - Every dock approval prompts for Touch ID or the password.
  - A same-user process can *trigger* prompts, so the user must read the prompt text, which names the request.
  - Without D1 the attacker substitutes its own SE public key, so **D2 is only meaningful with D1**.
  - The review INFO "SE blobs are usable by any same-user binary" also applies: a key without `.userPresence` gives nothing here.

### D3. Peer-process verification on the owner socket (option c of the task)

- **Implementation:** read `LOCAL_PEERTOKEN` (audit token; prefer it to `LOCAL_PEERPID`, which races with pid reuse) on the owner socket, then check the caller with `SecCodeCheckValidity` against a designated requirement. The provider slot is `peer-codesign`, and it already fails closed.
- **What it takes:** a native addon or helper, because Node cannot do `getsockopt(LOCAL_PEER*)`, and **signed approver binaries**.
- **Consequences:** unsigned same-user approvers are blocked. A Node CLI can never pass, so approvals must come from the signed app.

### D4. Wrap-1 SE keys get `.userPresence` (review INFO, design §3.1 default)

This is design only. It needs the signed helper and a measured prompt. Until then, SE blobs stay usable by any same-user binary.

### D5. Scope decisions (software, can be done any time)

- **Require a vault for docks?** Option: refuse docks on identities with no bound vault. This removes the legacy token-only path and the §2.2 downgrade, at least until the restart-and-forge attack. It breaks existing no-vault users.
- **Owner-signature approval for unwrap, activation and recovery.** The same mechanism would close C2 for those acts. Cost: a passphrase prompt per approval.
- **`dock-close` by session id** on the requester socket: keep it, or restrict it to the opening connection plus the owner channel. Restricting it changes the CLI workflow.

## 4. Operating notes

- First bind: run `vaultd.mjs vault-bind` with the daemon running. It prompts for the passphrase. Option: `--approval owner-signature|macos-user-presence|peer-codesign`.
- Approve a dock: run `vaultd.mjs approve [--id <id>]`. It prompts for the passphrase when the dock is vault-bound.
- After an incident: restore the real vault, then run `vaultd.mjs vault-bind` again (re-confirm).
- Legitimate vault replacement or owner-key rotation:
  1. Stop vaultd.
  2. Run `vaultd.mjs vault-bind --offline --replace <old vault id>`.
  3. Start vaultd.
  4. Run `vaultd.mjs vault-bind` to re-confirm.
- An owner-key rotation changes `ownerFp`. vaultd treats it as a different vault, by design: the old keys are gone, and nothing can prove the new keys belong to the owner except the passphrase ceremony, which an attacker with its own vault can also perform.
