# F-4 / C2 / F-9: what the fix branch does, what it leaves open, and what the owner must decide

Branch `build/armor-fix-f4` (base `6fe6d91`), 2026-11-17. **Updated on `build/armor-f4-rootpin` (base `48b3c36`): decision D1(b), the root-owned pin, is implemented and proven in a Linux container; D5 (docks require a bound vault) is implemented. See §0.** This covers the security review findings F-4 (a same-user vault swap defeats the signed dock-profile gate), C2 (owner approval is a same-uid-readable token) and F-9 (SIGKILL of vaultd orphans the airlock child). Everything below runs in the software tier. Nothing is hardware-backed, code-signed or presence-gated.

## 0. Root-owned pin (D1(b)) and D5 — what is now closed, where, and what still needs the owner

> **Scope (owner correction, 2026-11-17).** The root pin is an **OPTIONAL, explicitly authorized, host-installed security tier**.
> - It is never on by default.
> - It is never required, and it does not change the portable session workflow: card session mode, no host install, identity on the card, runtime in a host temp dir (`card/start`, `ARMOR_RUNTIME_DIR`).
> - **F-4 is NOT universally fixed.** It is closed only for a root-owned install with an admin-installed pin, and only against the attacks listed below.
> - The two modes are reported separately (§0.2).
>
> **What the pinned tier closes:** forge-binding + restart, and delete-vault + delete-binding + restart (downgrade / attacker first-bind), against a **ROOT-OWNED** install.
>
> **What it does NOT close:**
> - a user-owned or user-replaced daemon: when vaultd / node are user-writable or run from user-controlled media (a card, a source checkout, a user-owned Homebrew prefix), a same-user attacker patches or replaces them;
> - a user-owned **copy** of the code run against the identity dir (measured in the container);
> - passphrase capture.

**What was built** (`vault/root-pin.mjs`, `vaultd.mjs`, `vault/vault.mjs`):

- **The pin.** `<pin root>/<identity signFp>/vault-pin.json` holds {identity signFp, identity dir, vault dir, vault id, owner public keys + fp, approval provider, epoch}. It is signed by the pinned vault's owner keys (Ed25519 + ML-DSA-65, context `vault-root-pin/v1`). The pin root is `/Library/Application Support/ScriptureArmor/pins` on macOS and `/etc/scripture-armor/pins` on Linux. The pin dir, the pin file and every ancestor must be root-owned and not group/other-writable, or the pin is **invalid**.
- **Two steps, passphrase never under sudo.**
  1. The owner, as the normal user, runs `node vaultd.mjs vault-pin-request` (vault passphrase). It writes `<identity>/vault-pin-request.json` and prints a code plus the exact admin command.
  2. The admin runs `sudo <node> <install>/vaultd.mjs vault-pin-install --identity-dir <dir> --expect <code> [--replace <old vault id>]`. This step only **reads** the user's files. It checks the request signature, the code, the identity, a 24 h freshness window, the epoch (old + 1) and that the vault on disk is the requested one, then writes the pin root-owned (dir 755, file 644).
- **Enforcement.** Once `<pin root>/<signFp>/` exists, the identity is **pinned**. From then on:
  - vaultd refuses docks when the pin is missing, tampered, not root-owned, names another identity for this identity dir, or does not match the vault on disk;
  - vaultd refuses docks when the user-side `vault-binding.json` disagrees with the pin;
  - the dock-approval signature is checked against the **root pin's** keys;
  - `vault-bind` (online or `--offline`) only accepts the vault the root pin names;
  - `openVault()` in the library refuses a different vault in a pinned directory (`vault-pin-mismatch`) and any open while the pin is invalid (`vault-root-pin-invalid`). A missing vault still reports `absent`, so the owner can create or recover one; it stays refused until the admin re-pins.
- **D5.** Docks always require a bound vault. The legacy token-only dock path is removed. An identity with no vault is refused with `no-vault: … create and bind a vault first (vaultd.mjs vault-create, then vaultd.mjs vault-bind)`. The dock batteries (`test/run-tests-v2-airlock.mjs`, `test/run-tests-v2-phase4.mjs`) and the dock-close test now bind a TEST vault and sign profiles and approvals (`test/dock-owner.mjs`).
- **Re-pin / recovery** always needs the admin step again (`--replace <old vault id>`; an old request is refused by its epoch).
- **Test override.** `SCRIPTURE_ARMOR_PIN_ROOT` (+ `SCRIPTURE_ARMOR_PIN_ROOT_INSECURE_TEST=1` for a user-owned test root) is honoured **only in an unprotected install**. In a root-owned install it is ignored, because an attacker controls the environment of a vaultd it restarts. The container proves this.

**Closed, by platform:**

| Attack (same uid, no admin password) | Linux, root-owned install + root pin | macOS | Without a root pin (any platform) |
|---|---|---|---|
| Forge `vault-binding.json` + restart vaultd (§2.1) | **REFUSED.** Proven in the container. | Same code and logic, logic-tested on this Mac with a test pin root. **Not proven**: needs the macOS admin install below. | Still succeeds. Measured: `UNPINNED — KNOWN LIMIT` test. |
| Delete vault + binding, restart (downgrade, §2.2) | **REFUSED.** Container. | Same as the cell above. | **No token-only downgrade any more (D5).** But the attacker can then first-bind its own vault (measured, KNOWN LIMIT). |
| Vault substitution, live and across restart | **REFUSED.** Container. | Live: refused (as before). Across restart: same as the forge cell. | Live: refused. Across restart: the forge limit. |
| Token theft (token alone; token + attacker-vault signature) | **REFUSED.** Container. | **REFUSED.** | **REFUSED** on a bound identity. |
| Attacker re-pin (no root) | **REFUSED.** EACCES on the pin dir. `vault-pin-install` refuses non-root. The env override is ignored. | n/a until installed | n/a |
| Patch vaultd / vault / node (§2.3, C1) | **REFUSED** (EACCES), only because the install is root-owned. | **OPEN** for a user-writable install (source checkout, user-owned Homebrew). `installProtection()` reports it, and vaultd warns at start. | **OPEN** |
| Run a **patched user-owned copy** of the code against the owner's identity dir | **OPEN. Measured in the container** (`LIMIT C1'`): a pin cannot bind code it does not run. Clients cannot tell which daemon they reach without D3. | **OPEN** | **OPEN** |

**Evidence:**
- `test/security/f4-rootpin-container.proof.mjs` (orchestrator; image used only if already local, `--network none`) with `test/security/f4-rootpin-container-steps.mjs`.
- Logs: `~/Documents/Codex/2026-11-16/grok-handoff/proofs/release-readiness-2026-11-17/f4-rootpin/` (`container-proof.log`, `container-proof.json`, `vault-e2e-pinned.{txt,json}`).
- Mac: `test/security/f4-owner-approval.test.mjs` (UNPINNED + ROOT-PINNED variants, D5, recovery, invalid pin, library swap).

**`vault-e2e` swap case:**
- Unchanged assertion.
- Without a root pin it still **FAILS** and says why (INFO line + the detail).
- With `VAULT_E2E_PINNED_VAULT` pointing at a root-pinned vault (the container), it **PASSES** because the library refuses with `vault-pin-mismatch`. A separate check asserts that this is the reason.

**What still needs the owner:**
1. **macOS admin install (approval needed; never run here).**
   - Ship vaultd, `vault/` and the Node runtime in a root-owned location (for example the signed app bundle in `/Applications`, or `/usr/local/lib/scripture-armor` owned by root:wheel, 755/644). Run the daemon from there.
   - Approve the admin step once per bind / re-bind:
     - `node <install>/vaultd.mjs vault-pin-request` (as the user)
     - `sudo <install-node> <install>/vaultd.mjs vault-pin-install --identity-dir ~/.scripture-armor --expect <code> [--replace <old vault id>]`
   - This creates `/Library/Application Support/ScriptureArmor/pins/<signFp>/vault-pin.json`.
   - Until then, the Mac is in the unpinned row of the table above.
2. **Or the Keychain / Developer-ID route** (D1(a) + D2/D3). It is on the owner's hold since 2026-11-17 15:18. It is the only route that also covers the "patched copy" row: peer verification (D3) lets clients and the firewall tell the signed daemon from a copy.
3. **C2 for the other owner acts — CLOSED in software (§0.1).** Exception: `supersede` (reseal), owner-channel `register`, `accept-terms`, `mesh-sync` and the read-only owner views stay token-only (§0.1).
4. Passphrase capture (§2.4) and process-memory reads (§2.5) are unchanged by a pin.

## 0.2 The two modes, against the same same-user attacker

| Attack | (a) Unpinned: portable session, or an ordinary user install on this Mac | (b) Pinned host-installed tier (Linux container, root-owned code) |
|---|---|---|
| Token alone approves a dock / unwrap / activation / recovery, or revokes / clears | **REFUSED** (owner signature required; no token-only path) | **REFUSED** |
| Token + the attacker's own vault signature | **REFUSED** | **REFUSED** |
| Replayed owner signature | **REFUSED** (single-use nonce) | **REFUSED** |
| No vault at all | **REFUSED**: "create and bind a vault first" (legacy token-only owner acts only by an explicit, logged owner choice, off by default) | **REFUSED** |
| Live vault swap under a running vaultd | **REFUSED** | **REFUSED** |
| Forge `vault-binding.json` + restart vaultd | **SUCCEEDS** (measured: `UNPINNED — KNOWN LIMIT`) | **REFUSED** (container) |
| Delete vault + binding, restart, first-bind the attacker's vault | **SUCCEEDS** (measured) | **REFUSED** (container) |
| Library-level vault swap (`vault-e2e` F-4 case) | **FAILS** on purpose: no root pin, the locked open accepts the swapped vault | **PASSES**: refused by the root pin (`vault-pin-mismatch`) |
| Patch / replace vaultd, vault/*.mjs or node | **SUCCEEDS** (user-writable, C1) | **REFUSED** (EACCES; root-owned install) |
| Run a patched user-owned copy of the code | **SUCCEEDS** | **SUCCEEDS** (measured, `LIMIT C1'`) |

**How the unpinned mode says it.** In mode (a) the daemon does not imply protection it cannot give:
- at start it prints `F-4 host pin tier: NOT ENFORCED — …`, listing what remains possible;
- the owner `status`, `vault-pin-status` and `vaultd.log` carry `f4_protection {tier, enforced:false, closes, open}`.

Tests: `f4-owner-approval.test.mjs` (UNPINNED and PORTABLE SESSION cases) and `c2-owner-acts.test.mjs`.

## 0.1 C2 root cause: every owner act needs a passphrase-backed owner signature (OroSolu demo s5)

**The demo.** The recorded OroSolu demo (state airlock, scenario s5) reproduced C2. A same-user process:
1. read `owner/vaultd.sock.owner.token`;
2. approved its own `unwrap` of an unused package;
3. received the secret.

**The fix** (`vault/owner-approval.mjs` signOwnerAct / verifyOwnerAct; `vaultd.mjs` ownerActGate):
- **Which acts.** `approve` (unwrap, activation and recovery-candidate approvals), `revoke`, `revoke-grant` and `clear-anomaly` each need three things:
  - the owner token;
  - an owner signature by the **bound / root-pinned** vault keys (Ed25519 + ML-DSA-65, context `vaultd-owner-act/v1`) over {act, all request parameters, identity, vault id, owner fp, nonce};
  - a **single-use daemon nonce** from `owner-act-challenge` (2 min). The nonce is consumed on any attempt, so a replayed signature is refused.
- **Refusal codes.**
  - The token alone: `owner-approval-required`.
  - The token plus a signature from the attacker's own vault: `approval-not-by-bound-owner`.
  - A signature for another request: `approval-payload-mismatch`.
- **CLI.** `vaultd.mjs approve | revoke | revoke-grant | clear-anomaly` read the vault passphrase (TTY without echo, or `--passphrase-stdin`) and sign in the CLI process. The passphrase never reaches the daemon.
- **Dock approvals** keep their own per-request challenge (§1).
- **No vault bound.** Every one of these acts is refused with "create and bind a vault first".
- **Legacy mode.** The only exception is the documented legacy mode: `vaultd.mjs owner-acts-legacy --enable`.
  - It is **off by default**.
  - It prints a warning, writes `<identity>/owner-acts-legacy.json`, and logs every act it lets through as `LEGACY token-only`.
  - It is refused once a vault, a binding or a root pin exists.
  - The legacy test batteries choose it for their vault-less stores (`test/dock-owner.mjs chooseLegacyOwnerActs`). The batteries' vault-bound stores sign their owner acts.
- **Tests.** `test/security/c2-owner-acts.test.mjs`. For unwrap approval (end to end, secret received only by the owner), recovery approval, revoke, revoke-grant and clear-anomaly, it checks:
  - token-only refused;
  - attacker-vault signature refused;
  - other-request signature refused;
  - replay refused;
  - the owner works.

  It also covers the CLI path with a wrong passphrase, the default no-vault refusal, and legacy opt-in + logging + refusal once a vault exists.
- **Activation approval** uses the same `approve` gate. Its own case runs only where a cell substrate exists (SKIPPED on this Mac: vaultd refuses activation before it pends; see the container log for Linux).

**Remaining limits (not closed, by design of the software tier):**
- **An attacker that captures the passphrase defeats this.** It can wrap the CLI it types into (user-writable code, rc files, `PATH`), show a fake prompt, or keylog with a TCC grant.
- **An attacker that patches user-writable code (C1)** defeats this: `vaultd.mjs`, `vault/*.mjs`, `node`.
- **The root-owned install + root pin (§0) closes the code-patching path.** It is **not** a defence against passphrase capture.
- **Still token-only:**
  - `supersede` (the `armor.mjs reseal` path; it needs the old package's reseal token);
  - owner-channel `register`;
  - `accept-terms`;
  - `mesh-sync`;
  - `seal-output` / `dock-proof`, which sign with the identity key that a same-user attacker can already read in `identity.json`;
  - the read-only owner views (`status`, `pending`, `attempts`, `recovery` listing).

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

*(Items 1–3 and 8 are now closed on a root-owned, root-pinned install — see §0. The text below describes an UNPINNED identity, which is still the state of this Mac.)*

1. **Kill vaultd, forge the binding, restart it. Measured: this succeeds** (`f4-owner-approval.test.mjs` "KNOWN LIMIT … forges the binding and RESTARTS"). The binding's HMAC key derives from `identity.json`, which the attacker can read. The attacker can re-sign the binding with its own vault, re-tag the file, restart vaultd, and then approve its own permissive profile with its own passphrase. The attack is no longer **live or silent**: it kills open docks and pending requests, rotates the token and starts a new log segment. But the log's HMAC key also derives from `identity.json`, so a careful attacker can rewrite the log too.
2. **Delete the vault and the binding, then restart vaultd.** Before D5 this downgraded to legacy token-only docks (measured). **Now refused** with "create and bind a vault first". Without a root pin, the attacker can still create and first-bind its own vault (measured: `UNPINNED: deleting the vault AND the binding …`).
3. **Patch the code** (`vaultd.mjs`, `airlock.mjs`, `vault/*.mjs`, `node`). These are user-writable in a source or Homebrew install (review C1). Any software check can be removed this way.
4. **Capture the passphrase.** The attacker can wrap what the owner types into: a user-writable `vaultd.mjs`, a shell rc file, `PATH`, an alias, or a fake prompt. OS-wide keylogging needs a TCC Input Monitoring or Accessibility grant, which needs user consent. This was not measured.
5. **Read process memory.** This applies to the approving CLI while the vault is unlocked, and to vaultd. On current macOS, same-user `task_for_pid` / debugger attach to a non-hardened process normally needs the Developer Tools authorization or a debugger entitlement. **Not measured here [ASSUMPTION].** Treat it as possible.
6. ~~Use the token for the other owner acts~~ — **closed for approve (unwrap / activation / recovery), revoke, revoke-grant and clear-anomaly (§0.1)**. They now need a passphrase-backed owner signature. Still token-only: supersede, owner-channel register, accept-terms, mesh-sync.
7. **Denial of service.** The attacker can swap or delete the vault (docks are refused and an incident is raised), spam refused approvals, or close a dock with its session id (requester socket, INFO in the review).
8. ~~Identities without a vault keep token-only dock approval~~ — **removed (D5)**: no vault, no dock.

What it can **no longer** do (measured):
- open a dock with the stolen token alone;
- approve a dock with a signature from its own vault;
- swap the vault under a running vaultd, either before or after dock-open, and have it accepted;
- re-bind a running vaultd to its vault;
- edit the binding file without the identity key.

## 3. Decisions the owner must make

Each of these needs an OS, hardware or code-signing decision. None of them was started on this branch.

### D1. Where does the vault pin live, out of same-user write reach? (closes §2.1, §2.2) — **(b) IMPLEMENTED, see §0; (a) on owner hold**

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

- **Require a vault for docks?** **IMPLEMENTED (§0).** Option was: refuse docks on identities with no bound vault. This removes the legacy token-only path and the §2.2 downgrade, at least until the restart-and-forge attack. It breaks existing no-vault users.
- **Owner-signature approval for unwrap, activation and recovery.** **IMPLEMENTED (§0.1)**, together with revoke, revoke-grant and clear-anomaly. Cost: a passphrase prompt per approval.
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
