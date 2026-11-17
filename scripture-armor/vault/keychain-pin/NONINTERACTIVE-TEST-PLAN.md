# Keychain pin tests — non-interactive plan (prepared, NOT executed; owner hold since 2026-11-17)

Incident: proofs/release-readiness-2026-11-17/KEYCHAIN-PROMPT-INCIDENT-2026-11-17.md.

## State of the code
- `vault/pin-store.mjs`: `KEYCHAIN_OPERATIONS_SUSPENDED = true`. Both Keychain backends resolve to `unavailable`, and the
  helper is never spawned (two independent checks). There is no environment override: lifting the hold is a reviewed
  code change. Test: `test/security/pin-store-hold.test.mjs` (a sentinel stands in for the helper; it asserts the
  sentinel never runs and no keychain file is created).
- `test/security/keychain/pin-attacker.swift`: the ACL-rewrite step that caused the prompt is removed. Before any keychain
  call it refuses unless `SA_KEYCHAIN_TEST_HEADLESS_APPROVED=1` and the security session has **no graphic access**
  (`SessionGetInfo` → `sessionHasGraphicAccess` clear). A Terminal or desktop session is always refused.
- `sa-vault-pin-helper.swift`, keychain-file (test) backend: the same two conditions. The data-protection backend is
  production-only and remains unreachable while the hold is on.
- Both Swift files type-check (`swiftc -typecheck`). Neither was built or executed after the edit.

## What the owner would have to approve to run it (none of this is requested now)
1. A headless macOS session that cannot show a window: a disposable VM, or a separate non-admin test user reached over
   local SSH. Either one is a system change or a download, so it needs the owner's approval.
2. In that session only: lift the hold in a reviewed commit, build the helper ad hoc, and run the keychain-file matrix
   (helper create/init/get/repin/remove; attacker read/update/delete/look-alike; modified-helper cdhash) on a
   throwaway keychain FILE. Assert the search list and default keychain are unchanged before and after.
3. The data-protection path is tested only with a Developer ID-signed helper that carries the
   `keychain-access-groups` entitlement and a provisioning profile (an owner decision), on a disposable Mac.

## Finding carried forward (unverified)
In the stopped run, the attacker client's `SecItemUpdate` on the throwaway item committed a write. If the next
approved run confirms this, the legacy file-keychain ACL does not stop a same-user binary from overwriting the pin
bytes. The design then needs the helper to authenticate the stored pin itself, for example an owner signature over the
pin digest checked on every read, so that an overwrite becomes detectable instead of trusted.
