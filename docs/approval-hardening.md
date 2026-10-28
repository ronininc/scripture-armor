# Approval hardening (Oct 2026)

## The hole this closes
Owner approvals used to be authorized by a per-daemon token file and, for
Tier-2 dual approval, a one-time confirmation-code file. Both were written
0600 into `owner/` beside the socket (`vaultd.mjs`, serve, and
`approve` stage 1). 0600 only keeps out *other* users. Any process
running as the vault's own OS user, including an AI agent with a shell,
could read them and approve its own unwraps.

## The design
- **No approval secret is ever written where the vault's user can read it.**
  vaultd no longer writes the owner token or confirmation codes, and it
  deletes stale ones from older builds at startup.
- **Every owner act needs a fresh 6-digit code from the human's
  authenticator app**, verified by `approverd.mjs`. Owner acts are approve,
  revoke, revoke-grant, clear-anomaly, supersede, accept-terms and
  mesh-sync. The approver runs under a **separate OS account**
  (`_scripturearmor` on macOS) and keeps its TOTP secret in its own 0700
  dir, so the vault user gets `EACCES`. Its socket lives in a root-owned
  0755 directory, so it can be reached but not replaced.
- **Codes are single-use.** Each accepted code's time step must be greater
  than the last, so a code can't be replayed and the two Tier-2 approvals
  need two different codes. Five bad codes lock the approver for 15 minutes.
- **No owner exemption.** The owner's unwraps pass every docking check.
  "Recovery" adoption of a never-issued package is now refused; re-seal
  from the source instead. There is no bypass flag. Approvals still go only
  over the owner socket.
- **Witness log (canary hardening).** Every beacon (docking mismatch) and
  every approved owner act is also appended to a hash-chained
  `witness.log` in the approver's account. The vault user can't read,
  rewrite or truncate it, so deleting `beacon.log` / `vaultd.log` no
  longer erases the evidence. `approverd.mjs status` verifies the chain.

Tests: `test/run-tests-approval-hardening.mjs` runs the approver as
`nobody` and plays a same-user agent. It shows that no token or code file
exists, that the secret, state dir, socket and witness log can't be
touched, and that approval fails with no code, an old token, a guessed
code, an agent-minted secret, the wrong socket, a replayed code, or after
lockout. It also shows that the human's real code works once and that
never-issued packages can't be adopted.

## Where the token and confirmation code went (Robbie's order)
Neither is stored in plaintext in `owner/` any more. Their job, proving an
approval came from the owner, now belongs to the approver's TOTP secret.
That secret is sealed in a **root-provisioned store owned by the service
account** (`/var/db/scripture-armor-approver`, 0700, created by
`mac/install-approver.sh` at install or upgrade). It can only be *used*
through the 2FA-gated path: a fresh code from the owner's authenticator,
verified by approverd. The daemon never unseals it, and no path returns it.
At every start, vaultd deletes any plaintext `*.owner.token` and
`*.confirm-*.json` left in `owner/` by older builds, so the upgrade restart
removes them on the Mac. They weren't moved into the user's own vault on
purpose: that vault's keys (`identity.json`) are readable by the same OS
user, so a same-user agent could unseal them there.

## Residual risk (stated, not hidden)
This closes *approval forgery*. It does **not** yet stop a same-user
process from going around the daemon entirely:
- `identity.json` (the private keys) is still owned by the vault user.
  A same-user process can open any package sealed to it with
  `open-standalone.mjs --identity-dir ~/.scripture-armor`, skipping
  docking. The same file keys the registry and log integrity MACs.
- The repo with `vaultd.mjs` is user-owned, so its code can be edited.

**The real fix (next PR):** move the identity store and daemon code under
the `_scripturearmor` account too, and route `wrap` and `sign` through the
daemon socket. Until then, run AI agents under a **different OS user**
from the vault owner. Prerequisite (by design): customers scan and clean
the system before installing (see README).

## Migration (Robbie's Mac). Do NOT restart vaultd until steps 1-4 are done
1. Pull this branch after it's merged. vaultd keeps running on the old
   code until it restarts.
2. Enroll the vault's license 2FA if not already: `node vaultd.mjs
   license-enroll-2fa`, then `node vaultd.mjs license-verify-2fa --code
   <code>`. Tonight's code refuses protected ops until 2FA is verified.
3. `sudo bash mac/install-approver.sh`. Add the printed approver secret to
   your authenticator app; it's shown once. This is a different entry
   from the license 2FA.
4. Re-render the vaultd plist so it carries `SCRIPTURE_APPROVER_SOCKET`
   (`sudo bash mac/install-daemon.sh --mode daemon` or `mac/install-armor.sh`).
5. Restart vaultd: `sudo launchctl kickstart -k system/org.ronininc.scripture-vaultd`.
6. Approve from now on with `node vaultd.mjs approve --id <id> --code <6 digits>`.
   For Tier-2, approve twice with two different codes.
If the approver isn't running, every owner act is refused
(`approver-unreachable`). That is intentional fail-closed behavior.
