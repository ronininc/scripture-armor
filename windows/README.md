# Windows per-user vault installer

This installer registers **one current-user Scheduled Task**, not a Windows
Service Control Manager service. It starts the vault now and at that user's
logon, with limited privileges and up to three restart attempts one minute
apart. It does **not** run before login or promise operation after logout,
sleep, shutdown, or hibernation.

It does not change DNS, VPN, firewall, power settings, execution policy,
credentials, license rules, or other software. It does not automatically seal
files or make the computer immune to malware. Approval/entitlement setup is
separate from installing and checking daemon liveness.

**Preview limitation:** independent Windows approver integration is not
implemented. Protected approval/unwrapping operations remain disabled and fail
closed. A healthy installed task is **not** a working protected unwrap flow.
Do not describe this preview as the roommate's complete encryption rollout.

## Requirements

- Windows 10/11 with a local NTFS identity directory **inside the current user's
  profile** and a normal, non-elevated
  terminal belonging to the intended user.
- Node.js **24 or later**, with npm on PATH.
- Windows PowerShell 5.1 and its built-in ScheduledTasks module, with a policy
  that permits the bundled `manage-task.ps1`. The installer never bypasses or
  changes that policy. If policy blocks it, stop and have the device owner or
  administrator review/approve the script through their normal policy process.
  Do not disable security controls to get around a refusal.
- The reviewed package must stay installed at the same path while the task is
  registered. No external service host, binary download, admin account, or
  stored Windows password is needed.
- A local identity initialized by this package. Existing identities are not
  replaced by the installer. A legacy identity requires a separate, explicit
  `scripture-armor identity` migration before task installation.

## Install a reviewed local npm artifact

This preview artifact is `scripture-armor-1.1.1-windows-preview.1.tgz`. These commands
use that locally built/reviewed tarball; they are **not a claim that a Windows
build is published to the npm registry**. From the directory containing that
tarball, in the intended user's ordinary terminal:

```powershell
node --version
npm install --global --ignore-scripts .\scripture-armor-1.1.1-windows-preview.1.tgz
scripture-armor identity --label roommate
scripture-armor-service install --dry-run
scripture-armor-service install
scripture-armor-service status
scripture-armor-service health
```

The identity command generates this device's private keys locally and prints
only its public identity block. Never copy another person's identity directory
or send private keys. The installer itself does not create, migrate or replace
keys. Use `--identity-dir "C:\path with spaces\vault"` consistently on each
command if a non-default store inside the current user's profile is needed. The default is
`%USERPROFILE%\.scripture-armor`.

`install` is idempotent for the same package, Node path and identity directory.
It refuses to replace another or modified task. A newly created task is
rolled back if it does not become both Running and healthy; identity and vault
files remain. If rollback itself fails, the command reports the error instead
of claiming success. Inspect the named task in Task Scheduler and the local
identity directory's `vaultd.log` before retrying.

`status` reports registration and scheduler state. `health` uses a bounded,
authenticated local daemon request and verifies its public seal fingerprint
against this identity. It is a liveness check, not an approval, entitlement,
malware scan, or proof that arbitrary files are encrypted.

Health permits up to 45 seconds for Windows ACL subprocess checks, the local
TLS handshake and the daemon response. Install makes at most three such
attempts, separated by 500 milliseconds, before verifying scheduler state or
rolling back. This potentially slow preview path is not production-validated.

## Uninstall or upgrade

```powershell
scripture-armor-service uninstall
scripture-armor-service status
```

Only the installer-owned task is stopped and unregistered. **All identities,
keys, logs, sealed files, and other user data are retained.** Repeating
uninstall is harmless. Uninstall the task *before* removing/moving the npm
package or changing the Node executable path; install it again afterward.

No task operation has been authorized on the roommate's device merely by
building this package. The device owner must choose to run these commands.

## Verification status and native acceptance checklist

Linux coverage: `node --test windows/service.test.mjs` checks CLI validation,
Windows path/argv handling, identity-scoped task names, process invocation,
mocked error/timeout/result handling, fingerprint-aware health, and static
PowerShell safety contracts. It is **not native Windows validation**.

Before distributing this as Windows-verified, use an authorized Windows test
account and a fresh test identity directory (including a space and non-ASCII
character in the path):

1. Confirm Node >=24; parse/run the script under the intended PowerShell policy.
2. Create the test identity explicitly; record the SHA-256 of `identity.json`.
3. Run `install --dry-run`; confirm no task or file changes.
4. Install; verify one Interactive/Limited task, correct executable/arguments,
   successful authenticated health, and no network/system settings changes.
5. Install a second time; confirm no duplicate task and no identity replacement.
6. Log out/in and verify the same task starts and health succeeds. Verify sleep
   behavior without altering power policy. Do not claim pre-login service support.
7. Uninstall; verify the task stops/disappears and every identity/data file remains
   (the recorded `identity.json` hash should match). Repeat uninstall.
8. Test missing identity, denied task registration, blocked script policy, a
   colliding/modified task, and daemon startup failure. Each must fail visibly
   without replacing unrelated tasks, rewriting identity, or deleting files.
9. Test actual NTFS ACL isolation between two Windows users and IPC rejection
   without the correct store secret. Mocks cannot establish that boundary.

Scheduled Task behavior follows Microsoft's
[principal documentation](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtaskprincipal?view=windowsserver2025-ps)
and [task registration documentation](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/register-scheduledtask?view=windowsserver2025-ps).
