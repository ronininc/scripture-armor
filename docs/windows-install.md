# Windows installer preview (1.1.1-windows-preview.2)

**This is an installer/portability preview, not a verified Windows security product.**
It installs a least-privilege **current-user logon Scheduled Task**, not an SCM
service. It starts now and when that user logs in; it is not available before
login or after logout. No administrator password or elevation is required.

## Independent approval service and remaining verification

This preview adds an actual native SCM approver host, administrator provisioner,
and guarded client bridge. Its .NET source cross-compiles reproducibly; it has
**not run on Windows**. See [implementation and native gap](windows-approver-gap.md)
and [administrator staging/install](../windows/APPROVER-INSTALL.md).

The npm command below installs only the owner CLI/logon-task component. It does
not silently provision the separate service or enroll an authenticator. Until
the separately authorized protected native service is installed and enrolled,
approval-dependent operations **fail closed**. Health reports vault liveness,
verified approver availability, and `native_release_validation: pending`—not
production acceptance or entitlement. No same-user TOTP shortcut, license
bypass, exported identity, DNS/VPN/firewall change is supplied. Windows execution
cells/airlocks remain unsupported.

## Requirements

- Windows 10/11 **x64**, Node.js **24 or newer**, npm, and Windows PowerShell **5.1**
  with the built-in ScheduledTasks module.
- A normal **non-elevated** terminal belonging to the intended owner.
- Local NTFS profile storage. Default identity: `%USERPROFILE%\.scripture-armor`.
  Identity paths outside that user's profile, UNC/device paths, alternate data
  streams, reparse points, and broad existing ACLs are refused. Every intermediate
  directory below the user profile must also have the same private owner/SYSTEM
  DACL; nested stores under ordinary/shared profile folders are refused.
- Existing PowerShell policy must permit `windows/manage-task.ps1`. The installer
  never sets `ExecutionPolicy`, requests a bypass, or changes Group Policy. If
  policy blocks the script, stop and have the device owner review/sign/allow it
  under their existing policy; do not blindly relax policy.
- Keep the installed npm package and Node executable at their registered paths.

## Install the private local artifact

The registry query for `scripture-armor` returned **E404** on 2026-11-02. No
working public-registry install or registry publication is claimed. Obtain the
reviewed local tarball privately; verify its SHA-256 against the supplied
manifest. Do not upload the private source or any identity to a public service.

From a normal PowerShell terminal in the folder containing the tarball:

```powershell
node --version
npm.cmd --version
Get-FileHash .\scripture-armor-1.1.1-windows-preview.2.tgz -Algorithm SHA256
npm.cmd install --global --ignore-scripts .\scripture-armor-1.1.1-windows-preview.2.tgz
scripture-armor.cmd identity --label "Roommate PC"
scripture-armor-service.cmd install --dry-run
scripture-armor-service.cmd install
scripture-armor-service.cmd status
scripture-armor-service.cmd health
```

These are commands for the **preview artifact**, not a claim it is native-Windows
validated or ready to enable approval-dependent use. Use `.cmd` npm shims in
PowerShell so npm-generated `.ps1` shims do not obscure which script policy is
being applied. Do not run from an elevated Administrator terminal. If npm's
configured global prefix requires elevation, use an owner-controlled prefix
per the owner's npm policy instead of elevating the installer.

`identity` creates fresh keys locally only when absent. Repeating it reuses the
identity; do not delete or replace an existing store. The installer itself
requires an existing, current-format, integrity-valid identity and never mints,
migrates, exports or rotates it. Current licensing/terms logic is unchanged;
a free-access grant does not bypass authentication or owner approval.

`install` refuses another/modified task with the same name. If a new task does
not become Running and answer as the correct identity, it is rolled back; the
identity and data remain. A matching existing task is reused rather than replaced.

## Stop/remove, retaining all data

```powershell
scripture-armor-service.cmd uninstall
scripture-armor-service.cmd status
npm.cmd uninstall --global scripture-armor
```

Uninstall the task **before** removing/updating Node or the npm package. The
uninstaller verifies the exact task owner, action and marker, stops only that
task, and unregisters only it. It never deletes identity keys, logs, wrapped
files, plaintext, policies or unrelated tasks. Task Scheduler may terminate the
process without a POSIX shutdown signal; persisted stores use the repository's
existing atomic-write discipline. Native interruption/reboot testing remains
required. No DNS, VPN, firewall, sleep, boot, security-product or account settings
are changed by this installer.

## What was actually tested

See `VERIFICATION.md` and the attached test logs for exact results. Linux tests
exercise real TLS-PSK authentication/encryption over ephemeral loopback test
sockets; production Windows uses named pipes, not a TCP listener. Windows path
and ACL command construction and the task lifecycle are unit/platform mocks.
Tests also exercise actual PQ file sealing/opening and non-overwriting identity
creation. Neither mocked Windows calls nor Linux crypto tests prove Windows
Task Scheduler, NTFS DACLs or Windows named pipes work natively.

Before wider delivery, a consenting Windows test-machine owner must verify:

1. Normal-user, Unicode/space path and npm `.cmd` behavior; existing identity
   byte-for-byte preservation; no administrator prompt.
2. Exact NTFS current-SID/SYSTEM DACLs; other-user access denied; permissive ACL,
   reparse, shared, UNC/device and ADS paths rejected without modification.
3. Real named-pipe TLS handshake, wrong-key/plaintext refusal, stale/racing
   process behavior and healthy expected-identity responses.
4. Task install/reinstall, logon restart, process failure/restart, failed-start
   rollback, status, collisions and uninstall, including a damaged/moved package.
5. No changes to network, system security/power settings or unrelated tasks;
   uninstall retains identity and test data.
6. Unsupported approval-dependent operations stay explicitly refused until a
   separately reviewed Windows approval service exists.
