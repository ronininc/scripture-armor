# Windows approver implementation and native acceptance gap

This follow-on implements the missing native **source**, not just a readiness
harness. It is a review/test preview, not a production-approved Windows release.
The earlier `windows-preview.1` delivery remains unchanged. No service was installed on a user device or package published. The owner has
authorized the dedicated private Windows CI branch; native run evidence is
tracked separately and must not be inferred from this source document.

## Implemented

- `windows/approver-host/ScriptureArmorApprover.cs`: actual x64 .NET Framework
  4.8 SCM ServiceBase host and authenticated native client. It runs as the
  distinct virtual account `NT SERVICE\ScriptureArmorApprover`, not the vault
  owner, LocalSystem or shared LocalService. No managed account password.
- `windows/manage-approver.ps1`: explicit administrator Plan/Install/Status/
  Uninstall. New protected runtime and service-owned state; fixed SCM identity;
  collision refusal; startup-failure rollback of only the service it created;
  uninstall preserves runtime, identity and approver state. No npm install hook.
- `windows-approver-worker.mjs`: one persistent serialized service-account
  worker using the existing TOTP/replay/lockout/witness implementation. Private
  correlated stdio; strict byte bounds; malformed public fields are refusals,
  not worker crashes. Real state/I/O/correlation failures stop service access.
- `windows-approver-client.mjs`: guarded Windows bridge used by `approverd.mjs`
  through a Windows-only dynamic import, preserving Unix single-file packaging.
  No caller-chosen pipe/helper path. System32 derives from the running Node
  process's unique loaded ntdll/kernel32 paths, not environment variables.
  Fixed system PowerShell, system-only modules, protected known-folder runtime
  ACLs, exact native binary SHA-256 and native SCM/pipe checks are required.
  Missing, ambiguous or failed evidence refuses rather than falling back.
- `.github/workflows/windows-approver.yml` and
  `windows/test-approver-integration.ps1`: a manual, finite private Windows CI
  fixture with a real temporary standard account and real virtual-account
  service. Missing broker, mismatched binary pin or unsupported adapter fails;
  static mocks cannot make that job pass. The dedicated branch push is authorized; native run results remain a separate gate.

The broker is compiled and reproducible across two unrelated Linux build paths:
**0 warnings, 0 errors**; 42,496-byte Windows x64 PE, SHA-256
`3d8ec3783d2b8fa7e95e65a9391674ac06b04b5cf1fc0dcb9e1fc20a9180f1da`.
See `windows/approver-host/BUILD-EVIDENCE.md` for pinned official SDK/reference
package verification. Compilation is not a native Windows execution test.

## Boundary and existing protocol

The fixed runtime is `%ProgramFiles%\ScriptureArmorApprover`; the private state
is `%ProgramData%\ScriptureArmorApprover\State`. The runtime is administrator/
SYSTEM controlled; state belongs to the distinct virtual service SID. The
selected vault owner is an enabled local **standard** user in this preview.
Protected ancestors and reparse points are checked. Administrators/System
remain trusted OS authorities; no resistance to an administrator is claimed.

The public pipe grants only the selected owner's individual data/attribute/
read-security/synchronize rights, **not** FILE_CREATE_PIPE_INSTANCE, DACL or
ownership changes. It rejects remote clients and retains a first-instance
handle. The native client checks fixed SCM binary/account/Running PID against
GetNamedPipeServerProcessId before sending a code and after receiving a reply;
a SYNCHRONIZE-only held process handle prevents PID-reuse confusion.
Enrollment has a distinct administrator-only pipe. It is never callable from
the ordinary owner pipe or exposed as a same-user npm enrollment shortcut.

Existing `approver.json` retains the authenticator secret, consumed 30-second
step, failures and 15-minute lockout. ±1-step tolerance and strictly increasing
accepted counters are unchanged. Five bad string codes lock verification.
The ordinary interface remains ping/verify/witness; no export/reset/license
command. `bind` is recorded act context, **not** a transaction-signing TOTP.
Witness acknowledgements now require a real successful append hash, rather
than merely receiving bytes. License/entitlement behavior is unchanged.

The first correlated ping is sent only after the worker joins the broker's
kill-on-close Job Object. Until that ping, the worker launches no ACL-helper
child and touches no state. A broker death between Process.Start and Job
assignment may briefly leave a waiting Node process until inherited stdin
closes; native cleanup behavior still needs verification. There is no public
worker listener or same-user fallback in that window.

## What still blocks a production-ready installer

**No Windows runner/device is connected to this cloud task.** Windows SCM,
virtual-account token, native NTFS ACLs, pipe access/spoof resistance,
PowerShell 5.1 behavior, Job Object cleanup and enrollment have not executed.
The official Linux compiler and Linux PowerShell parser cannot establish them.
The CI fixture must run on an authorized disposable Windows runner and all
isolation/rollback checks must pass. Its minutes may count against the private
repository's Actions allowance; no free/unlimited-plan assumption is made.

The owner authorized the private `cloud/windows-native-approver-ci` branch and
its finite disposable Windows fixture. The workflow can run only on a push to
that exact branch, or its acknowledged manual trigger; no default-branch merge
is needed. No publishing, release, real-user enrollment or roommate-device
activation is part of that test. No production authenticator, password, signing key or private
vault key is needed; fixture enrollment uses synthetic state kept off logs.

See `windows/APPROVER-INSTALL.md` for exact reviewed administrator staging and
Plan/Install/Uninstall commands. A normal-user npm install can only install the
CLI/logon-task component; it cannot legitimately establish the independent
service-account boundary by itself. Native deployment remains a separately
consented administrator operation. Do not bypass organizational script policy.

Health separates vault liveness from approver availability. It reports protected
operations unavailable if the verified native broker is absent/untrusted/not
enrolled, and always labels this source preview's native release validation
`pending`. An enrolled ping is not proof of license entitlement, successful
unwrap, whole-device protection or production acceptance.

## Residual repository limits

The vault owner's identity keys and vault JavaScript remain readable/writable
by that same user. The existing standalone crypto path can bypass daemon
workflow; this installer does not move those keys/code across the account
boundary. Do not claim same-user tamper immunity or device-wide antivirus.
The supported claim is narrower: this approver's secret/replay/lockout/witness
state is designed to reside under a distinct native service principal, subject
to the still-required native acceptance tests. No licensing change is included.

## Primary references

- [Microsoft service accounts and virtual accounts](https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-service-accounts)
- [Named pipe security and access rights](https://learn.microsoft.com/windows/win32/ipc/named-pipe-security-and-access-rights)
- [GetNamedPipeServerProcessId](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid)
- [QueryServiceStatusEx](https://learn.microsoft.com/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex)
- [CreateNamedPipe flags](https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-createnamedpipew)
- [Node 24 loaded-library enumeration implementation](https://github.com/nodejs/node/blob/v24.10.0/src/debug_utils.cc)
- [PowerShell module paths](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_psmodulepath)
