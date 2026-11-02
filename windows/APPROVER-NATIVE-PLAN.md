# Windows approver boundary: implementation contract and native gate

**Implementation contract and still-required native acceptance plan.** The
SCM host/provisioner/worker/guarded client are now implemented in source and the
host cross-compiles reproducibly. No Windows service has run in this cloud
session. This document and mock tests do not establish native isolation; see
`../docs/windows-approver-gap.md` for current evidence and precise pending gate.

## What is feasible without another password or estate trust key

Use an ordinary own-process Windows SCM service named `ScriptureArmorApprover`,
running as its dedicated virtual account `NT SERVICE\ScriptureArmorApprover`.
Windows manages that local service identity; no account password or new remote
token needs to be requested from the owner. This still requires the device
owner's explicit authorization for an administrator to provision the service
and its protected files. It is not an action npm should silently take.
[Microsoft virtual-account guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts)
and [service access-right documentation](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Implemented fixed deployment contract (native verification pending):

| Item | Contract |
|---|---|
| SCM service | `ScriptureArmorApprover`, `Win32OwnProcess`, noninteractive |
| Service identity | `NT SERVICE\ScriptureArmorApprover` |
| Protected code | `%ProgramFiles%\ScriptureArmorApprover\` |
| Broker | `ScriptureArmorApprover.exe` (native C# `ServiceBase` executable) |
| Service runtime | Protected, reviewed `node.exe` >=24 plus `approverd.mjs` and `windows-approver-worker.mjs` |
| State | `%ProgramData%\ScriptureArmorApprover\State\` |
| Endpoint | `\\.\pipe\ScriptureArmorApprover-v1-<vault-owner-SID>` |
| Client | Administrator-protected helper, or reviewed native binding, verifying the SCM broker identity before sending data |

The code directory must be owned and writable only by administrators/SYSTEM
(TrustedInstaller ownership is acceptable). The service identity gets read and
execute access, not permission to rewrite its own code. The vault owner must
not be able to rewrite the broker, Node, worker, approval implementation,
configuration or any ancestor that can replace them. Reject reparse points.
Do not run a privileged/separate-account service from the user's writable npm
directory. The state directory must be private to the dedicated service
identity and SYSTEM, not to the vault user. Installation must preserve existing
state; uninstall must retain it by default. Updating code is a separately
authorized, hash-verified, atomic administrator operation.

## Pipe boundary: no new shared approval secret

The broker process itself must own the named-pipe listener, so the pipe server
PID can be matched to the fixed SCM service's PID. A client must use the local
SCM, require `Running` and `Win32OwnProcess`, retain a live process handle, open
the local pipe with Identification SQOS, and verify the pipe PID against the
still-running service **before writing a TOTP code**. A pending/stopped service,
unavailable process query, PID mismatch or access denial is a refusal—not a
fallback to a guessed endpoint. This is an OS-boundary authentication design,
not a new estate trust relationship. Native testing must establish the APIs'
actual behavior and handle-access requirements on the supported Windows build.
[QueryServiceStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex),
[GetNamedPipeServerProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid).

The pipe must be created with an explicit protected DACL, local-only rejection
(`PIPE_REJECT_REMOTE_CLIENTS`) and a retained first-instance handle
(`FILE_FLAG_FIRST_PIPE_INSTANCE`). Keep that handle throughout service lifetime
or reuse the instance without closing it; do not create a namespace gap between
requests. If another process already owns the name, startup fails closed.

Grant the vault owner's SID only the individual client data/attribute rights.
**Do not grant Win32 `FILE_GENERIC_WRITE` or `GENERIC_WRITE` as an ACL mask**:
it includes `FILE_CREATE_PIPE_INSTANCE` (bit `0x4`), permitting another server
instance. .NET `PipeAccessRights.ReadWrite` excludes that bit, but default
client constructors may request generic rights. Use the explicit-rights client
constructor or a carefully reviewed `CreateFile` binding; test the exact mask.
Never grant owner `WRITE_DAC`, `WRITE_OWNER`, delete, or create-instance rights.
SYSTEM and the service SID may have full control; unrelated users may not.
[Microsoft pipe security documentation](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights),
[CreateNamedPipe flags](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createnamedpipea),
[official .NET rights definitions](https://source.dot.net/System.IO.Pipes/System/IO/Pipes/PipeAccessRights.cs.html).

The read-only inspector can observe the DACL and PID match. It **cannot prove**
the original pipe creation flags; those require source review and native
negative tests. Remote pipe attempts must not cause a firewall change.

## Preserve the existing approval protocol

Keep the existing newline-JSON `ping`, `verify(code, bind)` and `witness(record)`
protocol, existing six-digit TOTP verification, one-use time-step counter,
five-failure/15-minute lockout and separate witness store. No shared user-readable
approval token, TOTP secret, bypass flag, owner exemption or license change.

The broker must use **one persistent Node worker** under its service token and
serialize state-changing requests through that worker. Do not spawn a worker
for each request or run parallel workers: `verifyCode` reads/modifies/writes
state synchronously under one event loop, so parallel processes would race the
replay counter and lockout. Apply explicit size, idle-time and connection
limits; accept one request per connection. Correlate each worker reply to the
request, and fail closed on worker timeout, EOF, malformed/extra output, crash
or unexpected restart. Never automatically retry a `verify` after uncertain
delivery: it may already have consumed the single-use code. `stdout` is protocol
only; diagnostics must never include codes, TOTP secrets or state contents.

Service stop must terminate/reap the worker, and an orphan worker must not keep
answering approvals. The worker must not inherit unnecessary handles or a
user-controlled `NODE_OPTIONS`, `NODE_PATH`, loader path or working directory.
Launch the exact protected Node executable with explicit arguments and a
minimal environment. No shell string, arbitrary worker path or package hook.

## Enrollment is a deliberate owner/admin step

The authenticator's TOTP seed must be created **inside the service identity's
private boundary**, not in the vault user's home or a world-readable temporary
file. An initial enrollment path needs a separate administrator-authenticated,
local-only bootstrap channel and must be disabled permanently after enrollment.
Only an explicitly approved owner/admin enrollment session may display the seed
once to the human for their authenticator; never send it through dot, the normal
vault RPC, logs, telemetry or an ordinary-user-readable file. Reject repeat
enrollment rather than overwrite state. An administrator deliberately resetting
the seed is a distinct destructive/security operation, not install/reinstall.

The present read-only harness does **not** enroll or consume a code. A running
service and a denied read handle cannot by themselves prove state was enrolled.
This enrollment path and its native review remain implementation blockers.

## Read-only native readiness inspection

After a separately reviewed broker implementation and owner-authorized admin
provisioning exist, run as the intended standard vault user:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\windows\inspect-approver.ps1
```

Existing script policy must permit execution. Do not add an ExecutionPolicy
bypass or change machine policy. Output is JSON with individual `passed`,
`failed` or `blocked` checks. Exit `1` means a detected unsafe/mismatched
configuration; exit `78` means readiness/integration is unestablished. The
harness intentionally never claims complete integration success. It only:

- detects Windows PowerShell 5.1, .NET Framework compiler availability and Node;
- queries the fixed service, account, binary, process state and service DACL;
- inspects protected code owners/DACLs and ancestors;
- attempts to **open** a read-capable state handle solely to test access, then
  immediately closes it; it never reads secret bytes;
- opens a metadata-only pipe handle, validates SCM/PID/DACL, sends and receives
  **no application bytes**, then closes it.

The interop probe uses `Add-Type` to compile fixed probe source in an ordinary
temporary location. It does not compile/install the broker. No service,
account, task, file ACL, firewall, registry, enrollment or witness mutation is
performed. If policy forbids the probe compilation, report blocked.

## Required native acceptance evidence before enabling Windows approvals

Use a consenting disposable Windows 10/11 VM with snapshot/recovery and separate
administrator, intended standard owner and unrelated standard-user sessions.
No credentials should be collected by the assistant. Obtain explicit approval
for the exact service/code/state/ACL provisioning and teardown before mutation.

1. Build the broker/helper/worker with the supported Windows .NET toolchain;
   establish reviewed source/binary hashes and compile with warnings treated
   as errors. The current cloud has no Windows compiler/PowerShell runtime.
2. Provision the fixed virtual-account service and protected runtime/state;
   verify no password was stored, no administrator/System execution fallback,
   no unrelated machine settings changed, and startup fails on bad ACL/code.
3. Enroll once in the owner-approved admin session. Verify the ordinary owner
   and unrelated user cannot read/overwrite state, witness, protected code or
   configuration. Verify reinstall/uninstall do not reset or delete enrollment.
4. Verify correct TOTP once, replay rejection, malformed/wrong code, five-error
   lockout, expiry and persistence across worker/service/OS restart. Exercise
   simultaneous requests proving one winner, not two approvals of one code.
5. Verify pipe squatting, owner attempts to create another pipe instance,
   PID mismatch/restart during connect, unrelated-user and remote attempts,
   namespace gaps and client impersonation all fail without exposing a code.
6. Verify truncated/oversized/multiple frames, idle/flood limits, worker death,
   malformed replies, unknown commands and uncertain delivery fail closed;
   no automatic verification replay and no surviving orphan worker.
7. Integrate the real vault owner gate, fresh-code approval, dual-step approval,
   witness integrity and an authorized sample wrap/unwrap round trip. Confirm
   failed/missing approver cannot turn health into approval success.
8. Verify interrupted install/update, failed startup, service collision,
   rollback, logon/reboot and uninstall. Preserve prior state and unrelated
   services; report any action requiring manual administrator recovery.

## Rejected shortcuts

- Same-user Scheduled Task or user-readable shared PSK for approval: the vault
  user could read the seed or forge the supposed independent authority.
- `LocalSystem`: unnecessary privilege; `LocalService`: shared identity lacks
  the intended dedicated-account boundary.
- Bare Node named pipes/default DACLs: not proof of private or authentic server.
- `sc create ... node.exe`: Node is not an SCM service executable.
- Arbitrary NSSM/WinSW binary download, new cloud secret, certificate trust
  installation, account-password collection or disabling security policy.
- Marking Linux/mock/static tests as Windows-native integration evidence.

The existing documented residual limitation remains: vault identity keys and
vault code are user-owned. Separating the approver prevents approval forgery;
it is not a claim that a malicious same-user process cannot bypass the vault
entirely. Do not expand this change into moving/rotating those identity keys.
