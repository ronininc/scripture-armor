# Windows approver verification checkpoint — 2026-11-02

**Native isolation/provisioning has not run at this checkpoint.** The owner
authorized private-branch publication and finite Windows CI on 2026-11-02. The
exact auto-run branch is `cloud/windows-native-approver-ci`; the parent task owns
publication/monitoring. Nothing here is a Windows-native pass, full vault-unwrap
certification, or device-protection claim.

The [first authorized Windows run](https://github.com/ronininc/scripture-armor/actions/runs/41464322932)
compiled the actual broker with zero warnings/errors, then correctly stopped on
binary-pin mismatch **before any fixture provisioning**. The
[second authorized run](https://github.com/ronininc/scripture-armor/actions/runs/41465244331)
selected exact SDK 10.0.403 and matched the reviewed source hash, but still
stopped at that gate. Its 42,496-byte executable had SHA-256
`9d94279087462992d2e887bccf8a295462db72c4104e4f722e0023b60156da76`.
Generated assembly metadata/compiler/reference inputs are being compared to
explain the difference; the reviewed binary pin is not weakened or blindly
replaced to make the test pass.

## Checks actually completed in the Linux workspace

- `npm run test:windows-native-source`: **92 passed, 0 failed, 3 skipped**
  (93 tests). The skips are explicitly native Windows PowerShell parser checks.
- Official Microsoft PowerShell **7.6.9** parsed all four source `.ps1` files:
  `manage-task`, `manage-approver`, `inspect-approver`, and
  `test-approver-integration`. It also parsed the actual exported
  `WINDOWS_ACL_SCRIPT`, `CLIENT_PREFLIGHT_SCRIPT`, and `WORKER_BOUNDARY_SCRIPT`.
  Scripts were parsed, **not run**. This is not PowerShell 5.1 runtime validation.
- The integration fixture's `BoundaryProbe` and `EnvironmentTrap` inline C#
  compiled under that local runtime; their native functions were **not executed**.
- Its pure TOTP helper passed three public RFC 6238-derived six-digit vectors
  (counters 1, 37037036, 66666666). Pure Windows argument-quoting vectors passed.
- Workflow YAML structure and source contracts passed. Manual review found no
  PowerShell 7-only operator/parallel/JSON-hashtable syntax in the source scripts;
  actual .NET Framework/PowerShell 5.1 behavior remains a Windows test requirement.

Parser dependency: [official Microsoft release v7.6.9](https://github.com/PowerShell/PowerShell/releases/tag/v7.6.9),
`powershell-7.6.9-linux-x64.tar.gz`, 73,399,520 bytes. SHA-256 verified against the
[official GitHub release API asset digest](https://api.github.com/repos/PowerShell/PowerShell/releases/latest):

```text
1da6d6d6035d651f20e70ddee7c4c15ac6ab8b9fb40ee92240d91263f28a884b
```

The tool was extracted only under workspace `official-tools`; no system install,
global PATH change, credentials, or machine configuration was required. Local
evidence (not remote CI logs):

```text
/workspace/scratch/94f979a2b054/scripture-armor-verification/native-source-tests.log
/workspace/scratch/94f979a2b054/scripture-armor-verification/native-source-powershell-parse.log
```

The parser log records UTC time and each checked script's SHA-256. These absolute
paths identify this cloud workspace only, not files on anyone's Windows computer.

## What the authorized native workflow must establish

`.github/workflows/windows-approver.yml` runs only for an exact
`cloud/windows-native-approver-ci` push or an acknowledged manual dispatch, and
only in a private repository. It is 25-minute bounded, `contents: read`, with
immutable verified official action pins. It uses Node 24.22.1 and .NET SDK
10.0.403. `global.json` disables SDK roll-forward; the workflow checks the exact
already-installed SDK and fails if absent. No SDK installation action or
execution-policy override is used. The earlier `setup-dotnet` action was removed
after its implementation was observed to invoke an execution-policy override.
Source/compiled hashes and selected SDK are logged, never enrollment material.
It refuses missing source/build
or a compiled broker whose hash differs from the reviewed adapter pin **before
provisioning**. It uploads no artifacts and has no secrets, publish or release
step. Private Windows minutes may consume included usage or incur account costs.
GitHub requires manual dispatch workflows to be registered on the default branch
before dispatching a chosen branch. Rather than silently merge, the owner
explicitly authorized the exact single-branch push trigger above. No
default-branch change or broader automatic trigger is authorized. See
[GitHub's manual-run requirements](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).

`test-approver-integration.ps1` requires the explicit disposable-VM fixture
acknowledgement. It creates a unique temporary **standard-user** account, runs
owner clients under that actual token, and installs the actual separate virtual
SCM account. The temporary account password stays in memory; seed/codes are
transmitted only through memory/stdin and never logged. The real service
intentionally persists its synthetic seed in protected fixture state until
test teardown, exactly as the production protocol requires.
Required assertions include:

- Real failed-worker startup rollback; install/status and retained, idempotent
  uninstall; unrelated sentinel retained; exact fixture-only final cleanup.
- Owner cannot enroll, access the admin pipe, acquire pipe-create rights, read
  state/witness, modify protected code, delete protected children, stop the SCM
  service or read service-process memory. Minimal SYNCHRONIZE access works.
- Administrator-only enrollment once; wrong/missing/malformed codes refused;
  genuine synthetic human code accepted once; replay counter and lockout survive
  actual service restarts; independent witness hash validates.
- Idle pipe timeout preserves the live broker; wrong SID and malformed object
  fields fail safely. Killing only the held, verified fixture worker makes the
  next request fail and the service leave its healthy-looking Running state.
- The actual Node adapter authenticates the real service despite poisoned
  `ProgramFiles`, `SystemRoot`, `WINDIR` and `PATH`; trap helpers never execute.
  An unsupported/refusing adapter is a **failing integration gap**, not a pass.

This fixture is **not** an installer command for a roommate's computer. Product
uninstall retains runtime and all approval state. Only separately authorized
disposable-test teardown deletes fixture-owned state after retention is checked.
It covers the **approver SCM lifecycle**, not yet the per-user vault's actual
Scheduled Task install/status/uninstall lifecycle. That task deliberately uses
`Interactive` logon and `Limited` run level; a standard-user process created by
`CreateProcessWithLogonW` does not establish that a genuine interactive desktop
logon is present for Task Scheduler. No successful vault task launch, logon
restart, or vault unwrap is inferred from these approver checks. Production task
logon type must not be changed or a password stored merely to make CI pass.
The CI-source subtask has not pushed or dispatched a workflow. Check the parent
task's actual run evidence for any subsequent publication or Windows results.
