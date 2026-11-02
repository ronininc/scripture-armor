# Windows broker build evidence — 2026-11-02

**Cross-compilation passed; successful native Windows broker startup is NOT
verified.** This is an unsigned source-build artifact, not a published npm
release or permission to install on a user's device. The earlier binary was
compiled and exercised in an authorized disposable Windows CI fixture: the
standard-user token and failed-install rollback checks passed, but real broker
startup stopped before enrollment. The diagnostic/framing revision below has
not yet run on Windows. Local build/unit checks do not provision anything.

## Pinned toolchain and integrity

- Official Microsoft .NET SDK **10.0.403**, Linux x64, release metadata dated
  2026-10-25. Archive: [Microsoft SDK download](https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.403/dotnet-sdk-10.0.403-linux-x64.tar.gz).
  Downloaded size: **240,199,984 bytes**. SHA-512 was independently recomputed
  and matches the Microsoft release-metadata pin:

  ```text
  b7b3d8461cf98b07d2552ce9199702fa3ad010ac2671a5f8cd5136f7534e50f6855ba7bbb02b11494563f1d04156276a31cda1103b900e5eecd0d9473dc7b9c5
  ```

- Build-only NuGet references, restored from `https://api.nuget.org/v3/index.json`:

  | Package | Version | Raw archive SHA-512 |
  |---|---|---|
  | Microsoft.NETFramework.ReferenceAssemblies.net48 | 1.0.3 | `5d62a0c9e35a74d71341a215bd007c06b74236b11aafa7e8fdd7b539d41167d1c5cb48dc05268cf08579abae196a6a6c4a70bc0254ec002686654ba8170e3544` |
  | Microsoft.NETFramework.ReferenceAssemblies | 1.0.3 | `e3b8317b290696a380a32abdd9e75e71ddae68049769beb895024c34089f41262aeddf53e30984330b1293f013e34d854a83223ae1e2afe417186795da8dc148` |

  `dotnet nuget verify <archive> --all` returned exit **0** for both packages,
  verifying the Microsoft Corporation author signature and NuGet.org by
  Microsoft repository countersignature with their timestamps. Author
  certificate SHA-256:
  `AA12DA22A49BCE7D5C1AE64CC1F3D892F150DA76140F210ABD2CBFFCA2C18A27`.
  Repository certificate SHA-256:
  `5A2901D6ADA3D18260B9C6DFE2133C95D74B9EEF6AE0E5DC334C8454D1477DF4`.
  The SDK's certificate bundles were used; no certificate trust was added.
  These reference packages are not runtime dependencies to deploy.

## Exact local build setup

From the repository root, after the checksum-verified SDK was extracted to
`/tmp/scripture-dotnet-build/sdk`:

```bash
B=/tmp/scripture-dotnet-build
mkdir -p "$B/runtime" "$B/home/.local/share" "$B/config" "$B/cache"
chmod 700 "$B/runtime"
export HOME="$B/home" XDG_RUNTIME_DIR="$B/runtime"
export XDG_DATA_HOME="$B/home/.local/share" XDG_CONFIG_HOME="$B/config"
export XDG_CACHE_HOME="$B/cache" NUGET_HTTP_CACHE_PATH="$B/cache/nuget"
export DOTNET_CLI_HOME="$B/home" NUGET_PACKAGES="$B/nuget"
export DOTNET_GENERATE_ASPNET_CERTIFICATE=false
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
"$B/sdk/dotnet" build windows/approver-host/ScriptureArmorApprover.csproj \
  -c Release --nologo
"$B/sdk/dotnet" nuget verify \
  "$B/nuget/microsoft.netframework.referenceassemblies.net48/1.0.3/microsoft.netframework.referenceassemblies.net48.1.0.3.nupkg" --all
"$B/sdk/dotnet" nuget verify \
  "$B/nuget/microsoft.netframework.referenceassemblies/1.0.3/microsoft.netframework.referenceassemblies.1.0.3.nupkg" --all
sha256sum windows/approver-host/bin/Release/net48/ScriptureArmorApprover.exe
```

Compilation: **0 warnings, 0 errors**. A separate build from copied source and
project files under `/tmp/scripture-dotnet-build/repro` produced identical bytes
despite the different source path. Project pins deterministic compilation,
no debug symbols, fixed assembly versions, and no revision/repository-derived
metadata. Root `global.json` requires SDK 10.0.403 with roll-forward disabled.
The explicit `app.manifest` is the exact 479-byte manifest from the original
cross-build: `asInvoker`, `uiAccess="false"`, no requested elevation. Its SHA-256
is `11895b49ad26b76f03b72c0a1bc7dfbc587655e34cb4d6d5137729ff8e177f51`.
This prevents Windows MSBuild from selecting an OS-installed default manifest
while Linux selects Roslyn's built-in default. Git pins the manifest's LF bytes.
After making the manifest explicit, workspace and independent Git-checkout
builds (including an injected RepositoryUrl property) preserved the original pin.

Two initial Windows CI attempts compiled with **0 warnings, 0 errors**, but their
executable hash differed; the strict pin gate stopped both before provisioning.
The second confirmed SDK 10.0.403 and matching source bytes. LF/CRLF source and
Git-remote-only experiments did not change the Linux binary. The third Windows
CI build with the explicit manifest matched the original 42,496-byte executable
SHA-256 `3d8ec3783d2b8fa7e95e65a9391674ac06b04b5cf1fc0dcb9e1fc20a9180f1da`.
The pin was not widened or replaced to accept an unexplained artifact.

Diagnostic/framing executable: **43,520 bytes**, PE32+ x86-64 managed assembly, target
**.NET Framework 4.8**. SHA-256 for this source revision:

```text
67b51585fa42e9df88bfea93f9f2abaa519d88641b3a029eb63e8ae28e537d96
```

Both the workspace build and an independent-path build under
`/tmp/scripture-dotnet-build/repro` produced these identical bytes with
**0 warnings and 0 errors**. This hash change is attributable to the reviewed
startup-diagnostic and narrow incoming-framing source changes, not acceptance
of an unexplained Windows binary. The separately reviewed diagnostic-only
commit produced the same 43,520-byte size with SHA-256
`7ae9f37bdb8530856d838f4419c3a911f1395ddd7288e982c90bf3bfbbc45d46`;
that intermediate binary also reproduced across both Linux build paths. The
client pin must change only after source review of the final framing revision.

## Startup diagnostics

`OnStart` retains the existing boundary-check order and records one constant
stage immediately before each operation. A failure sets `ServiceBase.ExitCode`,
cleans up, and throws a fixed generic exception without retaining its cause.
No exception message, stack, path, request, seed, or private state is exported.
Microsoft's [ServiceBase reference source](https://github.com/microsoft/referencesource/blob/main/System.ServiceProcess/ServiceBase.cs)
preserves a nonzero exit code after an `OnStart` failure. Application-defined
errors use [reserved bit 29](https://learn.microsoft.com/en-us/windows/win32/debug/last-error-code).

Encoding is `0x20000000 | (stage << 24) | (category << 20) | nativeWin32`.
Stage is 1–10; category is 1–11; native code is 0–65535, with out-of-range
values set to zero rather than truncated. Reserved bits are zero. Native codes
come only from `Win32Exception` or a `FACILITY_WIN32` HRESULT. At most eight
type-initializer/reflection wrappers are unwrapped; their text is never read.

| Stage | Constant label |
|---|---|
| 1 | start-contract |
| 2 | configuration |
| 3 | service-identity |
| 4 | state-acl |
| 5 | process-dacl |
| 6 | owner-pipe |
| 7 | admin-pipe |
| 8 | worker-launch |
| 9 | worker-handshake |
| 10 | listener-launch |

Categories are access-denied, io, win32, invalid-data, timeout, canceled,
argument, invalid-operation, identity-unmapped, security, and other, numbered
1–11 in that order. The manager validates all reserved bits and ranges before
displaying these allowlisted labels; unknown formats remain unknown.

`startup-diagnostics.test.mjs`: **3 passed, 0 skipped**, including execution of
32 vectors against the actual extracted C# encoder using the pinned SDK.
The harness checks all stages/categories, bounds, HRESULT filtering, bounded
wrapper unwrapping, and absence of fixture exception text. Its cross-platform
test for the Windows-only identity exception uses an uninitialized CLR object
solely to test type classification; it does not call identity APIs. This is a
pure unit test, not SCM or Windows isolation evidence. Run with the build
environment above:

```bash
SA_TEST_DOTNET="$B/sdk/dotnet" node --test windows/approver-host/startup-diagnostics.test.mjs
```

## Incoming malformed-frame availability correction

[Microsoft's exception hierarchy](https://learn.microsoft.com/en-us/dotnet/api/system.io.invaliddataexception?view=netframework-4.7)
shows that `InvalidDataException` is not an `IOException`. Previously an oversized input
or extra frame rejected by `Framing.ReadLine` could therefore reach the broker's
unexpected-error shutdown branch. This was an owner-accessible availability
defect, not an approval bypass and not the cause of the pre-request startup
failure. The fix catches this type **only around the incoming client read**,
before JSON parsing or worker dispatch. Existing `finally` logic disconnects
that client and retains the first server instance. Internal/worker failures and
undrained kernel I/O still stop the broker; no permission or protocol limit is
relaxed, no request retried, and no malformed frame forwarded.

`framing.test.mjs`: **2 passed, 0 skipped**. The actual extracted production C#
framing code executes 12 memory-stream vectors: exact byte-limit acceptance,
split multibyte UTF-8, complete/incomplete oversized input, same-read extra
frames/trailing bytes, invalid UTF-8, incomplete/empty EOF, and refusal to write
an oversized internal reply. A fail-fast stub forbids native cancellation calls
in this pure harness. Static checks additionally require the catch to remain
local and the worker/undrained-I/O fatal paths and final disconnect unchanged.
These are not native pipe cancellation/reuse or Windows service-health tests.

```bash
SA_TEST_DOTNET="$B/sdk/dotnet" node --test windows/approver-host/framing.test.mjs
```

`bin/` and `obj/` are ignored by Git and npm. Any separately supplied executable
must match the reviewed source-build pin. The generated `.exe.config` is not
part of the fixed deployment; no custom CLR binding configuration is supplied.
Without a `supportedRuntime` override, .NET uses the runtime recorded at build
time. [Microsoft runtime-selection documentation](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/supportedruntime-element).

## Remaining native gate

These builds do not establish successful SCM startup, virtual-account token
identity, standard-user ACL enforcement, local pipe flags, exact-rights client access,
retained-instance cancellation/reuse, real PID spoof resistance, enrollment,
TOTP replay/lockout across restart, or successful-service uninstall on Windows.
The earlier native failed-install rollback fixture passed, but it did not prove
the failing worker was reached: the normal broker also stopped during startup.
The new exit-code propagation and its root-cause signal remain to be verified
on Windows; no enrollment has occurred in the failing startup path.
Independent source review is useful but is not a replacement for those tests.

The worker starts with `Process.Start` before `AssignProcessToJobObject`.
After assignment, the retained kill-on-close job contains the worker. There is
a narrow startup crash window before assignment where immediate child cleanup
is not guaranteed. The worker delays its boundary helper and all state work until the first
correlated ping; EOF before that ping exits without descendants or state work.
The broker sends no worker request before assignment, owns
all public pipes itself, and exposes no approvals from an orphan worker.
Native tests must verify EOF exit and descendant cleanup; do not claim perfect
crash containment during that pre-assignment window. Replacing this launcher
with native suspended/creation-attribute job assignment requires separate review.

The service gives the configured owner **SYNCHRONIZE only** on its process so
the client can retain a live process handle, not memory/thread/query access.
Keeping that handle prevents PID reuse until it is closed.
[Microsoft process identifier lifetime](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_information).
Pipe I/O cancellation explicitly waits for the original I/O completion before
reusing the retained first instance; an undrained operation stops the broker.
[Microsoft CancelIoEx completion requirements](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex).
