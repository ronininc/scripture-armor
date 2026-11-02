# Windows broker build evidence — 2026-11-02

**Cross-compilation passed; native Windows execution is NOT verified.** This is
an unsigned source-build artifact, not a published npm release or permission to
install a service. No service, account, enrollment, or device activation was
performed by these checks.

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
builds (including an injected RepositoryUrl property) still match the pin below.

Two initial Windows CI attempts compiled with **0 warnings, 0 errors**, but their
executable hash differed; the strict pin gate stopped both before provisioning.
The second confirmed SDK 10.0.403 and matching source bytes. LF/CRLF source and
Git-remote-only experiments did not change the Linux binary. Windows verification
of the explicit-manifest correction is pending; the original executable pin was
not widened or replaced to accept an unexplained artifact.

Final executable: **42,496 bytes**, PE32+ x86-64 managed assembly, target
**.NET Framework 4.8**. SHA-256 for this source revision:

```text
3d8ec3783d2b8fa7e95e65a9391674ac06b04b5cf1fc0dcb9e1fc20a9180f1da
```

`bin/` and `obj/` are ignored by Git and npm. Any separately supplied executable
must match the reviewed source-build pin. The generated `.exe.config` is not
part of the fixed deployment; no custom CLR binding configuration is supplied.
Without a `supportedRuntime` override, .NET uses the runtime recorded at build
time. [Microsoft runtime-selection documentation](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/supportedruntime-element).

## Remaining native gate

These builds do not establish SCM startup, virtual-account token identity,
standard-user ACL enforcement, local pipe flags, exact-rights client access,
retained-instance cancellation/reuse, real PID spoof resistance, enrollment,
TOTP replay/lockout across restart, or safe uninstall/rollback on Windows.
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
