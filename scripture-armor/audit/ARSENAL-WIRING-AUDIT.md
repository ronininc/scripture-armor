# Arsenal audit (post-wiring)
Total: 274

| Category | Count | Meaning |
|---|---:|---|
| a-templated | 10 | Runnable + templated (real run when target kind matches) |
| b-entry-no-template | 44 | Entry resolves but NO run template (inventory/--help only) |
| c-entry-unresolved | 70 | Entry unresolved / misnamed |
| f-needs-build | 60 | Source-only; needs build (Makefile/CMake/Go/Cargo) |
| g-no-path | 84 | No toolPath (native/internal stage tools) |
| g-not-runnable | 6 | Explicitly not runnable (reason recorded) |

## a-templated (will real-run)
- colosseum-a-002 — ATT&CK Surface Scanner (Ronin)
- colosseum-d-022 — Minidump Detector (Ronin)
- colosseum-f-001 — Clairvoyance
- colosseum-f-004 — GraphQL-Cop
- colosseum-f-007 — Arjun
- colosseum-f-008 — Commix
- colosseum-f-013 — SSTImap
- colosseum-f-024 — git-dumper
- colosseum-f-033 — .NET Deserialization Detector (Ronin)
- colosseum-j-013 — dnsrecon

## g-not-runnable
- colosseum-a-005 — Ghostwriter: Ghostwriter is a red-team reporting server, not a scanner. Its prebuilt CLI binaries are excluded and never signed.
- colosseum-d-024 — lsassy: Windows/lab-only stub: lsassy dumps LSASS on remote Windows hosts. Its embedded dump binaries are excluded from the bundle; it never runs from Scripture Armor.
- colosseum-f-002 — InQL: InQL ships as a Burp Suite / Gradle extension in this tree (no CLI entry). Not runnable from Scripture Armor.
- colosseum-j-009 — ike-scan: ike-scan is C source that must be compiled before it can run; no prebuilt binary ships in the arsenal (macOS).
- colosseum-j-010 — onesixtyone: onesixtyone is C source that must be compiled before it can run; no prebuilt binary ships in the arsenal (macOS).
- colosseum-a-002-invoke-atomicredteam — Invoke-AtomicRedTeam: Invoke-AtomicRedTeam executes ATT&CK tests on the host; replaced by the boxed Ronin ATT&CK Surface Scanner (colosseum-a-002).

## Deps: none bundled this PR (disk <1 GiB). Python URL tools marked needs-runtime at run time when import fails.