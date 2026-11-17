# Little Brother — ownership record (2026-11-16)

Owner decision (binding): Scripture Armor is the single owner of its vault, firewall and
Little Brother (LB). Kingmaker stops bundling its own copies and calls the installed Armor
capability. Armor's standalone native LB toolkit (`lb-toolkit.mjs`, `lb-engine.mjs`, from
7525fd5, an ancestor of this branch) is kept unchanged.

## What Armor had before this change

- `littlebrother-integration.mjs` — the bridge (governance wrapper, public methods only).
- `lb-host.mjs` — host wiring (env-named module, local-file transport, identity-dir audit log).
- `lb-toolkit.mjs` / `lb-engine.mjs` — the native-binary toolkit and its engine (separate concern:
  manifest-pinned binaries such as curl/nuclei; no overlap with the governed JS module).
- NOT the governed LB module itself. No copy existed in any Armor branch (`git log --all -S
  createLittleBrother` finds only the bridge). `test/lb-wiring.test.mjs` pointed at
  `<repo>/stack/littlebrother/lib/littlebrother.mjs`, a Kingmaker-repo path, so 3 tests failed.

## Source

Kingmaker repo `~/Documents/Codex/2026-11-16/kingmaker-local-brain` (read-only; HEAD e810d43,
last commit touching `stack/littlebrother/`: b44cea4). The Armor copy was produced by running
that tree's own `stack/littlebrother/build-solomon.mjs` into a scratch directory (it reads the
source and writes only to the output dir; its forbidden-reference scan passed), then copying.

## Moved / merged into Armor (canonical location: `scripture-armor/littlebrother/`)

| Kingmaker file (stack/littlebrother/) | sha256 at source | Armor file | sha256 in Armor | Change |
|---|---|---|---|---|
| `lib/audit-log.mjs` | `eb518d5008d1d0159f2ab7a4f68fca16e9f7bafb7c493cca755646651b2863bf` | `littlebrother/lib/audit-log.mjs` | same | none |
| `lib/methods-public.mjs` | `c626f79d9f2957c1e444f834f8c9baf427ee34e384a7358a4f4ac38dc49073c9` | `littlebrother/lib/methods-public.mjs` | same | none |
| `lib/littlebrother.mjs` | `7e28a6f11dec8f2386dc860cf4858d9e4ad067bdbd143b131ce51730e4363ccf` | `littlebrother/lib/littlebrother.mjs` | `b75e08613ed8c8c2fd792342179f635fd3a090cad6c742f9cfb5b8730b6fe928` | Solomon cut (build-solomon output sha `cf16f84d…1cab`), then the two Armor edits below |
| `boundary-spec.md` | `dbd574447ece9f7603260473f105ce8ae5d234a0d83e8820340006964e266e36` | `littlebrother/boundary-spec.md` | same | none (the law the module implements) |

Armor edits to `littlebrother.mjs` (both after the Solomon cut):
1. Provenance header comment.
2. **Defect fix:** the Kingmaker copy defaulted the audit log to `../audit/littlebrother-audit.jsonl`
   beside the module. Inside Armor that is the installed, signed app bundle, so a caller that
   omitted `auditPath` would write into the bundle. Armor's copy now refuses without
   `auditPath`/`auditLog`. `lb-host.mjs` always passes `<identityDir>/littlebrother-audit.jsonl`,
   so the product path is unchanged. Tested in `test/lb-module.test.mjs`.

The module ships: `littlebrother` is in `build-standalone.mjs` SOURCE_COMPONENTS and `package.json`
files. In the bundle it sits at `littlebrother/lib/`, beside the native toolkit's
`littlebrother/{toolkit.json,bin,licenses,templates}` without overlapping it.

## Not moved, and why

| Kingmaker file | sha256 at source | Why not moved |
|---|---|---|
| `lib/methods-full.mjs` | `22faf72c83eda67c8c3bc92249d86224b716776dff15fee8e9922dd199f10ce1` | Full-only, tap-gated set (phone/person/breach). The boundary spec requires it to be physically absent from the Solomon/public build; Armor runs mode `solomon` only and its bridge refuses full methods. **Unresolved owner question:** if Kingmaker stops bundling LB, its tap-gated full set has no home in Armor without breaking the boundary law. Kingmaker must keep this file (or the owner must rule otherwise). |
| `build-solomon.mjs` | `fad34dd68ba3f34fc3def1355b3d50fe8910657252db6dcf6b46ee1a62dbafe9` | Build tool that produces the cut from the full source. Armor holds only the already-cut output, so there is nothing for it to cut; its boundary scan is ported as a test instead. |
| `descriptor.json` | `5cf1933cd9a41c4b3e9a06ca6988f47e081487201f3a6520f3ca315172f4aa30` | Kingmaker stack registration (Kingmaker payload paths, Kingmaker install status). Not meaningful in Armor. Its facts (own code, clean-room, GPL upstream ideas-only) are recorded here. |
| `tests/run-tests.mjs` | `30febbfe2d6c6f6a10ce455d9c1e8cca4ba20578f5c39b2efa58c5a905afe998` | Not copied as-is: 5 of its 13 checks exercise the full set, and most others construct in kingmaker mode, which the Armor copy refuses. Its mode-independent and Solomon checks (public evidence record, full methods absent, bundle boundary scan, audit logging and tamper detection, no-network, local-only email check, CSAM abort, fail-closed) are ported to `test/lb-module.test.mjs`, plus a check that kingmaker mode is refused. |

Licence: Ronin Inc own code (clean-room from `boundary-spec.md`; the GPL-3.0 upstream
LittleBrother by N0rz3 was ideas-only, never read, never copied — per the Kingmaker descriptor).

## External entry point: `lb-host.mjs`, interface `scripture-armor.lb-host/1`

Kingmaker (or any other app) calls Armor's LB only through `lb-host.mjs` in the installed Armor
tree or bundle. A breaking change bumps the trailing number. Every object it hands out carries the version.

| Export | Contract |
|---|---|
| `LB_HOST_INTERFACE` | `'scripture-armor.lb-host/1'` |
| `LB_PUBLIC_METHODS` | `['usernameLookup','ipLookup','domainLookup','webRecon','emailFormatCheck']` |
| `armorLbModulePath()` | Absolute path of Armor's canonical module (`littlebrother/lib/littlebrother.mjs`). |
| `describeLbHost({ env })` | Read-only. `{ interface, integration: 'armor-lb-integration/1', canonicalModule, canonicalModulePresent, configuredModule, build: 'solomon', publicMethods, nativeToolkit: { schema: 'scripture-armor.lb-toolkit/1', manifest: 'littlebrother/toolkit.json', entry: 'lb-engine.mjs#createPackagedLbEngine' } }` |
| `createHostLittleBrother({ identityDir, env?, transport?, lbModulePath? })` | Promise of a frozen bridge `{ wired, version: 'armor-lb-integration/1', hostInterface, methods?, lookup(method, input), enrichScanRecord(record), verifyAudit() }`. Module from `lbModulePath`, else `SCRIPTURE_ARMOR_LB_MODULE`, else unwired (named refusals, no audit file). Audit log `<identityDir>/littlebrother-audit.jsonl`; default transport is the local-file dataset `<identityDir>/littlebrother-transport.json`. Rejects if the module's factory throws (e.g. tampered audit chain). Full (tap-gated) methods are always refused. |
| `enrichFindings(lb, findings)` | Never throws. `null` or `{ wired, results, findings, audit, hostInterface }`. |
| `lbAuditPath(dir)`, `lbTransportDataPath(dir)`, `createLocalFileTransport(file)` | As named. |
| CLI `node lb-host.mjs describe` | One JSON line = `describeLbHost()`. Any other argument exits 2. |

Native tools (curl/nuclei runs against an explicit authorization) are a separate entry:
`lb-engine.mjs#createPackagedLbEngine({ bundleRoot, authorization })`, report schema
`scripture-armor.lb-report/1`.

Tests: `test/lb-wiring.test.mjs` (7), `test/lb-module.test.mjs` (9).
