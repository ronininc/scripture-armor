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

## External entry point: `lb-host.mjs`, interface `scripture-armor.lb-host/2` (2026-11-17)

Kingmaker (or any other app) calls Armor's LB only through `lb-host.mjs` in the installed Armor tree or bundle,
preferably as a **separate process** (the CLI), because that is where the entitlement boundary is enforceable. `/1`
is gone: `/2` adds the paid-capability boundary and the event stream. A breaking change bumps the trailing number.

Owner decisions applied (binding): LB is Scripture Armor's own coordinated cybersecurity runtime; Docker was a test
environment, never a dependency. Armor ($99/month) is the paid product; Kingmaker (free) may use LB only while the
install is entitled to Armor, and the check happens **inside Armor**. There is no Kingmaker paywall. A lapse never
disables vault/firewall protection that is already running; the LB gate reads/writes none of their state except the
shared clock high-water mark (`trust-state.json`, owned by `firewall/trust.mjs`).

### Order of checks (every run, before any process starts)

1. **Entitlement** — `lb-entitlement.mjs checkLbEntitlement({ profileDir })`, using Armor's own offline verifier
   `firewall/trust.mjs verifyReceipt`: a server-signed `entitlement-receipt` envelope (Ed25519, canonical JSON), the
   **pinned** issuer key set from `lb-trust-anchor.mjs` (= `firewall/signing.mjs PRODUCTION_ISSUER_KEYSET`), mode
   `production` (refuses test key sets), bound to **this install's device key fingerprint**
   (`<profileDir>/device-key/device-ed25519.pem`, read-only — LB never mints a key), freshness per the existing rules
   (notBefore/expiresAt ±5 min, clock high-water mark, signed revocation list + minimum receipt epoch). `profileDir`
   defaults to `<identityDir>/firewall` (the firewall's profile). Inputs a caller controls: only which profile dir.
   **Production today:** no production issuer key has been provisioned, so every check returns
   `issuer-key-not-provisioned` and LB is refused. That is the honest state until a release pass pins the real key.
   `entitlement-client.mjs` (online) is not used at this boundary. *Update 1.2.4 (08c4579):* it no longer trusts
   unsigned JSON either. It accepts only the signed, install-bound receipt envelope and refuses the unsigned
   `ronin.armor-entitlement/v1` answer.
2. **Scope** — `lb-scope.mjs`: a record `scripture-armor.lb-scope/1` signed by this install's device key (kind
   `lb-scope`), with `targets` (exact origins), `addresses`, `allowNonLoopback`, `purpose`, `approvedBy`,
   `approvedAt`, `expiresAt` (required). Stored in `<profileDir>/lb-scopes/<scopeId>.json`; callers name a `scopeId`.
   Loopback only unless `allowNonLoopback` **and** the address is listed. Hostnames are resolved and every answer must
   pass; curl gets the answer pinned with `--resolve`. Re-checked mid-run: every redirect hop (the engine follows
   in-scope redirects itself, max 3; curl never follows), every host/IP nuclei reports (an out-of-scope one kills the
   tool and aborts the run), and expiry before each step. A "business verification" (or any ownership evidence) is
   recorded as context only and **never widens scope**.
3. **Toolkit** — `lb-toolkit.mjs` (packaged, verified in place; or dev, labelled NOT packaged). Packaged nuclei
   templates must be inside `littlebrother/templates/`. Each run gets a throwaway `HOME`.

### API (in-process, `import` from the installed Armor's `lb-host.mjs`)

| Export | Contract |
|---|---|
| `LB_HOST_INTERFACE` | `'scripture-armor.lb-host/2'` |
| `describeLbHost()` | Read-only: interface, capability `scripture-armor.little-brother`, entitlement/scope/run schemas, CLI forms. |
| `checkLbAccess({ identityDir })` | Promise of `{ interface, schema:'scripture-armor.lb-entitlement/1', capability, allowed, state, kind, reason, lapsePolicy, expiresAt, plan, notice, trustAnchor, protectionUnaffected:true }`. `state`: `valid`, `lapsed`, `revoked`, `invalid`, `none`, `no-device-key`, `device-key-in-vault`, `clock-back`, `not-yet-valid`, `issuer-key-not-provisioned`, `unavailable`. `kind`: `current`, `lapse`, `security-revocation`, `unverifiable`. Show `notice` to the user. |
| `runLbAssessment({ identityDir, scopeId, plan, onEvent?, signal? })` | Promise of the report `scripture-armor.lb-report/2` `{ interface, runId, status, refusal?, entitlement, scope, toolkit, steps[], findings[] }`. `status`: `completed`, `incomplete`, `cancelled`, `aborted`, `refused`. `plan`: 1-50 steps `{ adapter:'http-probe', target:<origin>, path? }` or `{ adapter:'nuclei', target, template:<absolute path inside the bundle's littlebrother/templates/> }`. `signal` (AbortSignal) cancels and kills the running tool. |
| `approveLbScope({ identityDir, targets, purpose, approvedBy, expiresAt, allowNonLoopback?, addresses? })` | Armor's own approval act (dashboard). Signs + stores; returns `{ scopeId, scope }`. Not for Kingmaker to call on the user's behalf. |
| `createHostLittleBrother({ identityDir, … })` / `enrichFindings` | As in /1, but a **wired** bridge checks entitlement on every `lookup()`/`enrichScanRecord()`; refused lookups return `armor-entitlement-required: <state> — <notice>`; `entitlement()` returns the `checkLbAccess` view. |

### CLI (out of process — the recommended Kingmaker path)

```
node lb-host.mjs describe
node lb-host.mjs access --identity-dir <abs dir>                         # one JSON line, checkLbAccess view
node lb-host.mjs run --identity-dir <abs dir> --scope-id <id> --plan <file|->   # NDJSON events on stdout
node lb-host.mjs approve-scope --identity-dir <abs dir> --target <origin> … --purpose <text> \
     --approved-by <name> --expires-in-hours <n> [--allow-non-loopback --address <ip> …]  # interactive TTY only
```

Exit codes: `0` completed/allowed · `1` run incomplete/aborted/cancelled · `2` usage/plan · `3` entitlement refused ·
`4` scope refused · `5` unsafe launch. Every command except `describe` refuses to run when Node was started with
module-loading/debugger flags in argv or `NODE_OPTIONS` (`--import`, `--require`/`-r`, `--loader`,
`--experimental-loader`, `--inspect*`, `--conditions`, `--env-file`, …): those are how a launcher could swap the trust
anchor. SIGTERM/SIGINT cancel a run. Unknown flags/env (e.g. `--skip-entitlement`) are ignored, never honoured.

### Event stream `scripture-armor.lb-events/1`

Every event: `{ schema, runId, seq (1…n), at (ISO), type, … }`. Types:

| type | fields |
|---|---|
| `start` | `stepsTotal`, `plan[{step,adapter,target}]`, `entitlement` (checkLbAccess view), `scope {scopeId,targets,allowNonLoopback,purpose,approvedBy,expiresAt}`, `toolkit {mode,status,platform,packaged,label}` — emitted only after entitlement + scope passed |
| `progress` | `phase` (`step-start`, `step-end`, `tool-stats`, `redirect`, `scope-refused`), `step`, `stepsTotal`, `stepsCompleted`, `findingsSoFar`; `step-end` adds `status`, `reason?`, `outputLines`, `outputLinesEmitted`; `tool-stats` adds `tool` and `counts {requests,total,matched,errors,hosts,templates}` exactly as the tool reported them |
| `output` | `step`, `tool`, `stream`, `line` (≤2000 chars; ≤200 lines per step, truncation visible in `step-end`) |
| `finding` | `step`, `finding {tool,target,severity,title,detail}` |
| `error` | `stage` (`entitlement`, `scope`, `plan`, `scope-mid-run`, `internal`), `code`, `message` |
| `done` | `status`, `stepsTotal`, `stepsCompleted`, `findings` (count), `durationMs` — always last |

No event carries a percentage. True progress = `stepsCompleted/stepsTotal` plus the tool's own `requests/total`.
A refused run emits exactly `error` then `done {status:'refused'}`.

### Lapse policy (named switch) and the ambiguity

`lb-trust-anchor.mjs` `LB_LAPSE_POLICY = 'refuse-new-assessments'` (other value: `'allow-new-assessments'`). It
governs only a **lapsed** (expired, not revoked) receipt starting a **new** LB run or lookup. Revoked, invalid,
unverifiable and missing entitlements are always refused. A run that started entitled finishes.

Ambiguity (reported, not resolved): `product.json` says "A lapse locks improvements only, never the service" and
`README.md` says "if a membership lapses, the version you already hold keeps working in full; only future upgrades
stop." Neither says whether LB assessments are "the service" / "the version you hold" (→ allow) or a paid capability a
lapsed member may no longer newly access (→ refuse). The README wording leans toward allow. The conservative value
is shipped; changing it is a one-line owner decision in `lb-trust-anchor.mjs`.

### Toolkit catalog and packaging

- `littlebrother/toolkit.json` is the **source catalog** (`kind:'catalog'`, schema `scripture-armor.lb-toolkit/1`):
  per tool name, version, licence + licence source (path, sha256), notices, adapter (`native` first), `linuxOnly`,
  source/provenance, and per platform (`darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64`, `win32-x64`) one of
  `local-build` / `upstream-release` (localPath, sha256, size, provenance), `system-runtime-not-shippable`, `missing`.
  A bundle carrying only the catalog reports the toolkit `absent`.
- `node lb-assemble-toolkit.mjs --out <new dir> [--platform p] [--templates <vetted dir>]` builds the per-platform
  toolkit directory (`kind:'platform'` manifest, `bin/<platform>/`, `licenses/`, `ASSEMBLY.json`) from local pinned
  files only, for `build-standalone.mjs --lb-toolkit <dir>`. No downloads/installs/signing; system binaries are never
  copied.
- nuclei 3.11.1 darwin-arm64: the local **Homebrew bottle** (`/opt/homebrew/Cellar/nuclei/3.11.1/bin/nuclei`, sha256
  `3447153a…659572`, MIT, ad-hoc signed). **Not an upstream ProjectDiscovery release artefact.** Its Go-module notices
  (MPL-2.0 modules among them) are missing.
- curl: `/usr/bin/curl` is an Apple system binary (`com.apple.curl`): never shipped. Options: run the platform curl at
  runtime (needs a `platform-system` entry the packaged verifier does not support yet) or ship a separately licensed
  build (curl licence + TLS library + zlib licences).
- No catalogued tool is Linux-only. `lb-container-fallback.mjs` is the explicit opt-in **MANAGED ISOLATED LINUX
  FALLBACK — NOT NATIVE** (linuxOnly tools only, digest-pinned image, scope-checked, locked-down argv). It builds
  plans only; no test ran a container.

### Packaging requirement (owned by the packaging work, not done here)

*Update 1.2.4: done.* `build-standalone.mjs` now ships these modules and the firewall runtime, and requires them in
release builds. The text below is kept as the original record.

`build-standalone.mjs` `SOURCE_COMPONENTS` must add `lb-entitlement.mjs`, `lb-scope.mjs`, `lb-trust-anchor.mjs`,
`lb-container-fallback.mjs`, and `firewall/signing.mjs`, `firewall/trust.mjs`, `firewall/profile-store.mjs` (or the
`firewall` directory). Until then a built bundle **fails closed**: `lb-host.mjs` loads the boundary lazily, so the
dashboard still opens, and every LB access/run/lookup is refused with `lb-boundary-missing` (tested);
`lb-engine.mjs` cannot be imported at all. `package.json` `files` already lists them.

### Residual risks

- The device key is a 0600 file (firewall's documented production gap): a same-user process that reads it can sign
  scope records and present this install's receipt. Hardware-backed keys are the fix.
- Vault-held device keys (`MOVED-TO-VAULT.json`) are refused by name (`device-key-in-vault`) rather than trusting a
  caller-supplied fingerprint; LB needs a read path to the vault's public device-key record.
- In-process callers can import any Armor JS file (including `littlebrother-integration.mjs`, the governed module, or
  the binaries) — the enforceable boundary is the CLI process and Armor's own entry points.
- Entitlement is checked at run start, not per step.
- Hash-then-exec TOCTOU on tool binaries (unchanged).

Tests (2026-11-17, one file at a time, 127.0.0.1 fixtures only): `lb-entitlement` 6, `lb-scope` 5, `lb-events` 3,
`lb-host-cli` 5, `lb-assemble` 6, `lb-engine` 3, `lb-toolkit` 8, `lb-wiring` 8, `lb-module` 9 — all pass, 0 skipped.
Tests use a TEST issuer pinned through `test/lb-test-trust.mjs` (node:module hooks; NOT PRODUCTION).
