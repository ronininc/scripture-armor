# Bug hunt project: local Gitleaks pilot

Gitleaks is built locally from the Black Hat Quantum room. It scans local files
for secrets. It only reads the target folder. It makes no network requests in
normal use. Do not pass `--diagnostics http`.

## Where it is

| Item | Path |
|---|---|
| Binary | `tools/blackhat-gitleaks/bin/gitleaks` |
| Version | `v8.28.0` (palace commit `7d4700e`) |
| Source room | `black-hat-quantum/colosseum-g/colosseum-g-002-gitleaks/` |
| Upstream | `github.com/gitleaks/gitleaks` |
| License | MIT (`black-hat-quantum/colosseum-g/colosseum-g-002-gitleaks/LICENSE`) |
| Provenance | `black-hat-quantum/colosseum-g/colosseum-g-002-gitleaks/PROVENANCE.md` |
| Trusted config | `tools/blackhat-gitleaks/gitleaks.toml` (copy of the room's `config/gitleaks.toml`) |
| Local Go toolchain | `tools/go-toolchain/go/` (`go1.24.11 linux/amd64`) |
| Sample target | `tools/blackhat-gitleaks/sample/` (fake secrets only) |
| Sample JSON report | `tools/blackhat-gitleaks/sample-report.json` |

The binary in this VM is Linux `amd64`. On a Mac, build the macOS `arm64`
binary with Go 1.24.11 or newer:

```sh
node tools/blackhat-gitleaks/build-macos.mjs
```

The script builds `tools/blackhat-gitleaks/bin/gitleaks` from the Black Hat
Quantum room, checks the Mach-O arm64 header, runs `gitleaks version` (on macOS
arm64), and checks that MCP `armor_status` reports `gitleaks.ready=true`. Set
`GO_BIN` if Go is not on `PATH`. To cross-compile without replacing the Linux
binary, pass `--output tools/blackhat-gitleaks/bin/gitleaks-darwin-arm64`; the
run check is skipped when the host is not macOS arm64.

## Run it

From the project root:

```sh
GITLEAKS_BIN="${GITLEAKS_BIN:-tools/blackhat-gitleaks/bin/gitleaks}"
GITLEAKS_CONFIG_FILE="${GITLEAKS_CONFIG_FILE:-tools/blackhat-gitleaks/gitleaks.toml}"
TARGET="/absolute/path/to/approved/source/folder"
OUT="/absolute/path/to/reports/gitleaks.json"

"$GITLEAKS_BIN" dir "$TARGET" \
  --config "$GITLEAKS_CONFIG_FILE" \
  --report-format json \
  --report-path "$OUT" \
  --exit-code 0 \
  --no-banner \
  --redact \
  --timeout 120 \
  --max-target-megabytes 10 \
  --max-archive-depth 0
```

- Use `dir` for a source folder. Use `git` only when git history is in scope.
- `--exit-code 0` makes the process exit 0 when leaks are found. Check the JSON
  report and stderr. A non-zero exit is a scan failure, not a clean result.
- Keep `--redact` on so secret values do not go into chat or logs.
- Keep `--max-archive-depth 0` and leave symlink following off.
- Always pass the trusted `--config`. Without it, Gitleaks loads a target's
  `.gitleaks.toml` (or a `GITLEAKS_CONFIG` env var) instead of the default rules.
  Update the trusted copy only from the room's `config/gitleaks.toml` after review.

## Read the result

The report is a JSON array. Each finding has these fields:

`RuleID`, `Description`, `StartLine`, `EndLine`, `StartColumn`, `EndColumn`,
`Match`, `Secret`, `File`, `SymlinkFile`, `Commit`, `Entropy`, `Author`,
`Email`, `Date`, `Message`, `Tags`, `Fingerprint`.

With `--redact`, `Secret` is `REDACTED`. Findings are candidates, not confirmed
bugs. A person must check the file, confirm the secret is real and in scope,
and record how it can be used before any report is submitted.

## Safety rules for the wrapper

1. Scan only a full local folder path inside an approved Intigriti program scope.
2. Never scan the home folder, key folders, browser profiles, or the whole disk.
3. Run with a timeout. Cap file size with `--max-target-megabytes`.
4. Never run `--diagnostics http`. Do not turn on archive traversal or symlink
   following without a separate review.
5. Write each report to its own file. Do not echo secret values into MCP logs.
6. Gitleaks never submits a report. The bug hunt project still needs a human
   check and a manual submission.
7. Treat "no findings" as "no matched rule", not as "no bug exists".

## Build check (proved in this VM)

```sh
export GOROOT="$PWD/tools/go-toolchain/go"
export PATH="$GOROOT/bin:$PATH"
export GOPATH="$PWD/tools/go-toolchain/gopath"
export GOCACHE="$PWD/tools/go-toolchain/gocache"
export GOMODCACHE="$PWD/tools/go-toolchain/gomodcache"
export GOTOOLCHAIN=local
cd black-hat-quantum/colosseum-g/colosseum-g-002-gitleaks
go build -trimpath -ldflags "-X=github.com/zricethezav/gitleaks/v8/version.Version=v8.28.0" \
  -o "$OLDPWD/tools/blackhat-gitleaks/bin/gitleaks" .
```

The version string must be a valid semver, or Gitleaks fails to load its config.

Sample scan result: `tools/blackhat-gitleaks/sample/` returned 2 findings in
`tools/blackhat-gitleaks/sample-report.json`:

- `private-key` at `app.js` line 7
- `generic-api-key` at `app.js` line 5

## MCP tool

The bug-hunt MCP server
([tools/armor-bughunt-mcp](../tools/armor-bughunt-mcp/README.md)) exposes this as
`local_gitleaks_scan`:

```json
{
  "folder": "/absolute/path/to/approved/source/folder",
  "scopeRoot": "/absolute/path/to/approved/program/folder",
  "timeoutSeconds": 120
}
```

- `folder` is required. `scopeRoot`, `timeoutSeconds`, `gitHistory` and
  `baseline` are optional.
- `scopeRoot`, when set, must contain `folder`.
- `timeoutSeconds` is 1 to 120; default 120.
- `gitHistory: true` runs `gitleaks git <folder>` instead of `gitleaks dir
  <folder>`. The folder must contain `.git` directly (a real folder or file,
  not a symlink). The reply has `mode: "git-history"`; the default mode is
  `directory`.
- `baseline` names a reviewed JSON report inside
  `tools/blackhat-gitleaks/baselines` (or `GITLEAKS_BASELINE_DIR`). The file
  must be a JSON array of objects, must stay inside that folder (symlinks
  included), and is limited to 4 MiB and 2000 entries. The tool passes
  `--baseline-path` and returns `baseline: { name, entries }`. Only add
  findings after a person reviews them.
- The tool sets `--redact`, trusted `--config`, `--max-target-megabytes 10`,
  `--max-archive-depth 0`, `--exit-code 0`, `--no-banner`, and
  `--timeout <timeoutSeconds>`. It writes the report to a private temp folder
  and deletes it after reading.
- It refuses the filesystem root, the home folder, a folder above home, and
  private key or browser-profile folders under home.
- It returns `findings` with the Gitleaks JSON fields, `findingsTotal`,
  `findingsTruncated`, `limits`, and `redacted: true`.
- It never submits. Run `armor_status` first; it shows whether the binary and
  trusted config are ready.

## Combined background bug-hunt job

`armor_bughunt_folder` starts one background job that runs Find Flaws and local
Gitleaks together on the same approved folder. It takes `folder`, optional
`scopeRoot`, `minutes` (1–60), `cleanPasses` (1–5), `boxes` (1–4),
`timeoutSeconds` for Gitleaks (1–120), optional reviewed `baseline`, and
optional `findingsDir` for Find Flaws draft reports. It returns a `jobId`; poll
`armor_scan_status` until the job is `done` or `failed`. `armor_cancel_job` with
the `jobId` stops a running job, kills its child processes, removes temporary
files, and marks it `failed` with `cancelled: true`.

The done result has `findFlaws`, `gitleaks`, and `merged`. `merged` is sorted
by file and line; each group has `{ file, line, findings }`, and each finding
has `source` set to `find-flaws` or `gitleaks`. Files are normalized to paths
relative to the scanned folder so both tools meet in the same group. If either
tool fails or times out, the job fails and nothing is reported as clean. Secret
values stay redacted.

## Locked draft reports

`local_gitleaks_draft_reports` turns confirmed Gitleaks findings (from
`local_gitleaks_scan` or `armor_bughunt_folder`'s `gitleaks.findings`) into one
Scripture Armor report per bug: Markdown, JSON and an index. It requires
`confirmed: true` and `findings` (non-empty array with `RuleID` and `File`).
It uses Armor's `finding-reports.mjs` report schema and writes each report as
a locked draft: the JSON has `status: "locked"`, `locked: true`, `proof: null`
and `unlock.requires` (`reproduced`, `understood`, `steps`, `observed`,
`impact`); the Markdown has a `LOCKED DRAFT` banner and a `Reproduction`
section. Absolute input paths are cut to the file name, and `Secret`/`Match`
fields are ignored. It never unlocks or submits.

`local_gitleaks_draft_unlock_check` is the read-only check for a locked draft.
Give `file` for one draft JSON report, or `findingsDir` to check every report
in its `index.json`. It requires `proof.reproduced: true`,
`proof.understood: true`, at least two `proof.steps` (more than 5 characters
each), `proof.observed` (at least 30 characters) and `proof.impact` (at least
15 characters). It also rejects proof text that matches a secret pattern:
private key block, AWS access key, GitHub/Slack/Google/Stripe token, or a
secret assignment (`api_key=...`, `password: ...`, and similar). It returns
`readyToUnlock` and `missing`; it never changes the file, unlocks a draft or
submits. In `findingsDir` mode, one bad report gets an `error` field and the
check continues with the other reports (`errorCount` tells how many failed).

`local_gitleaks_draft_unlock` unlocks one locked draft JSON report. It requires
`file` and `confirmed: true`. It runs the same proof check; if any item is
missing, it refuses and changes nothing. On success it sets `status: "ready"`,
`locked: false`, adds `unlockedAt`, drops the old `unlock` block, and replaces
the JSON and Markdown files and the matching `index.json` entry (when
`index.json` exists) with temp-file renames. Each successful unlock appends one
JSON line to `unlock-audit.jsonl` in the drafts folder: `at`, `action`
(`unlock`), `result` (`unlocked`), `file`, `markdown`, `id`, `title`,
`confirmed`, `indexUpdated` and proof lengths (`steps`, `observedLength`,
`impactLength`). Proof text is not copied into the audit log. It never submits.
The unlock check reports an unlocked draft as `alreadyUnlocked: true` with
`locked: false`, not as an error.

`local_gitleaks_draft_relock` undoes an unlock for one draft. It requires `file`
and `confirmed: true`, keeps the recorded proof, sets `status: "locked"` and
`locked: true`, removes `unlockedAt`, restores the locked Markdown and index
entry, and appends an audit line with `action: "relock"` and
`result: "locked"`. It never submits. Re-locking a draft with valid proof means
it can be checked and unlocked again.

`local_gitleaks_draft_unlock_batch` unlocks all ready drafts in one folder. It
requires `findingsDir` and `confirmed: true`. For each report in `index.json`,
it runs the same proof check as `local_gitleaks_draft_unlock`. Complete proofs
are unlocked (one audit line each), missing proofs are skipped, already
unlocked drafts are skipped, and bad or malformed reports are reported as
errors. It continues after a bad report. The reply has `unlockedCount`,
`skippedCount`, `errorCount`, and `unlocked`, `skipped`, `errors` lists. It
never submits.

`local_gitleaks_draft_export` exports one unlocked draft JSON report as
HackerOne-style Markdown. It requires `file`; optional `format` must be
`hackerone` (the default), and optional `output` sets a full output path. It
refuses locked drafts and incomplete proof, including proof with secret-like
text. By default it writes `<draft>.hackerone.md` beside the draft. It refuses
to overwrite the draft JSON, draft Markdown, `index.json`, `index.md` or
`unlock-audit.jsonl`. The export has the title, summary, numbered steps,
impact, what was observed, affected component, evidence and recommended fix.
It never changes the draft and never submits.
