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
| Build scripts | `tools/blackhat-gitleaks/build-linux.mjs`, `build-macos.mjs` |

The build scripts read the Gitleaks room from the Black Hat Quantum clone at
`black-hat-quantum/` (clone `ronininc/black-hat-quantum` into the repo root;
the checkout used here is commit `7d4700e`). They need Go 1.24.11 or newer:
the scripts check `GO_BIN`, `tools/go-toolchain/go/bin/go`, then `go` on `PATH`.

```sh
# Linux amd64 (this VM)
node tools/blackhat-gitleaks/build-linux.mjs

# macOS arm64 (on the owner's Mac)
node tools/blackhat-gitleaks/build-macos.mjs
```

The scripts build `tools/blackhat-gitleaks/bin/gitleaks` from the Black Hat
Quantum room, check the binary header (ELF x86-64 on Linux, Mach-O arm64 on
macOS), run `gitleaks version` on the matching host, and check that MCP
`armor_status` reports `gitleaks.ready=true`. Pass `--output <path>` to write
the binary somewhere else; the run check is skipped when the host does not
match the target.

## Use it from the Mac app

The Mac app (1.4.4 and later) ships the bug-hunt MCP server at
`Contents/Resources/armor/tools/armor-bughunt-mcp/` and the trusted Gitleaks
config at `Contents/Resources/armor/tools/blackhat-gitleaks/gitleaks.toml`. The
server finds both on its own, so no env var is needed. When the app build finds
a Mac arm64 Gitleaks binary at `tools/blackhat-gitleaks/bin/gitleaks`, it ships
that binary at `Contents/Resources/armor/tools/blackhat-gitleaks/bin/gitleaks`
too; set `GITLEAKS_BIN` only when the binary is somewhere else.

Run it with the app's bundled Node and print the ready-to-paste MCP client
config:

```sh
"/Applications/Scripture Armor.app/Contents/Helpers/node" \
  "/Applications/Scripture Armor.app/Contents/Resources/armor/tools/armor-bughunt-mcp/server.mjs" --print-config
```

Full setup and tools: [tools/armor-bughunt-mcp/README.md](../tools/armor-bughunt-mcp/README.md).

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

Quick check: a scan of a temporary file holding a fake private-key header
returned one `private-key` finding, with `Secret` and `Match` set to
`REDACTED`.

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
values stay redacted. `armor_list_jobs` lists running and finished jobs without
large results, and `armor_cleanup_jobs` removes finished jobs from memory
(optional `olderThanMinutes`, 0–1440). Running jobs are never removed.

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
requires `findingsDir` and `confirmed: true`. Optional `dryRun: true` returns
`wouldUnlock` and changes nothing: no files, no audit lines. For each report in
`index.json`, it runs the same proof check as `local_gitleaks_draft_unlock`.
Complete proofs are unlocked (one audit line each), missing proofs are skipped,
already unlocked drafts are skipped, and bad or malformed reports are reported
as errors. It continues after a bad report. The reply has `dryRun`,
`unlockedCount`, `wouldUnlockCount`, `skippedCount`, `errorCount`, and
`unlocked`, `wouldUnlock`, `skipped`, `errors` lists. It never submits.

`local_gitleaks_draft_relock_batch` locks unlocked drafts again. It requires
`confirmed: true` and either `findingsDir` for the whole folder or `files` for
a list of full paths (not both). Already locked drafts are skipped, bad drafts
are errors, and it continues after bad reports. Each relock appends an audit
line with `action: "relock"`. It never submits.

`local_gitleaks_draft_export` exports one unlocked draft JSON report as
`hackerone` (default), `bugcrowd` or `intigriti` Markdown. It requires `file`;
optional `format` picks the format, and optional `output` sets a full output
path. The Intigriti format follows the Intigriti submission form: submission
title in the form `[asset] - vulnerability type - endpoint`, asset, endpoint or
vulnerable component, vulnerability type, severity, numbered steps to
reproduce, impact, recommended solution, IP address used during testing and
evidence. Optional `asset`, `endpoint`, `vulnType` and `ipAddress` fill those
fields. It refuses locked drafts and incomplete proof, including proof with
secret-like text. Before saving, it runs the secret patterns on the final
export text and refuses if any match. By default it writes
`<draft>.<format>.md` beside the draft. It refuses to overwrite the draft JSON,
draft Markdown, `index.json`, `index.md`, `export-index.csv` or
`unlock-audit.jsonl`. The HackerOne and Bugcrowd exports have the title,
summary, numbered steps, impact, what was observed, affected component,
evidence and recommended fix. It never changes the draft and never submits.

`local_gitleaks_draft_export_batch` exports all unlocked drafts in one folder.
It requires `findingsDir` and optional `format`. It writes one
`<draft>.<format>.md` file for each ready draft, plus one `export-index.csv`
summary file with columns `draftFile`, `status`, `id`, `title`, `severity`,
`component`, `format`, `exportFile` and `error`. Locked drafts and incomplete
proofs are skipped; bad files are errors; it continues after bad reports. It
runs the secret check on each export and on the CSV summary. It never submits.

`local_gitleaks_draft_status` is read-only. For `findingsDir` it lists every
draft with one state: `locked` (no proof yet), `ready` (complete proof),
`unlocked`, `missing proof` or `bad file`, plus counts.

`local_gitleaks_draft_audit` is read-only. It reads `unlock-audit.jsonl` and
returns unlock and relock history with the same fields as the log, but proof
information is reduced to lengths only (`reproduced`, `understood`, `steps`,
`observedLength`, `impactLength`). Proof text is never returned, even if an
audit line contains it. Bad lines are listed in `badLines`.

Each new `unlock-audit.jsonl` line stores `prevHash` (the hash of the line
before it, or 64 zeros for the first line) and `hash` (SHA-256 of the line
itself, with sorted keys). Each unlock or relock also writes
`unlock-audit.head.json` beside the log with the line count and the last line
hash. `local_gitleaks_draft_audit_verify` is read-only. It checks the chain for
`findingsDir` and returns `exists`, `ok`, `count`, `hashedLines`, `legacyLines`,
`headStored`, `headCount` and `errors`, where each error has a `line` number and
a reason. Old lines without a hash count as legacy and are sealed by the next
unlock or relock. Unlock and relock refuse to write when the chain is broken or
does not match the saved head. A missing line at the end of the log is reported
as a head mismatch. An old log with no saved head is checked by the chain only
until the next unlock or relock writes the head.

`local_gitleaks_draft_proof_gaps` is read-only. For `findingsDir` it returns a
short Markdown table and `rows` with only the missing proof items for each
draft. It does not suggest or write proof, and it changes no files.

Draft write tools (`draft_reports`, `draft_unlock`, `draft_relock`,
`draft_export`, `draft_unlock_batch`, `draft_relock_batch` and
`draft_export_batch`) use `.armor-draft.lock` in the drafts folder. They wait up
to 5 seconds (or `ARMOR_DRAFT_LOCK_TIMEOUT_MS`) if another call holds the lock,
then fail with a busy error. Locks older than 10 minutes are treated as stale
and removed. Read-only draft tools do not use the lock.

## Real macOS test pass

The full find, Gitleaks, draft, unlock and export flow must also run on a Mac with
the sealed sandbox. A Linux VM without uidmap cannot run Armor's sealed boxes, so
this pass is still open until the owner runs it on a Mac:

1. `node tools/blackhat-gitleaks/build-macos.mjs`
2. `node tools/armor-bughunt-mcp/macos-smoke.mjs` (add `--keep` to keep files,
   or `--with-relock` to test batch relock at the end)

The script checks `armor_status` for Armor, Gitleaks and the macOS Seatbelt
sandbox. It then runs `armor_bughunt_folder` on a synthetic temp fixture, makes
locked drafts, adds test proof, runs dry-run batch unlock, unlocks by batch,
checks the audit view, and runs batch export. With `--with-relock`, it also
runs batch relock and checks the audit log and locked state. It removes its
temp folder on success, and keeps it and prints the path on failure.
