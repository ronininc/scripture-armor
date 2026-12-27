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

The binary is Linux `amd64`. For a Mac, rebuild on that machine with Go
1.24.11 or newer, or cross-compile with `GOOS=darwin GOARCH=arm64`.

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

- `folder` is required. `scopeRoot` and `timeoutSeconds` are optional.
- `scopeRoot`, when set, must contain `folder`.
- `timeoutSeconds` is 1 to 120; default 120.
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
