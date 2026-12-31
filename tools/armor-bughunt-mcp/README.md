# Scripture Armor bug-hunt MCP server

A small local MCP server for this Mac. It lets an MCP client (Buffy, Codex,
Claude) drive Scripture Armor for bug-hunt code review:

- **Find Flaws** over one project folder (`code-scan-loop.mjs`).
- **Sealed single-file review** (`sandbox-review.mjs`) inside the OS sandbox.
- **The local small model** (`augment review` / `augment judge`), local only;
  when `augment` is absent the same tools call local Ollama on loopback
  (`127.0.0.1:11434`) with the 2B JEV pin
  `zefancai/open-jev-2b:merged-abliterated` (override with
  `ARMOR_OLLAMA_MODEL`).
- **Local Gitleaks** (`tools/blackhat-gitleaks/bin/gitleaks`), offline secret scan.
- **The Intigriti researcher API** (`api.intigriti.com` only), to list the job
  board, read program scope and rules, and clone an exact in-scope source
  repository for a local scan.

It only reads the target. It never edits the target, never submits a report,
and never attacks a live address. Network use is limited to the Intigriti
researcher API when `INTIGRITI_API_KEY` or `INTIGRITI_TOKEN` is set, the `git clone` of an exact
https repository URL listed in that program scope, and loopback Ollama for the
small model. Source stays on this Mac: Armor reads it in the sealed scanner
box, the small model keeps it local, and Gitleaks runs as a local process with
a trusted config and redacted output. A report draft is locked until a person
records how they reproduced the bug. "No more found" never means "no bugs
exist".

## Requirements

- macOS with Node 24 or newer (the scan and sealed review use the macOS Seatbelt
  sandbox; Linux needs `uidmap` and refuses to run without it).
- A Scripture Armor checkout (for example `~/scripture-armor-release`).
- Optional: `augment` on PATH (or set `AUGMENT_BIN` to its full path) and a
  running local ollama for the small-model tools.
- Optional: the local Gitleaks binary at `tools/blackhat-gitleaks/bin/gitleaks`
  with its trusted `tools/blackhat-gitleaks/gitleaks.toml` config. Set
  `GITLEAKS_BIN` or `GITLEAKS_CONFIG_FILE` to override those paths. Inside the
  Mac app, the trusted config is already bundled and the binary is included when
  the app build finds a Mach-O binary there. The binary in this workspace is
  Linux amd64. On Linux amd64, run `node tools/blackhat-gitleaks/build-linux.mjs`;
  on a Mac, run `node tools/blackhat-gitleaks/build-macos.mjs` to build the macOS
  arm64 binary and check that `armor_status` reports Gitleaks ready.

## Run

```sh
node tools/armor-bughunt-mcp/server.mjs
```

It speaks MCP over stdio (newline-delimited JSON-RPC 2.0). Add it to your MCP
client as a local server, for example:

```json
{
  "mcpServers": {
    "scripture-armor": {
      "command": "node",
      "args": ["/Users/robbiebrown/scripture-armor-release/tools/armor-bughunt-mcp/server.mjs"],
      "env": {
        "ARMOR_ROOT": "/Users/robbiebrown/scripture-armor-release/scripture-armor"
      }
    }
  }
}
```

Use your own repo path. `ARMOR_ROOT` is optional when the server stays inside
the repo (`../../scripture-armor` is the default) or in the Mac app bundle.
Set `AUGMENT_BIN` if the MCP client starts with a PATH that does not include
`augment`.

To avoid copy errors, let the server print the config for the Node that runs
it and its own path:

```sh
node tools/armor-bughunt-mcp/server.mjs --print-config
```

Inside the Mac app (1.4.4 and later) this folder is at
`/Applications/Scripture Armor.app/Contents/Resources/armor/tools/armor-bughunt-mcp`.
Run it with the app's bundled Node:

```sh
"/Applications/Scripture Armor.app/Contents/Helpers/node" \
  "/Applications/Scripture Armor.app/Contents/Resources/armor/tools/armor-bughunt-mcp/server.mjs"
```

Ready-to-paste MCP client config for the installed app:

```json
{
  "mcpServers": {
    "scripture-armor": {
      "command": "/Applications/Scripture Armor.app/Contents/Helpers/node",
      "args": ["/Applications/Scripture Armor.app/Contents/Resources/armor/tools/armor-bughunt-mcp/server.mjs"]
    }
  }
}
```

Run the bundled Node with `--print-config` to print this config for your app
path. The server finds the bundled Armor folder on its own. Set `ARMOR_ROOT` to
override it. The app ships the trusted Gitleaks config at
`Contents/Resources/armor/tools/blackhat-gitleaks/gitleaks.toml`, so the server
finds it with no env var. The Mac arm64 binary ships at
`Contents/Resources/armor/tools/blackhat-gitleaks/bin/gitleaks` when the app was
built on a Mac with that binary in place. Set `GITLEAKS_BIN` or
`GITLEAKS_CONFIG_FILE` only to point at another binary or config.

Environment options:

- `INTIGRITI_API_KEY` or `INTIGRITI_TOKEN` — your Intigriti researcher API key,
  saved as a secret. Both names are accepted; `INTIGRITI_API_KEY` wins if both
  are set. Needed for the `intigriti_*` tools. Never commit it or print it.
- `ARMOR_OLLAMA_URL` — local Ollama URL, loopback only. Default
  `http://127.0.0.1:11434`.
- `ARMOR_OLLAMA_MODEL` — Ollama model for the small-model tools when `augment`
  is absent. Default `zefancai/open-jev-2b:merged-abliterated`.
- `ARMOR_SCOPE_TARGETS_DIR` — parent folder for `intigriti_fetch_repo` clones.
  Default `~/armor-scope-targets`.
- `INTIGRITI_API_BASE` — API base URL. Default
  `https://api.intigriti.com/external/researcher`; the tests point it at a
  local fake server.

## Tools

| Tool | What it does |
|---|---|
| `armor_status` | Checks Armor files, Node, platform, `augment`, Gitleaks and the app version from `BUNDLE.json` (`appVersion`). Run this first. |
| `armor_scan_folder` | Starts Find Flaws on one full folder path as a background job. Args: `folder`, `minutes` (1–60, default 5), `cleanPasses` (1–5, default 2), optional `boxes` (1–4), optional `findingsDir` for draft reports. Returns at once with a `jobId`. Up to 4 scans can run at once. |
| `armor_bughunt_folder` | Starts one background bug-hunt job that runs Find Flaws and Gitleaks together. Args: `folder`, optional `scopeRoot`, `minutes` (1–60, default 5), `cleanPasses` (1–5, default 2), `boxes` (1–4), `timeoutSeconds` for Gitleaks (1–120, default 120), optional reviewed `baseline`, optional `findingsDir` for Find Flaws draft reports. Returns a `jobId`; poll `armor_scan_status`. The result has `merged`, grouped and sorted by file and line, with both tools' findings that share a file and line in one group. |
| `armor_scan_status` | Polls a job started by `armor_scan_folder` or `armor_bughunt_folder` by `jobId`: `running` (with the latest progress line), `done` (with the result), or `failed` (with the reason). Jobs live only while the MCP server runs. |
| `armor_cancel_job` | Cancels one running background job by `jobId`. Stops its processes, removes temporary files, and marks the job `failed` with `cancelled: true`. Nothing is reported as clean. |
| `armor_list_jobs` | Lists running and finished jobs in memory: `jobId`, `tool`, `status`, folder, times, progress, cancelled flag and error. It does not return large results. |
| `armor_cleanup_jobs` | Removes finished job results from memory. Optional `olderThanMinutes` (0–1440, default 0 = all finished). Running jobs are never removed. Files on disk are not touched. |
| `armor_review_file` | Reviews one file (up to 16 MiB) in Armor's sealed OS sandbox. |
| `local_review_file` | Asks the local small model for a bug/risk pass on one file (up to 2 MiB). Uses `augment` when found, else local Ollama (`ARMOR_OLLAMA_MODEL`, default `zefancai/open-jev-2b:merged-abliterated`). |
| `local_judge` | Asks the local small model for one typed decision: `bool`, `choice` or `score`. Same local model backends as `local_review_file`. |
| `local_gitleaks_scan` | Runs local Gitleaks offline on one full folder path and returns redacted JSON findings. Args: `folder`, optional `scopeRoot` (folder must be inside it), optional `timeoutSeconds` (1–120, default 120), optional `gitHistory` (true scans Git history; `.git` must be directly in the folder), optional reviewed `baseline`. Trusted config; 10 MB cap; no archive or symlink traversal. |
| `local_gitleaks_draft_reports` | Turns confirmed Gitleaks findings into one locked Armor draft report per bug: Markdown, JSON and an index. Args: `findings`, `findingsDir`, `confirmed` (must be true), optional `target`. A person must record how they reproduced each bug before submission. Secret values are not copied. Never submits. |
| `local_gitleaks_draft_unlock_check` | Read-only check of a locked draft: give `file` (one draft JSON) or `findingsDir` (all reports in `index.json`). Checks `proof`: `reproduced`, `understood`, at least two steps, an observed result (30+ characters) and an impact (15+ characters). Returns `readyToUnlock` and `missing`; never changes files, unlocks or submits. |
| `local_gitleaks_draft_unlock` | Unlocks one locked draft JSON report after the proof check passes. Args: `file`, `confirmed` (must be true). It refuses and changes nothing if proof is missing or proof text looks like a secret. On success it sets `status: "ready"`, `locked: false`, updates the JSON, Markdown and index, appends one JSON line to `unlock-audit.jsonl`, and never submits. |
| `local_gitleaks_draft_unlock_batch` | Unlocks all ready locked drafts in `findingsDir` after a person reviews the proofs, or previews with `dryRun: true`. Args: `findingsDir`, `confirmed` (must be true), optional `dryRun`. Complete proofs are unlocked, missing proofs are skipped, and bad reports are errors; the check continues after bad drafts. Appends audit lines and never submits. |
| `local_gitleaks_draft_relock` | Locks an unlocked draft report again (undo unlock). Args: `file`, `confirmed` (must be true). Keeps the recorded proof, sets `status: "locked"`, updates the JSON, Markdown and index, appends a `relock` line to `unlock-audit.jsonl`, and never submits. |
| `local_gitleaks_draft_relock_batch` | Locks unlocked drafts again after review. Args: `findingsDir` (whole folder) or `files` (list of full paths), `confirmed` (must be true). Give only one of `findingsDir` or `files`. Already locked drafts are skipped, bad drafts are errors, and the check continues. Appends audit lines and never submits. |
| `local_gitleaks_draft_export` | Exports one unlocked (ready) draft report as `hackerone`, `bugcrowd` or `intigriti` Markdown. Args: `file`, optional `format` (default `hackerone`), optional `output` path. The `intigriti` format lists the Intigriti form fields: submission title, asset, endpoint, vulnerability type, severity, steps to reproduce, impact, recommended solution, tested IP and evidence. Optional `asset`, `endpoint`, `vulnType` and `ipAddress` fill those fields. Requires complete proof, refuses locked drafts, and checks the final export for secret-like text before saving. Writes `<draft>.<format>.md` beside the draft or to `output`; it never submits. |
| `local_gitleaks_draft_export_batch` | Exports all unlocked drafts in `findingsDir` as Markdown files and writes one `export-index.csv` summary file for tracking. Args: `findingsDir`, optional `format`. Skips locked drafts and incomplete proofs, reports bad files as errors, continues after bad reports, and checks export text for secrets. Never submits. |
| `local_gitleaks_draft_status` | Read-only status report for `findingsDir`. Lists each draft's state: `locked` (no proof yet), `ready` (complete proof), `unlocked`, `missing proof` or `bad file`, with counts. Never changes files, unlocks or submits. |
| `local_gitleaks_draft_audit` | Read-only view of `unlock-audit.jsonl` for `findingsDir`. Shows unlock and relock history with proof lengths only, never proof text. Reports bad audit lines. Never changes files or submits. |
| `local_gitleaks_draft_audit_verify` | Read-only check of the `unlock-audit.jsonl` hash chain for `findingsDir`. Returns `ok`, counts and each line that breaks the chain. Never shows proof text or changes files. |
| `local_gitleaks_draft_proof_gaps` | Read-only proof gap helper for `findingsDir`. Returns a short table and rows with only the missing proof items for each draft. It never suggests or writes proof, changes files, unlocks or submits. |
| `intigriti_status` | Checks that the Intigriti API key (`INTIGRITI_API_KEY` or `INTIGRITI_TOKEN`) works and shows how many programs the key can see. Read-only API call. |
| `intigriti_programs` | Lists Intigriti programs (job board) the key can see. Optional `limit`, `offset`, `statusId`, `typeId`, `following` and a short `query` filter. Read-only. |
| `intigriti_program_scope` | Reads one program scope and rules: assets, tier, out-of-scope flag, source-repo flag, rules of engagement and testing requirements. Read-only. |
| `intigriti_scope_repos` | Lists the in-scope source repositories of a program (Git URLs or source-code assets, not out of scope) with a `cloneable` flag. Read-only. |
| `intigriti_fetch_repo` | Clones one exact https Git URL that is in the program scope into `~/armor-scope-targets/<handle>/<host>-<owner>-<repo>` (or `destRoot`) for a local scan. Requires `confirmed: true`. Refuses out-of-scope URLs, non-https URLs, credentials in the URL and private hosts. Never submits. |

## Local Gitleaks scan

Runs the binary at `tools/blackhat-gitleaks/bin/gitleaks` with the trusted
config at `tools/blackhat-gitleaks/gitleaks.toml`, so the target's
`.gitleaks.toml` cannot change the rules. Always redacted; 120 s max; 10 MB file
cap; no archive or symlink traversal; refuses the root, home, folders above
home, and key/browser-profile folders. The temporary report is deleted after
the reply. Full limits and CLI use: [docs/BUG-HUNT-GITLEAKS.md](../../docs/BUG-HUNT-GITLEAKS.md).

Set `gitHistory: true` to scan the Git history instead of the working files. The
folder must contain `.git` directly. Set `baseline` to a reviewed JSON report
name inside `tools/blackhat-gitleaks/baselines` (or `GITLEAKS_BASELINE_DIR`).
The file must be a JSON array of findings and must stay inside that folder.
Gitleaks skips findings stored in the baseline. Add a finding only after a
person reviews it.

## Combined bug-hunt job

`armor_bughunt_folder` runs Find Flaws and local Gitleaks in one background
job. It uses the same folder guards as `local_gitleaks_scan` (root, home, key
folders and `scopeRoot`). Poll `armor_scan_status` with the `jobId`. When both
tools finish, `result.merged` lists one group per file and line, sorted by file
then line. Each group has `file`, `line` and a `findings` list with `source` set
to `find-flaws` or `gitleaks`. If either tool fails or times out, the job fails
and nothing is reported as clean. Secret values stay redacted. Optional
`baseline` works the same as in `local_gitleaks_scan`. Use `armor_list_jobs`
to see running and finished jobs, and `armor_cleanup_jobs` to remove finished
job results from memory. Running jobs are never removed.

## Locked draft reports

`local_gitleaks_draft_reports` turns confirmed findings from `local_gitleaks_scan`
or `armor_bughunt_folder` (`gitleaks.findings`) into one Armor report per bug,
with Markdown, JSON and an index. It needs `confirmed: true`: the caller states
that a person reviewed the findings. Each report is locked: JSON has
`status: "locked"`, `locked: true`, `proof: null` and the `unlock.requires`
list; Markdown has a `LOCKED DRAFT` banner and a `Reproduction` section. Secret
values are not copied. The tool never unlocks or submits.

`local_gitleaks_draft_unlock_check` checks a draft after a person adds the
`proof` object (`reproduced`, `understood`, `steps`, `observed`, `impact`). It
returns `readyToUnlock` and a `missing` list, and it never changes the file. It
also rejects proof text that looks like a secret (private key block, cloud or
service token, or a secret assignment). In `findingsDir` mode, a bad report
gets an `error` field and the check continues with the other reports.

`local_gitleaks_draft_unlock` unlocks one draft at a time. It needs `file` and
`confirmed: true` (a person recorded the proof and wants to unlock). It runs the
same proof check; if anything is missing, it refuses and changes nothing. On
success it sets `status: "ready"` and `locked: false`, adds `unlockedAt`, and
replaces the JSON, Markdown and index files with temp-file renames. It appends
one JSON line to `unlock-audit.jsonl` in the drafts folder with the time, file,
ID, title and proof lengths (not proof text). It never submits. The unlock check
shows an unlocked report with `alreadyUnlocked: true` and does not count it as
an error.

`local_gitleaks_draft_unlock_batch` unlocks all ready drafts in a folder. It
needs `findingsDir` and `confirmed: true`. Set `dryRun: true` to preview which
drafts would unlock, skip or fail without changing files or adding audit lines.
It runs the proof check on each report in `index.json`: complete proofs are
unlocked, missing proofs are skipped, and bad reports get an error. It does not
stop at the first bad draft. Each unlock appends an audit line. It never
submits.

`local_gitleaks_draft_relock` undoes an unlock for one draft. It needs `file`
and `confirmed: true`, keeps the recorded proof, sets `status: "locked"`, and
restores the locked Markdown, JSON and index entry. It appends a `relock` line
to the same audit log.

`local_gitleaks_draft_relock_batch` locks unlocked drafts again. Give
`findingsDir` for the whole folder or `files` for a list of full paths, plus
`confirmed: true`. Already locked drafts are skipped and bad drafts are errors;
it continues after bad reports. Each relock appends an audit line. It never
submits.

`local_gitleaks_draft_export` exports one unlocked (ready) draft as HackerOne,
Bugcrowd or Intigriti Markdown: title, summary, numbered steps, impact, what
was observed, affected component, evidence and recommended fix. The Intigriti
format follows the Intigriti submission form: submission title in the form
`[asset] - vulnerability type - endpoint`, asset, endpoint or vulnerable
component, vulnerability type, severity, numbered steps to reproduce, impact,
recommended solution, tested IP and evidence. Optional `asset`, `endpoint`,
`vulnType` and `ipAddress` fill those fields; without them the export shows
where to select or add each value on Intigriti. It refuses
locked drafts and incomplete proof. Before saving, it runs the secret check on
the final export text and refuses if a secret pattern matches. By default it
writes `<draft>.<format>.md` beside the draft; `output` sets another full path.
It cannot overwrite the draft, index, `export-index.csv` or audit log. It never
submits.

`local_gitleaks_draft_export_batch` exports all unlocked drafts in a folder. It
writes one `<draft>.<format>.md` file per ready draft and one `export-index.csv`
summary file with draft, status, title, severity, component, format, export
file and error columns. Locked drafts and incomplete proofs are skipped; bad
reports are errors. It runs the secret check on each export and on the CSV
summary. It never submits.

`local_gitleaks_draft_status` is a read-only status report for a folder. Each
draft has one state: `locked` (no proof yet), `ready` (complete proof),
`unlocked`, `missing proof` or `bad file`, with counts.

`local_gitleaks_draft_audit` reads `unlock-audit.jsonl` and shows unlock and
relock history. It returns only proof lengths, never proof text, and reports
bad lines. It never changes files.

Each new `unlock-audit.jsonl` line stores `prevHash` (the hash of the line
before it, or 64 zeros for the first line) and `hash` (SHA-256 of the line
itself). Each unlock or relock also writes `unlock-audit.head.json` beside the
log with the line count and the last line hash. `local_gitleaks_draft_audit_verify`
checks the whole chain and returns `ok`, `hashedLines`, `legacyLines`,
`headStored`, `headCount` and `errors` with the line number and reason. Old
lines without a hash count as legacy and are sealed by the next unlock or
relock. Unlock and relock refuse to write when the chain is broken or does not
match the saved head. A missing line at the end of the log is reported as a
head mismatch. An old log with no saved head is checked by the chain only until
the next unlock or relock writes the head.

`local_gitleaks_draft_proof_gaps` returns a short table and rows of missing
proof items for each draft. It never suggests or writes proof, and it never
changes files.

Draft write tools use a folder lock file, `.armor-draft.lock`. If another draft
tool holds the lock, the call waits up to 5 seconds (or
`ARMOR_DRAFT_LOCK_TIMEOUT_MS`) and then refuses with a busy error. A lock file
older than 10 minutes is treated as stale and removed. Read-only draft tools do
not take the lock.

## Intigriti scope and the job board

Set `INTIGRITI_API_KEY` or `INTIGRITI_TOKEN` as a project secret. Then:

1. `intigriti_status` — check the key. `armor_status` shows `intigriti.keySet`
   but makes no API call.
2. `intigriti_programs` — list the programs your key can see.
3. `intigriti_program_scope` — read one program scope and rules. Read the rules
   of engagement before any scan.
4. `intigriti_scope_repos` — list in-scope source repositories. Live web assets
   cannot be tested by Armor; it has no web scanner and no attack tools.
5. `intigriti_fetch_repo` with `confirmed: true` — clone one exact in-scope
   https repository URL into a local folder.
6. `armor_bughunt_folder` or `local_gitleaks_scan` on that folder, then the
   draft, unlock and export tools as usual. Submit by hand.

The server never tests a live address and never submits a report.

## The bug-hunt loop

1. `armor_status` — confirm the tools are ready.
2. `armor_bughunt_folder` with the target folder (and optional `findingsDir`)
   — returns a `jobId` at once. It runs Find Flaws and Gitleaks together in
   the background. You can also use `armor_scan_folder` for Find Flaws alone.
3. `armor_scan_status` with the `jobId` until status is `done` or `failed`.
   Then read `result.merged` by file and line. Pick the most serious
   candidates.
4. `local_gitleaks_scan` on the approved folder when you need a secret scan
   alone — it returns redacted JSON findings. Verify each secret is real and in
   scope.
5. `local_review_file` on those files — the small model gives a cheap second
   pass. Treat its reply as a draft.
6. `local_judge` to classify one candidate at a time when useful. Gate on
   confidence; small models can be confidently wrong.
7. Verify every candidate in the code yourself. For confirmed Gitleaks findings,
   use `local_gitleaks_draft_reports` to write locked drafts. Record how you
   reproduced each bug in the draft, then unlock with
   `local_gitleaks_draft_unlock` or `local_gitleaks_draft_unlock_batch`.
   Use `local_gitleaks_draft_export` or `local_gitleaks_draft_export_batch`
   for HackerOne, Bugcrowd or Intigriti Markdown reports.
   Submit by hand, only inside the program's rules.

Never scan code you are not allowed to test. Armor does not attack live
addresses in this mode; it only reads files.

## Test

```sh
node --test tools/armor-bughunt-mcp/server.test.mjs
```

## macOS smoke test

On a Mac, after Armor and Gitleaks are ready, run the full find, Gitleaks,
draft, unlock and export flow on a synthetic temp fixture:

```sh
node tools/armor-bughunt-mcp/macos-smoke.mjs
```

The script needs macOS. It checks `armor_status`, runs `armor_bughunt_folder`,
writes locked drafts, adds test proof to one draft, checks `dryRun`, unlocks by
batch, checks the audit log, and exports with batch export. Add `--with-relock`
to run batch relock at the end and check the audit log and locked state. On
success it removes its temp folder. Use `--keep` to keep the files for review.
On failure it keeps them and prints the path.
