# Scripture Armor bug-hunt MCP server

A small local MCP server for this Mac. It lets an MCP client (Buffy, Codex,
Claude) drive Scripture Armor for bug-hunt code review:

- **Find Flaws** over one project folder (`code-scan-loop.mjs`).
- **Sealed single-file review** (`sandbox-review.mjs`) inside the OS sandbox.
- **The local small model** (`augment review` / `augment judge`), local only.
- **Local Gitleaks** (`tools/blackhat-gitleaks/bin/gitleaks`), offline secret scan.

It only reads the target. It never edits the target, never submits a report,
never attacks a live address, and contains no network code. Source stays on
this Mac: Armor reads it in the sealed scanner box, `augment` keeps it local,
and Gitleaks runs as a local process with a trusted config and redacted output.
A report draft is locked until a person records how they reproduced the bug.
"No more found" never means "no bugs exist".

## Requirements

- macOS with Node 24 or newer (the scan and sealed review use the macOS Seatbelt
  sandbox; Linux needs `uidmap` and refuses to run without it).
- A Scripture Armor checkout (for example `~/scripture-armor-release`).
- Optional: `augment` on PATH (or set `AUGMENT_BIN` to its full path) and a
  running local ollama for the small-model tools.
- Optional: the local Gitleaks binary at `tools/blackhat-gitleaks/bin/gitleaks`
  with its trusted `tools/blackhat-gitleaks/gitleaks.toml` config. Set
  `GITLEAKS_BIN` or `GITLEAKS_CONFIG_FILE` to override those paths. Linux amd64
  binary; rebuild for macOS.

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
the repo (`../../scripture-armor` is the default). Set `AUGMENT_BIN` if the MCP
client starts with a PATH that does not include `augment`.

## Tools

| Tool | What it does |
|---|---|
| `armor_status` | Checks Armor files, Node, platform and `augment`. Run this first. |
| `armor_scan_folder` | Starts Find Flaws on one full folder path as a background job. Args: `folder`, `minutes` (1–60, default 5), `cleanPasses` (1–5, default 2), optional `boxes` (1–4), optional `findingsDir` for draft reports. Returns at once with a `jobId`. Up to 4 scans can run at once. |
| `armor_scan_status` | Polls a scan job by `jobId`: `running` (with the latest progress line), `done` (with the findings, coverage and report files), or `failed` (with the reason). Jobs live only while the MCP server runs. |
| `armor_review_file` | Reviews one file (up to 16 MiB) in Armor's sealed OS sandbox. |
| `local_review_file` | Asks the local small model for a bug/risk pass on one file (up to 2 MiB). |
| `local_judge` | Asks the local small model for one typed decision: `bool`, `choice` or `score`. |
| `local_gitleaks_scan` | Runs local Gitleaks offline on one full folder path and returns redacted JSON findings. Args: `folder`, optional `scopeRoot` (folder must be inside it), optional `timeoutSeconds` (1–120, default 120). Trusted config; 10 MB cap; no archive or symlink traversal. |

## Local Gitleaks scan

Runs the binary at `tools/blackhat-gitleaks/bin/gitleaks` with the trusted
config at `tools/blackhat-gitleaks/gitleaks.toml`, so the target's
`.gitleaks.toml` cannot change the rules. Always redacted; 120 s max; 10 MB file
cap; no archive or symlink traversal; refuses the root, home, folders above
home, and key/browser-profile folders. The temporary report is deleted after
the reply. Full limits and CLI use: [docs/BUG-HUNT-GITLEAKS.md](../../docs/BUG-HUNT-GITLEAKS.md).

## The bug-hunt loop

1. `armor_status` — confirm the tools are ready.
2. `armor_scan_folder` with the target folder and a `findingsDir` — returns a
   `jobId` at once. Armor reads the code in the background and writes one draft
   report per finding.
3. `armor_scan_status` with the `jobId` until status is `done` or `failed`.
   Then read the findings. Pick the files with the most serious candidates.
4. `local_gitleaks_scan` on the approved folder when secrets are in scope — it
   returns redacted JSON findings. Verify each secret is real and in scope.
5. `local_review_file` on those files — the small model gives a cheap second
   pass. Treat its reply as a draft.
6. `local_judge` to classify one candidate at a time when useful. Gate on
   confidence; small models can be confidently wrong.
7. Verify every candidate in the code yourself. Record how to reproduce it in
   the draft. Submit by hand, only inside the program's rules.

Never scan code you are not allowed to test. Armor does not attack live
addresses in this mode; it only reads files.

## Test

```sh
node --test tools/armor-bughunt-mcp/server.test.mjs
```
