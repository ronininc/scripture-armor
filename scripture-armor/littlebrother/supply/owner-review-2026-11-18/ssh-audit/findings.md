# ssh-audit 3.9.0 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `618ec29801c3abefcef8bb8177f918dcba6b3542f0803ce510cd13bfcd13815d`. 2 row(s): high 1, info 1. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | info | source-lane-notice | ssh-audit-3.9.0/test/docker/debug.sh | debug.sh | file-level: true-capability-expected (same file, other rule) |
| 2 | high | behavior-silent-persistence | ssh-audit-3.9.0/test/docker/debug.sh | debug.sh:6 | true-capability-expected (exact) |
