# binwalk 3.1.0 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `06f595719417b70a592580258ed980237892eadc198e02363201abe6ca59e49a`. 10 row(s): critical 1, high 6, info 3. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | high | src-shell-pipe-exec | binwalk-3.1.0/Dockerfile | Dockerfile:22 | true-capability-expected (exact) |
| 2 | high | src-shell-download | binwalk-3.1.0/Dockerfile | Dockerfile:22 | true-capability-expected (exact) |
| 3 | critical | source-composite-critical | binwalk-3.1.0/Dockerfile | Dockerfile | true-capability-expected (exact) |
| 4 | info | source-lane-notice | binwalk-3.1.0/dependencies/src.sh | src.sh | file-level: suspicious-owner-review + true-capability-expected (same file, other rule) |
| 5 | high | src-shell-download | binwalk-3.1.0/dependencies/src.sh | src.sh:36 | suspicious-owner-review (exact) |
| 6 | high | src-shell-download | binwalk-3.1.0/dependencies/src.sh | src.sh:46 | true-capability-expected (exact) |
| 7 | info | source-lane-notice | binwalk-3.1.0/dependencies/ubuntu.sh | ubuntu.sh | file-level: true-capability-expected (same file, other rule) |
| 8 | high | src-shell-download | binwalk-3.1.0/dependencies/ubuntu.sh | ubuntu.sh:35 | true-capability-expected (exact) |
| 9 | info | source-lane-notice | binwalk-3.1.0/scripts/binwalk-ui | binwalk-ui | file-level: true-capability-expected (same file, other rule) |
| 10 | high | src-shell-eval | binwalk-3.1.0/scripts/binwalk-ui | binwalk-ui:30 | true-capability-expected (exact) |
