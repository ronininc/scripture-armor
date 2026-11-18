# ffuf 2.3.0 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `891e6358f7c72c951ce6fcef82a3736e91b34034e95edbd305505c9d31cfff13`. 7 row(s): high 5, medium 1, info 1. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | high | dangerous-import | ffuf | import: accept | file-level: true-capability-expected (same file, other rule) |
| 2 | high | dangerous-import | ffuf | import: bind | file-level: true-capability-expected (same file, other rule) |
| 3 | high | dangerous-import | ffuf | import: connect | file-level: true-capability-expected (same file, other rule) |
| 4 | high | dangerous-import | ffuf | import: listen | file-level: true-capability-expected (same file, other rule) |
| 5 | high | dangerous-import | ffuf | import: socket | file-level: true-capability-expected (same file, other rule) |
| 6 | medium | dangerous-import | ffuf | import: ptrace | file-level: true-capability-expected (same file, other rule) |
| 7 | info | library-identification-status | ffuf | (whole file) | file-level: true-capability-expected (same file, other rule) |
