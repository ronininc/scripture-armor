# gobuster 3.8.2 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `dc37fdfcb67db44e90f54db785218e2ed4ba4fe7552979f9032c6cc8df93d94e`. 6 row(s): critical 1, high 5. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | high | dangerous-import | gobuster | import: accept | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 2 | high | dangerous-import | gobuster | import: bind | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 3 | high | dangerous-import | gobuster | import: connect | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 4 | high | dangerous-import | gobuster | import: listen | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 5 | high | dangerous-import | gobuster | import: socket | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 6 | critical | sink-reachability | gobuster | runtime.osinit_hack_trampoline -> execve @ 10007c734 | false-positive-not-fixed (same file+rule) |
