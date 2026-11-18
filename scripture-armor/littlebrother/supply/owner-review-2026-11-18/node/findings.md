# node 26.13.1 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `af6202f5370a3a5209e85dc543758dfd9f44c8726626a236730cd603a67a8559`. 57 row(s): high 18, info 38, gate 1. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:unscanned-engine-error | node-v26.13.1-darwin-arm64/bin/node | (whole file) | unclassified |
| 2 | high | partial:network-exec-capability | node-v26.13.1-darwin-arm64/bin/node | (whole file) | unclassified |
| 3 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 4 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 5 | high | behavior-covert-exfiltration | node-v26.13.1-darwin-arm64/lib/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 6 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 7 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 8 | info | src-perl-system-interp | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js:1 | file-level: true-capability-expected (same file, other rule) |
| 9 | info | src-perl-system-interp | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js:3 | file-level: true-capability-expected (same file, other rule) |
| 10 | high | behavior-covert-exfiltration | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | true-capability-expected (exact) |
| 11 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 12 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 13 | info | src-perl-system-interp | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js:1 | file-level: true-capability-expected (same file, other rule) |
| 14 | info | src-perl-system-interp | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js:3 | file-level: true-capability-expected (same file, other rule) |
| 15 | high | behavior-covert-exfiltration | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | true-capability-expected (exact) |
| 16 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py | file-level: false-positive-not-fixed + false-positive-fixed (same file, other rule) |
| 17 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py | file-level: false-positive-not-fixed + false-positive-fixed (same file, other rule) |
| 18 | info | behavior-silent-persistence | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py:1070 | false-positive-fixed (exact) |
| 19 | high | behavior-silent-persistence | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py:1071 | false-positive-not-fixed (exact) |
| 20 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py | file-level: true-capability-expected (same file, other rule) |
| 21 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py | file-level: true-capability-expected (same file, other rule) |
| 22 | info | src-eval-call | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | file-level: true-capability-expected (same file, other rule) |
| 23 | high | src-py-eval-exec | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | true-capability-expected (exact) |
| 24 | info | src-perl-eval-dynamic | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | file-level: true-capability-expected (same file, other rule) |
| 25 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py | file-level: true-capability-expected (same file, other rule) |
| 26 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py | file-level: true-capability-expected (same file, other rule) |
| 27 | high | src-shell-eval | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py:540 | true-capability-expected (exact) |
| 28 | info | src-perl-eval-dynamic | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py:540 | file-level: true-capability-expected (same file, other rule) |
| 29 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 30 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 31 | info | src-eval-call | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:176 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 32 | info | src-eval-call | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:237 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 33 | info | src-eval-call | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:902 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 34 | info | src-eval-call | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:1179 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 35 | info | src-shell-eval | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:173 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 36 | info | src-py-eval-exec | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:176 | false-positive-fixed (exact) |
| 37 | high | src-py-eval-exec | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:237 | true-capability-expected (exact) |
| 38 | high | src-py-eval-exec | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:902 | true-capability-expected (exact) |
| 39 | high | src-py-eval-exec | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:1179 | true-capability-expected (exact) |
| 40 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py | file-level: true-capability-expected (same file, other rule) |
| 41 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py | file-level: true-capability-expected (same file, other rule) |
| 42 | high | src-py-subprocess-shell | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py:1214 | true-capability-expected (exact) |
| 43 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py | file-level: true-capability-expected (same file, other rule) |
| 44 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py | file-level: true-capability-expected (same file, other rule) |
| 45 | high | src-py-subprocess-shell | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py:355 | true-capability-expected (exact) |
| 46 | high | src-py-subprocess-shell | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py:367 | true-capability-expected (exact) |
| 47 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | file-level: true-capability-expected (same file, other rule) |
| 48 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | file-level: true-capability-expected (same file, other rule) |
| 49 | high | behavior-covert-exfiltration | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | true-capability-expected (exact) |
| 50 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js | file-level: false-positive-not-fixed (same file, other rule) |
| 51 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js | file-level: false-positive-not-fixed (same file, other rule) |
| 52 | high | behavior-silent-persistence | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:14 | false-positive-not-fixed (exact) |
| 53 | high | behavior-silent-persistence | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:16 | false-positive-not-fixed (exact) |
| 54 | high | behavior-silent-persistence | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:18 | false-positive-not-fixed (exact) |
| 55 | info | source-lane-notice | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | file-level: true-capability-expected (same file, other rule) |
| 56 | info | source-language | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | file-level: true-capability-expected (same file, other rule) |
| 57 | high | behavior-covert-exfiltration | node-v26.13.1-darwin-arm64/lib/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | true-capability-expected (exact) |
