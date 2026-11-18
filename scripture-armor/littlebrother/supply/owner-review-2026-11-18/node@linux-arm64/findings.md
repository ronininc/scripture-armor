# node 26.13.1 (linux-arm64) — every finding the acknowledgement covers

Artifact sha256 `89e1853138db51e8b82d3e98ba9c0d3f2956a28e5e55ea1b7e12d25aae92d5dd`. 56 row(s): high 17, info 38, gate 1. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:unscanned-engine-error | node-v26.13.1-linux-arm64/bin/node | (whole file) | unclassified |
| 2 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 3 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 4 | high | behavior-covert-exfiltration | node-v26.13.1-linux-arm64/lib/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 5 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 6 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 7 | info | src-perl-system-interp | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js:1 | file-level: true-capability-expected (same file, other rule) |
| 8 | info | src-perl-system-interp | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js:3 | file-level: true-capability-expected (same file, other rule) |
| 9 | high | behavior-covert-exfiltration | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | true-capability-expected (exact) |
| 10 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 11 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | file-level: true-capability-expected (same file, other rule) |
| 12 | info | src-perl-system-interp | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js:1 | file-level: true-capability-expected (same file, other rule) |
| 13 | info | src-perl-system-interp | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js:3 | file-level: true-capability-expected (same file, other rule) |
| 14 | high | behavior-covert-exfiltration | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | true-capability-expected (exact) |
| 15 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py | file-level: false-positive-not-fixed + false-positive-fixed (same file, other rule) |
| 16 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py | file-level: false-positive-not-fixed + false-positive-fixed (same file, other rule) |
| 17 | info | behavior-silent-persistence | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py:1070 | false-positive-fixed (exact) |
| 18 | high | behavior-silent-persistence | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py:1071 | false-positive-not-fixed (exact) |
| 19 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py | file-level: true-capability-expected (same file, other rule) |
| 20 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py | file-level: true-capability-expected (same file, other rule) |
| 21 | info | src-eval-call | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | file-level: true-capability-expected (same file, other rule) |
| 22 | high | src-py-eval-exec | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | true-capability-expected (exact) |
| 23 | info | src-perl-eval-dynamic | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | file-level: true-capability-expected (same file, other rule) |
| 24 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py | file-level: true-capability-expected (same file, other rule) |
| 25 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py | file-level: true-capability-expected (same file, other rule) |
| 26 | high | src-shell-eval | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py:540 | true-capability-expected (exact) |
| 27 | info | src-perl-eval-dynamic | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py:540 | file-level: true-capability-expected (same file, other rule) |
| 28 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 29 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 30 | info | src-eval-call | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:176 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 31 | info | src-eval-call | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:237 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 32 | info | src-eval-call | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:902 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 33 | info | src-eval-call | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:1179 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 34 | info | src-shell-eval | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:173 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 35 | info | src-py-eval-exec | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:176 | false-positive-fixed (exact) |
| 36 | high | src-py-eval-exec | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:237 | true-capability-expected (exact) |
| 37 | high | src-py-eval-exec | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:902 | true-capability-expected (exact) |
| 38 | high | src-py-eval-exec | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:1179 | true-capability-expected (exact) |
| 39 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py | file-level: true-capability-expected (same file, other rule) |
| 40 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py | file-level: true-capability-expected (same file, other rule) |
| 41 | high | src-py-subprocess-shell | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py:1214 | true-capability-expected (exact) |
| 42 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py | file-level: true-capability-expected (same file, other rule) |
| 43 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py | file-level: true-capability-expected (same file, other rule) |
| 44 | high | src-py-subprocess-shell | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py:355 | true-capability-expected (exact) |
| 45 | high | src-py-subprocess-shell | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py:367 | true-capability-expected (exact) |
| 46 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | file-level: true-capability-expected (same file, other rule) |
| 47 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | file-level: true-capability-expected (same file, other rule) |
| 48 | high | behavior-covert-exfiltration | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | true-capability-expected (exact) |
| 49 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js | file-level: false-positive-not-fixed (same file, other rule) |
| 50 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js | file-level: false-positive-not-fixed (same file, other rule) |
| 51 | high | behavior-silent-persistence | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:14 | false-positive-not-fixed (exact) |
| 52 | high | behavior-silent-persistence | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:16 | false-positive-not-fixed (exact) |
| 53 | high | behavior-silent-persistence | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:18 | false-positive-not-fixed (exact) |
| 54 | info | source-lane-notice | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | file-level: true-capability-expected (same file, other rule) |
| 55 | info | source-language | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | file-level: true-capability-expected (same file, other rule) |
| 56 | high | behavior-covert-exfiltration | node-v26.13.1-linux-arm64/lib/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | true-capability-expected (exact) |
