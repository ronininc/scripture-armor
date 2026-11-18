# node 26.13.1 (win-x64) — every finding the acknowledgement covers

Artifact sha256 `e2edda75bfb089654705cf65a13b58933bfd5f57148e8ebda916f58a2474f1f7`. 56 row(s): high 17, info 38, gate 1. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:unscanned-engine-error | node-v26.13.1-win-x64/node.exe | (whole file) | unclassified |
| 2 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 3 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 4 | high | behavior-covert-exfiltration | node-v26.13.1-win-x64/node_modules/npm/lib/utils/oidc.js | oidc.js | unclassified |
| 5 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | unclassified |
| 6 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | unclassified |
| 7 | info | src-perl-system-interp | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js:1 | unclassified |
| 8 | info | src-perl-system-interp | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js:3 | unclassified |
| 9 | high | behavior-covert-exfiltration | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/commonjs/index.min.js | index.min.js | unclassified |
| 10 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | unclassified |
| 11 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | unclassified |
| 12 | info | src-perl-system-interp | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js:1 | unclassified |
| 13 | info | src-perl-system-interp | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js:3 | unclassified |
| 14 | high | behavior-covert-exfiltration | node-v26.13.1-win-x64/node_modules/npm/node_modules/glob/dist/esm/index.min.js | index.min.js | unclassified |
| 15 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py | unclassified |
| 16 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py | unclassified |
| 17 | info | behavior-silent-persistence | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py:1070 | unclassified |
| 18 | high | behavior-silent-persistence | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/MSVSSettings.py | MSVSSettings.py:1071 | unclassified |
| 19 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py | unclassified |
| 20 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py | unclassified |
| 21 | info | src-eval-call | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | unclassified |
| 22 | high | src-py-eval-exec | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | unclassified |
| 23 | info | src-perl-eval-dynamic | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/gypd.py | gypd.py:26 | unclassified |
| 24 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py | unclassified |
| 25 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py | unclassified |
| 26 | high | src-shell-eval | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py:540 | unclassified |
| 27 | info | src-perl-eval-dynamic | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/generator/make.py | make.py:540 | unclassified |
| 28 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py | unclassified |
| 29 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py | unclassified |
| 30 | info | src-eval-call | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:176 | unclassified |
| 31 | info | src-eval-call | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:237 | unclassified |
| 32 | info | src-eval-call | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:902 | unclassified |
| 33 | info | src-eval-call | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:1179 | unclassified |
| 34 | info | src-shell-eval | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:173 | unclassified |
| 35 | info | src-py-eval-exec | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:176 | unclassified |
| 36 | high | src-py-eval-exec | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:237 | unclassified |
| 37 | high | src-py-eval-exec | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:902 | unclassified |
| 38 | high | src-py-eval-exec | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/input.py | input.py:1179 | unclassified |
| 39 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py | unclassified |
| 40 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py | unclassified |
| 41 | high | src-py-subprocess-shell | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/msvs_emulation.py | msvs_emulation.py:1214 | unclassified |
| 42 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py | unclassified |
| 43 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py | unclassified |
| 44 | high | src-py-subprocess-shell | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py:355 | unclassified |
| 45 | high | src-py-subprocess-shell | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/gyp/pylib/gyp/win_tool.py | win_tool.py:367 | unclassified |
| 46 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | unclassified |
| 47 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | unclassified |
| 48 | high | behavior-covert-exfiltration | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/download.js | download.js | unclassified |
| 49 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js | unclassified |
| 50 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js | unclassified |
| 51 | high | behavior-silent-persistence | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:14 | unclassified |
| 52 | high | behavior-silent-persistence | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:16 | unclassified |
| 53 | high | behavior-silent-persistence | node-v26.13.1-win-x64/node_modules/npm/node_modules/node-gyp/lib/find-python.js | find-python.js:18 | unclassified |
| 54 | info | source-lane-notice | node-v26.13.1-win-x64/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | unclassified |
| 55 | info | source-language | node-v26.13.1-win-x64/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | unclassified |
| 56 | high | behavior-covert-exfiltration | node-v26.13.1-win-x64/node_modules/npm/node_modules/tuf-js/dist/fetcher.js | fetcher.js | unclassified |
