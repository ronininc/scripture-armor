# sqlmap 1.10.11 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `b9f4f09a7c7fc044c359b8df2c4c12c565ec87049b7c07d3a176a67928df287f`. 88 row(s): critical 5, high 57, medium 5, info 21. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/data/procs/oracle/read_file_export_extension.sql | read_file_export_extension.sql | unclassified |
| 2 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/data/procs/oracle/read_file_export_extension.sql | read_file_export_extension.sql:1 | unclassified |
| 3 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/extra/beep/beep.py | beep.py | file-level: true-capability-expected (same file, other rule) |
| 4 | high | src-py-os-system | sqlmap-1.10.11/sqlmap/extra/beep/beep.py | beep.py:41 | true-capability-expected (exact) |
| 5 | high | src-py-os-system | sqlmap-1.10.11/sqlmap/extra/beep/beep.py | beep.py:44 | true-capability-expected (exact) |
| 6 | high | src-py-os-system | sqlmap-1.10.11/sqlmap/extra/beep/beep.py | beep.py:53 | true-capability-expected (exact) |
| 7 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/extra/dbwire/firebird.py | firebird.py | file-level: true-capability-expected (same file, other rule) |
| 8 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/extra/dbwire/firebird.py | firebird.py | true-capability-expected (exact) |
| 9 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/extra/shutils/pypi.sh | pypi.sh | file-level: true-capability-expected (same file, other rule) |
| 10 | high | src-shell-download | sqlmap-1.10.11/sqlmap/extra/shutils/pypi.sh | pypi.sh:70 | true-capability-expected (exact) |
| 11 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/controller/controller.py | controller.py | file-level: true-capability-expected (same file, other rule) |
| 12 | high | src-py-subprocess-shell | sqlmap-1.10.11/sqlmap/lib/controller/controller.py | controller.py:793 | true-capability-expected (exact) |
| 13 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/core/common.py | common.py:5202 | true-capability-expected (exact) |
| 14 | high | src-py-subprocess-shell | sqlmap-1.10.11/sqlmap/lib/core/common.py | common.py:6012 | true-capability-expected (exact) |
| 15 | medium | behavior-removal-resistance | sqlmap-1.10.11/sqlmap/lib/core/common.py | common.py:2484 | true-capability-expected (exact) |
| 16 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/lib/core/common.py | common.py | true-capability-expected (exact) |
| 17 | critical | source-composite-critical | sqlmap-1.10.11/sqlmap/lib/core/common.py | common.py | true-capability-expected (exact) |
| 18 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/core/option.py | option.py | file-level: true-capability-expected (same file, other rule) |
| 19 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/lib/core/option.py | option.py | true-capability-expected (exact) |
| 20 | high | src-shell-eval | sqlmap-1.10.11/sqlmap/lib/core/settings.py | settings.py:1301 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 21 | high | behavior-silent-persistence | sqlmap-1.10.11/sqlmap/lib/core/settings.py | settings.py:393 | false-positive-fixed (exact) |
| 22 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/lib/core/settings.py | settings.py | true-capability-expected (exact) |
| 23 | critical | source-composite-critical | sqlmap-1.10.11/sqlmap/lib/core/settings.py | settings.py | false-positive-fixed (exact) |
| 24 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/core/testing.py | testing.py | file-level: true-capability-expected (same file, other rule) |
| 25 | medium | behavior-removal-resistance | sqlmap-1.10.11/sqlmap/lib/core/testing.py | testing.py:275 | file-level: true-capability-expected (same file, other rule) |
| 26 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/lib/core/testing.py | testing.py | true-capability-expected (exact) |
| 27 | high | src-py-subprocess-shell | sqlmap-1.10.11/sqlmap/lib/core/update.py | update.py:52 | suspicious-owner-review (exact) |
| 28 | high | src-py-subprocess-shell | sqlmap-1.10.11/sqlmap/lib/core/update.py | update.py:138 | suspicious-owner-review (exact) |
| 29 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/lib/core/update.py | update.py | suspicious-owner-review (exact) |
| 30 | critical | source-composite-critical | sqlmap-1.10.11/sqlmap/lib/core/update.py | update.py | suspicious-owner-review (exact) |
| 31 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/parse/cmdline.py | cmdline.py | file-level: true-capability-expected (same file, other rule) |
| 32 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/lib/parse/cmdline.py | cmdline.py | true-capability-expected (exact) |
| 33 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/request/connect.py | connect.py | file-level: true-capability-expected (same file, other rule) |
| 34 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/lib/request/connect.py | connect.py | true-capability-expected (exact) |
| 35 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/request/inject.py | inject.py | file-level: true-capability-expected (same file, other rule) |
| 36 | high | src-eval-call | sqlmap-1.10.11/sqlmap/lib/request/inject.py | inject.py:832 | file-level: true-capability-expected (same file, other rule) |
| 37 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/request/inject.py | inject.py:832 | true-capability-expected (exact) |
| 38 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/takeover/registry.py | registry.py | file-level: true-capability-expected (same file, other rule) |
| 39 | high | behavior-silent-persistence | sqlmap-1.10.11/sqlmap/lib/takeover/registry.py | registry.py:43 | true-capability-expected (exact) |
| 40 | medium | src-child-process | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:203 | true-capability-expected (exact) |
| 41 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:148 | true-capability-expected (exact) |
| 42 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:153 | true-capability-expected (exact) |
| 43 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:168 | true-capability-expected (exact) |
| 44 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:169 | true-capability-expected (exact) |
| 45 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:170 | true-capability-expected (exact) |
| 46 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:182 | true-capability-expected (exact) |
| 47 | high | src-py-os-system | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:84 | true-capability-expected (exact) |
| 48 | high | src-py-os-system | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:86 | true-capability-expected (exact) |
| 49 | high | src-py-os-system | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:97 | true-capability-expected (exact) |
| 50 | high | src-py-os-system | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py:98 | true-capability-expected (exact) |
| 51 | critical | source-composite-critical | sqlmap-1.10.11/sqlmap/lib/techniques/ssti/inject.py | inject.py | true-capability-expected (exact) |
| 52 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/techniques/xslt/inject.py | inject.py | unclassified |
| 53 | high | src-shell-eval | sqlmap-1.10.11/sqlmap/lib/techniques/xslt/inject.py | inject.py:499 | unclassified |
| 54 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/techniques/xxe/inject.py | inject.py | unclassified |
| 55 | high | src-shell-eval | sqlmap-1.10.11/sqlmap/lib/techniques/xxe/inject.py | inject.py:678 | unclassified |
| 56 | high | src-shell-eval | sqlmap-1.10.11/sqlmap/lib/techniques/xxe/inject.py | inject.py:693 | unclassified |
| 57 | high | src-shell-eval | sqlmap-1.10.11/sqlmap/lib/techniques/xxe/inject.py | inject.py:836 | unclassified |
| 58 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/lib/utils/api.py | api.py | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 59 | high | src-shell-download | sqlmap-1.10.11/sqlmap/lib/utils/api.py | api.py:1004 | false-positive-not-fixed (exact) |
| 60 | high | src-shell-download | sqlmap-1.10.11/sqlmap/lib/utils/api.py | api.py:1005 | false-positive-not-fixed (exact) |
| 61 | high | src-shell-download | sqlmap-1.10.11/sqlmap/lib/utils/api.py | api.py:1006 | false-positive-not-fixed (exact) |
| 62 | high | src-shell-download | sqlmap-1.10.11/sqlmap/lib/utils/api.py | api.py:1007 | false-positive-not-fixed (exact) |
| 63 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/plugins/dbms/h2/takeover.py | takeover.py | file-level: false-positive-fixed (same file, other rule) |
| 64 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/plugins/dbms/h2/takeover.py | takeover.py:32 | false-positive-fixed (exact) |
| 65 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/tests/test_authrefresh.py | test_authrefresh.py | file-level: true-capability-expected (same file, other rule) |
| 66 | high | src-eval-call | sqlmap-1.10.11/sqlmap/tests/test_authrefresh.py | test_authrefresh.py:50 | file-level: true-capability-expected (same file, other rule) |
| 67 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/tests/test_authrefresh.py | test_authrefresh.py:50 | true-capability-expected (exact) |
| 68 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/tests/test_bigarray.py | test_bigarray.py | file-level: true-capability-expected (same file, other rule) |
| 69 | high | src-py-pickle-loads | sqlmap-1.10.11/sqlmap/tests/test_bigarray.py | test_bigarray.py:88 | true-capability-expected (exact) |
| 70 | high | src-py-pickle-loads | sqlmap-1.10.11/sqlmap/tests/test_bigarray.py | test_bigarray.py:116 | true-capability-expected (exact) |
| 71 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/tests/test_keyset_engine.py | test_keyset_engine.py | file-level: true-capability-expected (same file, other rule) |
| 72 | high | src-eval-call | sqlmap-1.10.11/sqlmap/tests/test_keyset_engine.py | test_keyset_engine.py:48 | file-level: true-capability-expected (same file, other rule) |
| 73 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/tests/test_keyset_engine.py | test_keyset_engine.py:48 | true-capability-expected (exact) |
| 74 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/tests/test_option.py | test_option.py | file-level: true-capability-expected (same file, other rule) |
| 75 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/tests/test_option.py | test_option.py | true-capability-expected (exact) |
| 76 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/tests/test_xslt.py | test_xslt.py | unclassified |
| 77 | high | src-shell-eval | sqlmap-1.10.11/sqlmap/tests/test_xslt.py | test_xslt.py:211 | unclassified |
| 78 | high | src-shell-eval | sqlmap-1.10.11/sqlmap/tests/test_xslt.py | test_xslt.py:228 | unclassified |
| 79 | high | src-eval-call | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py:3861 | file-level: true-capability-expected (same file, other rule) |
| 80 | medium | behavior-remote-activation | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py:3602 | true-capability-expected (exact) |
| 81 | medium | behavior-remote-activation | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py:3639 | true-capability-expected (exact) |
| 82 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py:143 | true-capability-expected (exact) |
| 83 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py:3861 | true-capability-expected (exact) |
| 84 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py:4256 | true-capability-expected (exact) |
| 85 | high | behavior-covert-exfiltration | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py | true-capability-expected (exact) |
| 86 | critical | source-composite-critical | sqlmap-1.10.11/sqlmap/thirdparty/bottle/bottle.py | bottle.py | true-capability-expected (exact) |
| 87 | info | source-lane-notice | sqlmap-1.10.11/sqlmap/thirdparty/six/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 88 | high | src-py-eval-exec | sqlmap-1.10.11/sqlmap/thirdparty/six/__init__.py | __init__.py:740 | true-capability-expected (exact) |
