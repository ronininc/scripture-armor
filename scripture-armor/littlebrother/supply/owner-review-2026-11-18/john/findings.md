# john 1.9.0-jumbo-1 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `f5d123f82983c53d8cc598e174394b074be7a77756f5fb5ed8515918c81e7f3b`. 226 row(s): critical 2, high 213, info 10, gate 1. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | info | source-lane-notice | john-1.9.0-jumbo-1/run/1password2john.py | 1password2john.py | file-level: false-positive-not-fixed (same file, other rule) |
| 2 | high | src-py-eval-exec | john-1.9.0-jumbo-1/run/1password2john.py | 1password2john.py:128 | false-positive-not-fixed (exact) |
| 3 | info | source-lane-notice | john-1.9.0-jumbo-1/run/codepage.pl | codepage.pl | unclassified |
| 4 | high | src-shell-eval | john-1.9.0-jumbo-1/run/codepage.pl | codepage.pl:37 | unclassified |
| 5 | info | source-lane-notice | john-1.9.0-jumbo-1/run/dmg2john.py | dmg2john.py | file-level: false-positive-not-fixed (same file, other rule) |
| 6 | high | src-py-eval-exec | john-1.9.0-jumbo-1/run/dmg2john.py | dmg2john.py:24 | false-positive-not-fixed (exact) |
| 7 | high | src-py-eval-exec | john-1.9.0-jumbo-1/run/dmg2john.py | dmg2john.py:25 | false-positive-not-fixed (exact) |
| 8 | high | src-eval-call | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4948 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 9 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:1781 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 10 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:1787 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 11 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:1788 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 12 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:2782 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 13 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:3625 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 14 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:3746 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 15 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4230 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 16 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4383 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 17 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4384 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 18 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4452 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 19 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4454 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 20 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4455 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 21 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4832 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 22 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4833 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 23 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4887 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 24 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4888 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 25 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4946 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 26 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4964 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 27 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4965 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 28 | high | src-shell-eval | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4995 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 29 | high | src-py-eval-exec | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm:4948 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 30 | critical | source-composite-critical | john-1.9.0-jumbo-1/run/lib/ExifTool.pm | ExifTool.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 31 | info | source-lane-notice | john-1.9.0-jumbo-1/run/netntlm.pl | netntlm.pl | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 32 | high | src-py-eval-exec | john-1.9.0-jumbo-1/run/netntlm.pl | netntlm.pl:183 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 33 | info | source-lane-notice | john-1.9.0-jumbo-1/run/pass_gen.pl | pass_gen.pl | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 34 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pass_gen.pl | pass_gen.pl:555 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 35 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pass_gen.pl | pass_gen.pl:557 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 36 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pass_gen.pl | pass_gen.pl:559 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 37 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pass_gen.pl | pass_gen.pl:561 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 38 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pass_gen.pl | pass_gen.pl:563 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 39 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pass_gen.pl | pass_gen.pl:565 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 40 | high | src-eval-call | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:692 | file-level: true-capability-expected (same file, other rule) |
| 41 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:292 | file-level: true-capability-expected (same file, other rule) |
| 42 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:397 | file-level: true-capability-expected (same file, other rule) |
| 43 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:892 | file-level: true-capability-expected (same file, other rule) |
| 44 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:893 | file-level: true-capability-expected (same file, other rule) |
| 45 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:1272 | file-level: true-capability-expected (same file, other rule) |
| 46 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:1450 | file-level: true-capability-expected (same file, other rule) |
| 47 | high | src-shell-eval | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:1451 | file-level: true-capability-expected (same file, other rule) |
| 48 | high | src-py-eval-exec | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl:692 | file-level: true-capability-expected (same file, other rule) |
| 49 | critical | source-composite-critical | john-1.9.0-jumbo-1/run/pdf2john.pl | pdf2john.pl | file-level: true-capability-expected (same file, other rule) |
| 50 | info | source-lane-notice | john-1.9.0-jumbo-1/src/config.guess | config.guess | file-level: true-capability-expected (same file, other rule) |
| 51 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:141 | true-capability-expected (exact) |
| 52 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:152 | true-capability-expected (exact) |
| 53 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:185 | true-capability-expected (exact) |
| 54 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:361 | true-capability-expected (exact) |
| 55 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:454 | true-capability-expected (exact) |
| 56 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:551 | true-capability-expected (exact) |
| 57 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:631 | true-capability-expected (exact) |
| 58 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:671 | true-capability-expected (exact) |
| 59 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:697 | true-capability-expected (exact) |
| 60 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:911 | true-capability-expected (exact) |
| 61 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:954 | true-capability-expected (exact) |
| 62 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:969 | true-capability-expected (exact) |
| 63 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:1259 | true-capability-expected (exact) |
| 64 | high | src-shell-eval | john-1.9.0-jumbo-1/src/config.guess | config.guess:1374 | true-capability-expected (exact) |
| 65 | info | source-lane-notice | john-1.9.0-jumbo-1/src/configure | configure | file-level: true-capability-expected (same file, other rule) |
| 66 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:121 | true-capability-expected (exact) |
| 67 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:199 | true-capability-expected (exact) |
| 68 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:293 | true-capability-expected (exact) |
| 69 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:324 | true-capability-expected (exact) |
| 70 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:357 | true-capability-expected (exact) |
| 71 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:377 | true-capability-expected (exact) |
| 72 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:379 | true-capability-expected (exact) |
| 73 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:384 | true-capability-expected (exact) |
| 74 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:394 | true-capability-expected (exact) |
| 75 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:470 | true-capability-expected (exact) |
| 76 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:857 | true-capability-expected (exact) |
| 77 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:920 | true-capability-expected (exact) |
| 78 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:946 | true-capability-expected (exact) |
| 79 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1150 | true-capability-expected (exact) |
| 80 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1166 | true-capability-expected (exact) |
| 81 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1197 | true-capability-expected (exact) |
| 82 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1230 | true-capability-expected (exact) |
| 83 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1235 | true-capability-expected (exact) |
| 84 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1328 | true-capability-expected (exact) |
| 85 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1329 | true-capability-expected (exact) |
| 86 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1330 | true-capability-expected (exact) |
| 87 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1331 | true-capability-expected (exact) |
| 88 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1546 | true-capability-expected (exact) |
| 89 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1567 | true-capability-expected (exact) |
| 90 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1584 | true-capability-expected (exact) |
| 91 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1613 | true-capability-expected (exact) |
| 92 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1629 | true-capability-expected (exact) |
| 93 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1650 | true-capability-expected (exact) |
| 94 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1667 | true-capability-expected (exact) |
| 95 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1677 | true-capability-expected (exact) |
| 96 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1692 | true-capability-expected (exact) |
| 97 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1825 | true-capability-expected (exact) |
| 98 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1875 | true-capability-expected (exact) |
| 99 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1889 | true-capability-expected (exact) |
| 100 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1898 | true-capability-expected (exact) |
| 101 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1900 | true-capability-expected (exact) |
| 102 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1904 | true-capability-expected (exact) |
| 103 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1907 | true-capability-expected (exact) |
| 104 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1919 | true-capability-expected (exact) |
| 105 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1922 | true-capability-expected (exact) |
| 106 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1925 | true-capability-expected (exact) |
| 107 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1989 | true-capability-expected (exact) |
| 108 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1992 | true-capability-expected (exact) |
| 109 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1994 | true-capability-expected (exact) |
| 110 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:1998 | true-capability-expected (exact) |
| 111 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2010 | true-capability-expected (exact) |
| 112 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2055 | true-capability-expected (exact) |
| 113 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2057 | true-capability-expected (exact) |
| 114 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2062 | true-capability-expected (exact) |
| 115 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2065 | true-capability-expected (exact) |
| 116 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2078 | true-capability-expected (exact) |
| 117 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2081 | true-capability-expected (exact) |
| 118 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2110 | true-capability-expected (exact) |
| 119 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2116 | true-capability-expected (exact) |
| 120 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2119 | true-capability-expected (exact) |
| 121 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2132 | true-capability-expected (exact) |
| 122 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2135 | true-capability-expected (exact) |
| 123 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2177 | true-capability-expected (exact) |
| 124 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2179 | true-capability-expected (exact) |
| 125 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2185 | true-capability-expected (exact) |
| 126 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2192 | true-capability-expected (exact) |
| 127 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2195 | true-capability-expected (exact) |
| 128 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2208 | true-capability-expected (exact) |
| 129 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2211 | true-capability-expected (exact) |
| 130 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2233 | true-capability-expected (exact) |
| 131 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2235 | true-capability-expected (exact) |
| 132 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2239 | true-capability-expected (exact) |
| 133 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2246 | true-capability-expected (exact) |
| 134 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2249 | true-capability-expected (exact) |
| 135 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2374 | true-capability-expected (exact) |
| 136 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2383 | true-capability-expected (exact) |
| 137 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2384 | true-capability-expected (exact) |
| 138 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2409 | true-capability-expected (exact) |
| 139 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2424 | true-capability-expected (exact) |
| 140 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2540 | true-capability-expected (exact) |
| 141 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2541 | true-capability-expected (exact) |
| 142 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2542 | true-capability-expected (exact) |
| 143 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2543 | true-capability-expected (exact) |
| 144 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:2566 | true-capability-expected (exact) |
| 145 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:4130 | true-capability-expected (exact) |
| 146 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:4183 | true-capability-expected (exact) |
| 147 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:4253 | true-capability-expected (exact) |
| 148 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:4309 | true-capability-expected (exact) |
| 149 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:4320 | true-capability-expected (exact) |
| 150 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:4366 | true-capability-expected (exact) |
| 151 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:4915 | true-capability-expected (exact) |
| 152 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:7378 | true-capability-expected (exact) |
| 153 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:7389 | true-capability-expected (exact) |
| 154 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:7391 | true-capability-expected (exact) |
| 155 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:7395 | true-capability-expected (exact) |
| 156 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:7607 | true-capability-expected (exact) |
| 157 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:7616 | true-capability-expected (exact) |
| 158 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:7617 | true-capability-expected (exact) |
| 159 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:8335 | true-capability-expected (exact) |
| 160 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:12634 | true-capability-expected (exact) |
| 161 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:13013 | true-capability-expected (exact) |
| 162 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:13068 | true-capability-expected (exact) |
| 163 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:13214 | true-capability-expected (exact) |
| 164 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:13248 | true-capability-expected (exact) |
| 165 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:13257 | true-capability-expected (exact) |
| 166 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:13258 | true-capability-expected (exact) |
| 167 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:13967 | true-capability-expected (exact) |
| 168 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:14259 | true-capability-expected (exact) |
| 169 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:14386 | true-capability-expected (exact) |
| 170 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:14395 | true-capability-expected (exact) |
| 171 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:14396 | true-capability-expected (exact) |
| 172 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:14825 | true-capability-expected (exact) |
| 173 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:15034 | true-capability-expected (exact) |
| 174 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:15061 | true-capability-expected (exact) |
| 175 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:15093 | true-capability-expected (exact) |
| 176 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:15102 | true-capability-expected (exact) |
| 177 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:15103 | true-capability-expected (exact) |
| 178 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16512 | true-capability-expected (exact) |
| 179 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16521 | true-capability-expected (exact) |
| 180 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16522 | true-capability-expected (exact) |
| 181 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16730 | true-capability-expected (exact) |
| 182 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16787 | true-capability-expected (exact) |
| 183 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16797 | true-capability-expected (exact) |
| 184 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16799 | true-capability-expected (exact) |
| 185 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16804 | true-capability-expected (exact) |
| 186 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16814 | true-capability-expected (exact) |
| 187 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16921 | true-capability-expected (exact) |
| 188 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:16954 | true-capability-expected (exact) |
| 189 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:17254 | true-capability-expected (exact) |
| 190 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:17510 | true-capability-expected (exact) |
| 191 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:17705 | true-capability-expected (exact) |
| 192 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:17731 | true-capability-expected (exact) |
| 193 | high | src-shell-eval | john-1.9.0-jumbo-1/src/configure | configure:17744 | true-capability-expected (exact) |
| 194 | info | source-lane-notice | john-1.9.0-jumbo-1/src/install-sh | install-sh | file-level: true-capability-expected (same file, other rule) |
| 195 | high | src-shell-eval | john-1.9.0-jumbo-1/src/install-sh | install-sh:399 | true-capability-expected (exact) |
| 196 | high | src-shell-eval | john-1.9.0-jumbo-1/src/install-sh | install-sh:438 | true-capability-expected (exact) |
| 197 | high | src-shell-eval | john-1.9.0-jumbo-1/src/install-sh | install-sh:478 | true-capability-expected (exact) |
| 198 | gate | verdict:executable-not-analysed | john-1.9.0-jumbo-1/src/packaging/com.openwall.John.desktop | (whole file) | gate-fact-not-a-behaviour (exact) |
| 199 | info | source-lane-notice | john-1.9.0-jumbo-1/src/truth.pl | truth.pl | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 200 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:39 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 201 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:40 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 202 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:51 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 203 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:52 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 204 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:61 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 205 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:62 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 206 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:71 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 207 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:72 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 208 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:81 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 209 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:82 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 210 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:91 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 211 | high | src-eval-call | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:92 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 212 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:39 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 213 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:40 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 214 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:51 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 215 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:52 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 216 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:61 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 217 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:62 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 218 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:71 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 219 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:72 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 220 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:81 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 221 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:82 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 222 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:91 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 223 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/truth.pl | truth.pl:92 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 224 | info | source-lane-notice | john-1.9.0-jumbo-1/src/unused/SHA512_qnx.pm | SHA512_qnx.pm | file-level: true-capability-expected (same file, other rule) |
| 225 | high | src-eval-call | john-1.9.0-jumbo-1/src/unused/SHA512_qnx.pm | SHA512_qnx.pm:74 | file-level: true-capability-expected (same file, other rule) |
| 226 | high | src-py-eval-exec | john-1.9.0-jumbo-1/src/unused/SHA512_qnx.pm | SHA512_qnx.pm:74 | file-level: true-capability-expected (same file, other rule) |
