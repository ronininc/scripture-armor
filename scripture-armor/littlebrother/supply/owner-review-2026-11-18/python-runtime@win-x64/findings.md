# python-runtime 3.15.2+20261110 (win-x64) — every finding the acknowledgement covers

Artifact sha256 `ecd90d78accb906e3d47f6cdb409a610da10475f94d15ebdd8cb2e0561b71df6`. 616 row(s): critical 4, high 230, medium 58, info 323, gate 1. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_18000dc54 -> strcpy @ 180003b0b | unclassified |
| 2 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_18000dc54 -> strcpy @ 18000ee8b | unclassified |
| 3 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_18000dc54 -> strcpy @ 180008cd9 | unclassified |
| 4 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_180003110 -> strcpy @ 1800032b7 | unclassified |
| 5 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_180003110 -> strcpy @ 180003554 | unclassified |
| 6 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_180002af0 -> strcpy @ 180013952 | unclassified |
| 7 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_18000152c -> strcpy @ 180008cd9 | unclassified |
| 8 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_180002c70 -> strcpy @ 180003b0b | unclassified |
| 9 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_180002c70 -> strcpy @ 18000ee8b | unclassified |
| 10 | high | sink-reachability | python/DLLs/_ctypes.pyd | FUN_180002c70 -> strcpy @ 180008cd9 | unclassified |
| 11 | medium | unbounded-copy-call | python/DLLs/_ctypes.pyd | FUN_180001770 -> strcpy | unclassified |
| 12 | medium | unbounded-copy-call | python/DLLs/_ctypes.pyd | FUN_180013808 -> strcpy | unclassified |
| 13 | medium | unbounded-copy-call | python/DLLs/_ctypes.pyd | FUN_180003a20 -> strcpy | unclassified |
| 14 | medium | unbounded-copy-call | python/DLLs/_ctypes.pyd | FUN_18000ee30 -> strcpy | unclassified |
| 15 | medium | unbounded-copy-call | python/DLLs/_ctypes.pyd | FUN_180003110 -> strcpy | unclassified |
| 16 | info | library-identification-status | python/DLLs/_ctypes.pyd | (whole file) | unclassified |
| 17 | info | static-analysis-limited | python/DLLs/_ctypes.pyd | (whole file) | unclassified |
| 18 | high | sink-reachability | python/DLLs/_ctypes_test.pyd | my_strdup -> strcpy @ 1800175f5 | unclassified |
| 19 | medium | unbounded-copy-call | python/DLLs/_ctypes_test.pyd | my_strdup -> strcpy | unclassified |
| 20 | info | library-identification-status | python/DLLs/_ctypes_test.pyd | (whole file) | unclassified |
| 21 | high | sink-reachability | python/DLLs/_multiprocessing.pyd | FUN_18000283c -> strcpy @ 180002906 | unclassified |
| 22 | high | sink-reachability | python/DLLs/_multiprocessing.pyd | FUN_180002524 -> strcpy @ 180002c4a | unclassified |
| 23 | medium | unbounded-copy-call | python/DLLs/_multiprocessing.pyd | FUN_180002bcc -> strcpy | unclassified |
| 24 | medium | unbounded-copy-call | python/DLLs/_multiprocessing.pyd | FUN_1800028b0 -> strcpy | unclassified |
| 25 | info | library-identification-status | python/DLLs/_multiprocessing.pyd | (whole file) | unclassified |
| 26 | high | dangerous-import | python/DLLs/_remote_debugging.pyd | import: WriteProcessMemory | unclassified |
| 27 | info | library-identification-status | python/DLLs/_remote_debugging.pyd | (whole file) | unclassified |
| 28 | info | static-analysis-limited | python/DLLs/_remote_debugging.pyd | (whole file) | unclassified |
| 29 | high | sink-reachability | python/DLLs/_testbuffer.pyd | FUN_180002ea0 -> strcpy @ 180002743 | unclassified |
| 30 | high | sink-reachability | python/DLLs/_testbuffer.pyd | FUN_180002cd0 -> strcpy @ 180002743 | unclassified |
| 31 | high | sink-reachability | python/DLLs/_testbuffer.pyd | FUN_1800045c0 -> strcpy @ 1800046e1 | unclassified |
| 32 | medium | unbounded-copy-call | python/DLLs/_testbuffer.pyd | FUN_1800020a0 -> strcpy | unclassified |
| 33 | medium | unbounded-copy-call | python/DLLs/_testbuffer.pyd | FUN_1800045c0 -> strcpy | unclassified |
| 34 | info | library-identification-status | python/DLLs/_testbuffer.pyd | (whole file) | unclassified |
| 35 | high | sink-reachability | python/DLLs/_testcapi.pyd | FUN_180017590 -> strcpy @ 1800177a5 | unclassified |
| 36 | medium | unbounded-copy-call | python/DLLs/_testcapi.pyd | FUN_180017590 -> strcpy | unclassified |
| 37 | info | library-identification-status | python/DLLs/_testcapi.pyd | (whole file) | unclassified |
| 38 | high | sink-reachability | python/DLLs/_tkinter.pyd | FUN_180005054 -> strcpy @ 18000437a | unclassified |
| 39 | medium | unbounded-copy-call | python/DLLs/_tkinter.pyd | FUN_18000412c -> strcpy | unclassified |
| 40 | info | library-identification-status | python/DLLs/_tkinter.pyd | (whole file) | unclassified |
| 41 | gate | verdict:unscanned-engine-error | python/DLLs/libcrypto-3-x64.dll | (whole file) | unclassified |
| 42 | high | sink-reachability | python/DLLs/libssl-3-x64.dll | FUN_18011d0f0 -> strcpy @ 180119c64 | unclassified |
| 43 | high | sink-reachability | python/DLLs/libssl-3-x64.dll | FUN_18011d0f0 -> strcpy @ 180119c7f | unclassified |
| 44 | high | sink-reachability | python/DLLs/libssl-3-x64.dll | FUN_18011f6a0 -> strcpy @ 180119c64 | unclassified |
| 45 | high | sink-reachability | python/DLLs/libssl-3-x64.dll | FUN_18011f6a0 -> strcpy @ 180119c7f | unclassified |
| 46 | medium | unbounded-copy-call | python/DLLs/libssl-3-x64.dll | FUN_180119bc0 -> strcpy | unclassified |
| 47 | info | library-identification-status | python/DLLs/libssl-3-x64.dll | (whole file) | unclassified |
| 48 | info | static-analysis-limited | python/DLLs/libssl-3-x64.dll | (whole file) | unclassified |
| 49 | medium | dangerous-import | python/DLLs/tcl90.dll | import: IsDebuggerPresent | unclassified |
| 50 | high | sink-reachability | python/DLLs/tcl90.dll | FUN_1800ed460 -> CreateProcessW | unclassified |
| 51 | high | sink-reachability | python/DLLs/tcl90.dll | TclCreatePipeline -> CreateProcessW | unclassified |
| 52 | high | sink-reachability | python/DLLs/tcl90.dll | TclpCreateProcess -> CreateProcessW | unclassified |
| 53 | high | sink-reachability | python/DLLs/tcl90.dll | Tcl_OpenCommandChannel -> CreateProcessW | unclassified |
| 54 | high | sink-reachability | python/DLLs/tcl90.dll | FUN_1800ec880 -> CreateProcessW | unclassified |
| 55 | info | library-identification-status | python/DLLs/tcl90.dll | (whole file) | unclassified |
| 56 | info | static-analysis-limited | python/DLLs/tcl90.dll | (whole file) | unclassified |
| 57 | high | dangerous-import | python/DLLs/tcl9tk90.dll | import: BitBlt | unclassified |
| 58 | high | dangerous-import | python/DLLs/tcl9tk90.dll | import: GetDC | unclassified |
| 59 | medium | dangerous-import | python/DLLs/tcl9tk90.dll | import: IsDebuggerPresent | unclassified |
| 60 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18013a3f0 | unclassified |
| 61 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18013a570 | unclassified |
| 62 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18013a870 | unclassified |
| 63 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18013aa90 | unclassified |
| 64 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015a7b0 | unclassified |
| 65 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015a8c0 | unclassified |
| 66 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015aa90 | unclassified |
| 67 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015b1a0 | unclassified |
| 68 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015bb80 | unclassified |
| 69 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015be80 | unclassified |
| 70 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015c000 | unclassified |
| 71 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015c7f0 | unclassified |
| 72 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015cdf0 | unclassified |
| 73 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015ced0 | unclassified |
| 74 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015cf80 | unclassified |
| 75 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015d250 | unclassified |
| 76 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015d6a0 | unclassified |
| 77 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015d9b0 | unclassified |
| 78 | info | embedded-endpoint | python/DLLs/tcl9tk90.dll | string @ 18015db80 | unclassified |
| 79 | info | library-identification-status | python/DLLs/tcl9tk90.dll | (whole file) | unclassified |
| 80 | high | sink-reachability | python/DLLs/unicodedata.pyd | FUN_1800054dc -> strcpy @ 180003e8c | unclassified |
| 81 | high | sink-reachability | python/DLLs/unicodedata.pyd | FUN_1800054dc -> strcpy @ 180003ece | unclassified |
| 82 | high | sink-reachability | python/DLLs/unicodedata.pyd | FUN_1800054dc -> strcpy @ 180003f0b | unclassified |
| 83 | high | sink-reachability | python/DLLs/unicodedata.pyd | FUN_180001e30 -> strcpy @ 180003e8c | unclassified |
| 84 | high | sink-reachability | python/DLLs/unicodedata.pyd | FUN_180001e30 -> strcpy @ 180003ece | unclassified |
| 85 | high | sink-reachability | python/DLLs/unicodedata.pyd | FUN_180001e30 -> strcpy @ 180003f0b | unclassified |
| 86 | medium | unbounded-copy-call | python/DLLs/unicodedata.pyd | FUN_180003deb -> strcpy | unclassified |
| 87 | info | library-identification-status | python/DLLs/unicodedata.pyd | (whole file) | unclassified |
| 88 | info | static-analysis-limited | python/DLLs/unicodedata.pyd | (whole file) | unclassified |
| 89 | info | source-lane-notice | python/Lib/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 90 | info | source-language | python/Lib/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 91 | info | src-py-os-system | python/Lib/_aix_support.py | _aix_support.py:10 | false-positive-fixed (exact) |
| 92 | high | src-py-os-system | python/Lib/_aix_support.py | _aix_support.py:23 | true-capability-expected (exact) |
| 93 | info | source-lane-notice | python/Lib/_osx_support.py | _osx_support.py | unclassified |
| 94 | info | source-language | python/Lib/_osx_support.py | _osx_support.py | unclassified |
| 95 | info | src-py-os-system | python/Lib/_osx_support.py | _osx_support.py:58 | unclassified |
| 96 | high | src-py-os-system | python/Lib/_osx_support.py | _osx_support.py:75 | unclassified |
| 97 | high | src-py-os-system | python/Lib/_osx_support.py | _osx_support.py:293 | unclassified |
| 98 | info | source-lane-notice | python/Lib/_pydatetime.py | _pydatetime.py | unclassified |
| 99 | info | source-language | python/Lib/_pydatetime.py | _pydatetime.py | unclassified |
| 100 | high | src-py-pickle-loads | python/Lib/_pydatetime.py | _pydatetime.py:1020 | unclassified |
| 101 | high | src-py-pickle-loads | python/Lib/_pydatetime.py | _pydatetime.py:1457 | unclassified |
| 102 | high | src-py-pickle-loads | python/Lib/_pydatetime.py | _pydatetime.py:1813 | unclassified |
| 103 | info | source-lane-notice | python/Lib/_pyrepl/console.py | console.py | unclassified |
| 104 | info | source-language | python/Lib/_pyrepl/console.py | console.py | unclassified |
| 105 | high | src-py-eval-exec | python/Lib/_pyrepl/console.py | console.py:235 | unclassified |
| 106 | info | source-lane-notice | python/Lib/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 107 | info | source-language | python/Lib/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 108 | info | src-eval-call | python/Lib/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 109 | info | src-eval-call | python/Lib/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 110 | high | src-py-eval-exec | python/Lib/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 111 | high | src-py-eval-exec | python/Lib/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 112 | info | source-lane-notice | python/Lib/_pyrepl/main.py | main.py | unclassified |
| 113 | info | source-language | python/Lib/_pyrepl/main.py | main.py | unclassified |
| 114 | high | src-py-eval-exec | python/Lib/_pyrepl/main.py | main.py:46 | unclassified |
| 115 | high | src-py-os-system | python/Lib/_pyrepl/pager.py | pager.py:39 | unclassified |
| 116 | high | src-py-os-system | python/Lib/_pyrepl/pager.py | pager.py:41 | unclassified |
| 117 | high | src-py-os-system | python/Lib/_pyrepl/pager.py | pager.py:48 | unclassified |
| 118 | high | src-py-os-system | python/Lib/_pyrepl/pager.py | pager.py:175 | unclassified |
| 119 | high | src-py-subprocess-shell | python/Lib/_pyrepl/pager.py | pager.py:142 | unclassified |
| 120 | critical | source-composite-critical | python/Lib/_pyrepl/pager.py | pager.py | unclassified |
| 121 | info | source-lane-notice | python/Lib/annotationlib.py | annotationlib.py | unclassified |
| 122 | info | source-language | python/Lib/annotationlib.py | annotationlib.py | unclassified |
| 123 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:151 | unclassified |
| 124 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:173 | unclassified |
| 125 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:222 | unclassified |
| 126 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:237 | unclassified |
| 127 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:964 | unclassified |
| 128 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:978 | unclassified |
| 129 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:980 | unclassified |
| 130 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:983 | unclassified |
| 131 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:984 | unclassified |
| 132 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:1108 | unclassified |
| 133 | info | src-eval-call | python/Lib/annotationlib.py | annotationlib.py:1116 | unclassified |
| 134 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:151 | unclassified |
| 135 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:173 | unclassified |
| 136 | high | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:222 | unclassified |
| 137 | high | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:237 | unclassified |
| 138 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:964 | unclassified |
| 139 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:978 | unclassified |
| 140 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:980 | unclassified |
| 141 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:983 | unclassified |
| 142 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:984 | unclassified |
| 143 | info | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:1108 | unclassified |
| 144 | high | src-py-eval-exec | python/Lib/annotationlib.py | annotationlib.py:1116 | unclassified |
| 145 | info | src-perl-eval-dynamic | python/Lib/annotationlib.py | annotationlib.py:1116 | unclassified |
| 146 | info | source-lane-notice | python/Lib/asyncio/__main__.py | __main__.py | unclassified |
| 147 | info | source-language | python/Lib/asyncio/__main__.py | __main__.py | unclassified |
| 148 | high | src-py-eval-exec | python/Lib/asyncio/__main__.py | __main__.py:108 | unclassified |
| 149 | info | source-lane-notice | python/Lib/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 150 | info | source-language | python/Lib/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 151 | high | behavior-sensor-access | python/Lib/asyncio/windows_utils.py | windows_utils.py:56 | false-positive-not-fixed (exact) |
| 152 | info | source-lane-notice | python/Lib/bdb.py | bdb.py | unclassified |
| 153 | info | source-language | python/Lib/bdb.py | bdb.py | unclassified |
| 154 | info | src-eval-call | python/Lib/bdb.py | bdb.py:920 | unclassified |
| 155 | info | src-eval-call | python/Lib/bdb.py | bdb.py:932 | unclassified |
| 156 | info | src-eval-call | python/Lib/bdb.py | bdb.py:1157 | unclassified |
| 157 | info | src-shell-eval | python/Lib/bdb.py | bdb.py:1167 | unclassified |
| 158 | info | src-py-eval-exec | python/Lib/bdb.py | bdb.py:898 | unclassified |
| 159 | high | src-py-eval-exec | python/Lib/bdb.py | bdb.py:912 | unclassified |
| 160 | info | src-py-eval-exec | python/Lib/bdb.py | bdb.py:920 | unclassified |
| 161 | high | src-py-eval-exec | python/Lib/bdb.py | bdb.py:932 | unclassified |
| 162 | high | src-py-eval-exec | python/Lib/bdb.py | bdb.py:1157 | unclassified |
| 163 | info | source-lane-notice | python/Lib/code.py | code.py | unclassified |
| 164 | info | source-language | python/Lib/code.py | code.py | unclassified |
| 165 | high | src-py-eval-exec | python/Lib/code.py | code.py:91 | unclassified |
| 166 | info | source-lane-notice | python/Lib/collections/__init__.py | __init__.py | unclassified |
| 167 | info | source-language | python/Lib/collections/__init__.py | __init__.py | unclassified |
| 168 | info | src-eval-call | python/Lib/collections/__init__.py | __init__.py:447 | unclassified |
| 169 | high | src-py-eval-exec | python/Lib/collections/__init__.py | __init__.py:447 | unclassified |
| 170 | info | source-lane-notice | python/Lib/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 171 | info | source-language | python/Lib/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 172 | info | src-py-eval-exec | python/Lib/concurrent/interpreters/__init__.py | __init__.py:38 | unclassified |
| 173 | info | src-py-eval-exec | python/Lib/concurrent/interpreters/__init__.py | __init__.py:106 | unclassified |
| 174 | high | src-py-eval-exec | python/Lib/concurrent/interpreters/__init__.py | __init__.py:203 | unclassified |
| 175 | high | src-py-eval-exec | python/Lib/concurrent/interpreters/__init__.py | __init__.py:221 | unclassified |
| 176 | info | src-py-eval-exec | python/Lib/concurrent/interpreters/__init__.py | __init__.py:242 | unclassified |
| 177 | info | source-lane-notice | python/Lib/dataclasses.py | dataclasses.py | unclassified |
| 178 | info | source-language | python/Lib/dataclasses.py | dataclasses.py | unclassified |
| 179 | info | src-eval-call | python/Lib/dataclasses.py | dataclasses.py:789 | unclassified |
| 180 | info | src-eval-call | python/Lib/dataclasses.py | dataclasses.py:791 | unclassified |
| 181 | info | src-shell-eval | python/Lib/dataclasses.py | dataclasses.py:849 | unclassified |
| 182 | high | src-py-eval-exec | python/Lib/dataclasses.py | dataclasses.py:499 | unclassified |
| 183 | info | src-py-eval-exec | python/Lib/dataclasses.py | dataclasses.py:789 | unclassified |
| 184 | info | src-py-eval-exec | python/Lib/dataclasses.py | dataclasses.py:791 | unclassified |
| 185 | info | source-lane-notice | python/Lib/doctest.py | doctest.py | unclassified |
| 186 | info | source-language | python/Lib/doctest.py | doctest.py | unclassified |
| 187 | high | src-py-eval-exec | python/Lib/doctest.py | doctest.py:1428 | unclassified |
| 188 | high | src-py-eval-exec | python/Lib/doctest.py | doctest.py:2834 | unclassified |
| 189 | high | src-py-eval-exec | python/Lib/doctest.py | doctest.py:2841 | unclassified |
| 190 | info | source-lane-notice | python/Lib/gettext.py | gettext.py | unclassified |
| 191 | info | source-language | python/Lib/gettext.py | gettext.py | unclassified |
| 192 | high | src-py-eval-exec | python/Lib/gettext.py | gettext.py:223 | unclassified |
| 193 | info | src-py-eval-exec | python/Lib/gettext.py | gettext.py:231 | unclassified |
| 194 | info | source-lane-notice | python/Lib/hashlib.py | hashlib.py | unclassified |
| 195 | info | source-language | python/Lib/hashlib.py | hashlib.py | unclassified |
| 196 | high | src-py-eval-exec | python/Lib/hashlib.py | hashlib.py:291 | unclassified |
| 197 | info | source-lane-notice | python/Lib/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 198 | info | source-language | python/Lib/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 199 | info | src-eval-call | python/Lib/idlelib/autocomplete.py | autocomplete.py:189 | file-level: true-capability-expected (same file, other rule) |
| 200 | info | src-eval-call | python/Lib/idlelib/autocomplete.py | autocomplete.py:193 | file-level: true-capability-expected (same file, other rule) |
| 201 | info | src-eval-call | python/Lib/idlelib/autocomplete.py | autocomplete.py:225 | file-level: true-capability-expected (same file, other rule) |
| 202 | high | src-py-eval-exec | python/Lib/idlelib/autocomplete.py | autocomplete.py:189 | true-capability-expected (exact) |
| 203 | high | src-py-eval-exec | python/Lib/idlelib/autocomplete.py | autocomplete.py:193 | true-capability-expected (exact) |
| 204 | high | src-py-eval-exec | python/Lib/idlelib/autocomplete.py | autocomplete.py:225 | true-capability-expected (exact) |
| 205 | info | source-lane-notice | python/Lib/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 206 | info | source-language | python/Lib/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 207 | info | src-eval-call | python/Lib/idlelib/calltip.py | calltip.py:140 | file-level: true-capability-expected (same file, other rule) |
| 208 | info | src-shell-eval | python/Lib/idlelib/calltip.py | calltip.py:142 | file-level: true-capability-expected (same file, other rule) |
| 209 | high | src-py-eval-exec | python/Lib/idlelib/calltip.py | calltip.py:140 | true-capability-expected (exact) |
| 210 | info | source-lane-notice | python/Lib/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 211 | info | source-language | python/Lib/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 212 | info | src-eval-call | python/Lib/idlelib/debugobj.py | debugobj.py:37 | file-level: true-capability-expected (same file, other rule) |
| 213 | high | src-py-eval-exec | python/Lib/idlelib/debugobj.py | debugobj.py:37 | true-capability-expected (exact) |
| 214 | info | source-lane-notice | python/Lib/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 215 | info | source-language | python/Lib/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 216 | high | src-py-os-system | python/Lib/idlelib/iomenu.py | iomenu.py:363 | true-capability-expected (exact) |
| 217 | info | source-lane-notice | python/Lib/idlelib/pyshell.py | pyshell.py | unclassified |
| 218 | info | source-language | python/Lib/idlelib/pyshell.py | pyshell.py | unclassified |
| 219 | info | src-eval-call | python/Lib/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 220 | high | src-py-eval-exec | python/Lib/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 221 | high | src-py-eval-exec | python/Lib/idlelib/pyshell.py | pyshell.py:790 | unclassified |
| 222 | high | src-py-eval-exec | python/Lib/idlelib/pyshell.py | pyshell.py:807 | unclassified |
| 223 | info | source-lane-notice | python/Lib/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 224 | info | source-language | python/Lib/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 225 | medium | behavior-remote-activation | python/Lib/idlelib/rpc.py | rpc.py:542 | true-capability-expected (exact) |
| 226 | high | src-py-pickle-loads | python/Lib/idlelib/rpc.py | rpc.py:396 | true-capability-expected (exact) |
| 227 | medium | src-py-socket | python/Lib/idlelib/rpc.py | rpc.py:540 | true-capability-expected (exact) |
| 228 | info | source-lane-notice | python/Lib/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 229 | info | source-language | python/Lib/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 230 | info | src-eval-call | python/Lib/idlelib/run.py | run.py:113 | file-level: true-capability-expected (same file, other rule) |
| 231 | high | src-py-eval-exec | python/Lib/idlelib/run.py | run.py:113 | true-capability-expected (exact) |
| 232 | high | src-py-eval-exec | python/Lib/idlelib/run.py | run.py:650 | true-capability-expected (exact) |
| 233 | info | source-lane-notice | python/Lib/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 234 | info | source-language | python/Lib/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 235 | info | src-dynamic-import | python/Lib/importlib/_bootstrap.py | _bootstrap.py:1464 | unclassified |
| 236 | high | src-py-eval-exec | python/Lib/importlib/_bootstrap.py | _bootstrap.py:1095 | unclassified |
| 237 | info | source-lane-notice | python/Lib/inspect.py | inspect.py | unclassified |
| 238 | info | source-language | python/Lib/inspect.py | inspect.py | unclassified |
| 239 | info | src-eval-call | python/Lib/inspect.py | inspect.py:2204 | unclassified |
| 240 | info | src-eval-call | python/Lib/inspect.py | inspect.py:2207 | unclassified |
| 241 | high | src-py-eval-exec | python/Lib/inspect.py | inspect.py:2204 | unclassified |
| 242 | high | src-py-eval-exec | python/Lib/inspect.py | inspect.py:2207 | unclassified |
| 243 | info | source-lane-notice | python/Lib/logging/config.py | config.py | unclassified |
| 244 | info | source-language | python/Lib/logging/config.py | config.py | unclassified |
| 245 | info | src-eval-call | python/Lib/logging/config.py | config.py:133 | unclassified |
| 246 | info | src-eval-call | python/Lib/logging/config.py | config.py:155 | unclassified |
| 247 | info | src-eval-call | python/Lib/logging/config.py | config.py:159 | unclassified |
| 248 | info | src-eval-call | python/Lib/logging/config.py | config.py:161 | unclassified |
| 249 | high | src-py-eval-exec | python/Lib/logging/config.py | config.py:133 | unclassified |
| 250 | high | src-py-eval-exec | python/Lib/logging/config.py | config.py:155 | unclassified |
| 251 | high | src-py-eval-exec | python/Lib/logging/config.py | config.py:159 | unclassified |
| 252 | high | src-py-eval-exec | python/Lib/logging/config.py | config.py:161 | unclassified |
| 253 | info | source-lane-notice | python/Lib/logging/handlers.py | handlers.py | unclassified |
| 254 | info | source-language | python/Lib/logging/handlers.py | handlers.py | unclassified |
| 255 | medium | src-py-socket | python/Lib/logging/handlers.py | handlers.py:596 | unclassified |
| 256 | medium | src-py-socket | python/Lib/logging/handlers.py | handlers.py:598 | unclassified |
| 257 | medium | src-py-socket | python/Lib/logging/handlers.py | handlers.py:743 | unclassified |
| 258 | medium | src-py-socket | python/Lib/logging/handlers.py | handlers.py:896 | unclassified |
| 259 | medium | src-py-socket | python/Lib/logging/handlers.py | handlers.py:907 | unclassified |
| 260 | medium | src-py-socket | python/Lib/logging/handlers.py | handlers.py:949 | unclassified |
| 261 | high | behavior-covert-exfiltration | python/Lib/logging/handlers.py | handlers.py | unclassified |
| 262 | info | source-lane-notice | python/Lib/multiprocessing/connection.py | connection.py | unclassified |
| 263 | info | source-language | python/Lib/multiprocessing/connection.py | connection.py | unclassified |
| 264 | medium | behavior-remote-activation | python/Lib/multiprocessing/connection.py | connection.py:652 | unclassified |
| 265 | high | behavior-sensor-access | python/Lib/multiprocessing/connection.py | connection.py:86 | unclassified |
| 266 | medium | src-py-socket | python/Lib/multiprocessing/connection.py | connection.py:644 | unclassified |
| 267 | medium | src-py-socket | python/Lib/multiprocessing/connection.py | connection.py:688 | unclassified |
| 268 | info | source-lane-notice | python/Lib/multiprocessing/managers.py | managers.py | unclassified |
| 269 | info | source-language | python/Lib/multiprocessing/managers.py | managers.py | unclassified |
| 270 | high | src-py-eval-exec | python/Lib/multiprocessing/managers.py | managers.py:978 | unclassified |
| 271 | info | source-lane-notice | python/Lib/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 272 | info | source-language | python/Lib/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 273 | high | src-py-eval-exec | python/Lib/multiprocessing/sharedctypes.py | sharedctypes.py:158 | unclassified |
| 274 | info | source-lane-notice | python/Lib/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 275 | info | source-language | python/Lib/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 276 | high | src-py-pickle-loads | python/Lib/multiprocessing/spawn.py | spawn.py:130 | true-capability-expected (exact) |
| 277 | high | src-py-pickle-loads | python/Lib/multiprocessing/spawn.py | spawn.py:132 | true-capability-expected (exact) |
| 278 | info | source-lane-notice | python/Lib/optparse.py | optparse.py | unclassified |
| 279 | info | source-language | python/Lib/optparse.py | optparse.py | unclassified |
| 280 | high | src-py-eval-exec | python/Lib/optparse.py | optparse.py:862 | unclassified |
| 281 | info | source-lane-notice | python/Lib/pathlib/__init__.py | __init__.py | unclassified |
| 282 | info | source-language | python/Lib/pathlib/__init__.py | __init__.py | unclassified |
| 283 | high | behavior-covert-exfiltration | python/Lib/pathlib/__init__.py | __init__.py | unclassified |
| 284 | info | source-lane-notice | python/Lib/pdb.py | pdb.py | unclassified |
| 285 | info | source-language | python/Lib/pdb.py | pdb.py | unclassified |
| 286 | info | src-eval-call | python/Lib/pdb.py | pdb.py:1598 | unclassified |
| 287 | info | src-eval-call | python/Lib/pdb.py | pdb.py:2269 | unclassified |
| 288 | info | src-eval-call | python/Lib/pdb.py | pdb.py:2277 | unclassified |
| 289 | info | src-eval-call | python/Lib/pdb.py | pdb.py:2279 | unclassified |
| 290 | info | src-eval-call | python/Lib/pdb.py | pdb.py:2862 | unclassified |
| 291 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:233 | unclassified |
| 292 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:1038 | unclassified |
| 293 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:1046 | unclassified |
| 294 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:1075 | unclassified |
| 295 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:1145 | unclassified |
| 296 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:1598 | unclassified |
| 297 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:2269 | unclassified |
| 298 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:2277 | unclassified |
| 299 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:2279 | unclassified |
| 300 | info | src-py-eval-exec | python/Lib/pdb.py | pdb.py:2862 | unclassified |
| 301 | high | src-py-eval-exec | python/Lib/pdb.py | pdb.py:3223 | unclassified |
| 302 | medium | src-py-socket | python/Lib/pdb.py | pdb.py:3025 | unclassified |
| 303 | medium | src-py-socket | python/Lib/pdb.py | pdb.py:3615 | unclassified |
| 304 | info | source-lane-notice | python/Lib/profile.py | profile.py | unclassified |
| 305 | info | source-language | python/Lib/profile.py | profile.py | unclassified |
| 306 | high | src-py-eval-exec | python/Lib/profile.py | profile.py:433 | unclassified |
| 307 | info | source-lane-notice | python/Lib/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 308 | info | source-language | python/Lib/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 309 | high | src-py-eval-exec | python/Lib/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:201 | unclassified |
| 310 | medium | src-py-socket | python/Lib/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:96 | unclassified |
| 311 | high | src-dynamic-function | python/Lib/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 312 | high | src-child-process-exec-interp | python/Lib/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 313 | critical | source-composite-critical | python/Lib/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js | unclassified |
| 314 | info | source-lane-notice | python/Lib/profiling/tracing/__init__.py | __init__.py | unclassified |
| 315 | info | source-language | python/Lib/profiling/tracing/__init__.py | __init__.py | unclassified |
| 316 | high | src-py-eval-exec | python/Lib/profiling/tracing/__init__.py | __init__.py:117 | unclassified |
| 317 | high | src-py-eval-exec | python/Lib/pydoc.py | pydoc.py:2070 | unclassified |
| 318 | high | behavior-covert-exfiltration | python/Lib/pydoc.py | pydoc.py | unclassified |
| 319 | critical | source-composite-critical | python/Lib/pydoc.py | pydoc.py | unclassified |
| 320 | info | source-lane-notice | python/Lib/pydoc_data/topics.py | topics.py | unclassified |
| 321 | info | source-language | python/Lib/pydoc_data/topics.py | topics.py | unclassified |
| 322 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 323 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 324 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 325 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 326 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 327 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 328 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 329 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 330 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 331 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 332 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 333 | info | src-eval-call | python/Lib/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 334 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 335 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 336 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 337 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 338 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 339 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:5118 | unclassified |
| 340 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 341 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 342 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 343 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:6503 | unclassified |
| 344 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 345 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:7103 | unclassified |
| 346 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 347 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 348 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 349 | high | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:10082 | unclassified |
| 350 | info | src-py-eval-exec | python/Lib/pydoc_data/topics.py | topics.py:10083 | unclassified |
| 351 | info | src-py-os-system | python/Lib/pydoc_data/topics.py | topics.py:13852 | unclassified |
| 352 | info | source-lane-notice | python/Lib/rlcompleter.py | rlcompleter.py | unclassified |
| 353 | info | source-language | python/Lib/rlcompleter.py | rlcompleter.py | unclassified |
| 354 | info | src-eval-call | python/Lib/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 355 | high | src-py-eval-exec | python/Lib/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 356 | info | source-lane-notice | python/Lib/runpy.py | runpy.py | unclassified |
| 357 | info | source-language | python/Lib/runpy.py | runpy.py | unclassified |
| 358 | high | src-py-eval-exec | python/Lib/runpy.py | runpy.py:87 | unclassified |
| 359 | info | source-lane-notice | python/Lib/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 360 | info | source-language | python/Lib/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 361 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_internal/cli/index_command.py | index_command.py | true-capability-expected (exact) |
| 362 | info | source-lane-notice | python/Lib/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 363 | info | source-language | python/Lib/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 364 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_internal/network/auth.py | auth.py | true-capability-expected (exact) |
| 365 | info | source-lane-notice | python/Lib/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 366 | info | source-language | python/Lib/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 367 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_internal/network/session.py | session.py | true-capability-expected (exact) |
| 368 | info | source-lane-notice | python/Lib/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 369 | info | source-language | python/Lib/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 370 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | true-capability-expected (exact) |
| 371 | info | source-lane-notice | python/Lib/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 372 | info | source-language | python/Lib/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 373 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_internal/req/req_install.py | req_install.py | true-capability-expected (exact) |
| 374 | info | source-lane-notice | python/Lib/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 375 | info | source-language | python/Lib/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 376 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_internal/utils/misc.py | misc.py | true-capability-expected (exact) |
| 377 | info | source-lane-notice | python/Lib/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 378 | info | source-language | python/Lib/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 379 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_internal/vcs/git.py | git.py | true-capability-expected (exact) |
| 380 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 381 | info | source-language | python/Lib/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 382 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_vendor/__init__.py | __init__.py | true-capability-expected (exact) |
| 383 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 384 | info | source-language | python/Lib/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 385 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/distlib/compat.py | compat.py:27 | file-level: true-capability-expected (same file, other rule) |
| 386 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/distlib/compat.py | compat.py:36 | file-level: true-capability-expected (same file, other rule) |
| 387 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/distlib/compat.py | compat.py:69 | file-level: true-capability-expected (same file, other rule) |
| 388 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/distlib/compat.py | compat.py:70 | file-level: true-capability-expected (same file, other rule) |
| 389 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_vendor/distlib/compat.py | compat.py | true-capability-expected (exact) |
| 390 | medium | dangerous-import | python/Lib/site-packages/pip/_vendor/distlib/t32.exe | import: IsDebuggerPresent | unclassified |
| 391 | high | sink-reachability | python/Lib/site-packages/pip/_vendor/distlib/t32.exe | FUN_00401a4e -> CreateProcessW | unclassified |
| 392 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b0f4 | unclassified |
| 393 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b240 | unclassified |
| 394 | info | library-identification-status | python/Lib/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 395 | info | static-analysis-limited | python/Lib/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 396 | high | sink-reachability | python/Lib/site-packages/pip/_vendor/distlib/t64-arm.exe | FUN_140002da0 -> CreateProcessW | unclassified |
| 397 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 1400300f4 | unclassified |
| 398 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 140030240 | unclassified |
| 399 | info | library-identification-status | python/Lib/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 400 | info | static-analysis-limited | python/Lib/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 401 | medium | dangerous-import | python/Lib/site-packages/pip/_vendor/distlib/t64.exe | import: IsDebuggerPresent | unclassified |
| 402 | high | sink-reachability | python/Lib/site-packages/pip/_vendor/distlib/t64.exe | entry -> CreateProcessW | unclassified |
| 403 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f0f4 | unclassified |
| 404 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f240 | unclassified |
| 405 | info | library-identification-status | python/Lib/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 406 | info | static-analysis-limited | python/Lib/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 407 | medium | dangerous-import | python/Lib/site-packages/pip/_vendor/distlib/w32.exe | import: IsDebuggerPresent | unclassified |
| 408 | high | sink-reachability | python/Lib/site-packages/pip/_vendor/distlib/w32.exe | entry -> CreateProcessW | unclassified |
| 409 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/w32.exe | string @ 004190f4 | unclassified |
| 410 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/w32.exe | string @ 00419240 | unclassified |
| 411 | info | library-identification-status | python/Lib/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 412 | info | static-analysis-limited | python/Lib/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 413 | high | sink-reachability | python/Lib/site-packages/pip/_vendor/distlib/w64-arm.exe | entry -> CreateProcessW | unclassified |
| 414 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d0f4 | unclassified |
| 415 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d240 | unclassified |
| 416 | info | library-identification-status | python/Lib/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 417 | info | static-analysis-limited | python/Lib/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 418 | medium | dangerous-import | python/Lib/site-packages/pip/_vendor/distlib/w64.exe | import: IsDebuggerPresent | unclassified |
| 419 | high | sink-reachability | python/Lib/site-packages/pip/_vendor/distlib/w64.exe | entry -> CreateProcessW | unclassified |
| 420 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e0f4 | unclassified |
| 421 | info | embedded-endpoint | python/Lib/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e240 | unclassified |
| 422 | info | library-identification-status | python/Lib/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 423 | info | static-analysis-limited | python/Lib/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 424 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 425 | info | source-language | python/Lib/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 426 | high | behavior-silent-persistence | python/Lib/site-packages/pip/_vendor/distro/distro.py | distro.py:442 | false-positive-not-fixed (exact) |
| 427 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 428 | info | source-language | python/Lib/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 429 | high | src-py-eval-exec | python/Lib/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1714 | true-capability-expected (exact) |
| 430 | high | src-py-eval-exec | python/Lib/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1725 | true-capability-expected (exact) |
| 431 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 432 | info | source-language | python/Lib/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 433 | info | src-eval-call | python/Lib/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 434 | info | src-py-eval-exec | python/Lib/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | false-positive-fixed (exact) |
| 435 | high | src-py-eval-exec | python/Lib/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:103 | true-capability-expected (exact) |
| 436 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 437 | info | source-language | python/Lib/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 438 | info | src-shell-eval | python/Lib/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:144 | file-level: true-capability-expected (same file, other rule) |
| 439 | high | src-py-eval-exec | python/Lib/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:154 | true-capability-expected (exact) |
| 440 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 441 | info | source-language | python/Lib/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 442 | high | behavior-silent-persistence | python/Lib/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py:515 | false-positive-not-fixed (exact) |
| 443 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 444 | info | source-language | python/Lib/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 445 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/requests/sessions.py | sessions.py:39 | file-level: true-capability-expected (same file, other rule) |
| 446 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/requests/sessions.py | sessions.py:48 | file-level: true-capability-expected (same file, other rule) |
| 447 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_vendor/requests/sessions.py | sessions.py | true-capability-expected (exact) |
| 448 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 449 | info | source-language | python/Lib/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 450 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/requests/utils.py | utils.py:39 | file-level: true-capability-expected (same file, other rule) |
| 451 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_vendor/requests/utils.py | utils.py | true-capability-expected (exact) |
| 452 | info | source-lane-notice | python/Lib/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 453 | info | source-language | python/Lib/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 454 | info | src-dynamic-import | python/Lib/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py:58 | file-level: true-capability-expected (same file, other rule) |
| 455 | high | behavior-covert-exfiltration | python/Lib/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | true-capability-expected (exact) |
| 456 | info | source-lane-notice | python/Lib/site.py | site.py | unclassified |
| 457 | info | source-language | python/Lib/site.py | site.py | unclassified |
| 458 | info | src-py-eval-exec | python/Lib/site.py | site.py:503 | unclassified |
| 459 | high | src-py-eval-exec | python/Lib/site.py | site.py:539 | unclassified |
| 460 | info | source-lane-notice | python/Lib/subprocess.py | subprocess.py | unclassified |
| 461 | info | source-language | python/Lib/subprocess.py | subprocess.py | unclassified |
| 462 | info | src-dynamic-import | python/Lib/subprocess.py | subprocess.py:82 | unclassified |
| 463 | info | src-py-eval-exec | python/Lib/subprocess.py | subprocess.py:824 | unclassified |
| 464 | high | src-py-subprocess-shell-alias | python/Lib/subprocess.py | subprocess.py:792 | unclassified |
| 465 | info | source-lane-notice | python/Lib/timeit.py | timeit.py | unclassified |
| 466 | info | source-language | python/Lib/timeit.py | timeit.py | unclassified |
| 467 | high | src-py-eval-exec | python/Lib/timeit.py | timeit.py:105 | unclassified |
| 468 | info | source-lane-notice | python/Lib/tkinter/__init__.py | __init__.py | unclassified |
| 469 | info | source-language | python/Lib/tkinter/__init__.py | __init__.py | unclassified |
| 470 | high | src-py-eval-exec | python/Lib/tkinter/__init__.py | __init__.py:2638 | unclassified |
| 471 | high | src-py-eval-exec | python/Lib/tkinter/__init__.py | __init__.py:2643 | unclassified |
| 472 | high | src-py-eval-exec | python/Lib/tkinter/__init__.py | __init__.py:2648 | unclassified |
| 473 | info | source-lane-notice | python/Lib/tkinter/ttk.py | ttk.py | unclassified |
| 474 | info | source-language | python/Lib/tkinter/ttk.py | ttk.py | unclassified |
| 475 | info | src-eval-call | python/Lib/tkinter/ttk.py | ttk.py:502 | unclassified |
| 476 | high | src-py-eval-exec | python/Lib/tkinter/ttk.py | ttk.py:502 | unclassified |
| 477 | info | src-perl-eval-string | python/Lib/tkinter/ttk.py | ttk.py:502 | unclassified |
| 478 | high | src-py-eval-exec | python/Lib/trace.py | trace.py:453 | unclassified |
| 479 | high | src-py-pickle-loads | python/Lib/trace.py | trace.py:173 | unclassified |
| 480 | critical | source-composite-critical | python/Lib/trace.py | trace.py | unclassified |
| 481 | info | source-lane-notice | python/Lib/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 482 | info | source-language | python/Lib/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 483 | high | src-py-pickle-loads | python/Lib/tracemalloc.py | tracemalloc.py:439 | true-capability-expected (exact) |
| 484 | info | source-lane-notice | python/Lib/turtle.py | turtle.py | unclassified |
| 485 | info | source-language | python/Lib/turtle.py | turtle.py | unclassified |
| 486 | info | src-eval-call | python/Lib/turtle.py | turtle.py:122 | unclassified |
| 487 | info | src-eval-call | python/Lib/turtle.py | turtle.py:3946 | unclassified |
| 488 | info | src-eval-call | python/Lib/turtle.py | turtle.py:3949 | unclassified |
| 489 | info | src-eval-call | python/Lib/turtle.py | turtle.py:3976 | unclassified |
| 490 | info | src-eval-call | python/Lib/turtle.py | turtle.py:3977 | unclassified |
| 491 | medium | behavior-remote-activation | python/Lib/turtle.py | turtle.py:1419 | unclassified |
| 492 | medium | behavior-remote-activation | python/Lib/turtle.py | turtle.py:1451 | unclassified |
| 493 | medium | behavior-remote-activation | python/Lib/turtle.py | turtle.py:1472 | unclassified |
| 494 | high | src-py-eval-exec | python/Lib/turtle.py | turtle.py:122 | unclassified |
| 495 | high | src-py-eval-exec | python/Lib/turtle.py | turtle.py:268 | unclassified |
| 496 | high | src-py-eval-exec | python/Lib/turtle.py | turtle.py:3946 | unclassified |
| 497 | high | src-py-eval-exec | python/Lib/turtle.py | turtle.py:3949 | unclassified |
| 498 | info | src-py-eval-exec | python/Lib/turtle.py | turtle.py:3976 | unclassified |
| 499 | high | src-py-eval-exec | python/Lib/turtle.py | turtle.py:3977 | unclassified |
| 500 | high | src-py-eval-exec | python/Lib/turtle.py | turtle.py:4080 | unclassified |
| 501 | info | source-lane-notice | python/Lib/unittest/mock.py | mock.py | unclassified |
| 502 | info | source-language | python/Lib/unittest/mock.py | mock.py | unclassified |
| 503 | high | src-py-eval-exec | python/Lib/unittest/mock.py | mock.py:206 | unclassified |
| 504 | high | src-py-eval-exec | python/Lib/unittest/mock.py | mock.py:227 | unclassified |
| 505 | info | source-lane-notice | python/Lib/urllib/request.py | request.py | unclassified |
| 506 | info | source-language | python/Lib/urllib/request.py | request.py | unclassified |
| 507 | high | behavior-covert-exfiltration | python/Lib/urllib/request.py | request.py | unclassified |
| 508 | medium | dangerous-import | python/Lib/venv/scripts/nt/venvlauncher.exe | import: IsDebuggerPresent | unclassified |
| 509 | high | sink-reachability | python/Lib/venv/scripts/nt/venvlauncher.exe | FUN_140001800 -> CreateProcessW | unclassified |
| 510 | info | library-identification-status | python/Lib/venv/scripts/nt/venvlauncher.exe | (whole file) | unclassified |
| 511 | info | static-analysis-limited | python/Lib/venv/scripts/nt/venvlauncher.exe | (whole file) | unclassified |
| 512 | medium | dangerous-import | python/Lib/venv/scripts/nt/venvwlauncher.exe | import: IsDebuggerPresent | unclassified |
| 513 | high | sink-reachability | python/Lib/venv/scripts/nt/venvwlauncher.exe | entry -> CreateProcessW | unclassified |
| 514 | info | library-identification-status | python/Lib/venv/scripts/nt/venvwlauncher.exe | (whole file) | unclassified |
| 515 | info | static-analysis-limited | python/Lib/venv/scripts/nt/venvwlauncher.exe | (whole file) | unclassified |
| 516 | info | source-lane-notice | python/Lib/webbrowser.py | webbrowser.py | unclassified |
| 517 | info | source-language | python/Lib/webbrowser.py | webbrowser.py | unclassified |
| 518 | high | src-py-os-system | python/Lib/webbrowser.py | webbrowser.py:738 | unclassified |
| 519 | info | behavior-silent-persistence | python/Lib/webbrowser.py | webbrowser.py:537 | unclassified |
| 520 | info | source-lane-notice | python/Lib/wsgiref/handlers.py | handlers.py | unclassified |
| 521 | info | source-language | python/Lib/wsgiref/handlers.py | handlers.py | unclassified |
| 522 | high | behavior-covert-exfiltration | python/Lib/wsgiref/handlers.py | handlers.py | unclassified |
| 523 | high | dangerous-import | python/python315.dll | import: WriteProcessMemory | unclassified |
| 524 | high | sink-reachability | python/python315.dll | FUN_18030f14c -> strcpy @ 180255669 | unclassified |
| 525 | high | sink-reachability | python/python315.dll | FUN_18030f14c -> strcpy @ 18033724c | unclassified |
| 526 | high | sink-reachability | python/python315.dll | FUN_18030f14c -> strcpy @ 180337293 | unclassified |
| 527 | high | sink-reachability | python/python315.dll | PyErr_SyntaxLocationObject -> strcpy @ 180255669 | unclassified |
| 528 | high | sink-reachability | python/python315.dll | PyErr_SyntaxLocationObject -> strcpy @ 18033724c | unclassified |
| 529 | high | sink-reachability | python/python315.dll | PyErr_SyntaxLocationObject -> strcpy @ 180337293 | unclassified |
| 530 | high | sink-reachability | python/python315.dll | FUN_180339cb0 -> strcpy @ 18033724c | unclassified |
| 531 | high | sink-reachability | python/python315.dll | FUN_180339cb0 -> strcpy @ 180337293 | unclassified |
| 532 | high | sink-reachability | python/python315.dll | FUN_180339cb0 -> strcpy @ 180255669 | unclassified |
| 533 | high | sink-reachability | python/python315.dll | FUN_1800b63a0 -> strcpy @ 1800b649b | unclassified |
| 534 | high | sink-reachability | python/python315.dll | FUN_1800b63a0 -> strcpy @ 180255669 | unclassified |
| 535 | high | sink-reachability | python/python315.dll | FUN_1800b63a0 -> strcpy @ 18033724c | unclassified |
| 536 | high | sink-reachability | python/python315.dll | FUN_1800b63a0 -> strcpy @ 180337293 | unclassified |
| 537 | high | sink-reachability | python/python315.dll | FUN_180217310 -> strcpy @ 18033724c | unclassified |
| 538 | high | sink-reachability | python/python315.dll | FUN_180217310 -> strcpy @ 180337293 | unclassified |
| 539 | high | sink-reachability | python/python315.dll | FUN_180217310 -> strcpy @ 180255669 | unclassified |
| 540 | high | sink-reachability | python/python315.dll | FUN_1801b2dc7 -> strcpy @ 18033724c | unclassified |
| 541 | high | sink-reachability | python/python315.dll | FUN_1801b2dc7 -> strcpy @ 180337293 | unclassified |
| 542 | high | sink-reachability | python/python315.dll | FUN_1801b2dc7 -> strcpy @ 180255669 | unclassified |
| 543 | high | sink-reachability | python/python315.dll | FUN_1802dda88 -> strcpy @ 180255669 | unclassified |
| 544 | high | sink-reachability | python/python315.dll | FUN_1802dda88 -> strcpy @ 18033724c | unclassified |
| 545 | high | sink-reachability | python/python315.dll | FUN_1802dda88 -> strcpy @ 180337293 | unclassified |
| 546 | high | sink-reachability | python/python315.dll | FUN_1801c06a4 -> strcpy @ 18033724c | unclassified |
| 547 | high | sink-reachability | python/python315.dll | FUN_1801c06a4 -> strcpy @ 180337293 | unclassified |
| 548 | high | sink-reachability | python/python315.dll | FUN_1801c06a4 -> strcpy @ 180255669 | unclassified |
| 549 | high | sink-reachability | python/python315.dll | FUN_18009ae30 -> strcpy @ 18033724c | unclassified |
| 550 | high | sink-reachability | python/python315.dll | FUN_18009ae30 -> strcpy @ 180337293 | unclassified |
| 551 | high | sink-reachability | python/python315.dll | FUN_18009ae30 -> strcpy @ 180255669 | unclassified |
| 552 | high | sink-reachability | python/python315.dll | FUN_1800dfdc0 -> strcpy @ 18033724c | unclassified |
| 553 | high | sink-reachability | python/python315.dll | FUN_1800dfdc0 -> strcpy @ 180337293 | unclassified |
| 554 | high | sink-reachability | python/python315.dll | FUN_1800dfdc0 -> strcpy @ 180255669 | unclassified |
| 555 | high | sink-reachability | python/python315.dll | PyBytes_Join -> strcpy @ 180255669 | unclassified |
| 556 | high | sink-reachability | python/python315.dll | PyBytes_Join -> strcpy @ 18033724c | unclassified |
| 557 | high | sink-reachability | python/python315.dll | PyBytes_Join -> strcpy @ 180337293 | unclassified |
| 558 | high | sink-reachability | python/python315.dll | FUN_1802ce208 -> strcpy @ 180255669 | unclassified |
| 559 | high | sink-reachability | python/python315.dll | FUN_1802ce208 -> strcpy @ 18033724c | unclassified |
| 560 | high | sink-reachability | python/python315.dll | FUN_1802ce208 -> strcpy @ 180337293 | unclassified |
| 561 | high | sink-reachability | python/python315.dll | FUN_1800b69d0 -> strcpy @ 18033724c | unclassified |
| 562 | high | sink-reachability | python/python315.dll | FUN_1800b69d0 -> strcpy @ 180337293 | unclassified |
| 563 | high | sink-reachability | python/python315.dll | FUN_1800b69d0 -> strcpy @ 180255669 | unclassified |
| 564 | high | sink-reachability | python/python315.dll | FUN_180214ca0 -> strcpy @ 180255669 | unclassified |
| 565 | high | sink-reachability | python/python315.dll | FUN_180214ca0 -> strcpy @ 18033724c | unclassified |
| 566 | high | sink-reachability | python/python315.dll | FUN_180214ca0 -> strcpy @ 180337293 | unclassified |
| 567 | high | sink-reachability | python/python315.dll | FUN_1801f8780 -> strcpy @ 18033724c | unclassified |
| 568 | high | sink-reachability | python/python315.dll | FUN_1801f8780 -> strcpy @ 180337293 | unclassified |
| 569 | high | sink-reachability | python/python315.dll | FUN_1801f8780 -> strcpy @ 180255669 | unclassified |
| 570 | high | sink-reachability | python/python315.dll | PyObject_GC_Track -> strcpy @ 180255669 | unclassified |
| 571 | high | sink-reachability | python/python315.dll | PyObject_GC_Track -> strcpy @ 18033724c | unclassified |
| 572 | high | sink-reachability | python/python315.dll | PyObject_GC_Track -> strcpy @ 180337293 | unclassified |
| 573 | high | sink-reachability | python/python315.dll | PyObject_HasAttrWithError -> strcpy @ 18033724c | unclassified |
| 574 | high | sink-reachability | python/python315.dll | PyObject_HasAttrWithError -> strcpy @ 180337293 | unclassified |
| 575 | high | sink-reachability | python/python315.dll | PyObject_HasAttrWithError -> strcpy @ 180255669 | unclassified |
| 576 | high | sink-reachability | python/python315.dll | FUN_1801dd740 -> strcpy @ 180255669 | unclassified |
| 577 | high | sink-reachability | python/python315.dll | FUN_1801dd740 -> strcpy @ 18033724c | unclassified |
| 578 | high | sink-reachability | python/python315.dll | FUN_1801dd740 -> strcpy @ 180337293 | unclassified |
| 579 | high | sink-reachability | python/python315.dll | FUN_1801ee5d0 -> strcpy @ 18033724c | unclassified |
| 580 | high | sink-reachability | python/python315.dll | FUN_1801ee5d0 -> strcpy @ 180337293 | unclassified |
| 581 | high | sink-reachability | python/python315.dll | FUN_1801ee5d0 -> strcpy @ 180255669 | unclassified |
| 582 | high | sink-reachability | python/python315.dll | FUN_1801f3370 -> strcpy @ 180255669 | unclassified |
| 583 | high | sink-reachability | python/python315.dll | FUN_1801f3370 -> strcpy @ 18033724c | unclassified |
| 584 | high | sink-reachability | python/python315.dll | FUN_1801f3370 -> strcpy @ 180337293 | unclassified |
| 585 | high | sink-reachability | python/python315.dll | FUN_180208210 -> strcpy @ 180255669 | unclassified |
| 586 | high | sink-reachability | python/python315.dll | FUN_180208210 -> strcpy @ 18033724c | unclassified |
| 587 | high | sink-reachability | python/python315.dll | FUN_180208210 -> strcpy @ 180337293 | unclassified |
| 588 | medium | unbounded-copy-call | python/python315.dll | FUN_1800da360 -> strcpy | unclassified |
| 589 | medium | unbounded-copy-call | python/python315.dll | FUN_1803370bc -> strcpy | unclassified |
| 590 | medium | unbounded-copy-call | python/python315.dll | PyCodec_NameReplaceErrors -> strcpy | unclassified |
| 591 | medium | unbounded-copy-call | python/python315.dll | FUN_1800b63a0 -> strcpy | unclassified |
| 592 | medium | unbounded-copy-call | python/python315.dll | FUN_1800b6780 -> strcpy | unclassified |
| 593 | medium | unbounded-copy-call | python/python315.dll | FUN_1800b68a8 -> strcpy | unclassified |
| 594 | medium | unbounded-copy-call | python/python315.dll | FUN_1800b6be4 -> strcpy | unclassified |
| 595 | medium | unbounded-copy-call | python/python315.dll | FUN_1800b6d0c -> strcpy | unclassified |
| 596 | medium | unbounded-copy-call | python/python315.dll | FUN_18013c7a0 -> strcpy | unclassified |
| 597 | medium | unbounded-copy-call | python/python315.dll | FUN_18013a5a0 -> strcpy | unclassified |
| 598 | medium | unbounded-copy-call | python/python315.dll | FUN_18016c190 -> strcpy | unclassified |
| 599 | medium | unbounded-copy-call | python/python315.dll | FUN_18016c570 -> strcpy | unclassified |
| 600 | medium | unbounded-copy-call | python/python315.dll | FUN_18020e7d8 -> strcpy | unclassified |
| 601 | medium | unbounded-copy-call | python/python315.dll | FUN_1802ed39c -> strcpy | unclassified |
| 602 | medium | unbounded-copy-call | python/python315.dll | FUN_180028870 -> wcscpy | unclassified |
| 603 | medium | unbounded-copy-call | python/python315.dll | FUN_18018e280 -> wcscpy | unclassified |
| 604 | medium | unbounded-copy-call | python/python315.dll | FUN_18006b310 -> wcscpy | unclassified |
| 605 | medium | unbounded-copy-call | python/python315.dll | FUN_18010b42c -> wcscpy | unclassified |
| 606 | medium | unbounded-copy-call | python/python315.dll | FUN_1802dcf90 -> wcscpy | unclassified |
| 607 | info | library-identification-status | python/python315.dll | (whole file) | unclassified |
| 608 | info | static-analysis-limited | python/python315.dll | (whole file) | unclassified |
| 609 | info | source-lane-notice | python/tcl/tk9.0/demos/browse | browse | unclassified |
| 610 | info | source-language | python/tcl/tk9.0/demos/browse | browse | unclassified |
| 611 | high | src-shell-eval | python/tcl/tk9.0/demos/browse | browse:37 | unclassified |
| 612 | info | src-perl-system-interp | python/tcl/tk9.0/demos/browse | browse:37 | unclassified |
| 613 | info | source-lane-notice | python/tcl/tk9.0/demos/tcolor | tcolor | unclassified |
| 614 | info | source-language | python/tcl/tk9.0/demos/tcolor | tcolor | unclassified |
| 615 | high | src-shell-eval | python/tcl/tk9.0/demos/tcolor | tcolor:351 | unclassified |
| 616 | info | src-perl-eval-dynamic | python/tcl/tk9.0/demos/tcolor | tcolor:351 | unclassified |
