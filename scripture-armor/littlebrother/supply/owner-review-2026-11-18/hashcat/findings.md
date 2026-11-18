# hashcat 8.0.0 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `d6a7533e1e250a236a8b99d0b725cdd76d8fdce744c7eeacb2bf42210fe4761b`. 157 row(s): critical 11, high 142, info 4. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | high | src-shell-pipe-exec | hashcat-8.0.0/.appveyor.yml.old | .appveyor.yml.old:40 | false-positive-fixed (exact) |
| 2 | high | src-shell-download | hashcat-8.0.0/.appveyor.yml.old | .appveyor.yml.old:40 | false-positive-fixed (exact) |
| 3 | critical | source-composite-critical | hashcat-8.0.0/.appveyor.yml.old | .appveyor.yml.old | false-positive-fixed (exact) |
| 4 | info | source-lane-notice | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs | unclassified |
| 5 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:42 | unclassified |
| 6 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:49 | unclassified |
| 7 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:57 | unclassified |
| 8 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:110 | unclassified |
| 9 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:111 | unclassified |
| 10 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:151 | unclassified |
| 11 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:153 | unclassified |
| 12 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:192 | unclassified |
| 13 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:209 | unclassified |
| 14 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:211 | unclassified |
| 15 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:252 | unclassified |
| 16 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:42 | unclassified |
| 17 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:49 | unclassified |
| 18 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:57 | unclassified |
| 19 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:110 | unclassified |
| 20 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:111 | unclassified |
| 21 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:151 | unclassified |
| 22 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:153 | unclassified |
| 23 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:192 | unclassified |
| 24 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:209 | unclassified |
| 25 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:211 | unclassified |
| 26 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/eval.rs | eval.rs:252 | unclassified |
| 27 | info | source-lane-notice | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/interop.rs | interop.rs | unclassified |
| 28 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/interop.rs | interop.rs:158 | unclassified |
| 29 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/interop.rs | interop.rs:158 | unclassified |
| 30 | info | source-lane-notice | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs | unclassified |
| 31 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:15 | unclassified |
| 32 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:28 | unclassified |
| 33 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:29 | unclassified |
| 34 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:45 | unclassified |
| 35 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:58 | unclassified |
| 36 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:75 | unclassified |
| 37 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:89 | unclassified |
| 38 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:103 | unclassified |
| 39 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:116 | unclassified |
| 40 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:126 | unclassified |
| 41 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:135 | unclassified |
| 42 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:144 | unclassified |
| 43 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:154 | unclassified |
| 44 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:165 | unclassified |
| 45 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:178 | unclassified |
| 46 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:188 | unclassified |
| 47 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:198 | unclassified |
| 48 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:208 | unclassified |
| 49 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:218 | unclassified |
| 50 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:228 | unclassified |
| 51 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:238 | unclassified |
| 52 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:248 | unclassified |
| 53 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:258 | unclassified |
| 54 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:268 | unclassified |
| 55 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:278 | unclassified |
| 56 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:291 | unclassified |
| 57 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:304 | unclassified |
| 58 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:317 | unclassified |
| 59 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:330 | unclassified |
| 60 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:340 | unclassified |
| 61 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:353 | unclassified |
| 62 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:366 | unclassified |
| 63 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:379 | unclassified |
| 64 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:399 | unclassified |
| 65 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:411 | unclassified |
| 66 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:423 | unclassified |
| 67 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:434 | unclassified |
| 68 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:444 | unclassified |
| 69 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:454 | unclassified |
| 70 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:468 | unclassified |
| 71 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:485 | unclassified |
| 72 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:502 | unclassified |
| 73 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:519 | unclassified |
| 74 | high | src-eval-call | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:532 | unclassified |
| 75 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:15 | unclassified |
| 76 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:28 | unclassified |
| 77 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:29 | unclassified |
| 78 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:45 | unclassified |
| 79 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:58 | unclassified |
| 80 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:75 | unclassified |
| 81 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:89 | unclassified |
| 82 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:103 | unclassified |
| 83 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:116 | unclassified |
| 84 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:126 | unclassified |
| 85 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:135 | unclassified |
| 86 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:144 | unclassified |
| 87 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:154 | unclassified |
| 88 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:165 | unclassified |
| 89 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:178 | unclassified |
| 90 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:188 | unclassified |
| 91 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:198 | unclassified |
| 92 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:208 | unclassified |
| 93 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:218 | unclassified |
| 94 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:228 | unclassified |
| 95 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:238 | unclassified |
| 96 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:248 | unclassified |
| 97 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:258 | unclassified |
| 98 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:268 | unclassified |
| 99 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:278 | unclassified |
| 100 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:291 | unclassified |
| 101 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:304 | unclassified |
| 102 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:317 | unclassified |
| 103 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:330 | unclassified |
| 104 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:340 | unclassified |
| 105 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:353 | unclassified |
| 106 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:366 | unclassified |
| 107 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:379 | unclassified |
| 108 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:399 | unclassified |
| 109 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:411 | unclassified |
| 110 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:423 | unclassified |
| 111 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:434 | unclassified |
| 112 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:444 | unclassified |
| 113 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:454 | unclassified |
| 114 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:468 | unclassified |
| 115 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:485 | unclassified |
| 116 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:502 | unclassified |
| 117 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:519 | unclassified |
| 118 | high | src-py-eval-exec | hashcat-8.0.0/Rust/bridges/dynamic_hash/src/tests.rs | tests.rs:532 | unclassified |
| 119 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/BinaryPackage.ubuntu20 | BinaryPackage.ubuntu20:78 | true-capability-expected (exact) |
| 120 | high | src-shell-download | hashcat-8.0.0/docker/BinaryPackage.ubuntu20 | BinaryPackage.ubuntu20:64 | true-capability-expected (exact) |
| 121 | high | src-shell-download | hashcat-8.0.0/docker/BinaryPackage.ubuntu20 | BinaryPackage.ubuntu20:78 | true-capability-expected (exact) |
| 122 | critical | source-composite-critical | hashcat-8.0.0/docker/BinaryPackage.ubuntu20 | BinaryPackage.ubuntu20 | true-capability-expected (exact) |
| 123 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.amd.ubuntu24.beta | runtime.amd.ubuntu24.beta:19 | true-capability-expected (exact) |
| 124 | high | src-shell-download | hashcat-8.0.0/docker/runtime.amd.ubuntu24.beta | runtime.amd.ubuntu24.beta:19 | true-capability-expected (exact) |
| 125 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.amd.ubuntu24.beta | runtime.amd.ubuntu24.beta | true-capability-expected (exact) |
| 126 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.amd.ubuntu24.release | runtime.amd.ubuntu24.release:18 | true-capability-expected (exact) |
| 127 | high | src-shell-download | hashcat-8.0.0/docker/runtime.amd.ubuntu24.release | runtime.amd.ubuntu24.release:18 | true-capability-expected (exact) |
| 128 | high | src-shell-download | hashcat-8.0.0/docker/runtime.amd.ubuntu24.release | runtime.amd.ubuntu24.release:23 | true-capability-expected (exact) |
| 129 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.amd.ubuntu24.release | runtime.amd.ubuntu24.release | true-capability-expected (exact) |
| 130 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.amd.ubuntu26.beta | runtime.amd.ubuntu26.beta:30 | true-capability-expected (exact) |
| 131 | high | src-shell-download | hashcat-8.0.0/docker/runtime.amd.ubuntu26.beta | runtime.amd.ubuntu26.beta:30 | true-capability-expected (exact) |
| 132 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.amd.ubuntu26.beta | runtime.amd.ubuntu26.beta | true-capability-expected (exact) |
| 133 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.amd.ubuntu26.release | runtime.amd.ubuntu26.release:29 | true-capability-expected (exact) |
| 134 | high | src-shell-download | hashcat-8.0.0/docker/runtime.amd.ubuntu26.release | runtime.amd.ubuntu26.release:29 | true-capability-expected (exact) |
| 135 | high | src-shell-download | hashcat-8.0.0/docker/runtime.amd.ubuntu26.release | runtime.amd.ubuntu26.release:34 | true-capability-expected (exact) |
| 136 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.amd.ubuntu26.release | runtime.amd.ubuntu26.release | true-capability-expected (exact) |
| 137 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.cuda.ubuntu24.beta | runtime.cuda.ubuntu24.beta:28 | true-capability-expected (exact) |
| 138 | high | src-shell-download | hashcat-8.0.0/docker/runtime.cuda.ubuntu24.beta | runtime.cuda.ubuntu24.beta:28 | true-capability-expected (exact) |
| 139 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.cuda.ubuntu24.beta | runtime.cuda.ubuntu24.beta | true-capability-expected (exact) |
| 140 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.cuda.ubuntu24.release | runtime.cuda.ubuntu24.release:27 | true-capability-expected (exact) |
| 141 | high | src-shell-download | hashcat-8.0.0/docker/runtime.cuda.ubuntu24.release | runtime.cuda.ubuntu24.release:27 | true-capability-expected (exact) |
| 142 | high | src-shell-download | hashcat-8.0.0/docker/runtime.cuda.ubuntu24.release | runtime.cuda.ubuntu24.release:32 | true-capability-expected (exact) |
| 143 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.cuda.ubuntu24.release | runtime.cuda.ubuntu24.release | true-capability-expected (exact) |
| 144 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.cuda.ubuntu26.beta | runtime.cuda.ubuntu26.beta:28 | true-capability-expected (exact) |
| 145 | high | src-shell-download | hashcat-8.0.0/docker/runtime.cuda.ubuntu26.beta | runtime.cuda.ubuntu26.beta:28 | true-capability-expected (exact) |
| 146 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.cuda.ubuntu26.beta | runtime.cuda.ubuntu26.beta | true-capability-expected (exact) |
| 147 | high | src-shell-pipe-exec | hashcat-8.0.0/docker/runtime.cuda.ubuntu26.release | runtime.cuda.ubuntu26.release:27 | true-capability-expected (exact) |
| 148 | high | src-shell-download | hashcat-8.0.0/docker/runtime.cuda.ubuntu26.release | runtime.cuda.ubuntu26.release:27 | true-capability-expected (exact) |
| 149 | high | src-shell-download | hashcat-8.0.0/docker/runtime.cuda.ubuntu26.release | runtime.cuda.ubuntu26.release:32 | true-capability-expected (exact) |
| 150 | critical | source-composite-critical | hashcat-8.0.0/docker/runtime.cuda.ubuntu26.release | runtime.cuda.ubuntu26.release | true-capability-expected (exact) |
| 151 | high | src-shell-pipe-exec | hashcat-8.0.0/tools/install_dependencies.sh | install_dependencies.sh:119 | suspicious-owner-review (exact) |
| 152 | high | src-shell-download | hashcat-8.0.0/tools/install_dependencies.sh | install_dependencies.sh:95 | suspicious-owner-review (exact) |
| 153 | high | src-shell-download | hashcat-8.0.0/tools/install_dependencies.sh | install_dependencies.sh:119 | suspicious-owner-review (exact) |
| 154 | high | src-shell-download | hashcat-8.0.0/tools/install_dependencies.sh | install_dependencies.sh:191 | suspicious-owner-review (exact) |
| 155 | critical | source-composite-critical | hashcat-8.0.0/tools/install_dependencies.sh | install_dependencies.sh | suspicious-owner-review (exact) |
| 156 | info | source-lane-notice | hashcat-8.0.0/tools/recursivefiles2sha256sum.pl | recursivefiles2sha256sum.pl | unclassified |
| 157 | high | src-shell-eval | hashcat-8.0.0/tools/recursivefiles2sha256sum.pl | recursivefiles2sha256sum.pl:57 | unclassified |
