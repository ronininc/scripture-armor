# yara 4.6.0 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `61ab80084e3f83e1b73a95057058e2ae1db5f87f291e32654e191d410297f0e5`. 122 row(s): high 47, medium 16, info 22, gate 37. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | info | source-lane-notice | yara-4.6.0/libyara/scan.c | scan.c | unclassified |
| 2 | high | src-py-eval-exec | yara-4.6.0/libyara/scan.c | scan.c:856 | unclassified |
| 3 | high | src-py-eval-exec | yara-4.6.0/libyara/scan.c | scan.c:869 | unclassified |
| 4 | high | src-py-eval-exec | yara-4.6.0/libyara/scan.c | scan.c:889 | unclassified |
| 5 | high | src-py-eval-exec | yara-4.6.0/libyara/scan.c | scan.c:902 | unclassified |
| 6 | high | dangerous-import | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | import: GetDC | true-capability-expected (exact) |
| 7 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetLong -> strcpy @ 10006998 | file-level: true-capability-expected (same file, other rule) |
| 8 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetLong -> strcat @ 100069a1 | file-level: true-capability-expected (same file, other rule) |
| 9 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetArray -> strcpy @ 10006670 | file-level: true-capability-expected (same file, other rule) |
| 10 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetArray -> strcat @ 10006679 | file-level: true-capability-expected (same file, other rule) |
| 11 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetLong -> strcpy @ 100066c7 | file-level: true-capability-expected (same file, other rule) |
| 12 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetLong -> strcat @ 100066d1 | file-level: true-capability-expected (same file, other rule) |
| 13 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetLanguageTextX -> strcpy @ 10007101 | file-level: true-capability-expected (same file, other rule) |
| 14 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetLanguageTextX -> strcat @ 1000710a | file-level: true-capability-expected (same file, other rule) |
| 15 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPResetTableIndex -> strcpy @ 10007101 | file-level: true-capability-expected (same file, other rule) |
| 16 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPResetTableIndex -> strcat @ 1000710a | file-level: true-capability-expected (same file, other rule) |
| 17 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetDWORDArray -> strcpy @ 1000661d | file-level: true-capability-expected (same file, other rule) |
| 18 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetDWORDArray -> strcat @ 10006626 | file-level: true-capability-expected (same file, other rule) |
| 19 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetString -> strcpy @ 1000670a | file-level: true-capability-expected (same file, other rule) |
| 20 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetString -> strcat @ 10006714 | file-level: true-capability-expected (same file, other rule) |
| 21 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetIndex -> strcpy @ 10007101 | file-level: true-capability-expected (same file, other rule) |
| 22 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetIndex -> strcat @ 1000710a | file-level: true-capability-expected (same file, other rule) |
| 23 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit2 -> strcpy @ 100066c7 | file-level: true-capability-expected (same file, other rule) |
| 24 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit2 -> strcat @ 100066d1 | file-level: true-capability-expected (same file, other rule) |
| 25 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit2 -> strcpy @ 1000670a | file-level: true-capability-expected (same file, other rule) |
| 26 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit2 -> strcat @ 10006714 | file-level: true-capability-expected (same file, other rule) |
| 27 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetIndex2 -> strcpy @ 10007101 | file-level: true-capability-expected (same file, other rule) |
| 28 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetIndex2 -> strcat @ 1000710a | file-level: true-capability-expected (same file, other rule) |
| 29 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetString -> strcpy @ 10006963 | file-level: true-capability-expected (same file, other rule) |
| 30 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetString -> strcat @ 1000696c | file-level: true-capability-expected (same file, other rule) |
| 31 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> sprintf | file-level: true-capability-expected (same file, other rule) |
| 32 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcpy @ 100066c7 | file-level: true-capability-expected (same file, other rule) |
| 33 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcat @ 100066d1 | file-level: true-capability-expected (same file, other rule) |
| 34 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcpy @ 10006963 | file-level: true-capability-expected (same file, other rule) |
| 35 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcat @ 1000696c | file-level: true-capability-expected (same file, other rule) |
| 36 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> CreateProcessA | file-level: true-capability-expected (same file, other rule) |
| 37 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcpy @ 1000670a | file-level: true-capability-expected (same file, other rule) |
| 38 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcat @ 10006714 | file-level: true-capability-expected (same file, other rule) |
| 39 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcpy @ 10007101 | file-level: true-capability-expected (same file, other rule) |
| 40 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPInit -> strcat @ 1000710a | file-level: true-capability-expected (same file, other rule) |
| 41 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPExpand -> strcpy @ 1000670a | file-level: true-capability-expected (same file, other rule) |
| 42 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPExpand -> strcat @ 10006714 | file-level: true-capability-expected (same file, other rule) |
| 43 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPExpand -> strcpy @ 10007101 | file-level: true-capability-expected (same file, other rule) |
| 44 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPExpand -> strcat @ 1000710a | file-level: true-capability-expected (same file, other rule) |
| 45 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetArray -> strcpy @ 100069cf | file-level: true-capability-expected (same file, other rule) |
| 46 | high | sink-reachability | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetArray -> strcat @ 100069d8 | file-level: true-capability-expected (same file, other rule) |
| 47 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetLong -> strcat | file-level: true-capability-expected (same file, other rule) |
| 48 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetString -> strcat | file-level: true-capability-expected (same file, other rule) |
| 49 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetString -> strcat | file-level: true-capability-expected (same file, other rule) |
| 50 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetIndex2 -> strcat | file-level: true-capability-expected (same file, other rule) |
| 51 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetDWORDArray -> strcat | file-level: true-capability-expected (same file, other rule) |
| 52 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetArray -> strcat | file-level: true-capability-expected (same file, other rule) |
| 53 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetLong -> strcat | file-level: true-capability-expected (same file, other rule) |
| 54 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetArray -> strcat | file-level: true-capability-expected (same file, other rule) |
| 55 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetLong -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 56 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetString -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 57 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetString -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 58 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetIndex2 -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 59 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetDWORDArray -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 60 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPGetArray -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 61 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetLong -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 62 | medium | unbounded-copy-call | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | STPSetArray -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 63 | info | library-identification-status | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 64 | info | static-analysis-limited | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 65 | info | packed-content-unpacked | yara-4.6.0/tests/data/05cd06e6a202e12be22a02700ed6f1604e803ca8867277d852e8971efded0650 | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 66 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/data/33fc70f99be6d2833ae48852d611c8048d0c053ed0b2c626db4dbe902832a08b | (whole file) | gate-fact-not-a-behaviour (exact) |
| 67 | info | embedded-endpoint | yara-4.6.0/tests/data/3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c | string @ 180004198 | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 68 | info | embedded-endpoint | yara-4.6.0/tests/data/3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c | string @ 18000430c | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 69 | info | embedded-endpoint | yara-4.6.0/tests/data/3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c | string @ 180004348 | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 70 | info | library-identification-status | yara-4.6.0/tests/data/3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 71 | info | static-analysis-limited | yara-4.6.0/tests/data/3b8b90159fa9b6048cc5410c5d53f116943564e4d05b04a843f9b3d0540d0c1c | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 72 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/data/authenticode_short_digest | (whole file) | gate-fact-not-a-behaviour (exact) |
| 73 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/data/bad_dotnet_pe | (whole file) | gate-fact-not-a-behaviour (exact) |
| 74 | high | dangerous-import | yara-4.6.0/tests/data/ca21e1c32065352d352be6cde97f89c141d7737ea92434831f998080783d5386 | import: BitBlt | true-capability-expected (exact) |
| 75 | high | dangerous-import | yara-4.6.0/tests/data/ca21e1c32065352d352be6cde97f89c141d7737ea92434831f998080783d5386 | import: GetDC | true-capability-expected (exact) |
| 76 | info | embedded-endpoint | yara-4.6.0/tests/data/ca21e1c32065352d352be6cde97f89c141d7737ea92434831f998080783d5386 | string @ 0044d5f8 | file-level: true-capability-expected (same file, other rule) |
| 77 | info | embedded-endpoint | yara-4.6.0/tests/data/ca21e1c32065352d352be6cde97f89c141d7737ea92434831f998080783d5386 | string @ 0044d61c | file-level: true-capability-expected (same file, other rule) |
| 78 | info | library-identification-status | yara-4.6.0/tests/data/ca21e1c32065352d352be6cde97f89c141d7737ea92434831f998080783d5386 | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 79 | info | library-identification-status | yara-4.6.0/tests/data/undersized_rich | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 80 | info | static-analysis-limited | yara-4.6.0/tests/data/undersized_rich | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 81 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/buggy_stream_names | (whole file) | gate-fact-not-a-behaviour (exact) |
| 82 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5105966966636544 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 83 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5195285818507264 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 84 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5636481138556928 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 85 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5725060321509376 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 86 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/dotnet_fuzzer_corpus/clusterfuzz-testcase-minimized-dotnet_fuzzer-5880393521430528 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 87 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-03bca75466ee42801a8bff280de04afc3d1a3637 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 88 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-086300bbce1c6537573057336a343a82d483e2c0 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 89 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-2cafe4de66d87a83d83aaf65d8e4cea48f2c1144 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 90 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-370485c5b087f780a2447a03d775f7188e323d31 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 91 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-49bb55d669fda0683f945b89396a6bd458caf2d8 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 92 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-49d00b6b033eaeb07cd39809dbc1d7ba2df196ec | (whole file) | gate-fact-not-a-behaviour (exact) |
| 93 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-723296cdc1c0dba83ea767d69286429e608c46c3 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 94 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-7dc27920ae1cb85333e7f2735a45014488134673 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 95 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-7e945ce5f43f515ea078c558a2e3205089d414e5 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 96 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-a809561e75b94bd5d4d8cf7488d9e2663fc1ccdc | (whole file) | gate-fact-not-a-behaviour (exact) |
| 97 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-a8715a38a94161c9509309f5dbb5a7936aba8376 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 98 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-aee928239444a7b039500d4499035e6d30cb89da | (whole file) | gate-fact-not-a-behaviour (exact) |
| 99 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-c4002396c52065d21fe1c1f05f8937aab8d59c18 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 100 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-c610b3036f195ad7fb05248a530278aad37b438d | (whole file) | gate-fact-not-a-behaviour (exact) |
| 101 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-c6569e6e28f0a18bb2f3bf49c982333a359bed67 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 102 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-cc6844f44825a785de1b079c88f728e1c0f779fb | (whole file) | gate-fact-not-a-behaviour (exact) |
| 103 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/poc-6bf54fca69bb5029676d747b12c74b597dd8c5939343ea8f2cbfea9e666dd6b1 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 104 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/poc-939e9cd87b0d80834210fbf54edc66341aebf416d7509f6633f1d49766978b22 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 105 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/poc-fa8bbacb5a12f057a0ed3999c37d78b4991e6b201bda4dc9a75a7c7970c7690d | (whole file) | gate-fact-not-a-behaviour (exact) |
| 106 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/1443c3cfb47c5eb41022a7063c24ab1bc9e45bfc31e98d5e6d3aa8377599b983 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 107 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/589f7b0e30d885ed91229646e58ccc7615007d2fab06451fef8785c6126adba7 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 108 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/5eefacbe52990526e4953802249447dd8c0a4b537459ca41e005a7173ca46138 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 109 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/678d89b32eecd7d01390aaaf3507935b27854f4f3a7055e3f6b1b0ccf0ca5072 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 110 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/797d1d450421b771482c0cc03f472e4eccbc9e4f544b6c12c1d4f070dec3c381 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 111 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/85494d8cb5753f1ad09be39428135feb35eb4ef44f39d6e1e75e2ad30d93e158 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 112 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/macho_fuzzer_corpus/b225048e85b14f08a43dd4752b9bb4b20840f5a8726eac0ff765d45c9e619828 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 113 | info | library-identification-status | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/00388b550a2603a9e219bcb48acaf8cc115653cb1ea84cb4bccceb1aabe755b6 | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 114 | info | static-analysis-limited | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/00388b550a2603a9e219bcb48acaf8cc115653cb1ea84cb4bccceb1aabe755b6 | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 115 | info | library-identification-status | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/99e98cb7096dee974e28fea0f76f1c30bc44fd5762cb12b2702910a28b28f95f | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 116 | info | static-analysis-limited | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/99e98cb7096dee974e28fea0f76f1c30bc44fd5762cb12b2702910a28b28f95f | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 117 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-5211130361282560 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 118 | info | library-identification-status | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-5839717883969536 | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 119 | info | static-analysis-limited | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-5839717883969536 | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 120 | info | library-identification-status | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-pe_fuzzer-5671228022718464 | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 121 | info | static-analysis-limited | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-pe_fuzzer-5671228022718464 | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 122 | gate | verdict:unscanned-engine-error | yara-4.6.0/tests/oss-fuzz/pe_fuzzer_corpus/clusterfuzz-testcase-minimized-pe_fuzzer-5741846293643264 | (whole file) | gate-fact-not-a-behaviour (exact) |
