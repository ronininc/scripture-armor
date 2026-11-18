# testssl-sh 3.2.5 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779`. 48 row(s): high 34, medium 7, info 7. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | high | dangerous-import | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | import: accept | file-level: true-capability-expected (same file, other rule) |
| 2 | high | dangerous-import | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | import: bind | file-level: true-capability-expected (same file, other rule) |
| 3 | high | dangerous-import | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | import: connect | file-level: true-capability-expected (same file, other rule) |
| 4 | high | dangerous-import | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | import: listen | file-level: true-capability-expected (same file, other rule) |
| 5 | high | dangerous-import | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | import: socket | file-level: true-capability-expected (same file, other rule) |
| 6 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | TS_REQ_print_bio -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 7 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | s_server_main -> strcpy @ 100040d1e | true-capability-expected (same file+rule) |
| 8 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | JPAKE_CTX_new -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 9 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | ca_main -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 10 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | do_server -> strcpy @ 100040d1e | true-capability-expected (same file+rule) |
| 11 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | www_body -> strcpy @ 10008779b | true-capability-expected (same file+rule) |
| 12 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | TS_TST_INFO_print_bio -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 13 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | str_copy -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 14 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | jpake_server_auth -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 15 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | dlfcn_name_converter -> sprintf @ 10013bc42 | true-capability-expected (same file+rule) |
| 16 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | dlfcn_name_converter -> strcpy @ 10013bbc1 | true-capability-expected (same file+rule) |
| 17 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | s_client_main -> strcpy @ 10008779b | true-capability-expected (same file+rule) |
| 18 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | s_client_main -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 19 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | CRYPTO_strdup -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 20 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | SSL_get_shared_ciphers -> strcpy @ 10008779b | true-capability-expected (same file+rule) |
| 21 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | sv_body -> strcpy @ 10008779b | true-capability-expected (same file+rule) |
| 22 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | sv_body -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 23 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | ocsp_main -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 24 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | BN_bn2hex -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 25 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | ts_main -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 26 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | dlfcn_merger -> strcpy @ 10013bdaa | true-capability-expected (same file+rule) |
| 27 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | dlfcn_merger -> strcpy @ 10013bdc1 | true-capability-expected (same file+rule) |
| 28 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | TS_ASN1_INTEGER_print_bio -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 29 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | prime_main -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 30 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | jpake_client_auth -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 31 | high | sink-reachability | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | TS_RESP_print_bio -> strcpy @ 1000a04e9 | true-capability-expected (same file+rule) |
| 32 | medium | unbounded-copy-call | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | dlfcn_name_converter -> sprintf | file-level: true-capability-expected (same file, other rule) |
| 33 | medium | unbounded-copy-call | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | CRYPTO_strdup -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 34 | medium | unbounded-copy-call | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | do_server -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 35 | medium | unbounded-copy-call | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | SSL_get_shared_ciphers -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 36 | medium | unbounded-copy-call | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | dlfcn_name_converter -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 37 | medium | unbounded-copy-call | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | dlfcn_merger -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 38 | info | embedded-endpoint | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | string @ 1001f8793 | file-level: true-capability-expected (same file, other rule) |
| 39 | info | embedded-endpoint | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | string @ 1001f8929 | file-level: true-capability-expected (same file, other rule) |
| 40 | info | library-identification-status | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 41 | info | static-analysis-limited | testssl.sh-3.2.5/bin/openssl.Darwin.x86_64 | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 42 | info | source-lane-notice | testssl.sh-3.2.5/t/03_syntax_check.t | 03_syntax_check.t | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 43 | high | src-shell-eval | testssl.sh-3.2.5/t/03_syntax_check.t | 03_syntax_check.t:52 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 44 | info | source-lane-notice | testssl.sh-3.2.5/testssl.sh | testssl.sh | file-level: true-capability-expected (same file, other rule) |
| 45 | high | src-shell-eval | testssl.sh-3.2.5/testssl.sh | testssl.sh:24262 | true-capability-expected (exact) |
| 46 | medium | behavior-removal-resistance | testssl.sh-3.2.5/testssl.sh | testssl.sh:17819 | file-level: true-capability-expected (same file, other rule) |
| 47 | info | source-lane-notice | testssl.sh-3.2.5/utils/update_client_sim_data.pl | update_client_sim_data.pl | file-level: true-capability-expected (same file, other rule) |
| 48 | high | src-shell-download | testssl.sh-3.2.5/utils/update_client_sim_data.pl | update_client_sim_data.pl:21 | true-capability-expected (exact) |
