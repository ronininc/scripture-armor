# temurin-jdk 25.0.5+8 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `36dc14d797aaff6d89aab302cd053fdba6207dfdcf772052fa7b023a94b0e857`. 406 row(s): critical 5, high 255, medium 119, info 27. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | critical | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/jspawnhelper | entry -> execvp @ 100003880 | true-capability-expected (same file+rule) |
| 2 | critical | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/jspawnhelper | entry -> execvp @ 100003ac4 | true-capability-expected (same file+rule) |
| 3 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/jspawnhelper | entry -> execve @ 100003a14 | true-capability-expected (same file+rule) |
| 4 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/jspawnhelper | entry -> execve @ 100003a70 | true-capability-expected (same file+rule) |
| 5 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libattach.dylib | import: connect | unclassified |
| 6 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libattach.dylib | import: socket | unclassified |
| 7 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libattach.dylib | (whole file) | unclassified |
| 8 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | import: accept | file-level: true-capability-expected (same file, other rule) |
| 9 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | import: bind | file-level: true-capability-expected (same file, other rule) |
| 10 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | import: connect | file-level: true-capability-expected (same file, other rule) |
| 11 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | import: listen | file-level: true-capability-expected (same file, other rule) |
| 12 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | import: socket | file-level: true-capability-expected (same file, other rule) |
| 13 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_attach -> strcpy @ 00002efc | true-capability-expected (same file+rule) |
| 14 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_attach -> strcpy @ 00002900 | true-capability-expected (same file+rule) |
| 15 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_attach -> strcpy @ 00002950 | true-capability-expected (same file+rule) |
| 16 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_attach -> strcat @ 00002920 | true-capability-expected (same file+rule) |
| 17 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_close -> strcpy @ 00002900 | true-capability-expected (same file+rule) |
| 18 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_close -> strcpy @ 00002950 | true-capability-expected (same file+rule) |
| 19 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_close -> strcat @ 00002920 | true-capability-expected (same file+rule) |
| 20 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_startListening -> strcpy @ 00001418 | true-capability-expected (same file+rule) |
| 21 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_startListening -> strcpy @ 00002900 | true-capability-expected (same file+rule) |
| 22 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_startListening -> strcpy @ 00002950 | true-capability-expected (same file+rule) |
| 23 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_startListening -> strcat @ 00002920 | true-capability-expected (same file+rule) |
| 24 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_readPacket -> strcpy @ 00002900 | true-capability-expected (same file+rule) |
| 25 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_readPacket -> strcpy @ 00002950 | true-capability-expected (same file+rule) |
| 26 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_readPacket -> strcat @ 00002920 | true-capability-expected (same file+rule) |
| 27 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_stopListening -> strcpy @ 00002900 | true-capability-expected (same file+rule) |
| 28 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_stopListening -> strcpy @ 00002950 | true-capability-expected (same file+rule) |
| 29 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_stopListening -> strcat @ 00002920 | true-capability-expected (same file+rule) |
| 30 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_accept -> strcpy @ 00001884 | true-capability-expected (same file+rule) |
| 31 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_accept -> strcpy @ 00002efc | true-capability-expected (same file+rule) |
| 32 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_accept -> strcpy @ 00002900 | true-capability-expected (same file+rule) |
| 33 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_accept -> strcpy @ 00002950 | true-capability-expected (same file+rule) |
| 34 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_accept -> strcat @ 00002920 | true-capability-expected (same file+rule) |
| 35 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_writePacket -> strcpy @ 00002900 | true-capability-expected (same file+rule) |
| 36 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_writePacket -> strcpy @ 00002950 | true-capability-expected (same file+rule) |
| 37 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_writePacket -> strcat @ 00002920 | true-capability-expected (same file+rule) |
| 38 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_getLastError -> strcpy @ 00002108 | true-capability-expected (same file+rule) |
| 39 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | setLastError -> strcat | file-level: true-capability-expected (same file, other rule) |
| 40 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | setLastError -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 41 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | handshake -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 42 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_accept -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 43 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_getLastError -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 44 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | socketTransport_startListening -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 45 | info | embedded-endpoint | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | string @ 00003c51 | file-level: true-capability-expected (same file, other rule) |
| 46 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 47 | info | static-analysis-limited | jdk-25.0.5+8/Contents/Home/lib/libdt_socket.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 48 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libextnet.dylib | import: socket | unclassified |
| 49 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libextnet.dylib | (whole file) | unclassified |
| 50 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | sfnt_get_ps_name -> strcpy @ 00040cbc | true-capability-expected (same file+rule) |
| 51 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | sfnt_get_ps_name -> strcpy @ 00040d54 | true-capability-expected (same file+rule) |
| 52 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | raccess_guess_linux_cap -> strcat @ 00029e78 | true-capability-expected (same file+rule) |
| 53 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | raccess_guess_linux_cap -> strcat @ 00029e80 | true-capability-expected (same file+rule) |
| 54 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | FT_New_Face -> strcat @ 00029e78 | true-capability-expected (same file+rule) |
| 55 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | FT_New_Face -> strcat @ 00029e80 | true-capability-expected (same file+rule) |
| 56 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | FT_New_Memory_Face -> strcat @ 00029e78 | true-capability-expected (same file+rule) |
| 57 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | FT_New_Memory_Face -> strcat @ 00029e80 | true-capability-expected (same file+rule) |
| 58 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | FT_Open_Face -> strcat @ 00029e78 | true-capability-expected (same file+rule) |
| 59 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | FT_Open_Face -> strcat @ 00029e80 | true-capability-expected (same file+rule) |
| 60 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | raccess_guess_vfat -> strcat @ 00029e78 | true-capability-expected (same file+rule) |
| 61 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | raccess_guess_vfat -> strcat @ 00029e80 | true-capability-expected (same file+rule) |
| 62 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | raccess_make_file_name -> strcat | file-level: true-capability-expected (same file, other rule) |
| 63 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | sfnt_get_ps_name -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 64 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 65 | info | static-analysis-limited | jdk-25.0.5+8/Contents/Home/lib/libfreetype.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 66 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | Agent_OnAttach -> strcpy @ 00001aac | true-capability-expected (same file+rule) |
| 67 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | Agent_OnLoad -> strcpy @ 00002cb8 | true-capability-expected (same file+rule) |
| 68 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | Agent_OnLoad -> strcpy @ 00002cc4 | true-capability-expected (same file+rule) |
| 69 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | Agent_OnLoad -> strcpy @ 00002cdc | true-capability-expected (same file+rule) |
| 70 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | Agent_OnLoad -> strcpy @ 00001aac | true-capability-expected (same file+rule) |
| 71 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | parseArgumentTail -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 72 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | recordCommandLineData -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 73 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 74 | info | static-analysis-limited | jdk-25.0.5+8/Contents/Home/lib/libinstrument.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 75 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1VerifyInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 76 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1VerifyInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 77 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1VerifyRecoverInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 78 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1VerifyRecoverInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 79 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GenerateKeyPair -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 80 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GenerateKeyPair -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 81 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1SignRecoverInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 82 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1SignRecoverInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 83 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1CreateObject -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 84 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1CreateObject -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 85 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1Initialize -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 86 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1Initialize -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 87 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1FindObjectsInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 88 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1FindObjectsInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 89 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GCMEncryptInitWithRetry -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 90 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GCMEncryptInitWithRetry -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 91 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1UnwrapKey -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 92 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1UnwrapKey -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 93 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DigestSingle -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 94 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DigestSingle -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 95 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_connect -> strcat @ 00009448 | true-capability-expected (same file+rule) |
| 96 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_connect -> strcpy @ 00009440 | true-capability-expected (same file+rule) |
| 97 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_getNativeKeyInfo -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 98 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_getNativeKeyInfo -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 99 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GCMDecryptInitWithRetry -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 100 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GCMDecryptInitWithRetry -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 101 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GetAttributeValue -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 102 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GetAttributeValue -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 103 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1EncryptInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 104 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1EncryptInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 105 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1CopyObject -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 106 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1CopyObject -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 107 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DeriveKey -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 108 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DeriveKey -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 109 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DigestInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 110 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DigestInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 111 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DecryptInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 112 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1DecryptInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 113 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_createNativeKey -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 114 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_createNativeKey -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 115 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1WrapKey -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 116 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1WrapKey -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 117 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1SetAttributeValue -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 118 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1SetAttributeValue -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 119 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1SignInit -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 120 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1SignInit -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 121 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GenerateKey -> strcat @ 0000df2c | true-capability-expected (same file+rule) |
| 122 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_C_1GenerateKey -> strcpy @ 0000cdc8 | true-capability-expected (same file+rule) |
| 123 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | jObjectToPrimitiveCKObjectPtr -> strcat | file-level: true-capability-expected (same file, other rule) |
| 124 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_connect -> strcat | file-level: true-capability-expected (same file, other rule) |
| 125 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | jStringToCKUTF8CharArray -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 126 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | Java_sun_security_pkcs11_wrapper_PKCS11_connect -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 127 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libj2pkcs11.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 128 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_io_UnixFileSystem_canonicalize0 -> strcpy @ 0000a660 | true-capability-expected (same file+rule) |
| 129 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_io_UnixFileSystem_canonicalize0 -> strcpy @ 0000a6ec | true-capability-expected (same file+rule) |
| 130 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_unload -> strcpy @ 00004924 | true-capability-expected (same file+rule) |
| 131 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_unload -> strcat @ 00004944 | true-capability-expected (same file+rule) |
| 132 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000cb68 | true-capability-expected (same file+rule) |
| 133 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000cc34 | true-capability-expected (same file+rule) |
| 134 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000cd00 | true-capability-expected (same file+rule) |
| 135 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000cdcc | true-capability-expected (same file+rule) |
| 136 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000d26c | true-capability-expected (same file+rule) |
| 137 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000d298 | true-capability-expected (same file+rule) |
| 138 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000d2f0 | true-capability-expected (same file+rule) |
| 139 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000d370 | true-capability-expected (same file+rule) |
| 140 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000d3bc | true-capability-expected (same file+rule) |
| 141 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000d508 | true-capability-expected (same file+rule) |
| 142 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_util_SystemProps_00024Raw_platformProperties -> strcpy @ 0000d5d8 | true-capability-expected (same file+rule) |
| 143 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | JDK_Canonicalize -> strcpy @ 0000a660 | true-capability-expected (same file+rule) |
| 144 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | JDK_Canonicalize -> strcpy @ 0000a6ec | true-capability-expected (same file+rule) |
| 145 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_load -> strcpy @ 00004924 | true-capability-expected (same file+rule) |
| 146 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_load -> strcat @ 00004944 | true-capability-expected (same file+rule) |
| 147 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_util_TimeZone_getSystemTimeZoneID -> strcpy @ 00009184 | true-capability-expected (same file+rule) |
| 148 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_util_TimeZone_getSystemTimeZoneID -> strcpy @ 000091dc | true-capability-expected (same file+rule) |
| 149 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_util_TimeZone_getSystemTimeZoneID -> strcpy @ 0000923c | true-capability-expected (same file+rule) |
| 150 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_util_TimeZone_getSystemTimeZoneID -> strcat @ 00009198 | true-capability-expected (same file+rule) |
| 151 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_findBuiltinLib -> strcpy @ 00004c3c | true-capability-expected (same file+rule) |
| 152 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_findBuiltinLib -> strcpy @ 00004924 | true-capability-expected (same file+rule) |
| 153 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_findBuiltinLib -> strcat @ 00004944 | true-capability-expected (same file+rule) |
| 154 | critical | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_lang_ProcessImpl_forkAndExec -> execvp @ 0000b1ec | true-capability-expected (same file+rule) |
| 155 | critical | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_lang_ProcessImpl_forkAndExec -> execvp @ 0000b430 | true-capability-expected (same file+rule) |
| 156 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_lang_ProcessImpl_forkAndExec -> execve @ 0000b380 | true-capability-expected (same file+rule) |
| 157 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_java_lang_ProcessImpl_forkAndExec -> execve @ 0000b3dc | true-capability-expected (same file+rule) |
| 158 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | findJniFunction -> strcat | file-level: true-capability-expected (same file, other rule) |
| 159 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | findZoneinfoFile -> strcat | file-level: true-capability-expected (same file, other rule) |
| 160 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | findJniFunction -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 161 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | Java_jdk_internal_loader_NativeLibraries_findBuiltinLib -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 162 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | setProxyProperties -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 163 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | ParseLocale -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 164 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | findZoneinfoFile -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 165 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjava.dylib | JDK_Canonicalize -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 166 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | cbEarlyVMInit -> strcpy @ 00026eec | true-capability-expected (same file+rule) |
| 167 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | Agent_OnLoad -> strcpy @ 0000cda0 | true-capability-expected (same file+rule) |
| 168 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | Agent_OnLoad -> strcpy @ 0000cde8 | true-capability-expected (same file+rule) |
| 169 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | Agent_OnLoad -> strcat @ 0000cdb8 | true-capability-expected (same file+rule) |
| 170 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcpy @ 00023f04 | true-capability-expected (same file+rule) |
| 171 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcpy @ 00023f28 | true-capability-expected (same file+rule) |
| 172 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcpy @ 0002411c | true-capability-expected (same file+rule) |
| 173 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcpy @ 00024284 | true-capability-expected (same file+rule) |
| 174 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcat @ 0002429c | true-capability-expected (same file+rule) |
| 175 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcpy @ 000248f4 | true-capability-expected (same file+rule) |
| 176 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcat @ 0002490c | true-capability-expected (same file+rule) |
| 177 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcat @ 00024920 | true-capability-expected (same file+rule) |
| 178 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcpy @ 000191b0 | true-capability-expected (same file+rule) |
| 179 | critical | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> execvp @ 000194c4 | true-capability-expected (same file+rule) |
| 180 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | startTransport -> strcpy @ 0001c310 | true-capability-expected (same file+rule) |
| 181 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | cbTrackingObjectFree -> strcpy @ 000125e4 | true-capability-expected (same file+rule) |
| 182 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | cbTrackingObjectFree -> strcpy @ 000126e0 | true-capability-expected (same file+rule) |
| 183 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | cbEarlyException -> strcpy @ 00026eec | true-capability-expected (same file+rule) |
| 184 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | Agent_OnLoad -> strcat | file-level: true-capability-expected (same file, other rule) |
| 185 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | transport_startTransport -> strcat | file-level: true-capability-expected (same file, other rule) |
| 186 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | launch -> strcat | file-level: true-capability-expected (same file, other rule) |
| 187 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | Agent_OnLoad -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 188 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | eventHandler_synthesizeUnloadEvent -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 189 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | getPropertyUTF8 -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 190 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | transport_startTransport -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 191 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | launch -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 192 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | dbgsysExec -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 193 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjdwp.dylib | dbgsysBuildLibName -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 194 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjimage.dylib | JIMAGE_PackageToModule -> strcat @ 000027e0 | true-capability-expected (same file+rule) |
| 195 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjimage.dylib | package_to_module -> strcat | file-level: true-capability-expected (same file, other rule) |
| 196 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libjimage.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 197 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 00005a40 | true-capability-expected (same file+rule) |
| 198 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 00005a48 | true-capability-expected (same file+rule) |
| 199 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 00005a50 | true-capability-expected (same file+rule) |
| 200 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 00006610 | true-capability-expected (same file+rule) |
| 201 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 000067d0 | true-capability-expected (same file+rule) |
| 202 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 00006808 | true-capability-expected (same file+rule) |
| 203 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 00006cb8 | true-capability-expected (same file+rule) |
| 204 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat @ 00006cdc | true-capability-expected (same file+rule) |
| 205 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcpy @ 0000924c | true-capability-expected (same file+rule) |
| 206 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcpy @ 000093e8 | true-capability-expected (same file+rule) |
| 207 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | JLI_Launch -> strcat | file-level: true-capability-expected (same file, other rule) |
| 208 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | SetJavaCommandLineProp -> strcat | file-level: true-capability-expected (same file, other rule) |
| 209 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | FindExecName -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 210 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | Resolve -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 211 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 212 | info | static-analysis-limited | jdk-25.0.5+8/Contents/Home/lib/libjli.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 213 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | Type_NamedColor_Write -> strcpy @ 0001a6ec | true-capability-expected (same file+rule) |
| 214 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | Type_NamedColor_Write -> strcpy @ 0001a6fc | true-capability-expected (same file+rule) |
| 215 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | Type_NamedColor_Write -> strcpy @ 0001a70c | true-capability-expected (same file+rule) |
| 216 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | Type_ColorantTable_Write -> strcpy @ 0001a6ec | true-capability-expected (same file+rule) |
| 217 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | Type_ColorantTable_Write -> strcpy @ 0001a6fc | true-capability-expected (same file+rule) |
| 218 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | Type_ColorantTable_Write -> strcpy @ 0001a70c | true-capability-expected (same file+rule) |
| 219 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | cmsNamedColorInfo -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 220 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 221 | info | static-analysis-limited | jdk-25.0.5+8/Contents/Home/lib/liblcms.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 222 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnet.dylib | import: bind | unclassified |
| 223 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnet.dylib | import: connect | unclassified |
| 224 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnet.dylib | import: socket | unclassified |
| 225 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libnet.dylib | (whole file) | unclassified |
| 226 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnio.dylib | import: accept | unclassified |
| 227 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnio.dylib | import: bind | unclassified |
| 228 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnio.dylib | import: connect | unclassified |
| 229 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnio.dylib | import: listen | unclassified |
| 230 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libnio.dylib | import: socket | unclassified |
| 231 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libnio.dylib | (whole file) | unclassified |
| 232 | medium | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/libsaproc.dylib | import: ptrace | file-level: true-capability-expected (same file, other rule) |
| 233 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libsaproc.dylib | Java_sun_jvm_hotspot_debugger_bsd_BsdDebuggerLocal_attach0__Ljava_lang_String_2Ljava_lang_String_2 -> strcpy @ 000082a0 | true-capability-expected (same file+rule) |
| 234 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libsaproc.dylib | Java_sun_jvm_hotspot_debugger_bsd_BsdDebuggerLocal_attach0__Ljava_lang_String_2Ljava_lang_String_2 -> strcpy @ 00009304 | true-capability-expected (same file+rule) |
| 235 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libsaproc.dylib | get_real_path_jdk_subdir -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 236 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libsaproc.dylib | build_search_table -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 237 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libsaproc.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 238 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libsyslookup.dylib | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 239 | info | static-analysis-limited | jdk-25.0.5+8/Contents/Home/lib/libsyslookup.dylib | (whole file) | file-level: gate-fact-not-a-behaviour (same file, other rule) |
| 240 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libverify.dylib | VerifyClassForMajorVersion -> strcpy @ 000060bc | true-capability-expected (same file+rule) |
| 241 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libverify.dylib | VerifyClassForMajorVersion -> strcpy @ 000062ac | true-capability-expected (same file+rule) |
| 242 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libverify.dylib | make_class_info_from_name -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 243 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libverify.dylib | class_to_ID -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 244 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libverify.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 245 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/libzip.dylib | ZIP_ReadEntry -> strcpy @ 0000d424 | true-capability-expected (same file+rule) |
| 246 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/libzip.dylib | ZIP_ReadEntry -> strcpy | file-level: true-capability-expected (same file, other rule) |
| 247 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/libzip.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 248 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | import: accept | true-capability-expected (exact) |
| 249 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | import: bind | true-capability-expected (exact) |
| 250 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | import: connect | true-capability-expected (exact) |
| 251 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | import: listen | true-capability-expected (exact) |
| 252 | high | dangerous-import | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | import: socket | true-capability-expected (exact) |
| 253 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcat @ 00385450 | true-capability-expected (exact) |
| 254 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 008a6160 | true-capability-expected (exact) |
| 255 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 008adbb0 | true-capability-expected (exact) |
| 256 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 0051cd1c | true-capability-expected (exact) |
| 257 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 00834e14 | true-capability-expected (exact) |
| 258 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 00834e34 | true-capability-expected (exact) |
| 259 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 00834e54 | true-capability-expected (exact) |
| 260 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 008b1a24 | true-capability-expected (exact) |
| 261 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 008b1a5c | true-capability-expected (exact) |
| 262 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcat @ 008b198c | true-capability-expected (exact) |
| 263 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcat @ 008b199c | true-capability-expected (exact) |
| 264 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcat @ 008b1a78 | true-capability-expected (exact) |
| 265 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 00834ed8 | true-capability-expected (exact) |
| 266 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 00834ef8 | true-capability-expected (exact) |
| 267 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 00834f18 | true-capability-expected (exact) |
| 268 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 0089f8f0 | true-capability-expected (exact) |
| 269 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcat @ 004a4d6c | true-capability-expected (exact) |
| 270 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 00281824 | true-capability-expected (exact) |
| 271 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | WB_isObjectInOldGen -> strcpy @ 002818b4 | true-capability-expected (exact) |
| 272 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 00385450 | true-capability-expected (exact) |
| 273 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008a6160 | true-capability-expected (exact) |
| 274 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008adbb0 | true-capability-expected (exact) |
| 275 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 0051cd1c | true-capability-expected (exact) |
| 276 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834e14 | true-capability-expected (exact) |
| 277 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834e34 | true-capability-expected (exact) |
| 278 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834e54 | true-capability-expected (exact) |
| 279 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008b1a24 | true-capability-expected (exact) |
| 280 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008b1a5c | true-capability-expected (exact) |
| 281 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 008b198c | true-capability-expected (exact) |
| 282 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 008b199c | true-capability-expected (exact) |
| 283 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 008b1a78 | true-capability-expected (exact) |
| 284 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834ed8 | true-capability-expected (exact) |
| 285 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834ef8 | true-capability-expected (exact) |
| 286 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834f18 | true-capability-expected (exact) |
| 287 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 0089f8f0 | true-capability-expected (exact) |
| 288 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 004a4d6c | true-capability-expected (exact) |
| 289 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00281824 | true-capability-expected (exact) |
| 290 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 002818b4 | true-capability-expected (exact) |
| 291 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 00385450 | true-capability-expected (exact) |
| 292 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008a6160 | true-capability-expected (exact) |
| 293 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008adbb0 | true-capability-expected (exact) |
| 294 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 0051cd1c | true-capability-expected (exact) |
| 295 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834e14 | true-capability-expected (exact) |
| 296 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834e34 | true-capability-expected (exact) |
| 297 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834e54 | true-capability-expected (exact) |
| 298 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008b1a24 | true-capability-expected (exact) |
| 299 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 008b1a5c | true-capability-expected (exact) |
| 300 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 008b198c | true-capability-expected (exact) |
| 301 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 008b199c | true-capability-expected (exact) |
| 302 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 008b1a78 | true-capability-expected (exact) |
| 303 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834ed8 | true-capability-expected (exact) |
| 304 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834ef8 | true-capability-expected (exact) |
| 305 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00834f18 | true-capability-expected (exact) |
| 306 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 0089f8f0 | true-capability-expected (exact) |
| 307 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcat @ 004a4d6c | true-capability-expected (exact) |
| 308 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 00281824 | true-capability-expected (exact) |
| 309 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | emit -> strcpy @ 002818b4 | true-capability-expected (exact) |
| 310 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | collect -> strcat @ 00385450 | true-capability-expected (exact) |
| 311 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | collect -> strcpy @ 008a6160 | true-capability-expected (exact) |
| 312 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | collect -> strcpy @ 008adbb0 | true-capability-expected (exact) |
| 313 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | collect -> strcpy @ 0051cd1c | true-capability-expected (exact) |
| 314 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | collect -> strcpy @ 00834e14 | true-capability-expected (exact) |
| 315 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | collect -> strcpy @ 00834e34 | true-capability-expected (exact) |
| 316 | high | sink-reachability | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | collect -> strcpy @ 00834e54 | true-capability-expected (exact) |
| 317 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | process_options -> strcat | true-capability-expected (exact) |
| 318 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | dump_heap -> strcat | true-capability-expected (exact) |
| 319 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | make_log_name -> strcat | true-capability-expected (exact) |
| 320 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | append_value -> strcat | true-capability-expected (exact) |
| 321 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | register_native -> strcat | true-capability-expected (exact) |
| 322 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | to_string -> strcat | true-capability-expected (exact) |
| 323 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | search_prefix_name_space -> strcat | true-capability-expected (exact) |
| 324 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | attach -> strcat | true-capability-expected (exact) |
| 325 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | create_emergency_dump_path -> strcpy | true-capability-expected (exact) |
| 326 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | name_and_sig_as_C_string -> strcpy | true-capability-expected (exact) |
| 327 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | split_path -> strcpy | true-capability-expected (exact) |
| 328 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | realpath -> strcpy | true-capability-expected (exact) |
| 329 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | make_log_name -> strcpy | true-capability-expected (exact) |
| 330 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | create_class_path_entry -> strcpy | true-capability-expected (exact) |
| 331 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | set_value -> strcpy | true-capability-expected (exact) |
| 332 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | init_system_properties -> strcpy | true-capability-expected (exact) |
| 333 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | init_version_specific_system_properties -> strcpy | true-capability-expected (exact) |
| 334 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | append_value -> strcpy | true-capability-expected (exact) |
| 335 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | SystemProperty -> strcpy | true-capability-expected (exact) |
| 336 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | ModulePatchPath -> strcpy | true-capability-expected (exact) |
| 337 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | fix_appclasspath -> strcpy | true-capability-expected (exact) |
| 338 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | setup_bootstrap_search_path_impl -> strcpy | true-capability-expected (exact) |
| 339 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | addOption -> strcpy | true-capability-expected (exact) |
| 340 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | make_file_name -> strcpy | true-capability-expected (exact) |
| 341 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | build_agent_function_name -> strcpy | true-capability-expected (exact) |
| 342 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | set_boot_path -> strcpy | true-capability-expected (exact) |
| 343 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | PerfData -> strcpy | true-capability-expected (exact) |
| 344 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | create_entry -> strcpy | true-capability-expected (exact) |
| 345 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | create_memory_region -> strcpy | true-capability-expected (exact) |
| 346 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | allocate -> strcpy | true-capability-expected (exact) |
| 347 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | create_class_path_zip_entry -> strcpy | true-capability-expected (exact) |
| 348 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | register_native -> strcpy | true-capability-expected (exact) |
| 349 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | jvm_path -> strcpy | true-capability-expected (exact) |
| 350 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | PropertyList_unique_add -> strcpy | true-capability-expected (exact) |
| 351 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | get_header_version<256> -> strcpy | true-capability-expected (exact) |
| 352 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | PathString -> strcpy | true-capability-expected (exact) |
| 353 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | init -> strcpy | true-capability-expected (exact) |
| 354 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | CSpaceCounters -> strcpy | true-capability-expected (exact) |
| 355 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | ClassPathZipEntry -> strcpy | true-capability-expected (exact) |
| 356 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | ClassPathImageEntry -> strcpy | true-capability-expected (exact) |
| 357 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | CollectorCounters -> strcpy | true-capability-expected (exact) |
| 358 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | CompileLog -> strcpy | true-capability-expected (exact) |
| 359 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GenerationCounters -> strcpy | true-capability-expected (exact) |
| 360 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | populate -> strcpy | true-capability-expected (exact) |
| 361 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | EpsilonSpaceCounters -> strcpy | true-capability-expected (exact) |
| 362 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | G1GCPhaseTimes -> strcpy | true-capability-expected (exact) |
| 363 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | HSpaceCounters -> strcpy | true-capability-expected (exact) |
| 364 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | system_processes -> strcpy | true-capability-expected (exact) |
| 365 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | register_method -> strcpy | true-capability-expected (exact) |
| 366 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | get_events -> strcpy | true-capability-expected (exact) |
| 367 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetSystemProperty -> strcpy | true-capability-expected (exact) |
| 368 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetThreadInfo -> strcpy | true-capability-expected (exact) |
| 369 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetThreadGroupInfo -> strcpy | true-capability-expected (exact) |
| 370 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetClassSignature -> strcpy | true-capability-expected (exact) |
| 371 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetSourceFileName -> strcpy | true-capability-expected (exact) |
| 372 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetSourceDebugExtension -> strcpy | true-capability-expected (exact) |
| 373 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetFieldName -> strcpy | true-capability-expected (exact) |
| 374 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetMethodName -> strcpy | true-capability-expected (exact) |
| 375 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetLocalVariableTable -> strcpy | true-capability-expected (exact) |
| 376 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | get_functions -> strcpy | true-capability-expected (exact) |
| 377 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | GetSystemProperties -> strcpy | true-capability-expected (exact) |
| 378 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | search_prefix_name_space -> strcpy | true-capability-expected (exact) |
| 379 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | format_boot_path -> strcpy | true-capability-expected (exact) |
| 380 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | SpaceCounters -> strcpy | true-capability-expected (exact) |
| 381 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | attach -> strcpy | true-capability-expected (exact) |
| 382 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | ShenandoahHeapRegionCounters -> strcpy | true-capability-expected (exact) |
| 383 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | ro_strdup -> strcpy | true-capability-expected (exact) |
| 384 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | copy -> strcpy | true-capability-expected (exact) |
| 385 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | copy_path -> strcpy | true-capability-expected (exact) |
| 386 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | initialize -> strcpy | true-capability-expected (exact) |
| 387 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | strdup -> strcpy | true-capability-expected (exact) |
| 388 | info | embedded-endpoint | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | string @ 00c657d2 | file-level: true-capability-expected (same file, other rule) |
| 389 | info | library-identification-status | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 390 | info | static-analysis-limited | jdk-25.0.5+8/Contents/Home/lib/server/libjvm.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 391 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 00005a40 | true-capability-expected (exact) |
| 392 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 00005a48 | true-capability-expected (exact) |
| 393 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 00005a50 | true-capability-expected (exact) |
| 394 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 00006610 | true-capability-expected (exact) |
| 395 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 000067d0 | true-capability-expected (exact) |
| 396 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 00006808 | true-capability-expected (exact) |
| 397 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 00006cb8 | true-capability-expected (exact) |
| 398 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat @ 00006cdc | true-capability-expected (exact) |
| 399 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcpy @ 0000924c | true-capability-expected (exact) |
| 400 | high | sink-reachability | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcpy @ 000093e8 | true-capability-expected (exact) |
| 401 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | JLI_Launch -> strcat | true-capability-expected (exact) |
| 402 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | SetJavaCommandLineProp -> strcat | true-capability-expected (exact) |
| 403 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | FindExecName -> strcpy | true-capability-expected (exact) |
| 404 | medium | unbounded-copy-call | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | Resolve -> strcpy | true-capability-expected (exact) |
| 405 | info | library-identification-status | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
| 406 | info | static-analysis-limited | jdk-25.0.5+8/Contents/MacOS/libjli.dylib | (whole file) | file-level: true-capability-expected (same file, other rule) |
