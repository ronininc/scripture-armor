# python-runtime 3.15.2+20261110 (linux-arm64) — every finding the acknowledgement covers

Artifact sha256 `d1367a6c3cd86a9e35712072841f1376859f3b47a2a54e224421a0f9fd169047`. 792 row(s): critical 5, high 364, medium 117, info 304, gate 2. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:unscanned-engine-error | python/bin/python3.15 | (whole file) | unclassified |
| 2 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsClassCmd -> strcpy @ 0015369c | unclassified |
| 3 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsClassCmd -> strcpy @ 001537c8 | unclassified |
| 4 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_EnsembleCmd -> strcpy @ 00133af0 | unclassified |
| 5 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsObjectCmd -> strcpy @ 0015369c | unclassified |
| 6 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsObjectCmd -> strcpy @ 001537c8 | unclassified |
| 7 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRBiChainCmd -> strcpy @ 00126d04 | unclassified |
| 8 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRDelObjectCmd -> strcpy @ 0015369c | unclassified |
| 9 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRDelObjectCmd -> strcpy @ 001537c8 | unclassified |
| 10 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_Init -> strcpy @ 00132858 | unclassified |
| 11 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_Init -> strcpy @ 00133af0 | unclassified |
| 12 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddComponentCmd -> strcpy @ 0015369c | unclassified |
| 13 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddComponentCmd -> strcpy @ 001537c8 | unclassified |
| 14 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddEnsemblePart2 -> strcpy @ 00132858 | unclassified |
| 15 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddEnsemblePart2 -> strcpy @ 00133af0 | unclassified |
| 16 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SafeInit -> strcpy @ 00132858 | unclassified |
| 17 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SafeInit -> strcpy @ 00133af0 | unclassified |
| 18 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_EnsPartCmd -> strcpy @ 00132858 | unclassified |
| 19 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_EnsPartCmd -> strcpy @ 00133af0 | unclassified |
| 20 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SetComponentCmd -> strcpy @ 0015369c | unclassified |
| 21 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SetComponentCmd -> strcpy @ 001537c8 | unclassified |
| 22 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | AddEnsemblePart -> strcpy | unclassified |
| 23 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | CreateEnsemblePart -> strcpy | unclassified |
| 24 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRBiChainCmd -> strcpy | unclassified |
| 25 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_DecodeScopedCommand -> strcpy | unclassified |
| 26 | info | library-identification-status | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | (whole file) | unclassified |
| 27 | info | static-analysis-limited | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | (whole file) | unclassified |
| 28 | gate | verdict:unscanned-engine-error | python/lib/libpython3.15.so.1.0 | (whole file) | unclassified |
| 29 | high | network-exec-capability | python/lib/libtcl9.0.so | (whole file) | unclassified |
| 30 | high | sink-reachability | python/lib/libtcl9.0.so | TclLoadIcuObjCmd -> strcpy @ 0023d41c | unclassified |
| 31 | high | sink-reachability | python/lib/libtcl9.0.so | ChanIsBinaryCmd -> strcpy @ 0023d41c | unclassified |
| 32 | high | sink-reachability | python/lib/libtcl9.0.so | ChanIsBinaryCmd -> strcpy @ 002693dc | unclassified |
| 33 | high | sink-reachability | python/lib/libtcl9.0.so | TransformChannelHandlerTimer -> strcpy @ 0023d41c | unclassified |
| 34 | high | sink-reachability | python/lib/libtcl9.0.so | ZlibStreamHeaderCmd -> strcpy @ 0023d41c | unclassified |
| 35 | high | sink-reachability | python/lib/libtcl9.0.so | TclpInitLibraryPath -> strcpy @ 0023d41c | unclassified |
| 36 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_Read -> strcpy @ 0023d41c | unclassified |
| 37 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_GetChannelNames -> strcpy @ 002693dc | unclassified |
| 38 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_GetChannelNames -> strcpy @ 0023d41c | unclassified |
| 39 | high | sink-reachability | python/lib/libtcl9.0.so | TclCompileLindexCmd -> strcpy @ 0022fd2c | unclassified |
| 40 | high | sink-reachability | python/lib/libtcl9.0.so | TclCompileLindexCmd -> strcpy @ 0023d41c | unclassified |
| 41 | high | sink-reachability | python/lib/libtcl9.0.so | StringFirstCmd -> strcpy @ 0022fd2c | unclassified |
| 42 | high | sink-reachability | python/lib/libtcl9.0.so | StringFirstCmd -> strcpy @ 0023d41c | unclassified |
| 43 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_LoadObjCmd -> strcpy @ 0023d41c | unclassified |
| 44 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_OpenCommandChannel -> strcpy @ 002693dc | unclassified |
| 45 | critical | sink-reachability | python/lib/libtcl9.0.so | Tcl_OpenCommandChannel -> execvp @ 002e1f44 | unclassified |
| 46 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_OpenCommandChannel -> strcpy @ 0023d41c | unclassified |
| 47 | high | sink-reachability | python/lib/libtcl9.0.so | StdinProc -> strcpy @ 0023d41c | unclassified |
| 48 | high | sink-reachability | python/lib/libtcl9.0.so | StdinProc -> strcpy @ 002693dc | unclassified |
| 49 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_SetChannelOption -> strcpy @ 0023d41c | unclassified |
| 50 | high | sink-reachability | python/lib/libtcl9.0.so | TclZipfs_Mount -> strcpy @ 0023d41c | unclassified |
| 51 | high | sink-reachability | python/lib/libtcl9.0.so | ZlibInflateCmd -> strcpy @ 0023d41c | unclassified |
| 52 | high | sink-reachability | python/lib/libtcl9.0.so | IcuConverttoObjCmd -> strcpy @ 0023d41c | unclassified |
| 53 | high | sink-reachability | python/lib/libtcl9.0.so | TclRegError -> strcpy @ 001acbf0 | unclassified |
| 54 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_OpenTcpServerEx -> strcpy @ 002693dc | unclassified |
| 55 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_OpenTcpServerEx -> strcpy @ 0023d41c | unclassified |
| 56 | high | sink-reachability | python/lib/libtcl9.0.so | StringIndexCmd -> strcpy @ 0022fd2c | unclassified |
| 57 | high | sink-reachability | python/lib/libtcl9.0.so | StringIndexCmd -> strcpy @ 0023d41c | unclassified |
| 58 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_Flush -> strcpy @ 0023d41c | unclassified |
| 59 | high | sink-reachability | python/lib/libtcl9.0.so | DeleteChannelTable -> strcpy @ 0023d41c | unclassified |
| 60 | high | sink-reachability | python/lib/libtcl9.0.so | ClockConvertlocaltoutcObjCmd -> strcpy @ 001c9418 | unclassified |
| 61 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CreateEncoding -> strcpy @ 0023d41c | unclassified |
| 62 | high | sink-reachability | python/lib/libtcl9.0.so | PipeClose2Proc -> strcpy @ 002693dc | unclassified |
| 63 | high | sink-reachability | python/lib/libtcl9.0.so | PipeClose2Proc -> strcpy @ 0023d41c | unclassified |
| 64 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_GetChannelNamesEx -> strcpy @ 002693dc | unclassified |
| 65 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_GetChannelNamesEx -> strcpy @ 0023d41c | unclassified |
| 66 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_RegExpMatch -> strcpy @ 001acbf0 | unclassified |
| 67 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CloseObjCmd -> strcpy @ 0023d41c | unclassified |
| 68 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CloseObjCmd -> strcpy @ 002693dc | unclassified |
| 69 | high | sink-reachability | python/lib/libtcl9.0.so | StringLastCmd -> strcpy @ 0022fd2c | unclassified |
| 70 | high | sink-reachability | python/lib/libtcl9.0.so | StringLastCmd -> strcpy @ 0023d41c | unclassified |
| 71 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_FSEvalFileEx -> strcpy @ 0023d41c | unclassified |
| 72 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_StaticLibrary -> strcpy @ 0028903c | unclassified |
| 73 | high | sink-reachability | python/lib/libtcl9.0.so | ClockFmtToken_TimeZone_Proc -> strcpy @ 001c9418 | unclassified |
| 74 | high | sink-reachability | python/lib/libtcl9.0.so | ZeroTransferTimerProc -> strcpy @ 0023d41c | unclassified |
| 75 | high | sink-reachability | python/lib/libtcl9.0.so | TclpCreateCommandChannel -> strcpy @ 002693dc | unclassified |
| 76 | high | sink-reachability | python/lib/libtcl9.0.so | TclpCreateCommandChannel -> strcpy @ 0023d41c | unclassified |
| 77 | high | sink-reachability | python/lib/libtcl9.0.so | ChanPipeObjCmd -> strcpy @ 002693dc | unclassified |
| 78 | high | sink-reachability | python/lib/libtcl9.0.so | ChanPipeObjCmd -> strcpy @ 0023d41c | unclassified |
| 79 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_LremoveObjCmd -> strcpy @ 0022fd2c | unclassified |
| 80 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_LremoveObjCmd -> strcpy @ 0023d41c | unclassified |
| 81 | high | sink-reachability | python/lib/libtcl9.0.so | TclCompileLrangeCmd -> strcpy @ 0022fd2c | unclassified |
| 82 | high | sink-reachability | python/lib/libtcl9.0.so | TclCompileLrangeCmd -> strcpy @ 0023d41c | unclassified |
| 83 | high | sink-reachability | python/lib/libtcl9.0.so | TclChanPopObjCmd -> strcpy @ 0023d41c | unclassified |
| 84 | high | sink-reachability | python/lib/libtcl9.0.so | TclChanPopObjCmd -> strcpy @ 002693dc | unclassified |
| 85 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_InitSubsystems -> strcpy @ 0023d41c | unclassified |
| 86 | high | sink-reachability | python/lib/libtcl9.0.so | StringEndCmd -> strcpy @ 0022fd2c | unclassified |
| 87 | high | sink-reachability | python/lib/libtcl9.0.so | StringEndCmd -> strcpy @ 0023d41c | unclassified |
| 88 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_LeditObjCmd -> strcpy @ 0022fd2c | unclassified |
| 89 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_LeditObjCmd -> strcpy @ 0023d41c | unclassified |
| 90 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CreateChild -> strcpy @ 0022fd2c | unclassified |
| 91 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CreateChild -> strcpy @ 0023d41c | unclassified |
| 92 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CreateChild -> strcpy @ 002693dc | unclassified |
| 93 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_SocketObjCmd -> strcpy @ 002693dc | unclassified |
| 94 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | TclReError -> strcpy | unclassified |
| 95 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_RegisterConfig -> strcpy | unclassified |
| 96 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | TzsetIfNecessary -> strcpy | unclassified |
| 97 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_CreateEncoding -> strcpy | unclassified |
| 98 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_CreateChannel -> strcpy | unclassified |
| 99 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | TclpGetNativeCwd -> strcpy | unclassified |
| 100 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_StaticLibrary -> strcpy | unclassified |
| 101 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | SelectPackage -> strcpy | unclassified |
| 102 | info | dangerous-import | python/lib/libtcl9tk9.0.so | import: connect | unclassified |
| 103 | info | dangerous-import | python/lib/libtcl9tk9.0.so | import: socket | unclassified |
| 104 | high | sink-reachability | python/lib/libtcl9tk9.0.so | WmWaitMapProc -> strcpy @ 00336620 | unclassified |
| 105 | high | sink-reachability | python/lib/libtcl9tk9.0.so | WmWaitMapProc -> strcpy @ 00310cc4 | unclassified |
| 106 | high | sink-reachability | python/lib/libtcl9tk9.0.so | WmWaitMapProc -> strcpy @ 003359f0 | unclassified |
| 107 | high | sink-reachability | python/lib/libtcl9tk9.0.so | WmWaitMapProc -> strcpy @ 0024f314 | unclassified |
| 108 | high | sink-reachability | python/lib/libtcl9tk9.0.so | WmWaitMapProc -> strcpy @ 00335c40 | unclassified |
| 109 | high | sink-reachability | python/lib/libtcl9tk9.0.so | WmWaitMapProc -> strcpy @ 00335c54 | unclassified |
| 110 | high | sink-reachability | python/lib/libtcl9tk9.0.so | WmWaitMapProc -> strcpy @ 00329770 | unclassified |
| 111 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_Alloc3DBorderFromObj -> strcpy @ 00329770 | unclassified |
| 112 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00254fd4 | unclassified |
| 113 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00255080 | unclassified |
| 114 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00310cc4 | unclassified |
| 115 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 002a0f50 | unclassified |
| 116 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 002a0ddc | unclassified |
| 117 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 0024f314 | unclassified |
| 118 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00335c40 | unclassified |
| 119 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00335c54 | unclassified |
| 120 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00336620 | unclassified |
| 121 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00329770 | unclassified |
| 122 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 003359f0 | unclassified |
| 123 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_BusyObjCmd -> strcpy @ 00324768 | unclassified |
| 124 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XwcGenericTextPerCharExtents -> strcpy @ 003233c0 | unclassified |
| 125 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoCreateIC -> strcat @ 0036bf54 | unclassified |
| 126 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoCreateIC -> strcat @ 0036c08c | unclassified |
| 127 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_UnderlineTextLayout -> strcpy @ 003233c0 | unclassified |
| 128 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_UnderlineTextLayout -> strcpy @ 00329770 | unclassified |
| 129 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00254fd4 | unclassified |
| 130 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00255080 | unclassified |
| 131 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00247d14 | unclassified |
| 132 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 002a0f50 | unclassified |
| 133 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 002a0ddc | unclassified |
| 134 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00335c40 | unclassified |
| 135 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00335c54 | unclassified |
| 136 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00310cc4 | unclassified |
| 137 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00324768 | unclassified |
| 138 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 00329770 | unclassified |
| 139 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 0024f314 | unclassified |
| 140 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CanvasObjCmd -> strcpy @ 003233c0 | unclassified |
| 141 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkcCreateBitmap -> strcpy @ 00247d14 | unclassified |
| 142 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkcCreateBitmap -> strcpy @ 003233c0 | unclassified |
| 143 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkcCreateBitmap -> strcpy @ 00329770 | unclassified |
| 144 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoSetICValues -> strcat @ 0036bf54 | unclassified |
| 145 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoSetICValues -> strcat @ 0036c08c | unclassified |
| 146 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_ConfigureWindow -> strcpy @ 00310cc4 | unclassified |
| 147 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_ConfigureWindow -> strcpy @ 0024f314 | unclassified |
| 148 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_ConfigureWindow -> strcpy @ 00329770 | unclassified |
| 149 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_InternAtom -> strcpy @ 00329770 | unclassified |
| 150 | high | sink-reachability | python/lib/libtcl9tk9.0.so | NotebookTabCommand -> strcpy @ 00310cc4 | unclassified |
| 151 | high | sink-reachability | python/lib/libtcl9tk9.0.so | NotebookTabCommand -> strcpy @ 0024f314 | unclassified |
| 152 | high | sink-reachability | python/lib/libtcl9tk9.0.so | NotebookTabCommand -> strcpy @ 00329770 | unclassified |
| 153 | high | sink-reachability | python/lib/libtcl9tk9.0.so | SpinboxInitialize -> strcpy @ 00329770 | unclassified |
| 154 | high | sink-reachability | python/lib/libtcl9tk9.0.so | LabelframeCleanup -> strcpy @ 00310cc4 | unclassified |
| 155 | high | sink-reachability | python/lib/libtcl9tk9.0.so | LabelframeCleanup -> strcpy @ 0024f314 | unclassified |
| 156 | high | sink-reachability | python/lib/libtcl9tk9.0.so | LabelframeCleanup -> strcpy @ 00329770 | unclassified |
| 157 | high | sink-reachability | python/lib/libtcl9tk9.0.so | f_numeric -> strcpy @ 0035037c | unclassified |
| 158 | high | sink-reachability | python/lib/libtcl9tk9.0.so | DisplayIcon -> strcpy @ 00310cc4 | unclassified |
| 159 | high | sink-reachability | python/lib/libtcl9tk9.0.so | DisplayIcon -> strcpy @ 0024f314 | unclassified |
| 160 | high | sink-reachability | python/lib/libtcl9tk9.0.so | DisplayIcon -> strcpy @ 00329770 | unclassified |
| 161 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkTextBindProc -> strcpy @ 00329770 | unclassified |
| 162 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkTextBindProc -> strcpy @ 003233c0 | unclassified |
| 163 | high | sink-reachability | python/lib/libtcl9tk9.0.so | UserIconEvent -> strcpy @ 00310cc4 | unclassified |
| 164 | high | sink-reachability | python/lib/libtcl9tk9.0.so | UserIconEvent -> strcpy @ 00329770 | unclassified |
| 165 | high | sink-reachability | python/lib/libtcl9tk9.0.so | UserIconEvent -> strcpy @ 0024f314 | unclassified |
| 166 | high | sink-reachability | python/lib/libtcl9tk9.0.so | AllocFont -> strcpy @ 003233c0 | unclassified |
| 167 | high | sink-reachability | python/lib/libtcl9tk9.0.so | AllocFont -> strcpy @ 00329770 | unclassified |
| 168 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XUpdateAtomCache -> strcpy | unclassified |
| 169 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkSetGeometryContainer -> strcpy | unclassified |
| 170 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntrySetValue -> strcpy | unclassified |
| 171 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_BindtagsObjCmd -> strcpy | unclassified |
| 172 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | SetHelpMenu -> strcpy | unclassified |
| 173 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Ttk_BuildLayoutTemplate -> strcpy | unclassified |
| 174 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XF86LoadQueryLocaleFont -> strcpy | unclassified |
| 175 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_SetAppName -> strcpy | unclassified |
| 176 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XStringListToTextProperty -> strcpy | unclassified |
| 177 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | MakeLocale -> strcpy | unclassified |
| 178 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | parseline -> strcpy | unclassified |
| 179 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TransFileName -> strcpy | unclassified |
| 180 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XTextPropertyToTextList -> strcpy | unclassified |
| 181 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XTextListToTextProperty -> strcpy | unclassified |
| 182 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_ClipboardAppend -> strcpy | unclassified |
| 183 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | UpdateStringOfMM -> strcpy | unclassified |
| 184 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | HandleTclCommand -> strcpy | unclassified |
| 185 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkSelDefaultSelection -> strcpy | unclassified |
| 186 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_RegisterStyledElement -> strcpy | unclassified |
| 187 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | NameWindow -> strcpy | unclassified |
| 188 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | DeleteChars -> strcpy | unclassified |
| 189 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | InsertChars -> strcpy | unclassified |
| 190 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_CreatePhotoImageFormat -> strcpy | unclassified |
| 191 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_CreatePhotoImageFormatVersion3 -> strcpy | unclassified |
| 192 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkTextNewIndexObj -> strcpy | unclassified |
| 193 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntryDeleteCommand -> strcpy | unclassified |
| 194 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntryStoreValue -> strcpy | unclassified |
| 195 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntryInsertCommand -> strcpy | unclassified |
| 196 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Ttk_ParseLayoutTemplate -> strcpy | unclassified |
| 197 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XCreateFontSet -> strcpy | unclassified |
| 198 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkSelEventProc -> strcpy | unclassified |
| 199 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_SendObjCmd -> strcpy | unclassified |
| 200 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | SendEventProc -> strcpy | unclassified |
| 201 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XSetCommand -> strcpy | unclassified |
| 202 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XSetClassHint -> strcpy | unclassified |
| 203 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmClientCmd -> strcpy | unclassified |
| 204 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmGroupCmd -> strcpy | unclassified |
| 205 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmIconnameCmd -> strcpy | unclassified |
| 206 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmTitleCmd -> strcpy | unclassified |
| 207 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcDefaultMapModifiers -> strcpy | unclassified |
| 208 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | wcstocts -> strcpy | unclassified |
| 209 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | initialize -> strcpy | unclassified |
| 210 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcAddCT -> strcpy | unclassified |
| 211 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcResolveLocaleName -> strcpy | unclassified |
| 212 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | store_to_database -> strcpy | unclassified |
| 213 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | f_double_quote -> strcpy | unclassified |
| 214 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | f_default -> strcpy | unclassified |
| 215 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | f_numeric -> strcpy | unclassified |
| 216 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XimCreateDefaultTree -> strcpy | unclassified |
| 217 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XomGenericOpenOM -> strcpy | unclassified |
| 218 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | create_oc -> strcpy | unclassified |
| 219 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | set_missing_list -> strcpy | unclassified |
| 220 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | parse_fontdata -> strcpy | unclassified |
| 221 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcLocaleDirName -> strcpy | unclassified |
| 222 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcLocaleLibDirName -> strcpy | unclassified |
| 223 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | DoConfig -> strcpy | unclassified |
| 224 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | MakeLocale -> strcat | unclassified |
| 225 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XimEncodeICATTRIBUTE -> strcat | unclassified |
| 226 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | parse_fontdata -> strcat | unclassified |
| 227 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcDefaultMapModifiers -> strcat | unclassified |
| 228 | info | library-identification-status | python/lib/libtcl9tk9.0.so | (whole file) | unclassified |
| 229 | info | static-analysis-limited | python/lib/libtcl9tk9.0.so | (whole file) | unclassified |
| 230 | info | source-lane-notice | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 231 | info | source-language | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 232 | info | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:10 | false-positive-fixed (exact) |
| 233 | high | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:23 | true-capability-expected (exact) |
| 234 | info | source-lane-notice | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 235 | info | source-language | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 236 | info | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:58 | unclassified |
| 237 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:75 | unclassified |
| 238 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:293 | unclassified |
| 239 | info | source-lane-notice | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 240 | info | source-language | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 241 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1020 | unclassified |
| 242 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1457 | unclassified |
| 243 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1813 | unclassified |
| 244 | info | source-lane-notice | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 245 | info | source-language | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 246 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/console.py | console.py:235 | unclassified |
| 247 | info | source-lane-notice | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 248 | info | source-language | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 249 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 250 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 251 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 252 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 253 | info | source-lane-notice | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 254 | info | source-language | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 255 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/main.py | main.py:46 | unclassified |
| 256 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:39 | unclassified |
| 257 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:41 | unclassified |
| 258 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:48 | unclassified |
| 259 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:175 | unclassified |
| 260 | high | src-py-subprocess-shell | python/lib/python3.15/_pyrepl/pager.py | pager.py:142 | unclassified |
| 261 | critical | source-composite-critical | python/lib/python3.15/_pyrepl/pager.py | pager.py | unclassified |
| 262 | info | source-lane-notice | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 263 | info | source-language | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 264 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 265 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 266 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 267 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 268 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 269 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 270 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 271 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 272 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 273 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 274 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 275 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 276 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 277 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 278 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 279 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 280 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 281 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 282 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 283 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 284 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 285 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 286 | info | src-perl-eval-dynamic | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 287 | info | source-lane-notice | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 288 | info | source-language | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 289 | high | src-py-eval-exec | python/lib/python3.15/asyncio/__main__.py | __main__.py:108 | unclassified |
| 290 | info | source-lane-notice | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 291 | info | source-language | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 292 | high | behavior-sensor-access | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py:56 | false-positive-not-fixed (exact) |
| 293 | info | source-lane-notice | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 294 | info | source-language | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 295 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 296 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 297 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 298 | info | src-shell-eval | python/lib/python3.15/bdb.py | bdb.py:1167 | unclassified |
| 299 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:898 | unclassified |
| 300 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:912 | unclassified |
| 301 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 302 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 303 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 304 | info | source-lane-notice | python/lib/python3.15/code.py | code.py | unclassified |
| 305 | info | source-language | python/lib/python3.15/code.py | code.py | unclassified |
| 306 | high | src-py-eval-exec | python/lib/python3.15/code.py | code.py:91 | unclassified |
| 307 | info | source-lane-notice | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 308 | info | source-language | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 309 | info | src-eval-call | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 310 | high | src-py-eval-exec | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 311 | info | source-lane-notice | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 312 | info | source-language | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 313 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:38 | unclassified |
| 314 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:106 | unclassified |
| 315 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:203 | unclassified |
| 316 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:221 | unclassified |
| 317 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:242 | unclassified |
| 318 | info | source-lane-notice | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh | unclassified |
| 319 | info | source-language | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh | unclassified |
| 320 | high | src-shell-eval | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:437 | unclassified |
| 321 | info | src-perl-eval-string | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:437 | unclassified |
| 322 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:255 | unclassified |
| 323 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:305 | unclassified |
| 324 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:312 | unclassified |
| 325 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:353 | unclassified |
| 326 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:361 | unclassified |
| 327 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:368 | unclassified |
| 328 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:425 | unclassified |
| 329 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:485 | unclassified |
| 330 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-aarch64-linux-gnu/install-sh | install-sh:486 | unclassified |
| 331 | info | source-lane-notice | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 332 | info | source-language | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 333 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 334 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 335 | info | src-shell-eval | python/lib/python3.15/dataclasses.py | dataclasses.py:849 | unclassified |
| 336 | high | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:499 | unclassified |
| 337 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 338 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 339 | info | source-lane-notice | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 340 | info | source-language | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 341 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:1428 | unclassified |
| 342 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2834 | unclassified |
| 343 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2841 | unclassified |
| 344 | info | source-lane-notice | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 345 | info | source-language | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 346 | high | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:223 | unclassified |
| 347 | info | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:231 | unclassified |
| 348 | info | source-lane-notice | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 349 | info | source-language | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 350 | high | src-py-eval-exec | python/lib/python3.15/hashlib.py | hashlib.py:291 | unclassified |
| 351 | info | source-lane-notice | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 352 | info | source-language | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 353 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | file-level: true-capability-expected (same file, other rule) |
| 354 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | file-level: true-capability-expected (same file, other rule) |
| 355 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | file-level: true-capability-expected (same file, other rule) |
| 356 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | true-capability-expected (exact) |
| 357 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | true-capability-expected (exact) |
| 358 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | true-capability-expected (exact) |
| 359 | info | source-lane-notice | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 360 | info | source-language | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 361 | info | src-eval-call | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | file-level: true-capability-expected (same file, other rule) |
| 362 | info | src-shell-eval | python/lib/python3.15/idlelib/calltip.py | calltip.py:142 | file-level: true-capability-expected (same file, other rule) |
| 363 | high | src-py-eval-exec | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | true-capability-expected (exact) |
| 364 | info | source-lane-notice | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 365 | info | source-language | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 366 | info | src-eval-call | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | file-level: true-capability-expected (same file, other rule) |
| 367 | high | src-py-eval-exec | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | true-capability-expected (exact) |
| 368 | info | source-lane-notice | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 369 | info | source-language | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 370 | high | src-py-os-system | python/lib/python3.15/idlelib/iomenu.py | iomenu.py:363 | true-capability-expected (exact) |
| 371 | info | source-lane-notice | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 372 | info | source-language | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 373 | info | src-eval-call | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 374 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 375 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:790 | unclassified |
| 376 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:807 | unclassified |
| 377 | info | source-lane-notice | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 378 | info | source-language | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 379 | medium | behavior-remote-activation | python/lib/python3.15/idlelib/rpc.py | rpc.py:542 | true-capability-expected (exact) |
| 380 | high | src-py-pickle-loads | python/lib/python3.15/idlelib/rpc.py | rpc.py:396 | true-capability-expected (exact) |
| 381 | medium | src-py-socket | python/lib/python3.15/idlelib/rpc.py | rpc.py:540 | true-capability-expected (exact) |
| 382 | info | source-lane-notice | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 383 | info | source-language | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 384 | info | src-eval-call | python/lib/python3.15/idlelib/run.py | run.py:113 | file-level: true-capability-expected (same file, other rule) |
| 385 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:113 | true-capability-expected (exact) |
| 386 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:650 | true-capability-expected (exact) |
| 387 | info | source-lane-notice | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 388 | info | source-language | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 389 | info | src-dynamic-import | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1464 | unclassified |
| 390 | high | src-py-eval-exec | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1095 | unclassified |
| 391 | info | source-lane-notice | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 392 | info | source-language | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 393 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 394 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 395 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 396 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 397 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | import: accept | unclassified |
| 398 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | import: bind | unclassified |
| 399 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | import: connect | unclassified |
| 400 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | import: listen | unclassified |
| 401 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | import: socket | unclassified |
| 402 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_remove_pp -> strcpy @ 002693bc | unclassified |
| 403 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_remove_pp -> strcpy @ 001e96b4 | unclassified |
| 404 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_remove_pp -> strcpy @ 001e98d0 | unclassified |
| 405 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_remove_pp -> strcpy @ 001d1e60 | unclassified |
| 406 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_trunc_recover -> strcpy @ 001d1e60 | unclassified |
| 407 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_trunc_recover -> strcpy @ 002693bc | unclassified |
| 408 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_trunc_recover -> strcpy @ 001e96b4 | unclassified |
| 409 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_trunc_recover -> strcpy @ 001e98d0 | unclassified |
| 410 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_addrem_50_recover -> strcpy @ 001d1e60 | unclassified |
| 411 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_addrem_50_recover -> strcpy @ 002693bc | unclassified |
| 412 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_addrem_50_recover -> strcpy @ 001e96b4 | unclassified |
| 413 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_addrem_50_recover -> strcpy @ 001e98d0 | unclassified |
| 414 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_create_42_verify -> strcpy @ 002693bc | unclassified |
| 415 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_create_42_verify -> strcpy @ 001e96b4 | unclassified |
| 416 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_create_42_verify -> strcpy @ 001e98d0 | unclassified |
| 417 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_create_42_verify -> strcpy @ 001d1e60 | unclassified |
| 418 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bam_curadj_verify -> strcpy @ 00236e50 | unclassified |
| 419 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bam_curadj_verify -> strcpy @ 002693bc | unclassified |
| 420 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bam_curadj_verify -> strcpy @ 001d1e60 | unclassified |
| 421 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bam_curadj_verify -> strcpy @ 001e96b4 | unclassified |
| 422 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bam_curadj_verify -> strcpy @ 001e98d0 | unclassified |
| 423 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_chgpg_recover -> strcpy @ 002693bc | unclassified |
| 424 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_chgpg_recover -> strcpy @ 001e96b4 | unclassified |
| 425 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_chgpg_recover -> strcpy @ 001e98d0 | unclassified |
| 426 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_chgpg_recover -> strcpy @ 001d1e60 | unclassified |
| 427 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_addrem_recover -> strcpy @ 001d1e60 | unclassified |
| 428 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_addrem_recover -> strcpy @ 002693bc | unclassified |
| 429 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_addrem_recover -> strcpy @ 001e96b4 | unclassified |
| 430 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_addrem_recover -> strcpy @ 001e98d0 | unclassified |
| 431 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bamc_close -> strcpy @ 001d1e60 | unclassified |
| 432 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bamc_close -> strcpy @ 002693bc | unclassified |
| 433 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bamc_close -> strcpy @ 001e96b4 | unclassified |
| 434 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __bamc_close -> strcpy @ 001e98d0 | unclassified |
| 435 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __qam_add_recover -> strcpy @ 001d1e60 | unclassified |
| 436 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __qam_add_recover -> strcpy @ 002693bc | unclassified |
| 437 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __qam_add_recover -> strcpy @ 001e96b4 | unclassified |
| 438 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __qam_add_recover -> strcpy @ 001e98d0 | unclassified |
| 439 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_copypage_verify -> strcpy @ 00236e50 | unclassified |
| 440 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_copypage_verify -> strcpy @ 002693bc | unclassified |
| 441 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_copypage_verify -> strcpy @ 001d1e60 | unclassified |
| 442 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_copypage_verify -> strcpy @ 001e96b4 | unclassified |
| 443 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __ham_copypage_verify -> strcpy @ 001e98d0 | unclassified |
| 444 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_freedata_verify -> strcpy @ 00236e50 | unclassified |
| 445 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_freedata_verify -> strcpy @ 002693bc | unclassified |
| 446 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_freedata_verify -> strcpy @ 001d1e60 | unclassified |
| 447 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_freedata_verify -> strcpy @ 001e96b4 | unclassified |
| 448 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_pg_freedata_verify -> strcpy @ 001e98d0 | unclassified |
| 449 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_stream_close -> strcpy @ 001d1e60 | unclassified |
| 450 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_stream_close -> strcpy @ 002693bc | unclassified |
| 451 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_stream_close -> strcpy @ 001e96b4 | unclassified |
| 452 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __db_stream_close -> strcpy @ 001e98d0 | unclassified |
| 453 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __txn_regop_recover -> strcpy @ 002693bc | unclassified |
| 454 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __txn_regop_recover -> strcpy @ 001e96b4 | unclassified |
| 455 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __txn_regop_recover -> strcpy @ 001e98d0 | unclassified |
| 456 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __txn_regop_recover -> strcpy @ 001d1e60 | unclassified |
| 457 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_remove_recover -> strcpy @ 002693bc | unclassified |
| 458 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_remove_recover -> strcpy @ 001e96b4 | unclassified |
| 459 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_remove_recover -> strcpy @ 001e98d0 | unclassified |
| 460 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __fop_remove_recover -> strcpy @ 001d1e60 | unclassified |
| 461 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_trunc_meta_recover -> strcpy @ 001d1e60 | unclassified |
| 462 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_trunc_meta_recover -> strcpy @ 002693bc | unclassified |
| 463 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_trunc_meta_recover -> strcpy @ 001e96b4 | unclassified |
| 464 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __heap_trunc_meta_recover -> strcpy @ 001e98d0 | unclassified |
| 465 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __dbreg_register_recover -> strcpy @ 002693bc | unclassified |
| 466 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __repmgr_share_netaddrs -> strcpy | unclassified |
| 467 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __os_getenv -> strcpy | unclassified |
| 468 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __qam_extent_names -> strcpy | unclassified |
| 469 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __repmgr_connect -> strcpy | unclassified |
| 470 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __repmgr_site_list_int -> strcpy | unclassified |
| 471 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __repmgr_send_handshake -> strcpy | unclassified |
| 472 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __lv_seccbk_fname -> strcpy | unclassified |
| 473 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __lv_unpack_filereg -> strcpy | unclassified |
| 474 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __put_filereg_info -> strcpy | unclassified |
| 475 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __log_file -> strcpy | unclassified |
| 476 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | __partition_set_dirs -> strcpy | unclassified |
| 477 | info | library-identification-status | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | (whole file) | unclassified |
| 478 | info | static-analysis-limited | python/lib/python3.15/lib-dynload/_dbm.cpython-315-aarch64-linux-gnu.so | (whole file) | unclassified |
| 479 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-aarch64-linux-gnu.so | _tkinter_create -> strcat @ 0011cf74 | unclassified |
| 480 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-aarch64-linux-gnu.so | _tkinter_create -> strcpy @ 0011ce34 | unclassified |
| 481 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-aarch64-linux-gnu.so | Tkapp_New -> strcpy | unclassified |
| 482 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-aarch64-linux-gnu.so | Tkapp_New -> strcat | unclassified |
| 483 | info | library-identification-status | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-aarch64-linux-gnu.so | (whole file) | unclassified |
| 484 | info | source-lane-notice | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 485 | info | source-language | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 486 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 487 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 488 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 489 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 490 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 491 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 492 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 493 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 494 | info | source-lane-notice | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 495 | info | source-language | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 496 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:596 | unclassified |
| 497 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:598 | unclassified |
| 498 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:743 | unclassified |
| 499 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:896 | unclassified |
| 500 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:907 | unclassified |
| 501 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:949 | unclassified |
| 502 | high | behavior-covert-exfiltration | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 503 | info | source-lane-notice | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 504 | info | source-language | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 505 | medium | behavior-remote-activation | python/lib/python3.15/multiprocessing/connection.py | connection.py:652 | unclassified |
| 506 | high | behavior-sensor-access | python/lib/python3.15/multiprocessing/connection.py | connection.py:86 | unclassified |
| 507 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:644 | unclassified |
| 508 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:688 | unclassified |
| 509 | info | source-lane-notice | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 510 | info | source-language | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 511 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/managers.py | managers.py:978 | unclassified |
| 512 | info | source-lane-notice | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 513 | info | source-language | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 514 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py:158 | unclassified |
| 515 | info | source-lane-notice | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 516 | info | source-language | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 517 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:130 | true-capability-expected (exact) |
| 518 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:132 | true-capability-expected (exact) |
| 519 | info | source-lane-notice | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 520 | info | source-language | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 521 | high | src-py-eval-exec | python/lib/python3.15/optparse.py | optparse.py:862 | unclassified |
| 522 | info | source-lane-notice | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 523 | info | source-language | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 524 | high | behavior-covert-exfiltration | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 525 | info | source-lane-notice | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 526 | info | source-language | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 527 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 528 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 529 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 530 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 531 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 532 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:233 | unclassified |
| 533 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1038 | unclassified |
| 534 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1046 | unclassified |
| 535 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1075 | unclassified |
| 536 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1145 | unclassified |
| 537 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 538 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 539 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 540 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 541 | info | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 542 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:3223 | unclassified |
| 543 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3025 | unclassified |
| 544 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3615 | unclassified |
| 545 | info | source-lane-notice | python/lib/python3.15/profile.py | profile.py | unclassified |
| 546 | info | source-language | python/lib/python3.15/profile.py | profile.py | unclassified |
| 547 | high | src-py-eval-exec | python/lib/python3.15/profile.py | profile.py:433 | unclassified |
| 548 | info | source-lane-notice | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 549 | info | source-language | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 550 | high | src-py-eval-exec | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:201 | unclassified |
| 551 | medium | src-py-socket | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:96 | unclassified |
| 552 | high | src-dynamic-function | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 553 | high | src-child-process-exec-interp | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 554 | critical | source-composite-critical | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js | unclassified |
| 555 | info | source-lane-notice | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 556 | info | source-language | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 557 | high | src-py-eval-exec | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py:117 | unclassified |
| 558 | high | src-py-eval-exec | python/lib/python3.15/pydoc.py | pydoc.py:2070 | unclassified |
| 559 | high | behavior-covert-exfiltration | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 560 | critical | source-composite-critical | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 561 | info | source-lane-notice | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 562 | info | source-language | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 563 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 564 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 565 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 566 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 567 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 568 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 569 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 570 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 571 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 572 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 573 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 574 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 575 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 576 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 577 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 578 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 579 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 580 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5118 | unclassified |
| 581 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 582 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 583 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 584 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6503 | unclassified |
| 585 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 586 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:7103 | unclassified |
| 587 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 588 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 589 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 590 | high | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10082 | unclassified |
| 591 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10083 | unclassified |
| 592 | info | src-py-os-system | python/lib/python3.15/pydoc_data/topics.py | topics.py:13852 | unclassified |
| 593 | info | source-lane-notice | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 594 | info | source-language | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 595 | info | src-eval-call | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 596 | high | src-py-eval-exec | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 597 | info | source-lane-notice | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 598 | info | source-language | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 599 | high | src-py-eval-exec | python/lib/python3.15/runpy.py | runpy.py:87 | unclassified |
| 600 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 601 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 602 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | true-capability-expected (exact) |
| 603 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 604 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 605 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | true-capability-expected (exact) |
| 606 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 607 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 608 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | true-capability-expected (exact) |
| 609 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 610 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 611 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | true-capability-expected (exact) |
| 612 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 613 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 614 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | true-capability-expected (exact) |
| 615 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 616 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 617 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | true-capability-expected (exact) |
| 618 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 619 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 620 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | true-capability-expected (exact) |
| 621 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 622 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 623 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | true-capability-expected (exact) |
| 624 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 625 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 626 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:27 | file-level: true-capability-expected (same file, other rule) |
| 627 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:36 | file-level: true-capability-expected (same file, other rule) |
| 628 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:69 | file-level: true-capability-expected (same file, other rule) |
| 629 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:70 | file-level: true-capability-expected (same file, other rule) |
| 630 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | true-capability-expected (exact) |
| 631 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | import: IsDebuggerPresent | unclassified |
| 632 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | FUN_00401a4e -> CreateProcessW | unclassified |
| 633 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b0f4 | unclassified |
| 634 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b240 | unclassified |
| 635 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 636 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 637 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | FUN_140002da0 -> CreateProcessW | unclassified |
| 638 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 1400300f4 | unclassified |
| 639 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 140030240 | unclassified |
| 640 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 641 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 642 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | import: IsDebuggerPresent | unclassified |
| 643 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | entry -> CreateProcessW | unclassified |
| 644 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f0f4 | unclassified |
| 645 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f240 | unclassified |
| 646 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 647 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 648 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | import: IsDebuggerPresent | unclassified |
| 649 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | entry -> CreateProcessW | unclassified |
| 650 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 004190f4 | unclassified |
| 651 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 00419240 | unclassified |
| 652 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 653 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 654 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | entry -> CreateProcessW | unclassified |
| 655 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d0f4 | unclassified |
| 656 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d240 | unclassified |
| 657 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 658 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 659 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | import: IsDebuggerPresent | unclassified |
| 660 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | entry -> CreateProcessW | unclassified |
| 661 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e0f4 | unclassified |
| 662 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e240 | unclassified |
| 663 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 664 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 665 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 666 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 667 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py:442 | false-positive-not-fixed (exact) |
| 668 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 669 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 670 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1714 | true-capability-expected (exact) |
| 671 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1725 | true-capability-expected (exact) |
| 672 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 673 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 674 | info | src-eval-call | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 675 | info | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | false-positive-fixed (exact) |
| 676 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:103 | true-capability-expected (exact) |
| 677 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 678 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 679 | info | src-shell-eval | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:144 | file-level: true-capability-expected (same file, other rule) |
| 680 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:154 | true-capability-expected (exact) |
| 681 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 682 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 683 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py:515 | false-positive-not-fixed (exact) |
| 684 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 685 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 686 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:39 | file-level: true-capability-expected (same file, other rule) |
| 687 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:48 | file-level: true-capability-expected (same file, other rule) |
| 688 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | true-capability-expected (exact) |
| 689 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 690 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 691 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py:39 | file-level: true-capability-expected (same file, other rule) |
| 692 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | true-capability-expected (exact) |
| 693 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 694 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 695 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py:58 | file-level: true-capability-expected (same file, other rule) |
| 696 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | true-capability-expected (exact) |
| 697 | info | source-lane-notice | python/lib/python3.15/site.py | site.py | unclassified |
| 698 | info | source-language | python/lib/python3.15/site.py | site.py | unclassified |
| 699 | info | src-py-eval-exec | python/lib/python3.15/site.py | site.py:503 | unclassified |
| 700 | high | src-py-eval-exec | python/lib/python3.15/site.py | site.py:539 | unclassified |
| 701 | info | source-lane-notice | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 702 | info | source-language | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 703 | info | src-dynamic-import | python/lib/python3.15/subprocess.py | subprocess.py:82 | unclassified |
| 704 | info | src-py-eval-exec | python/lib/python3.15/subprocess.py | subprocess.py:824 | unclassified |
| 705 | high | src-py-subprocess-shell-alias | python/lib/python3.15/subprocess.py | subprocess.py:792 | unclassified |
| 706 | info | source-lane-notice | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 707 | info | source-language | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 708 | high | src-py-eval-exec | python/lib/python3.15/timeit.py | timeit.py:105 | unclassified |
| 709 | info | source-lane-notice | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 710 | info | source-language | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 711 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2638 | unclassified |
| 712 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2643 | unclassified |
| 713 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2648 | unclassified |
| 714 | info | source-lane-notice | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 715 | info | source-language | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 716 | info | src-eval-call | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 717 | high | src-py-eval-exec | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 718 | info | src-perl-eval-string | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 719 | high | src-py-eval-exec | python/lib/python3.15/trace.py | trace.py:453 | unclassified |
| 720 | high | src-py-pickle-loads | python/lib/python3.15/trace.py | trace.py:173 | unclassified |
| 721 | critical | source-composite-critical | python/lib/python3.15/trace.py | trace.py | unclassified |
| 722 | info | source-lane-notice | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 723 | info | source-language | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 724 | high | src-py-pickle-loads | python/lib/python3.15/tracemalloc.py | tracemalloc.py:439 | true-capability-expected (exact) |
| 725 | info | source-lane-notice | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 726 | info | source-language | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 727 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 728 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 729 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 730 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 731 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 732 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1419 | unclassified |
| 733 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1451 | unclassified |
| 734 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1472 | unclassified |
| 735 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 736 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:268 | unclassified |
| 737 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 738 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 739 | info | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 740 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 741 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:4080 | unclassified |
| 742 | info | source-lane-notice | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 743 | info | source-language | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 744 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:206 | unclassified |
| 745 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:227 | unclassified |
| 746 | info | source-lane-notice | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 747 | info | source-language | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 748 | high | behavior-covert-exfiltration | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 749 | info | source-lane-notice | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 750 | info | source-language | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 751 | high | src-py-os-system | python/lib/python3.15/webbrowser.py | webbrowser.py:738 | unclassified |
| 752 | info | behavior-silent-persistence | python/lib/python3.15/webbrowser.py | webbrowser.py:537 | unclassified |
| 753 | info | source-lane-notice | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 754 | info | source-language | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 755 | high | behavior-covert-exfiltration | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 756 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolCreateObjCmd -> strcpy @ 00121d3c | unclassified |
| 757 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRepShared -> strcpy @ 001266ec | unclassified |
| 758 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvKeyldelObjCmd -> strcpy @ 00126a28 | unclassified |
| 759 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | Thread_Init -> strcat @ 0011a0b8 | unclassified |
| 760 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | Thread_Init -> strcat @ 0011a0dc | unclassified |
| 761 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvArrayObjCmd -> strcpy @ 0011d3b0 | unclassified |
| 762 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvArrayObjCmd -> strcpy @ 0011d458 | unclassified |
| 763 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvKeylgetObjCmd -> strcpy @ 00126a28 | unclassified |
| 764 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolPostObjCmd -> strcpy @ 001226ac | unclassified |
| 765 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | ThreadErrorProcObjCmd -> strcpy @ 00116bf4 | unclassified |
| 766 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00123e04 | unclassified |
| 767 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 001240c0 | unclassified |
| 768 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 001240e8 | unclassified |
| 769 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00124128 | unclassified |
| 770 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 0012451c | unclassified |
| 771 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00124544 | unclassified |
| 772 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00124584 | unclassified |
| 773 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcat @ 0011a0b8 | unclassified |
| 774 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcat @ 0011a0dc | unclassified |
| 775 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | NewThread -> strcpy @ 00119400 | unclassified |
| 776 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | NewThread -> strcat @ 0011a0b8 | unclassified |
| 777 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | NewThread -> strcat @ 0011a0dc | unclassified |
| 778 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvKeylsetObjCmd -> strcpy @ 00126a28 | unclassified |
| 779 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRep -> strcpy @ 00126478 | unclassified |
| 780 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | ThreadErrorProcObjCmd -> strcpy | unclassified |
| 781 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | NewThread -> strcpy | unclassified |
| 782 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvArrayObjCmd -> strcpy | unclassified |
| 783 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolCreateObjCmd -> strcpy | unclassified |
| 784 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolPostObjCmd -> strcpy | unclassified |
| 785 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy | unclassified |
| 786 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolEval -> strcpy | unclassified |
| 787 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SetKeyedListFromAny -> strcpy | unclassified |
| 788 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRep -> strcpy | unclassified |
| 789 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRepShared -> strcpy | unclassified |
| 790 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | Sv_RegisterCommand -> strcat | unclassified |
| 791 | info | library-identification-status | python/lib/thread3.0.6/libtcl9thread3.0.6.so | (whole file) | unclassified |
| 792 | info | static-analysis-limited | python/lib/thread3.0.6/libtcl9thread3.0.6.so | (whole file) | unclassified |
