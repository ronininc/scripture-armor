# python-runtime 3.15.2+20261110 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `7e58607647b5b4832092a339ff1c55eeeccee128221232509b8fc8d27957065e`. 740 row(s): critical 6, high 342, medium 90, low 1, info 299, gate 2. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:unscanned-engine-error | python/bin/python3.15 | (whole file) | unclassified |
| 2 | high | partial:network-exec-capability | python/bin/python3.15 | (whole file) | unclassified |
| 3 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 000326ec | unclassified |
| 4 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 00032818 | unclassified |
| 5 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 000326ec | unclassified |
| 6 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 00032818 | unclassified |
| 7 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 00011c3c | unclassified |
| 8 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 00012e5c | unclassified |
| 9 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 00011c3c | unclassified |
| 10 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 00012e5c | unclassified |
| 11 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 000326ec | unclassified |
| 12 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 00032818 | unclassified |
| 13 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 000326ec | unclassified |
| 14 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 00032818 | unclassified |
| 15 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 000326ec | unclassified |
| 16 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 00032818 | unclassified |
| 17 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_EnsembleCmd -> strcpy @ 00012e5c | unclassified |
| 18 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_Init -> strcpy @ 00011c3c | unclassified |
| 19 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_Init -> strcpy @ 00012e5c | unclassified |
| 20 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRBiChainCmd -> strcpy @ 00006170 | unclassified |
| 21 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | AddEnsemblePart -> strcpy | unclassified |
| 22 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | CreateEnsemblePart -> strcpy | unclassified |
| 23 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRBiChainCmd -> strcpy | unclassified |
| 24 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_DecodeScopedCommand -> strcpy | unclassified |
| 25 | info | library-identification-status | python/lib/itcl4.3.8/libitcl4.3.8.dylib | (whole file) | unclassified |
| 26 | info | static-analysis-limited | python/lib/itcl4.3.8/libitcl4.3.8.dylib | (whole file) | unclassified |
| 27 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 00032b54 | unclassified |
| 28 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 00032c80 | unclassified |
| 29 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddEnsemblePart2 -> strcpy @ 00011ca8 | unclassified |
| 30 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddEnsemblePart2 -> strcpy @ 00012f9c | unclassified |
| 31 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRBiChainCmd -> strcpy @ 000061f4 | unclassified |
| 32 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 00011ca8 | unclassified |
| 33 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 00012f9c | unclassified |
| 34 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 00032b54 | unclassified |
| 35 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 00032c80 | unclassified |
| 36 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_Init -> strcpy @ 00011ca8 | unclassified |
| 37 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_Init -> strcpy @ 00012f9c | unclassified |
| 38 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_EnsembleCmd -> strcpy @ 00012f9c | unclassified |
| 39 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 00032b54 | unclassified |
| 40 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 00032c80 | unclassified |
| 41 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 00011ca8 | unclassified |
| 42 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 00012f9c | unclassified |
| 43 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 00032b54 | unclassified |
| 44 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 00032c80 | unclassified |
| 45 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 00032b54 | unclassified |
| 46 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 00032c80 | unclassified |
| 47 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | AddEnsemblePart -> strcpy | unclassified |
| 48 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | CreateEnsemblePart -> strcpy | unclassified |
| 49 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRBiChainCmd -> strcpy | unclassified |
| 50 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_DecodeScopedCommand -> strcpy | unclassified |
| 51 | info | library-identification-status | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | (whole file) | unclassified |
| 52 | info | static-analysis-limited | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | (whole file) | unclassified |
| 53 | gate | verdict:unscanned-engine-error | python/lib/libpython3.15.dylib | (whole file) | unclassified |
| 54 | high | partial:network-exec-capability | python/lib/libpython3.15.dylib | (whole file) | unclassified |
| 55 | high | network-exec-capability | python/lib/libtcl9.0.dylib | (whole file) | unclassified |
| 56 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZipFSMkZipObjCmd -> strcpy @ 000a8d2c | unclassified |
| 57 | high | sink-reachability | python/lib/libtcl9.0.dylib | InitializeHostName -> strcpy @ 000a8d2c | unclassified |
| 58 | high | sink-reachability | python/lib/libtcl9.0.dylib | PipeClose2Proc -> strcpy @ 000d51a4 | unclassified |
| 59 | high | sink-reachability | python/lib/libtcl9.0.dylib | PipeClose2Proc -> strcpy @ 000a8d2c | unclassified |
| 60 | high | sink-reachability | python/lib/libtcl9.0.dylib | ReflectEventRun -> strcpy @ 000a8d2c | unclassified |
| 61 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringStartCmd -> strcpy @ 0009b52c | unclassified |
| 62 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringStartCmd -> strcpy @ 000a8d2c | unclassified |
| 63 | high | sink-reachability | python/lib/libtcl9.0.dylib | ChanPendingObjCmd -> strcpy @ 000d51a4 | unclassified |
| 64 | high | sink-reachability | python/lib/libtcl9.0.dylib | ChanPendingObjCmd -> strcpy @ 000a8d2c | unclassified |
| 65 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_ReadRaw -> strcpy @ 000a8d2c | unclassified |
| 66 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_Exit -> strcpy @ 000a8d2c | unclassified |
| 67 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FSLoadFile -> strcpy @ 000a8d2c | unclassified |
| 68 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_LremoveObjCmd -> strcpy @ 0009b52c | unclassified |
| 69 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_LremoveObjCmd -> strcpy @ 000a8d2c | unclassified |
| 70 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_ExecObjCmd -> strcpy @ 000a8d2c | unclassified |
| 71 | critical | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_ExecObjCmd -> execvp @ 0014e2c4 | unclassified |
| 72 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_ExecObjCmd -> strcpy @ 000d51a4 | unclassified |
| 73 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZipFSMkImgObjCmd -> strcpy @ 000a8d2c | unclassified |
| 74 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FSOpenFileChannel -> strcpy @ 000a8d2c | unclassified |
| 75 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FinalizeThread -> strcpy @ 000a8d2c | unclassified |
| 76 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetEncodingFromObj -> strcpy @ 000a8d2c | unclassified |
| 77 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZipFSTclLibraryObjCmd -> strcpy @ 000a8d2c | unclassified |
| 78 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclZipfs_AppHook -> strcpy @ 000a8d2c | unclassified |
| 79 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetIntForIndex -> strcpy @ 0009b52c | unclassified |
| 80 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetIntForIndex -> strcpy @ 000a8d2c | unclassified |
| 81 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SourceRCFile -> strcpy @ 000a8d2c | unclassified |
| 82 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SourceRCFile -> strcpy @ 000d51a4 | unclassified |
| 83 | high | sink-reachability | python/lib/libtcl9.0.dylib | IcuNormalizeObjCmd -> strcpy @ 000a8d2c | unclassified |
| 84 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SocketObjCmd -> strcpy @ 000d51a4 | unclassified |
| 85 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SocketObjCmd -> strcpy @ 000a8d2c | unclassified |
| 86 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclRegError -> strcpy @ 000169c0 | unclassified |
| 87 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_MakeTcpClientChannel -> strcpy @ 000d51a4 | unclassified |
| 88 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_MakeTcpClientChannel -> strcpy @ 000a8d2c | unclassified |
| 89 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannelNames -> strcpy @ 000d51a4 | unclassified |
| 90 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannelNames -> strcpy @ 000a8d2c | unclassified |
| 91 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_MakeFileChannel -> strcpy @ 000d51a4 | unclassified |
| 92 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_MakeFileChannel -> strcpy @ 000a8d2c | unclassified |
| 93 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringLastCmd -> strcpy @ 0009b52c | unclassified |
| 94 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringLastCmd -> strcpy @ 000a8d2c | unclassified |
| 95 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetEncodingSearchPath -> strcpy @ 000a8d2c | unclassified |
| 96 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_RegexpObjCmd -> strcpy @ 000169c0 | unclassified |
| 97 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_RegexpObjCmd -> strcpy @ 0009b52c | unclassified |
| 98 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_RegexpObjCmd -> strcpy @ 000a8d2c | unclassified |
| 99 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_CloseObjCmd -> strcpy @ 000a8d2c | unclassified |
| 100 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_CloseObjCmd -> strcpy @ 000d51a4 | unclassified |
| 101 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclGetObjNameOfExecutable -> strcpy @ 000a8d2c | unclassified |
| 102 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringRangeCmd -> strcpy @ 0009b52c | unclassified |
| 103 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringRangeCmd -> strcpy @ 000a8d2c | unclassified |
| 104 | high | sink-reachability | python/lib/libtcl9.0.dylib | EncodingConverttoObjCmd -> strcpy @ 000a8d2c | unclassified |
| 105 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZipFSLMkZipObjCmd -> strcpy @ 000a8d2c | unclassified |
| 106 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetsObjCmd -> strcpy @ 000a8d2c | unclassified |
| 107 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetsObjCmd -> strcpy @ 000d51a4 | unclassified |
| 108 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_Chdir -> strcpy @ 0014d308 | unclassified |
| 109 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannelNamesEx -> strcpy @ 000d51a4 | unclassified |
| 110 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannelNamesEx -> strcpy @ 000a8d2c | unclassified |
| 111 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclCompileAssembleCmd -> strcpy @ 0009b52c | unclassified |
| 112 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclCompileAssembleCmd -> strcpy @ 000a8d2c | unclassified |
| 113 | high | sink-reachability | python/lib/libtcl9.0.dylib | SelectPackage -> strcpy @ 0010a6dc | unclassified |
| 114 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetHostName -> strcpy @ 000a8d2c | unclassified |
| 115 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_InitSubsystems -> strcpy @ 000a8d2c | unclassified |
| 116 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_OpenObjCmd -> strcpy @ 000a8d2c | unclassified |
| 117 | critical | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_OpenObjCmd -> execvp @ 0014e2c4 | unclassified |
| 118 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_OpenObjCmd -> strcpy @ 000d51a4 | unclassified |
| 119 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetOpenFile -> strcpy @ 000d51a4 | unclassified |
| 120 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_CreateEncoding -> strcpy | unclassified |
| 121 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_RegisterConfig -> strcpy | unclassified |
| 122 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_CreateChannel -> strcpy | unclassified |
| 123 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TclpGetNativeCwd -> strcpy | unclassified |
| 124 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TclReError -> strcpy | unclassified |
| 125 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TzsetIfNecessary -> strcpy | unclassified |
| 126 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_StaticLibrary -> strcpy | unclassified |
| 127 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | SelectPackage -> strcpy | unclassified |
| 128 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TclClockFormat -> sprintf | unclassified |
| 129 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryDeleteCommand -> strcpy @ 000ce894 | unclassified |
| 130 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryDeleteCommand -> strcpy @ 000cfa10 | unclassified |
| 131 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryDoLayout -> strcpy @ 000ef0dc | unclassified |
| 132 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 0003cadc | unclassified |
| 133 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 0003cb24 | unclassified |
| 134 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 00089b48 | unclassified |
| 135 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 000899d4 | unclassified |
| 136 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 0002f258 | unclassified |
| 137 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 000ef0dc | unclassified |
| 138 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TreeviewIdentifyCommand -> strcpy @ 000ef0dc | unclassified |
| 139 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TkImgPhotoGet -> strcpy @ 000ef0dc | unclassified |
| 140 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TtkWidgetConstructorObjCmd -> strcpy @ 0003cadc | unclassified |
| 141 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TtkWidgetConstructorObjCmd -> strcpy @ 0003cb24 | unclassified |
| 142 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TtkWidgetConstructorObjCmd -> strcpy @ 00089b48 | unclassified |
| 143 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TtkWidgetConstructorObjCmd -> strcpy @ 000899d4 | unclassified |
| 144 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | NotebookDisplay -> strcpy @ 000ef0dc | unclassified |
| 145 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntrySetCommand -> strcpy @ 000cfa10 | unclassified |
| 146 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | FrameCmdDeletedProc -> strcpy @ 00012d2c | unclassified |
| 147 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | FrameCmdDeletedProc -> strcpy @ 000ef0dc | unclassified |
| 148 | low | sink-reachability | python/lib/libtcl9tk9.0.dylib | StartPrint -> execl @ 0010601c | unclassified |
| 149 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 0003cadc | unclassified |
| 150 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 0003cb24 | unclassified |
| 151 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 00089b48 | unclassified |
| 152 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 000899d4 | unclassified |
| 153 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | ProgressbarSize -> strcpy @ 000ef0dc | unclassified |
| 154 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | LabelframeSize -> strcpy @ 000ef0dc | unclassified |
| 155 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | CreateArc -> strcpy @ 0002f258 | unclassified |
| 156 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | CreateArc -> strcpy @ 000ef0dc | unclassified |
| 157 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryElementDraw -> strcpy @ 000ef0dc | unclassified |
| 158 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 0003cadc | unclassified |
| 159 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 0003cb24 | unclassified |
| 160 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 00107660 | unclassified |
| 161 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 000d492c | unclassified |
| 162 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 00089b48 | unclassified |
| 163 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 000899d4 | unclassified |
| 164 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 00012d2c | unclassified |
| 165 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Initialize -> strcpy @ 000ef0dc | unclassified |
| 166 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ConfigureWidget -> strcpy @ 0002f258 | unclassified |
| 167 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ConfigureWidget -> strcpy @ 000ef0dc | unclassified |
| 168 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | LabelframeDisplay -> strcpy @ 000ef0dc | unclassified |
| 169 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_LabelframeObjCmd -> strcpy @ 0003cadc | unclassified |
| 170 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_LabelframeObjCmd -> strcpy @ 0003cb24 | unclassified |
| 171 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_LabelframeObjCmd -> strcpy @ 00107660 | unclassified |
| 172 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_LabelframeObjCmd -> strcpy @ 00089b48 | unclassified |
| 173 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_LabelframeObjCmd -> strcpy @ 000899d4 | unclassified |
| 174 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_LabelframeObjCmd -> strcpy @ 00012d2c | unclassified |
| 175 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_LabelframeObjCmd -> strcpy @ 000ef0dc | unclassified |
| 176 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreatePhotoImageFormatVersion3 -> strcpy @ 00089b48 | unclassified |
| 177 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | HandleTclCommand -> strcpy @ 000360f0 | unclassified |
| 178 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ListboxObjCmd -> strcpy @ 0003cadc | unclassified |
| 179 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ListboxObjCmd -> strcpy @ 0003cb24 | unclassified |
| 180 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ListboxObjCmd -> strcpy @ 00089b48 | unclassified |
| 181 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ListboxObjCmd -> strcpy @ 000899d4 | unclassified |
| 182 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | ScrollbarWidgetObjCmd -> strcpy @ 0002f258 | unclassified |
| 183 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | ScrollbarWidgetObjCmd -> strcpy @ 000ef0dc | unclassified |
| 184 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | MenuVarProc -> strcpy @ 000ef0dc | unclassified |
| 185 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | CreateWinItem -> strcpy @ 0002f258 | unclassified |
| 186 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | CreateWinItem -> strcpy @ 000ef0dc | unclassified |
| 187 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TreeviewSize -> strcpy @ 000ef0dc | unclassified |
| 188 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TkMacOSXNSImageDisplay -> strcpy @ 000ef0dc | unclassified |
| 189 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | ScaleDoLayout -> strcpy @ 000ef0dc | unclassified |
| 190 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 000454f4 | unclassified |
| 191 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 00045500 | unclassified |
| 192 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 00045254 | unclassified |
| 193 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | NameWindow -> strcpy | unclassified |
| 194 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_CreatePhotoImageFormat -> strcpy | unclassified |
| 195 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_CreatePhotoImageFormatVersion3 -> strcpy | unclassified |
| 196 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkpGetColor -> strcpy | unclassified |
| 197 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_ClipboardAppend -> strcpy | unclassified |
| 198 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_BindtagsObjCmd -> strcpy | unclassified |
| 199 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Ttk_BuildLayoutTemplate -> strcpy | unclassified |
| 200 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_SetAppName -> strcpy | unclassified |
| 201 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_RegisterStyledElement -> strcpy | unclassified |
| 202 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkTextNewIndexObj -> strcpy | unclassified |
| 203 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | DoConfig -> strcpy | unclassified |
| 204 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkSelDefaultSelection -> strcpy | unclassified |
| 205 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | UpdateStringOfMM -> strcpy | unclassified |
| 206 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | HandleTclCommand -> strcpy | unclassified |
| 207 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntrySetValue -> strcpy | unclassified |
| 208 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | DeleteChars -> strcpy | unclassified |
| 209 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | InsertChars -> strcpy | unclassified |
| 210 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntryDeleteCommand -> strcpy | unclassified |
| 211 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntryStoreValue -> strcpy | unclassified |
| 212 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntryInsertCommand -> strcpy | unclassified |
| 213 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Ttk_ParseLayoutTemplate -> strcpy | unclassified |
| 214 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkMacOSXNSImageCreate -> strcpy | unclassified |
| 215 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | WmClientCmd -> strcpy | unclassified |
| 216 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | WmIconnameCmd -> strcpy | unclassified |
| 217 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkGetFileFilters -> strcpy | unclassified |
| 218 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | WmGroupCmd -> strcpy | unclassified |
| 219 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkSetGeometryContainer -> strcpy | unclassified |
| 220 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkMacOSXIconBitmapObjCmd -> strcpy | unclassified |
| 221 | info | library-identification-status | python/lib/libtcl9tk9.0.dylib | (whole file) | unclassified |
| 222 | info | static-analysis-limited | python/lib/libtcl9tk9.0.dylib | (whole file) | unclassified |
| 223 | info | source-lane-notice | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 224 | info | source-language | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 225 | info | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:10 | false-positive-fixed (exact) |
| 226 | high | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:23 | true-capability-expected (exact) |
| 227 | info | source-lane-notice | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 228 | info | source-language | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 229 | info | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:58 | unclassified |
| 230 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:75 | unclassified |
| 231 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:293 | unclassified |
| 232 | info | source-lane-notice | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 233 | info | source-language | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 234 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1020 | unclassified |
| 235 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1457 | unclassified |
| 236 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1813 | unclassified |
| 237 | info | source-lane-notice | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 238 | info | source-language | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 239 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/console.py | console.py:235 | unclassified |
| 240 | info | source-lane-notice | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 241 | info | source-language | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 242 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 243 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 244 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 245 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 246 | info | source-lane-notice | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 247 | info | source-language | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 248 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/main.py | main.py:46 | unclassified |
| 249 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:39 | unclassified |
| 250 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:41 | unclassified |
| 251 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:48 | unclassified |
| 252 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:175 | unclassified |
| 253 | high | src-py-subprocess-shell | python/lib/python3.15/_pyrepl/pager.py | pager.py:142 | unclassified |
| 254 | critical | source-composite-critical | python/lib/python3.15/_pyrepl/pager.py | pager.py | unclassified |
| 255 | info | source-lane-notice | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 256 | info | source-language | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 257 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 258 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 259 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 260 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 261 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 262 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 263 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 264 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 265 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 266 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 267 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 268 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 269 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 270 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 271 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 272 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 273 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 274 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 275 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 276 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 277 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 278 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 279 | info | src-perl-eval-dynamic | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 280 | info | source-lane-notice | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 281 | info | source-language | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 282 | high | src-py-eval-exec | python/lib/python3.15/asyncio/__main__.py | __main__.py:108 | unclassified |
| 283 | info | source-lane-notice | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 284 | info | source-language | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 285 | high | behavior-sensor-access | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py:56 | false-positive-not-fixed (exact) |
| 286 | info | source-lane-notice | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 287 | info | source-language | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 288 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 289 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 290 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 291 | info | src-shell-eval | python/lib/python3.15/bdb.py | bdb.py:1167 | unclassified |
| 292 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:898 | unclassified |
| 293 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:912 | unclassified |
| 294 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 295 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 296 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 297 | info | source-lane-notice | python/lib/python3.15/code.py | code.py | unclassified |
| 298 | info | source-language | python/lib/python3.15/code.py | code.py | unclassified |
| 299 | high | src-py-eval-exec | python/lib/python3.15/code.py | code.py:91 | unclassified |
| 300 | info | source-lane-notice | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 301 | info | source-language | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 302 | info | src-eval-call | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 303 | high | src-py-eval-exec | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 304 | info | source-lane-notice | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 305 | info | source-language | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 306 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:38 | unclassified |
| 307 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:106 | unclassified |
| 308 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:203 | unclassified |
| 309 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:221 | unclassified |
| 310 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:242 | unclassified |
| 311 | info | source-lane-notice | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh | unclassified |
| 312 | info | source-language | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh | unclassified |
| 313 | high | src-shell-eval | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:437 | unclassified |
| 314 | info | src-perl-eval-string | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:437 | unclassified |
| 315 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:255 | unclassified |
| 316 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:305 | unclassified |
| 317 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:312 | unclassified |
| 318 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:353 | unclassified |
| 319 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:361 | unclassified |
| 320 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:368 | unclassified |
| 321 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:425 | unclassified |
| 322 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:485 | unclassified |
| 323 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:486 | unclassified |
| 324 | info | source-lane-notice | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 325 | info | source-language | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 326 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 327 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 328 | info | src-shell-eval | python/lib/python3.15/dataclasses.py | dataclasses.py:849 | unclassified |
| 329 | high | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:499 | unclassified |
| 330 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 331 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 332 | info | source-lane-notice | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 333 | info | source-language | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 334 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:1428 | unclassified |
| 335 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2834 | unclassified |
| 336 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2841 | unclassified |
| 337 | info | source-lane-notice | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 338 | info | source-language | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 339 | high | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:223 | unclassified |
| 340 | info | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:231 | unclassified |
| 341 | info | source-lane-notice | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 342 | info | source-language | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 343 | high | src-py-eval-exec | python/lib/python3.15/hashlib.py | hashlib.py:291 | unclassified |
| 344 | info | source-lane-notice | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 345 | info | source-language | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 346 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | file-level: true-capability-expected (same file, other rule) |
| 347 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | file-level: true-capability-expected (same file, other rule) |
| 348 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | file-level: true-capability-expected (same file, other rule) |
| 349 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | true-capability-expected (exact) |
| 350 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | true-capability-expected (exact) |
| 351 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | true-capability-expected (exact) |
| 352 | info | source-lane-notice | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 353 | info | source-language | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 354 | info | src-eval-call | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | file-level: true-capability-expected (same file, other rule) |
| 355 | info | src-shell-eval | python/lib/python3.15/idlelib/calltip.py | calltip.py:142 | file-level: true-capability-expected (same file, other rule) |
| 356 | high | src-py-eval-exec | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | true-capability-expected (exact) |
| 357 | info | source-lane-notice | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 358 | info | source-language | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 359 | info | src-eval-call | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | file-level: true-capability-expected (same file, other rule) |
| 360 | high | src-py-eval-exec | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | true-capability-expected (exact) |
| 361 | info | source-lane-notice | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 362 | info | source-language | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 363 | high | src-py-os-system | python/lib/python3.15/idlelib/iomenu.py | iomenu.py:363 | true-capability-expected (exact) |
| 364 | info | source-lane-notice | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 365 | info | source-language | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 366 | info | src-eval-call | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 367 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 368 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:790 | unclassified |
| 369 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:807 | unclassified |
| 370 | info | source-lane-notice | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 371 | info | source-language | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 372 | medium | behavior-remote-activation | python/lib/python3.15/idlelib/rpc.py | rpc.py:542 | true-capability-expected (exact) |
| 373 | high | src-py-pickle-loads | python/lib/python3.15/idlelib/rpc.py | rpc.py:396 | true-capability-expected (exact) |
| 374 | medium | src-py-socket | python/lib/python3.15/idlelib/rpc.py | rpc.py:540 | true-capability-expected (exact) |
| 375 | info | source-lane-notice | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 376 | info | source-language | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 377 | info | src-eval-call | python/lib/python3.15/idlelib/run.py | run.py:113 | file-level: true-capability-expected (same file, other rule) |
| 378 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:113 | true-capability-expected (exact) |
| 379 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:650 | true-capability-expected (exact) |
| 380 | info | source-lane-notice | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 381 | info | source-language | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 382 | info | src-dynamic-import | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1464 | unclassified |
| 383 | high | src-py-eval-exec | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1095 | unclassified |
| 384 | info | source-lane-notice | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 385 | info | source-language | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 386 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 387 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 388 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 389 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 390 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | _tkinter_create -> strcat @ 0000745c | unclassified |
| 391 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | _tkinter_create -> strcpy @ 0000731c | unclassified |
| 392 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | Tkapp_New -> strcat | unclassified |
| 393 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | Tkapp_New -> strcpy | unclassified |
| 394 | info | library-identification-status | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | (whole file) | unclassified |
| 395 | info | source-lane-notice | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 396 | info | source-language | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 397 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 398 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 399 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 400 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 401 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 402 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 403 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 404 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 405 | info | source-lane-notice | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 406 | info | source-language | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 407 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:596 | unclassified |
| 408 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:598 | unclassified |
| 409 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:743 | unclassified |
| 410 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:896 | unclassified |
| 411 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:907 | unclassified |
| 412 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:949 | unclassified |
| 413 | high | behavior-covert-exfiltration | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 414 | info | source-lane-notice | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 415 | info | source-language | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 416 | medium | behavior-remote-activation | python/lib/python3.15/multiprocessing/connection.py | connection.py:652 | unclassified |
| 417 | high | behavior-sensor-access | python/lib/python3.15/multiprocessing/connection.py | connection.py:86 | unclassified |
| 418 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:644 | unclassified |
| 419 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:688 | unclassified |
| 420 | info | source-lane-notice | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 421 | info | source-language | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 422 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/managers.py | managers.py:978 | unclassified |
| 423 | info | source-lane-notice | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 424 | info | source-language | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 425 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py:158 | unclassified |
| 426 | info | source-lane-notice | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 427 | info | source-language | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 428 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:130 | true-capability-expected (exact) |
| 429 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:132 | true-capability-expected (exact) |
| 430 | info | source-lane-notice | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 431 | info | source-language | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 432 | high | src-py-eval-exec | python/lib/python3.15/optparse.py | optparse.py:862 | unclassified |
| 433 | info | source-lane-notice | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 434 | info | source-language | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 435 | high | behavior-covert-exfiltration | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 436 | info | source-lane-notice | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 437 | info | source-language | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 438 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 439 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 440 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 441 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 442 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 443 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:233 | unclassified |
| 444 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1038 | unclassified |
| 445 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1046 | unclassified |
| 446 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1075 | unclassified |
| 447 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1145 | unclassified |
| 448 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 449 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 450 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 451 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 452 | info | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 453 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:3223 | unclassified |
| 454 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3025 | unclassified |
| 455 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3615 | unclassified |
| 456 | info | source-lane-notice | python/lib/python3.15/profile.py | profile.py | unclassified |
| 457 | info | source-language | python/lib/python3.15/profile.py | profile.py | unclassified |
| 458 | high | src-py-eval-exec | python/lib/python3.15/profile.py | profile.py:433 | unclassified |
| 459 | info | source-lane-notice | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 460 | info | source-language | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 461 | high | src-py-eval-exec | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:201 | unclassified |
| 462 | medium | src-py-socket | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:96 | unclassified |
| 463 | high | src-dynamic-function | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 464 | high | src-child-process-exec-interp | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 465 | critical | source-composite-critical | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js | unclassified |
| 466 | info | source-lane-notice | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 467 | info | source-language | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 468 | high | src-py-eval-exec | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py:117 | unclassified |
| 469 | high | src-py-eval-exec | python/lib/python3.15/pydoc.py | pydoc.py:2070 | unclassified |
| 470 | high | behavior-covert-exfiltration | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 471 | critical | source-composite-critical | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 472 | info | source-lane-notice | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 473 | info | source-language | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 474 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 475 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 476 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 477 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 478 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 479 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 480 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 481 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 482 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 483 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 484 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 485 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 486 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 487 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 488 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 489 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 490 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 491 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5118 | unclassified |
| 492 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 493 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 494 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 495 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6503 | unclassified |
| 496 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 497 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:7103 | unclassified |
| 498 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 499 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 500 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 501 | high | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10082 | unclassified |
| 502 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10083 | unclassified |
| 503 | info | src-py-os-system | python/lib/python3.15/pydoc_data/topics.py | topics.py:13852 | unclassified |
| 504 | info | source-lane-notice | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 505 | info | source-language | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 506 | info | src-eval-call | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 507 | high | src-py-eval-exec | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 508 | info | source-lane-notice | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 509 | info | source-language | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 510 | high | src-py-eval-exec | python/lib/python3.15/runpy.py | runpy.py:87 | unclassified |
| 511 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 512 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 513 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | true-capability-expected (exact) |
| 514 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 515 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 516 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | true-capability-expected (exact) |
| 517 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 518 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 519 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | true-capability-expected (exact) |
| 520 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 521 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 522 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | true-capability-expected (exact) |
| 523 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 524 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 525 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | true-capability-expected (exact) |
| 526 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 527 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 528 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | true-capability-expected (exact) |
| 529 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 530 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 531 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | true-capability-expected (exact) |
| 532 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 533 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 534 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | true-capability-expected (exact) |
| 535 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 536 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 537 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:27 | file-level: true-capability-expected (same file, other rule) |
| 538 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:36 | file-level: true-capability-expected (same file, other rule) |
| 539 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:69 | file-level: true-capability-expected (same file, other rule) |
| 540 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:70 | file-level: true-capability-expected (same file, other rule) |
| 541 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | true-capability-expected (exact) |
| 542 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | import: IsDebuggerPresent | unclassified |
| 543 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | FUN_00401a4e -> CreateProcessW | unclassified |
| 544 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b0f4 | unclassified |
| 545 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b240 | unclassified |
| 546 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 547 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 548 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | FUN_140002da0 -> CreateProcessW | unclassified |
| 549 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 1400300f4 | unclassified |
| 550 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 140030240 | unclassified |
| 551 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 552 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 553 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | import: IsDebuggerPresent | unclassified |
| 554 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | entry -> CreateProcessW | unclassified |
| 555 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f0f4 | unclassified |
| 556 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f240 | unclassified |
| 557 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 558 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 559 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | import: IsDebuggerPresent | unclassified |
| 560 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | entry -> CreateProcessW | unclassified |
| 561 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 004190f4 | unclassified |
| 562 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 00419240 | unclassified |
| 563 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 564 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 565 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | entry -> CreateProcessW | unclassified |
| 566 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d0f4 | unclassified |
| 567 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d240 | unclassified |
| 568 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 569 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 570 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | import: IsDebuggerPresent | unclassified |
| 571 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | entry -> CreateProcessW | unclassified |
| 572 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e0f4 | unclassified |
| 573 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e240 | unclassified |
| 574 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 575 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 576 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 577 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 578 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py:442 | false-positive-not-fixed (exact) |
| 579 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 580 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 581 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1714 | true-capability-expected (exact) |
| 582 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1725 | true-capability-expected (exact) |
| 583 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 584 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 585 | info | src-eval-call | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 586 | info | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | false-positive-fixed (exact) |
| 587 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:103 | true-capability-expected (exact) |
| 588 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 589 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 590 | info | src-shell-eval | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:144 | file-level: true-capability-expected (same file, other rule) |
| 591 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:154 | true-capability-expected (exact) |
| 592 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 593 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 594 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py:515 | false-positive-not-fixed (exact) |
| 595 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 596 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 597 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:39 | file-level: true-capability-expected (same file, other rule) |
| 598 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:48 | file-level: true-capability-expected (same file, other rule) |
| 599 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | true-capability-expected (exact) |
| 600 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 601 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 602 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py:39 | file-level: true-capability-expected (same file, other rule) |
| 603 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | true-capability-expected (exact) |
| 604 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 605 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 606 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py:58 | file-level: true-capability-expected (same file, other rule) |
| 607 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | true-capability-expected (exact) |
| 608 | info | source-lane-notice | python/lib/python3.15/site.py | site.py | unclassified |
| 609 | info | source-language | python/lib/python3.15/site.py | site.py | unclassified |
| 610 | info | src-py-eval-exec | python/lib/python3.15/site.py | site.py:503 | unclassified |
| 611 | high | src-py-eval-exec | python/lib/python3.15/site.py | site.py:539 | unclassified |
| 612 | info | source-lane-notice | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 613 | info | source-language | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 614 | info | src-dynamic-import | python/lib/python3.15/subprocess.py | subprocess.py:82 | unclassified |
| 615 | info | src-py-eval-exec | python/lib/python3.15/subprocess.py | subprocess.py:824 | unclassified |
| 616 | high | src-py-subprocess-shell-alias | python/lib/python3.15/subprocess.py | subprocess.py:792 | unclassified |
| 617 | info | source-lane-notice | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 618 | info | source-language | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 619 | high | src-py-eval-exec | python/lib/python3.15/timeit.py | timeit.py:105 | unclassified |
| 620 | info | source-lane-notice | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 621 | info | source-language | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 622 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2638 | unclassified |
| 623 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2643 | unclassified |
| 624 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2648 | unclassified |
| 625 | info | source-lane-notice | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 626 | info | source-language | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 627 | info | src-eval-call | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 628 | high | src-py-eval-exec | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 629 | info | src-perl-eval-string | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 630 | high | src-py-eval-exec | python/lib/python3.15/trace.py | trace.py:453 | unclassified |
| 631 | high | src-py-pickle-loads | python/lib/python3.15/trace.py | trace.py:173 | unclassified |
| 632 | critical | source-composite-critical | python/lib/python3.15/trace.py | trace.py | unclassified |
| 633 | info | source-lane-notice | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 634 | info | source-language | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 635 | high | src-py-pickle-loads | python/lib/python3.15/tracemalloc.py | tracemalloc.py:439 | true-capability-expected (exact) |
| 636 | info | source-lane-notice | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 637 | info | source-language | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 638 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 639 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 640 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 641 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 642 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 643 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1419 | unclassified |
| 644 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1451 | unclassified |
| 645 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1472 | unclassified |
| 646 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 647 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:268 | unclassified |
| 648 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 649 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 650 | info | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 651 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 652 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:4080 | unclassified |
| 653 | info | source-lane-notice | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 654 | info | source-language | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 655 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:206 | unclassified |
| 656 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:227 | unclassified |
| 657 | info | source-lane-notice | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 658 | info | source-language | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 659 | high | behavior-covert-exfiltration | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 660 | info | source-lane-notice | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 661 | info | source-language | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 662 | high | src-py-os-system | python/lib/python3.15/webbrowser.py | webbrowser.py:738 | unclassified |
| 663 | info | behavior-silent-persistence | python/lib/python3.15/webbrowser.py | webbrowser.py:537 | unclassified |
| 664 | info | source-lane-notice | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 665 | info | source-language | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 666 | high | behavior-covert-exfiltration | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 667 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvKeylsetObjCmd -> strcpy @ 00013324 | unclassified |
| 668 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvKeylgetObjCmd -> strcpy @ 00013324 | unclassified |
| 669 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy @ 000034d8 | unclassified |
| 670 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy @ 00012fec | unclassified |
| 671 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRep -> strcpy @ 00012d4c | unclassified |
| 672 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | Thread_Init -> strcat @ 000069a0 | unclassified |
| 673 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | Thread_Init -> strcat @ 000069c4 | unclassified |
| 674 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolPostObjCmd -> strcpy @ 0000eedc | unclassified |
| 675 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvKeyldelObjCmd -> strcpy @ 00013324 | unclassified |
| 676 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 00009c48 | unclassified |
| 677 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 00009cf0 | unclassified |
| 678 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcpy @ 00005d00 | unclassified |
| 679 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcat @ 000069a0 | unclassified |
| 680 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcat @ 000069c4 | unclassified |
| 681 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolCreateObjCmd -> strcpy @ 0000e584 | unclassified |
| 682 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 00010660 | unclassified |
| 683 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 0001091c | unclassified |
| 684 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 00010944 | unclassified |
| 685 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 00010984 | unclassified |
| 686 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 00010d7c | unclassified |
| 687 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 00010da4 | unclassified |
| 688 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 00010de4 | unclassified |
| 689 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcat @ 000069a0 | unclassified |
| 690 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcat @ 000069c4 | unclassified |
| 691 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcpy | unclassified |
| 692 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvArrayObjCmd -> strcpy | unclassified |
| 693 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolCreateObjCmd -> strcpy | unclassified |
| 694 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SetKeyedListFromAny -> strcpy | unclassified |
| 695 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRep -> strcpy | unclassified |
| 696 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy | unclassified |
| 697 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy | unclassified |
| 698 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolPostObjCmd -> strcpy | unclassified |
| 699 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy | unclassified |
| 700 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolEval -> strcpy | unclassified |
| 701 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | Sv_RegisterCommand -> strcat | unclassified |
| 702 | info | library-identification-status | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | (whole file) | unclassified |
| 703 | info | static-analysis-limited | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | (whole file) | unclassified |
| 704 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvKeyldelObjCmd -> strcpy @ 000132a4 | unclassified |
| 705 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 00009bcc | unclassified |
| 706 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 00009c74 | unclassified |
| 707 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolPostObjCmd -> strcpy @ 0000ed68 | unclassified |
| 708 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvKeylsetObjCmd -> strcpy @ 000132a4 | unclassified |
| 709 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolCreateObjCmd -> strcpy @ 0000e418 | unclassified |
| 710 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 000104dc | unclassified |
| 711 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 0001079c | unclassified |
| 712 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 000107c4 | unclassified |
| 713 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 00010804 | unclassified |
| 714 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 00010bfc | unclassified |
| 715 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 00010c24 | unclassified |
| 716 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 00010c64 | unclassified |
| 717 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcat @ 0000691c | unclassified |
| 718 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcat @ 00006940 | unclassified |
| 719 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvKeylgetObjCmd -> strcpy @ 000132a4 | unclassified |
| 720 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcpy @ 00005c84 | unclassified |
| 721 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcat @ 0000691c | unclassified |
| 722 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcat @ 00006940 | unclassified |
| 723 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRep -> strcpy @ 00012cbc | unclassified |
| 724 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy @ 00012f60 | unclassified |
| 725 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | Thread_Init -> strcat @ 0000691c | unclassified |
| 726 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | Thread_Init -> strcat @ 00006940 | unclassified |
| 727 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy @ 0000347c | unclassified |
| 728 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcpy | unclassified |
| 729 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | SvArrayObjCmd -> strcpy | unclassified |
| 730 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolCreateObjCmd -> strcpy | unclassified |
| 731 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | SetKeyedListFromAny -> strcpy | unclassified |
| 732 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRep -> strcpy | unclassified |
| 733 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy | unclassified |
| 734 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy | unclassified |
| 735 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolPostObjCmd -> strcpy | unclassified |
| 736 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy | unclassified |
| 737 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolEval -> strcpy | unclassified |
| 738 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | Sv_RegisterCommand -> strcat | unclassified |
| 739 | info | library-identification-status | python/lib/thread3.0.6/libthread3.0.6.dylib | (whole file) | unclassified |
| 740 | info | static-analysis-limited | python/lib/thread3.0.6/libthread3.0.6.dylib | (whole file) | unclassified |
