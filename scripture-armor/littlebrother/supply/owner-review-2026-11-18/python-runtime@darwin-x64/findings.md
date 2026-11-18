# python-runtime 3.15.2+20261110 (darwin-x64) — every finding the acknowledgement covers

Artifact sha256 `11143c2a2556b14619e8241d3f74bb43ad97181c0eb4909bab87d7aad1154e49`. 763 row(s): critical 4, high 345, medium 91, info 321, gate 2. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:unscanned-engine-error | python/bin/python3.15 | (whole file) | unclassified |
| 2 | high | partial:network-exec-capability | python/bin/python3.15 | (whole file) | unclassified |
| 3 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 00031763 | unclassified |
| 4 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 00031881 | unclassified |
| 5 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_Init -> strcpy @ 0001179e | unclassified |
| 6 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_Init -> strcpy @ 000127c6 | unclassified |
| 7 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRBiChainCmd -> strcpy @ 000061a2 | unclassified |
| 8 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 00031763 | unclassified |
| 9 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 00031881 | unclassified |
| 10 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 00031763 | unclassified |
| 11 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 00031881 | unclassified |
| 12 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_EnsembleCmd -> strcpy @ 000127c6 | unclassified |
| 13 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 0001179e | unclassified |
| 14 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 000127c6 | unclassified |
| 15 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 00031763 | unclassified |
| 16 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 00031881 | unclassified |
| 17 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 0001179e | unclassified |
| 18 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 000127c6 | unclassified |
| 19 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 00031763 | unclassified |
| 20 | high | sink-reachability | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 00031881 | unclassified |
| 21 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | AddEnsemblePart -> strcpy | unclassified |
| 22 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | CreateEnsemblePart -> strcpy | unclassified |
| 23 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | NRBiChainCmd -> strcpy | unclassified |
| 24 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libitcl4.3.8.dylib | Itcl_DecodeScopedCommand -> strcpy | unclassified |
| 25 | info | library-identification-status | python/lib/itcl4.3.8/libitcl4.3.8.dylib | (whole file) | unclassified |
| 26 | info | static-analysis-limited | python/lib/itcl4.3.8/libitcl4.3.8.dylib | (whole file) | unclassified |
| 27 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 000322d4 | unclassified |
| 28 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddComponentCmd -> strcpy @ 000323f3 | unclassified |
| 29 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_Init -> strcpy @ 00011981 | unclassified |
| 30 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_Init -> strcpy @ 00012aba | unclassified |
| 31 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_EnsembleCmd -> strcpy @ 00012aba | unclassified |
| 32 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 00011981 | unclassified |
| 33 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SafeInit -> strcpy @ 00012aba | unclassified |
| 34 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 00011981 | unclassified |
| 35 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_EnsPartCmd -> strcpy @ 00012aba | unclassified |
| 36 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddEnsemblePart2 -> strcpy @ 00011981 | unclassified |
| 37 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_AddEnsemblePart2 -> strcpy @ 00012aba | unclassified |
| 38 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 000322d4 | unclassified |
| 39 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsClassCmd -> strcpy @ 000323f3 | unclassified |
| 40 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 000322d4 | unclassified |
| 41 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRDelObjectCmd -> strcpy @ 000323f3 | unclassified |
| 42 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 000322d4 | unclassified |
| 43 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_SetComponentCmd -> strcpy @ 000323f3 | unclassified |
| 44 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRBiChainCmd -> strcpy @ 00006253 | unclassified |
| 45 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 000322d4 | unclassified |
| 46 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_IsObjectCmd -> strcpy @ 000323f3 | unclassified |
| 47 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | AddEnsemblePart -> strcpy | unclassified |
| 48 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | CreateEnsemblePart -> strcpy | unclassified |
| 49 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | NRBiChainCmd -> strcpy | unclassified |
| 50 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | Itcl_DecodeScopedCommand -> strcpy | unclassified |
| 51 | info | library-identification-status | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | (whole file) | unclassified |
| 52 | info | static-analysis-limited | python/lib/itcl4.3.8/libtcl9itcl4.3.8.dylib | (whole file) | unclassified |
| 53 | gate | verdict:unscanned-engine-error | python/lib/libpython3.15.dylib | (whole file) | unclassified |
| 54 | high | partial:network-exec-capability | python/lib/libpython3.15.dylib | (whole file) | unclassified |
| 55 | info | dangerous-import | python/lib/libtcl9.0.dylib | import: accept | unclassified |
| 56 | info | dangerous-import | python/lib/libtcl9.0.dylib | import: bind | unclassified |
| 57 | info | dangerous-import | python/lib/libtcl9.0.dylib | import: connect | unclassified |
| 58 | info | dangerous-import | python/lib/libtcl9.0.dylib | import: listen | unclassified |
| 59 | info | dangerous-import | python/lib/libtcl9.0.dylib | import: socket | unclassified |
| 60 | high | network-exec-capability | python/lib/libtcl9.0.dylib | (whole file) | unclassified |
| 61 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_CreateChannel -> strcpy @ 000dee59 | unclassified |
| 62 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_CreateChannel -> strcpy @ 000af6be | unclassified |
| 63 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_TruncateChannel -> strcpy @ 000af6be | unclassified |
| 64 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannel -> strcpy @ 000dee59 | unclassified |
| 65 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannel -> strcpy @ 000af6be | unclassified |
| 66 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZipFSMountObjCmd -> strcpy @ 000af6be | unclassified |
| 67 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FcopyObjCmd -> strcpy @ 000af6be | unclassified |
| 68 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FcopyObjCmd -> strcpy @ 000dee59 | unclassified |
| 69 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringTitleCmd -> strcpy @ 000a19a3 | unclassified |
| 70 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringTitleCmd -> strcpy @ 000af6be | unclassified |
| 71 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZeroTransferTimerProc -> strcpy @ 000af6be | unclassified |
| 72 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FlushObjCmd -> strcpy @ 000dee59 | unclassified |
| 73 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FlushObjCmd -> strcpy @ 000af6be | unclassified |
| 74 | high | sink-reachability | python/lib/libtcl9.0.dylib | PipeWatchNotifyChannelWrapper -> strcpy @ 000af6be | unclassified |
| 75 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_RegisterConfig -> strcpy @ 000a19a3 | unclassified |
| 76 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_CreateEncoding -> strcpy @ 000af6be | unclassified |
| 77 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclpMatchInDirectory -> strcpy @ 000af6be | unclassified |
| 78 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclGetObjNameOfExecutable -> strcpy @ 000af6be | unclassified |
| 79 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringEndCmd -> strcpy @ 000a19a3 | unclassified |
| 80 | high | sink-reachability | python/lib/libtcl9.0.dylib | StringEndCmd -> strcpy @ 000af6be | unclassified |
| 81 | high | sink-reachability | python/lib/libtcl9.0.dylib | QueryConfigObjCmd -> strcpy @ 000af6be | unclassified |
| 82 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_MakeFileChannel -> strcpy @ 000dee59 | unclassified |
| 83 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_MakeFileChannel -> strcpy @ 000af6be | unclassified |
| 84 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SourceRCFile -> strcpy @ 000af6be | unclassified |
| 85 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SourceRCFile -> strcpy @ 000dee59 | unclassified |
| 86 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SeekObjCmd -> strcpy @ 000dee59 | unclassified |
| 87 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_SeekObjCmd -> strcpy @ 000af6be | unclassified |
| 88 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_UnregisterChannel -> strcpy @ 000af6be | unclassified |
| 89 | high | sink-reachability | python/lib/libtcl9.0.dylib | EscapeFromUtfProc -> strcpy @ 000af6be | unclassified |
| 90 | high | sink-reachability | python/lib/libtcl9.0.dylib | HandleBgErrors -> strcpy @ 000dee59 | unclassified |
| 91 | high | sink-reachability | python/lib/libtcl9.0.dylib | HandleBgErrors -> strcpy @ 000af6be | unclassified |
| 92 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclCompileAssembleCmd -> strcpy @ 000a19a3 | unclassified |
| 93 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclCompileAssembleCmd -> strcpy @ 000af6be | unclassified |
| 94 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_ExitObjCmd -> strcpy @ 000af6be | unclassified |
| 95 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_Init -> strcpy @ 000af6be | unclassified |
| 96 | high | sink-reachability | python/lib/libtcl9.0.dylib | IcuNormalizeObjCmd -> strcpy @ 000af6be | unclassified |
| 97 | high | sink-reachability | python/lib/libtcl9.0.dylib | WrapNotify -> strcpy @ 000af6be | unclassified |
| 98 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZlibInflateCmd -> strcpy @ 000af6be | unclassified |
| 99 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FblockedObjCmd -> strcpy @ 000dee59 | unclassified |
| 100 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FblockedObjCmd -> strcpy @ 000af6be | unclassified |
| 101 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_LsetObjCmd -> strcpy @ 000a19a3 | unclassified |
| 102 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_LsetObjCmd -> strcpy @ 000af6be | unclassified |
| 103 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZipFSLMkImgObjCmd -> strcpy @ 000af6be | unclassified |
| 104 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FconfigureObjCmd -> strcpy @ 000af6be | unclassified |
| 105 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FconfigureObjCmd -> strcpy @ 000dee59 | unclassified |
| 106 | high | sink-reachability | python/lib/libtcl9.0.dylib | InitializeHostName -> strcpy @ 000af6be | unclassified |
| 107 | high | sink-reachability | python/lib/libtcl9.0.dylib | UpdateStringOfOSType -> strcpy @ 000af6be | unclassified |
| 108 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_WriteChars -> strcpy @ 000af6be | unclassified |
| 109 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannelNames -> strcpy @ 000dee59 | unclassified |
| 110 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetChannelNames -> strcpy @ 000af6be | unclassified |
| 111 | high | sink-reachability | python/lib/libtcl9.0.dylib | AcceptCallbackProc -> strcpy @ 000af6be | unclassified |
| 112 | high | sink-reachability | python/lib/libtcl9.0.dylib | AcceptCallbackProc -> strcpy @ 000dee59 | unclassified |
| 113 | high | sink-reachability | python/lib/libtcl9.0.dylib | TcpInputProc -> strcpy @ 000af6be | unclassified |
| 114 | high | sink-reachability | python/lib/libtcl9.0.dylib | MBEvent -> strcpy @ 000af6be | unclassified |
| 115 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_FSLoadFile -> strcpy @ 000af6be | unclassified |
| 116 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_Seek -> strcpy @ 000af6be | unclassified |
| 117 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclDefaultBgErrorHandlerObjCmd -> strcpy @ 000dee59 | unclassified |
| 118 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclDefaultBgErrorHandlerObjCmd -> strcpy @ 000af6be | unclassified |
| 119 | high | sink-reachability | python/lib/libtcl9.0.dylib | ChannelTimerProc -> strcpy @ 000af6be | unclassified |
| 120 | high | sink-reachability | python/lib/libtcl9.0.dylib | ZipFSLMkZipObjCmd -> strcpy @ 000af6be | unclassified |
| 121 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_InitSubsystems -> strcpy @ 000af6be | unclassified |
| 122 | high | sink-reachability | python/lib/libtcl9.0.dylib | Tcl_GetEncodingFromObj -> strcpy @ 000af6be | unclassified |
| 123 | high | sink-reachability | python/lib/libtcl9.0.dylib | TclChannelTransform -> strcpy @ 000af6be | unclassified |
| 124 | high | sink-reachability | python/lib/libtcl9.0.dylib | ClockConvertlocaltoutcObjCmd -> strcpy @ 00035a90 | unclassified |
| 125 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_CreateEncoding -> strcpy | unclassified |
| 126 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_RegisterConfig -> strcpy | unclassified |
| 127 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_CreateChannel -> strcpy | unclassified |
| 128 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TclpGetNativeCwd -> strcpy | unclassified |
| 129 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TclReError -> strcpy | unclassified |
| 130 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TzsetIfNecessary -> strcpy | unclassified |
| 131 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | Tcl_StaticLibrary -> strcpy | unclassified |
| 132 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | SelectPackage -> strcpy | unclassified |
| 133 | medium | unbounded-copy-call | python/lib/libtcl9.0.dylib | TclClockFormat -> sprintf | unclassified |
| 134 | info | library-identification-status | python/lib/libtcl9.0.dylib | (whole file) | unclassified |
| 135 | info | static-analysis-limited | python/lib/libtcl9.0.dylib | (whole file) | unclassified |
| 136 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 00046cdf | unclassified |
| 137 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 00046fa3 | unclassified |
| 138 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 00046fb2 | unclassified |
| 139 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 000478c6 | unclassified |
| 140 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 00047958 | unclassified |
| 141 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 000173ea | unclassified |
| 142 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinboxWidgetObjCmd -> strcpy @ 000f93fd | unclassified |
| 143 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 0003db16 | unclassified |
| 144 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 0003db50 | unclassified |
| 145 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 0008f629 | unclassified |
| 146 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CreateWindowFromPath -> strcpy @ 0008f4c9 | unclassified |
| 147 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | AppnameCmd -> strcpy @ 00115166 | unclassified |
| 148 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | FrameEventProc -> strcpy @ 000130ec | unclassified |
| 149 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | FrameEventProc -> strcpy @ 000173ea | unclassified |
| 150 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | FrameEventProc -> strcpy @ 000f93fd | unclassified |
| 151 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | ScaleDoLayout -> strcpy @ 000f93fd | unclassified |
| 152 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TextUndoRedoCallback -> strcpy @ 000c65f7 | unclassified |
| 153 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_WinfoObjCmd -> strcpy @ 000f93fd | unclassified |
| 154 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | ImgPhotoCmd -> strcpy @ 000305ca | unclassified |
| 155 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | ImgPhotoCmd -> strcpy @ 000f93fd | unclassified |
| 156 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | DestroyMenuEntry -> strcpy @ 000173ea | unclassified |
| 157 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | DestroyMenuEntry -> strcpy @ 000f93fd | unclassified |
| 158 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TkMacOSXIconBitmapObjCmd -> strcpy @ 000f6f66 | unclassified |
| 159 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TkMenuEventProc -> strcpy @ 000173ea | unclassified |
| 160 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TkMenuEventProc -> strcpy @ 000f93fd | unclassified |
| 161 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TreeviewInsertCommand -> strcpy @ 000173ea | unclassified |
| 162 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TreeviewInsertCommand -> strcpy @ 000f93fd | unclassified |
| 163 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 0003db16 | unclassified |
| 164 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 0003db50 | unclassified |
| 165 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 000305ca | unclassified |
| 166 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 0008f629 | unclassified |
| 167 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 0008f4c9 | unclassified |
| 168 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_CanvasObjCmd -> strcpy @ 000f93fd | unclassified |
| 169 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_PackObjCmd -> strcpy @ 0002515b | unclassified |
| 170 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | SpinButtonDownElementDraw -> strcpy @ 000f93fd | unclassified |
| 171 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | NotebookInsertCommand -> strcpy @ 000173ea | unclassified |
| 172 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | NotebookInsertCommand -> strcpy @ 000f93fd | unclassified |
| 173 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ChooseColorObjCmd -> strcpy @ 000f93fd | unclassified |
| 174 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryWidgetObjCmd -> strcpy @ 00046cdf | unclassified |
| 175 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryWidgetObjCmd -> strcpy @ 00046fa3 | unclassified |
| 176 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryWidgetObjCmd -> strcpy @ 00046fb2 | unclassified |
| 177 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryWidgetObjCmd -> strcpy @ 000478c6 | unclassified |
| 178 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryWidgetObjCmd -> strcpy @ 00047958 | unclassified |
| 179 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryWidgetObjCmd -> strcpy @ 000173ea | unclassified |
| 180 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | EntryWidgetObjCmd -> strcpy @ 000f93fd | unclassified |
| 181 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TreeviewItemCommand -> strcpy @ 000173ea | unclassified |
| 182 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TreeviewItemCommand -> strcpy @ 000f93fd | unclassified |
| 183 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | TrackElementDraw -> strcpy @ 000f93fd | unclassified |
| 184 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | LabelframeSize -> strcpy @ 000f93fd | unclassified |
| 185 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_GetSelection -> strcpy @ 00037c89 | unclassified |
| 186 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | CreateLine -> strcpy @ 000305ca | unclassified |
| 187 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | CreateLine -> strcpy @ 000f93fd | unclassified |
| 188 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_MenuObjCmd -> strcpy @ 000173ea | unclassified |
| 189 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_MenuObjCmd -> strcpy @ 000130ec | unclassified |
| 190 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_MenuObjCmd -> strcpy @ 0003db16 | unclassified |
| 191 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_MenuObjCmd -> strcpy @ 0003db50 | unclassified |
| 192 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_MenuObjCmd -> strcpy @ 0008f629 | unclassified |
| 193 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_MenuObjCmd -> strcpy @ 0008f4c9 | unclassified |
| 194 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_MenuObjCmd -> strcpy @ 000f93fd | unclassified |
| 195 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ToplevelObjCmd -> strcpy @ 000173ea | unclassified |
| 196 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ToplevelObjCmd -> strcpy @ 00115166 | unclassified |
| 197 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ToplevelObjCmd -> strcpy @ 0003db16 | unclassified |
| 198 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ToplevelObjCmd -> strcpy @ 0003db50 | unclassified |
| 199 | high | sink-reachability | python/lib/libtcl9tk9.0.dylib | Tk_ToplevelObjCmd -> strcpy @ 0008f629 | unclassified |
| 200 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | NameWindow -> strcpy | unclassified |
| 201 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_CreatePhotoImageFormat -> strcpy | unclassified |
| 202 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_CreatePhotoImageFormatVersion3 -> strcpy | unclassified |
| 203 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkpGetColor -> strcpy | unclassified |
| 204 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_ClipboardAppend -> strcpy | unclassified |
| 205 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_BindtagsObjCmd -> strcpy | unclassified |
| 206 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Ttk_BuildLayoutTemplate -> strcpy | unclassified |
| 207 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_SetAppName -> strcpy | unclassified |
| 208 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Tk_RegisterStyledElement -> strcpy | unclassified |
| 209 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkTextNewIndexObj -> strcpy | unclassified |
| 210 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | DoObjConfig -> strcpy | unclassified |
| 211 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | DoConfig -> strcpy | unclassified |
| 212 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkSelDefaultSelection -> strcpy | unclassified |
| 213 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkSetGeometryContainer -> strcpy | unclassified |
| 214 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | UpdateStringOfMM -> strcpy | unclassified |
| 215 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | HandleTclCommand -> strcpy | unclassified |
| 216 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntrySetValue -> strcpy | unclassified |
| 217 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | DeleteChars -> strcpy | unclassified |
| 218 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | InsertChars -> strcpy | unclassified |
| 219 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntryDeleteCommand -> strcpy | unclassified |
| 220 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntryStoreValue -> strcpy | unclassified |
| 221 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | EntryInsertCommand -> strcpy | unclassified |
| 222 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | Ttk_ParseLayoutTemplate -> strcpy | unclassified |
| 223 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkMacOSXIconBitmapObjCmd -> strcpy | unclassified |
| 224 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkGetFileFilters -> strcpy | unclassified |
| 225 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | TkMacOSXNSImageCreate -> strcpy | unclassified |
| 226 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | WmClientCmd -> strcpy | unclassified |
| 227 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | WmGroupCmd -> strcpy | unclassified |
| 228 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.dylib | WmIconnameCmd -> strcpy | unclassified |
| 229 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00136210 | unclassified |
| 230 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 001363e0 | unclassified |
| 231 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 001364f0 | unclassified |
| 232 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00136660 | unclassified |
| 233 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00136920 | unclassified |
| 234 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00136c20 | unclassified |
| 235 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00136da0 | unclassified |
| 236 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00136fa0 | unclassified |
| 237 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 001372f0 | unclassified |
| 238 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 001373a0 | unclassified |
| 239 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00137460 | unclassified |
| 240 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00137580 | unclassified |
| 241 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00137670 | unclassified |
| 242 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00137740 | unclassified |
| 243 | info | embedded-endpoint | python/lib/libtcl9tk9.0.dylib | string @ 00137820 | unclassified |
| 244 | info | library-identification-status | python/lib/libtcl9tk9.0.dylib | (whole file) | unclassified |
| 245 | info | static-analysis-limited | python/lib/libtcl9tk9.0.dylib | (whole file) | unclassified |
| 246 | info | source-lane-notice | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 247 | info | source-language | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 248 | info | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:10 | false-positive-fixed (exact) |
| 249 | high | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:23 | true-capability-expected (exact) |
| 250 | info | source-lane-notice | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 251 | info | source-language | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 252 | info | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:58 | unclassified |
| 253 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:75 | unclassified |
| 254 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:293 | unclassified |
| 255 | info | source-lane-notice | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 256 | info | source-language | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 257 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1020 | unclassified |
| 258 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1457 | unclassified |
| 259 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1813 | unclassified |
| 260 | info | source-lane-notice | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 261 | info | source-language | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 262 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/console.py | console.py:235 | unclassified |
| 263 | info | source-lane-notice | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 264 | info | source-language | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 265 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 266 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 267 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 268 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 269 | info | source-lane-notice | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 270 | info | source-language | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 271 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/main.py | main.py:46 | unclassified |
| 272 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:39 | unclassified |
| 273 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:41 | unclassified |
| 274 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:48 | unclassified |
| 275 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:175 | unclassified |
| 276 | high | src-py-subprocess-shell | python/lib/python3.15/_pyrepl/pager.py | pager.py:142 | unclassified |
| 277 | critical | source-composite-critical | python/lib/python3.15/_pyrepl/pager.py | pager.py | unclassified |
| 278 | info | source-lane-notice | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 279 | info | source-language | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 280 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 281 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 282 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 283 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 284 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 285 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 286 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 287 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 288 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 289 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 290 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 291 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 292 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 293 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 294 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 295 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 296 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 297 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 298 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 299 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 300 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 301 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 302 | info | src-perl-eval-dynamic | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 303 | info | source-lane-notice | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 304 | info | source-language | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 305 | high | src-py-eval-exec | python/lib/python3.15/asyncio/__main__.py | __main__.py:108 | unclassified |
| 306 | info | source-lane-notice | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 307 | info | source-language | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 308 | high | behavior-sensor-access | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py:56 | false-positive-not-fixed (exact) |
| 309 | info | source-lane-notice | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 310 | info | source-language | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 311 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 312 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 313 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 314 | info | src-shell-eval | python/lib/python3.15/bdb.py | bdb.py:1167 | unclassified |
| 315 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:898 | unclassified |
| 316 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:912 | unclassified |
| 317 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 318 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 319 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 320 | info | source-lane-notice | python/lib/python3.15/code.py | code.py | unclassified |
| 321 | info | source-language | python/lib/python3.15/code.py | code.py | unclassified |
| 322 | high | src-py-eval-exec | python/lib/python3.15/code.py | code.py:91 | unclassified |
| 323 | info | source-lane-notice | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 324 | info | source-language | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 325 | info | src-eval-call | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 326 | high | src-py-eval-exec | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 327 | info | source-lane-notice | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 328 | info | source-language | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 329 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:38 | unclassified |
| 330 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:106 | unclassified |
| 331 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:203 | unclassified |
| 332 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:221 | unclassified |
| 333 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:242 | unclassified |
| 334 | info | source-lane-notice | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh | unclassified |
| 335 | info | source-language | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh | unclassified |
| 336 | high | src-shell-eval | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:437 | unclassified |
| 337 | info | src-perl-eval-string | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:437 | unclassified |
| 338 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:255 | unclassified |
| 339 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:305 | unclassified |
| 340 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:312 | unclassified |
| 341 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:353 | unclassified |
| 342 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:361 | unclassified |
| 343 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:368 | unclassified |
| 344 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:425 | unclassified |
| 345 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:485 | unclassified |
| 346 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-darwin/install-sh | install-sh:486 | unclassified |
| 347 | info | source-lane-notice | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 348 | info | source-language | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 349 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 350 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 351 | info | src-shell-eval | python/lib/python3.15/dataclasses.py | dataclasses.py:849 | unclassified |
| 352 | high | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:499 | unclassified |
| 353 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 354 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 355 | info | source-lane-notice | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 356 | info | source-language | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 357 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:1428 | unclassified |
| 358 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2834 | unclassified |
| 359 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2841 | unclassified |
| 360 | info | source-lane-notice | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 361 | info | source-language | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 362 | high | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:223 | unclassified |
| 363 | info | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:231 | unclassified |
| 364 | info | source-lane-notice | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 365 | info | source-language | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 366 | high | src-py-eval-exec | python/lib/python3.15/hashlib.py | hashlib.py:291 | unclassified |
| 367 | info | source-lane-notice | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 368 | info | source-language | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 369 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | file-level: true-capability-expected (same file, other rule) |
| 370 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | file-level: true-capability-expected (same file, other rule) |
| 371 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | file-level: true-capability-expected (same file, other rule) |
| 372 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | true-capability-expected (exact) |
| 373 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | true-capability-expected (exact) |
| 374 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | true-capability-expected (exact) |
| 375 | info | source-lane-notice | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 376 | info | source-language | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 377 | info | src-eval-call | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | file-level: true-capability-expected (same file, other rule) |
| 378 | info | src-shell-eval | python/lib/python3.15/idlelib/calltip.py | calltip.py:142 | file-level: true-capability-expected (same file, other rule) |
| 379 | high | src-py-eval-exec | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | true-capability-expected (exact) |
| 380 | info | source-lane-notice | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 381 | info | source-language | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 382 | info | src-eval-call | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | file-level: true-capability-expected (same file, other rule) |
| 383 | high | src-py-eval-exec | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | true-capability-expected (exact) |
| 384 | info | source-lane-notice | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 385 | info | source-language | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 386 | high | src-py-os-system | python/lib/python3.15/idlelib/iomenu.py | iomenu.py:363 | true-capability-expected (exact) |
| 387 | info | source-lane-notice | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 388 | info | source-language | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 389 | info | src-eval-call | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 390 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 391 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:790 | unclassified |
| 392 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:807 | unclassified |
| 393 | info | source-lane-notice | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 394 | info | source-language | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 395 | medium | behavior-remote-activation | python/lib/python3.15/idlelib/rpc.py | rpc.py:542 | true-capability-expected (exact) |
| 396 | high | src-py-pickle-loads | python/lib/python3.15/idlelib/rpc.py | rpc.py:396 | true-capability-expected (exact) |
| 397 | medium | src-py-socket | python/lib/python3.15/idlelib/rpc.py | rpc.py:540 | true-capability-expected (exact) |
| 398 | info | source-lane-notice | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 399 | info | source-language | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 400 | info | src-eval-call | python/lib/python3.15/idlelib/run.py | run.py:113 | file-level: true-capability-expected (same file, other rule) |
| 401 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:113 | true-capability-expected (exact) |
| 402 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:650 | true-capability-expected (exact) |
| 403 | info | source-lane-notice | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 404 | info | source-language | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 405 | info | src-dynamic-import | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1464 | unclassified |
| 406 | high | src-py-eval-exec | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1095 | unclassified |
| 407 | info | source-lane-notice | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 408 | info | source-language | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 409 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 410 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 411 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 412 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 413 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | _tkinter_create -> strcat @ 00006fa8 | unclassified |
| 414 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | _tkinter_create -> strcpy @ 00006e6c | unclassified |
| 415 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | Tkapp_New -> strcat | unclassified |
| 416 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | Tkapp_New -> strcpy | unclassified |
| 417 | info | library-identification-status | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-darwin.so | (whole file) | unclassified |
| 418 | info | source-lane-notice | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 419 | info | source-language | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 420 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 421 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 422 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 423 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 424 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 425 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 426 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 427 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 428 | info | source-lane-notice | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 429 | info | source-language | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 430 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:596 | unclassified |
| 431 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:598 | unclassified |
| 432 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:743 | unclassified |
| 433 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:896 | unclassified |
| 434 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:907 | unclassified |
| 435 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:949 | unclassified |
| 436 | high | behavior-covert-exfiltration | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 437 | info | source-lane-notice | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 438 | info | source-language | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 439 | medium | behavior-remote-activation | python/lib/python3.15/multiprocessing/connection.py | connection.py:652 | unclassified |
| 440 | high | behavior-sensor-access | python/lib/python3.15/multiprocessing/connection.py | connection.py:86 | unclassified |
| 441 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:644 | unclassified |
| 442 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:688 | unclassified |
| 443 | info | source-lane-notice | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 444 | info | source-language | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 445 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/managers.py | managers.py:978 | unclassified |
| 446 | info | source-lane-notice | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 447 | info | source-language | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 448 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py:158 | unclassified |
| 449 | info | source-lane-notice | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 450 | info | source-language | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 451 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:130 | true-capability-expected (exact) |
| 452 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:132 | true-capability-expected (exact) |
| 453 | info | source-lane-notice | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 454 | info | source-language | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 455 | high | src-py-eval-exec | python/lib/python3.15/optparse.py | optparse.py:862 | unclassified |
| 456 | info | source-lane-notice | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 457 | info | source-language | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 458 | high | behavior-covert-exfiltration | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 459 | info | source-lane-notice | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 460 | info | source-language | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 461 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 462 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 463 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 464 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 465 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 466 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:233 | unclassified |
| 467 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1038 | unclassified |
| 468 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1046 | unclassified |
| 469 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1075 | unclassified |
| 470 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1145 | unclassified |
| 471 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 472 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 473 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 474 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 475 | info | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 476 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:3223 | unclassified |
| 477 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3025 | unclassified |
| 478 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3615 | unclassified |
| 479 | info | source-lane-notice | python/lib/python3.15/profile.py | profile.py | unclassified |
| 480 | info | source-language | python/lib/python3.15/profile.py | profile.py | unclassified |
| 481 | high | src-py-eval-exec | python/lib/python3.15/profile.py | profile.py:433 | unclassified |
| 482 | info | source-lane-notice | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 483 | info | source-language | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 484 | high | src-py-eval-exec | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:201 | unclassified |
| 485 | medium | src-py-socket | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:96 | unclassified |
| 486 | high | src-dynamic-function | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 487 | high | src-child-process-exec-interp | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 488 | critical | source-composite-critical | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js | unclassified |
| 489 | info | source-lane-notice | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 490 | info | source-language | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 491 | high | src-py-eval-exec | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py:117 | unclassified |
| 492 | high | src-py-eval-exec | python/lib/python3.15/pydoc.py | pydoc.py:2070 | unclassified |
| 493 | high | behavior-covert-exfiltration | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 494 | critical | source-composite-critical | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 495 | info | source-lane-notice | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 496 | info | source-language | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 497 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 498 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 499 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 500 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 501 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 502 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 503 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 504 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 505 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 506 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 507 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 508 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 509 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 510 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 511 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 512 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 513 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 514 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5118 | unclassified |
| 515 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 516 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 517 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 518 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6503 | unclassified |
| 519 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 520 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:7103 | unclassified |
| 521 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 522 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 523 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 524 | high | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10082 | unclassified |
| 525 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10083 | unclassified |
| 526 | info | src-py-os-system | python/lib/python3.15/pydoc_data/topics.py | topics.py:13852 | unclassified |
| 527 | info | source-lane-notice | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 528 | info | source-language | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 529 | info | src-eval-call | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 530 | high | src-py-eval-exec | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 531 | info | source-lane-notice | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 532 | info | source-language | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 533 | high | src-py-eval-exec | python/lib/python3.15/runpy.py | runpy.py:87 | unclassified |
| 534 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 535 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 536 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | true-capability-expected (exact) |
| 537 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 538 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 539 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | true-capability-expected (exact) |
| 540 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 541 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 542 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | true-capability-expected (exact) |
| 543 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 544 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 545 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | true-capability-expected (exact) |
| 546 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 547 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 548 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | true-capability-expected (exact) |
| 549 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 550 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 551 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | true-capability-expected (exact) |
| 552 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 553 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 554 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | true-capability-expected (exact) |
| 555 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 556 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 557 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | true-capability-expected (exact) |
| 558 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 559 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 560 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:27 | file-level: true-capability-expected (same file, other rule) |
| 561 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:36 | file-level: true-capability-expected (same file, other rule) |
| 562 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:69 | file-level: true-capability-expected (same file, other rule) |
| 563 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:70 | file-level: true-capability-expected (same file, other rule) |
| 564 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | true-capability-expected (exact) |
| 565 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | import: IsDebuggerPresent | unclassified |
| 566 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | FUN_00401a4e -> CreateProcessW | unclassified |
| 567 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b0f4 | unclassified |
| 568 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b240 | unclassified |
| 569 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 570 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 571 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | FUN_140002da0 -> CreateProcessW | unclassified |
| 572 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 1400300f4 | unclassified |
| 573 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 140030240 | unclassified |
| 574 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 575 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 576 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | import: IsDebuggerPresent | unclassified |
| 577 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | entry -> CreateProcessW | unclassified |
| 578 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f0f4 | unclassified |
| 579 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f240 | unclassified |
| 580 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 581 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 582 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | import: IsDebuggerPresent | unclassified |
| 583 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | entry -> CreateProcessW | unclassified |
| 584 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 004190f4 | unclassified |
| 585 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 00419240 | unclassified |
| 586 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 587 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 588 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | entry -> CreateProcessW | unclassified |
| 589 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d0f4 | unclassified |
| 590 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d240 | unclassified |
| 591 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 592 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 593 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | import: IsDebuggerPresent | unclassified |
| 594 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | entry -> CreateProcessW | unclassified |
| 595 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e0f4 | unclassified |
| 596 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e240 | unclassified |
| 597 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 598 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 599 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 600 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 601 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py:442 | false-positive-not-fixed (exact) |
| 602 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 603 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 604 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1714 | true-capability-expected (exact) |
| 605 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1725 | true-capability-expected (exact) |
| 606 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 607 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 608 | info | src-eval-call | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 609 | info | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | false-positive-fixed (exact) |
| 610 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:103 | true-capability-expected (exact) |
| 611 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 612 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 613 | info | src-shell-eval | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:144 | file-level: true-capability-expected (same file, other rule) |
| 614 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:154 | true-capability-expected (exact) |
| 615 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 616 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 617 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py:515 | false-positive-not-fixed (exact) |
| 618 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 619 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 620 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:39 | file-level: true-capability-expected (same file, other rule) |
| 621 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:48 | file-level: true-capability-expected (same file, other rule) |
| 622 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | true-capability-expected (exact) |
| 623 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 624 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 625 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py:39 | file-level: true-capability-expected (same file, other rule) |
| 626 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | true-capability-expected (exact) |
| 627 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 628 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 629 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py:58 | file-level: true-capability-expected (same file, other rule) |
| 630 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | true-capability-expected (exact) |
| 631 | info | source-lane-notice | python/lib/python3.15/site.py | site.py | unclassified |
| 632 | info | source-language | python/lib/python3.15/site.py | site.py | unclassified |
| 633 | info | src-py-eval-exec | python/lib/python3.15/site.py | site.py:503 | unclassified |
| 634 | high | src-py-eval-exec | python/lib/python3.15/site.py | site.py:539 | unclassified |
| 635 | info | source-lane-notice | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 636 | info | source-language | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 637 | info | src-dynamic-import | python/lib/python3.15/subprocess.py | subprocess.py:82 | unclassified |
| 638 | info | src-py-eval-exec | python/lib/python3.15/subprocess.py | subprocess.py:824 | unclassified |
| 639 | high | src-py-subprocess-shell-alias | python/lib/python3.15/subprocess.py | subprocess.py:792 | unclassified |
| 640 | info | source-lane-notice | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 641 | info | source-language | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 642 | high | src-py-eval-exec | python/lib/python3.15/timeit.py | timeit.py:105 | unclassified |
| 643 | info | source-lane-notice | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 644 | info | source-language | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 645 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2638 | unclassified |
| 646 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2643 | unclassified |
| 647 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2648 | unclassified |
| 648 | info | source-lane-notice | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 649 | info | source-language | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 650 | info | src-eval-call | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 651 | high | src-py-eval-exec | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 652 | info | src-perl-eval-string | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 653 | high | src-py-eval-exec | python/lib/python3.15/trace.py | trace.py:453 | unclassified |
| 654 | high | src-py-pickle-loads | python/lib/python3.15/trace.py | trace.py:173 | unclassified |
| 655 | critical | source-composite-critical | python/lib/python3.15/trace.py | trace.py | unclassified |
| 656 | info | source-lane-notice | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 657 | info | source-language | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 658 | high | src-py-pickle-loads | python/lib/python3.15/tracemalloc.py | tracemalloc.py:439 | true-capability-expected (exact) |
| 659 | info | source-lane-notice | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 660 | info | source-language | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 661 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 662 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 663 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 664 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 665 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 666 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1419 | unclassified |
| 667 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1451 | unclassified |
| 668 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1472 | unclassified |
| 669 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 670 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:268 | unclassified |
| 671 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 672 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 673 | info | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 674 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 675 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:4080 | unclassified |
| 676 | info | source-lane-notice | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 677 | info | source-language | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 678 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:206 | unclassified |
| 679 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:227 | unclassified |
| 680 | info | source-lane-notice | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 681 | info | source-language | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 682 | high | behavior-covert-exfiltration | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 683 | info | source-lane-notice | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 684 | info | source-language | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 685 | high | src-py-os-system | python/lib/python3.15/webbrowser.py | webbrowser.py:738 | unclassified |
| 686 | info | behavior-silent-persistence | python/lib/python3.15/webbrowser.py | webbrowser.py:537 | unclassified |
| 687 | info | source-lane-notice | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 688 | info | source-language | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 689 | high | behavior-covert-exfiltration | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 690 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 00009667 | unclassified |
| 691 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 00009717 | unclassified |
| 692 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy @ 0001265b | unclassified |
| 693 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolCreateObjCmd -> strcpy @ 0000e247 | unclassified |
| 694 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolPostObjCmd -> strcpy @ 0000eb5d | unclassified |
| 695 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcpy @ 000056f7 | unclassified |
| 696 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcat @ 00006290 | unclassified |
| 697 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcat @ 000062b1 | unclassified |
| 698 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 0000ff66 | unclassified |
| 699 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 0001022d | unclassified |
| 700 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 00010261 | unclassified |
| 701 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 000102b5 | unclassified |
| 702 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 000106b1 | unclassified |
| 703 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 000106dc | unclassified |
| 704 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy @ 0001071e | unclassified |
| 705 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcat @ 00006290 | unclassified |
| 706 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcat @ 000062b1 | unclassified |
| 707 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvKeyldelObjCmd -> strcpy @ 000129a2 | unclassified |
| 708 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRep -> strcpy @ 000123c5 | unclassified |
| 709 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvKeylgetObjCmd -> strcpy @ 000129a2 | unclassified |
| 710 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | Thread_Init -> strcat @ 00006290 | unclassified |
| 711 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | Thread_Init -> strcat @ 000062b1 | unclassified |
| 712 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvKeylsetObjCmd -> strcpy @ 000129a2 | unclassified |
| 713 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy @ 00003209 | unclassified |
| 714 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy | unclassified |
| 715 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | NewThread -> strcpy | unclassified |
| 716 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SvArrayObjCmd -> strcpy | unclassified |
| 717 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolCreateObjCmd -> strcpy | unclassified |
| 718 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolPostObjCmd -> strcpy | unclassified |
| 719 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolWorker -> strcpy | unclassified |
| 720 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | TpoolEval -> strcpy | unclassified |
| 721 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | SetKeyedListFromAny -> strcpy | unclassified |
| 722 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRep -> strcpy | unclassified |
| 723 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy | unclassified |
| 724 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | Sv_RegisterCommand -> strcat | unclassified |
| 725 | info | library-identification-status | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | (whole file) | unclassified |
| 726 | info | static-analysis-limited | python/lib/thread3.0.6/libtcl9thread3.0.6.dylib | (whole file) | unclassified |
| 727 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 0000ff45 | unclassified |
| 728 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 0001020b | unclassified |
| 729 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 0001023e | unclassified |
| 730 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 0001028f | unclassified |
| 731 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 00010670 | unclassified |
| 732 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 0001069a | unclassified |
| 733 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy @ 000106d9 | unclassified |
| 734 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcat @ 00006330 | unclassified |
| 735 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcat @ 00006351 | unclassified |
| 736 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvKeylgetObjCmd -> strcpy @ 00012a0a | unclassified |
| 737 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvKeyldelObjCmd -> strcpy @ 00012a0a | unclassified |
| 738 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvKeylsetObjCmd -> strcpy @ 00012a0a | unclassified |
| 739 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy @ 000126aa | unclassified |
| 740 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 0000972f | unclassified |
| 741 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | SvArrayObjCmd -> strcpy @ 000097e3 | unclassified |
| 742 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolPostObjCmd -> strcpy @ 0000eb20 | unclassified |
| 743 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcpy @ 00005797 | unclassified |
| 744 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcat @ 00006330 | unclassified |
| 745 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcat @ 00006351 | unclassified |
| 746 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy @ 00003265 | unclassified |
| 747 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolCreateObjCmd -> strcpy @ 0000e1a6 | unclassified |
| 748 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRep -> strcpy @ 00012424 | unclassified |
| 749 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | Thread_Init -> strcat @ 00006330 | unclassified |
| 750 | high | sink-reachability | python/lib/thread3.0.6/libthread3.0.6.dylib | Thread_Init -> strcat @ 00006351 | unclassified |
| 751 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | ThreadErrorProcObjCmd -> strcpy | unclassified |
| 752 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | NewThread -> strcpy | unclassified |
| 753 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | SvArrayObjCmd -> strcpy | unclassified |
| 754 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolCreateObjCmd -> strcpy | unclassified |
| 755 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolPostObjCmd -> strcpy | unclassified |
| 756 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolWorker -> strcpy | unclassified |
| 757 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | TpoolEval -> strcpy | unclassified |
| 758 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | SetKeyedListFromAny -> strcpy | unclassified |
| 759 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRep -> strcpy | unclassified |
| 760 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | DupKeyedListInternalRepShared -> strcpy | unclassified |
| 761 | medium | unbounded-copy-call | python/lib/thread3.0.6/libthread3.0.6.dylib | Sv_RegisterCommand -> strcat | unclassified |
| 762 | info | library-identification-status | python/lib/thread3.0.6/libthread3.0.6.dylib | (whole file) | unclassified |
| 763 | info | static-analysis-limited | python/lib/thread3.0.6/libthread3.0.6.dylib | (whole file) | unclassified |
