# python-runtime 3.15.2+20261110 (linux-x64) — every finding the acknowledgement covers

Artifact sha256 `ad23d1b73fac26440b0306ae06911031344c49a90ec19716c8362e7fa40cae43`. 746 row(s): critical 5, high 317, medium 118, info 304, gate 2. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:unscanned-engine-error | python/bin/python3.15 | (whole file) | unclassified |
| 2 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SafeInit -> strcpy @ 00121421 | unclassified |
| 3 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SafeInit -> strcpy @ 0012255b | unclassified |
| 4 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddComponentCmd -> strcpy @ 00141784 | unclassified |
| 5 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddComponentCmd -> strcpy @ 001418a3 | unclassified |
| 6 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsClassCmd -> strcpy @ 00141784 | unclassified |
| 7 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsClassCmd -> strcpy @ 001418a3 | unclassified |
| 8 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRBiChainCmd -> strcpy @ 00115d62 | unclassified |
| 9 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsObjectCmd -> strcpy @ 00141784 | unclassified |
| 10 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_IsObjectCmd -> strcpy @ 001418a3 | unclassified |
| 11 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_EnsPartCmd -> strcpy @ 00121421 | unclassified |
| 12 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_EnsPartCmd -> strcpy @ 0012255b | unclassified |
| 13 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SetComponentCmd -> strcpy @ 00141784 | unclassified |
| 14 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_SetComponentCmd -> strcpy @ 001418a3 | unclassified |
| 15 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_Init -> strcpy @ 00121421 | unclassified |
| 16 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_Init -> strcpy @ 0012255b | unclassified |
| 17 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_EnsembleCmd -> strcpy @ 0012255b | unclassified |
| 18 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRDelObjectCmd -> strcpy @ 00141784 | unclassified |
| 19 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRDelObjectCmd -> strcpy @ 001418a3 | unclassified |
| 20 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddEnsemblePart2 -> strcpy @ 00121421 | unclassified |
| 21 | high | sink-reachability | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_AddEnsemblePart2 -> strcpy @ 0012255b | unclassified |
| 22 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | AddEnsemblePart -> strcpy | unclassified |
| 23 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | CreateEnsemblePart -> strcpy | unclassified |
| 24 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | NRBiChainCmd -> strcpy | unclassified |
| 25 | medium | unbounded-copy-call | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | Itcl_DecodeScopedCommand -> strcpy | unclassified |
| 26 | info | library-identification-status | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | (whole file) | unclassified |
| 27 | info | static-analysis-limited | python/lib/itcl4.3.8/libtcl9itcl4.3.8.so | (whole file) | unclassified |
| 28 | gate | verdict:unscanned-engine-error | python/lib/libpython3.15.so.1.0 | (whole file) | unclassified |
| 29 | high | network-exec-capability | python/lib/libtcl9.0.so | (whole file) | unclassified |
| 30 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_RegExpExecObj -> strcpy @ 00193b18 | unclassified |
| 31 | high | sink-reachability | python/lib/libtcl9.0.so | ClockAddObjCmd -> strcpy @ 001b0080 | unclassified |
| 32 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_RegExpMatch -> strcpy @ 00193b18 | unclassified |
| 33 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CreateEncoding -> strcpy @ 00228bbe | unclassified |
| 34 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_StaticLibrary -> strcpy @ 00276a0e | unclassified |
| 35 | critical | sink-reachability | python/lib/libtcl9.0.so | TclpCreateProcess -> execvp @ 002d1125 | unclassified |
| 36 | high | sink-reachability | python/lib/libtcl9.0.so | SelectPackage -> strcpy @ 0028c660 | unclassified |
| 37 | high | sink-reachability | python/lib/libtcl9.0.so | SetRegexpFromAny -> strcpy @ 00193b18 | unclassified |
| 38 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_CreateChannel -> strcpy @ 00257a19 | unclassified |
| 39 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_RegExpExec -> strcpy @ 00193b18 | unclassified |
| 40 | high | sink-reachability | python/lib/libtcl9.0.so | ClockScanObjCmd -> strcpy @ 001b0080 | unclassified |
| 41 | high | sink-reachability | python/lib/libtcl9.0.so | ClockConvertlocaltoutcObjCmd -> strcpy @ 001b0080 | unclassified |
| 42 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_RegExpMatchObj -> strcpy @ 00193b18 | unclassified |
| 43 | high | sink-reachability | python/lib/libtcl9.0.so | ClockFmtToken_TimeZone_Proc -> strcpy @ 001b0080 | unclassified |
| 44 | high | sink-reachability | python/lib/libtcl9.0.so | TclRegError -> strcpy @ 00193b18 | unclassified |
| 45 | high | sink-reachability | python/lib/libtcl9.0.so | ClockGetdatefieldsObjCmd -> strcpy @ 001b0080 | unclassified |
| 46 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_RegisterConfig -> strcpy @ 0021b302 | unclassified |
| 47 | high | sink-reachability | python/lib/libtcl9.0.so | ClockFormatObjCmd -> strcpy @ 001b0080 | unclassified |
| 48 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_RegExpCompile -> strcpy @ 00193b18 | unclassified |
| 49 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_FSChdir -> strcpy @ 002d0109 | unclassified |
| 50 | high | sink-reachability | python/lib/libtcl9.0.so | Tcl_GetRegExpFromObj -> strcpy @ 00193b18 | unclassified |
| 51 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | TclReError -> strcpy | unclassified |
| 52 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | TzsetIfNecessary -> strcpy | unclassified |
| 53 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_RegisterConfig -> strcpy | unclassified |
| 54 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_CreateEncoding -> strcpy | unclassified |
| 55 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_CreateChannel -> strcpy | unclassified |
| 56 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | TclpGetNativeCwd -> strcpy | unclassified |
| 57 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | Tcl_StaticLibrary -> strcpy | unclassified |
| 58 | medium | unbounded-copy-call | python/lib/libtcl9.0.so | SelectPackage -> strcpy | unclassified |
| 59 | info | dangerous-import | python/lib/libtcl9tk9.0.so | import: connect | unclassified |
| 60 | info | dangerous-import | python/lib/libtcl9tk9.0.so | import: socket | unclassified |
| 61 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XkbGetKeySyms -> strcpy @ 00314fa0 | unclassified |
| 62 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimFilterServerDestroy -> strcpy @ 00342333 | unclassified |
| 63 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimFilterServerDestroy -> strcat @ 0034235b | unclassified |
| 64 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimFilterServerDestroy -> strcat @ 00342383 | unclassified |
| 65 | high | sink-reachability | python/lib/libtcl9tk9.0.so | f_newline -> strcpy @ 0033e35f | unclassified |
| 66 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimThaiFilter -> strcpy @ 00314fa0 | unclassified |
| 67 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_Init -> strcpy @ 002d3faa | unclassified |
| 68 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XkbGetKeyActions -> strcpy @ 00314fa0 | unclassified |
| 69 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XGetAtomNames -> strcpy @ 00314fa0 | unclassified |
| 70 | high | sink-reachability | python/lib/libtcl9tk9.0.so | ComboboxCurrentCommand -> strcpy @ 002cf309 | unclassified |
| 71 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CreateAnonymousWindow -> strcpy @ 00236707 | unclassified |
| 72 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_CreateAnonymousWindow -> strcpy @ 0023679f | unclassified |
| 73 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XkbGetKeyTypes -> strcpy @ 00314fa0 | unclassified |
| 74 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_RegisterStyledElement -> strcpy @ 002321ac | unclassified |
| 75 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_RegisterStyledElement -> strcpy @ 0023220d | unclassified |
| 76 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_ClipboardAppend -> strcpy @ 0020b91e | unclassified |
| 77 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _Xutf8GenericTextEscapement -> strcpy @ 0030e967 | unclassified |
| 78 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _Xutf8TextPropertyToTextList -> strcpy @ 0035eda6 | unclassified |
| 79 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _Xutf8TextPropertyToTextList -> strcpy @ 00314fa0 | unclassified |
| 80 | high | sink-reachability | python/lib/libtcl9tk9.0.so | MenuVarProc -> strcpy @ 002f662e | unclassified |
| 81 | high | sink-reachability | python/lib/libtcl9tk9.0.so | f_numeric -> strcpy @ 0033de3d | unclassified |
| 82 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XwcGenericDrawImageString -> strcpy @ 0030e967 | unclassified |
| 83 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XwcGenericTextExtents -> strcpy @ 0030e967 | unclassified |
| 84 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XkbGetDetectableAutoRepeat -> strcpy @ 00314fa0 | unclassified |
| 85 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XmbGenericDrawString -> strcpy @ 0030e967 | unclassified |
| 86 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XlcLocaleLibDirName -> strcpy @ 0033f807 | unclassified |
| 87 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkpOpenDisplay -> strcpy @ 0030fdf7 | unclassified |
| 88 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkpOpenDisplay -> strcpy @ 00314fa0 | unclassified |
| 89 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimFilterKeyrelease -> strcpy @ 00314fa0 | unclassified |
| 90 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XkbGetKeyExplicitComponents -> strcpy @ 00314fa0 | unclassified |
| 91 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimLocalMbLookupString -> strcpy @ 00314fa0 | unclassified |
| 92 | high | sink-reachability | python/lib/libtcl9tk9.0.so | MenuWorldChanged -> strcpy @ 002f662e | unclassified |
| 93 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_MeasureChars -> strcpy @ 0030e967 | unclassified |
| 94 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_MeasureChars -> strcpy @ 00314fa0 | unclassified |
| 95 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_MenuObjCmd -> strcpy @ 002f662e | unclassified |
| 96 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_MenuObjCmd -> strcpy @ 0020ca2c | unclassified |
| 97 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XcmsDefaultCCC -> strcpy @ 00314fa0 | unclassified |
| 98 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XwcTextListToTextProperty -> strcpy @ 0035f3c6 | unclassified |
| 99 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XwcTextListToTextProperty -> strcpy @ 00314fa0 | unclassified |
| 100 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_GetAtomName -> strcpy @ 00314fa0 | unclassified |
| 101 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoCreateIC -> strcat @ 00359af7 | unclassified |
| 102 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoCreateIC -> strcat @ 00359c77 | unclassified |
| 103 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoCloseIM -> strcpy @ 00342333 | unclassified |
| 104 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoCloseIM -> strcat @ 0034235b | unclassified |
| 105 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimProtoCloseIM -> strcat @ 00342383 | unclassified |
| 106 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkWmSetClass -> strcpy @ 00321c21 | unclassified |
| 107 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkWmSetClass -> strcpy @ 00321c3c | unclassified |
| 108 | high | sink-reachability | python/lib/libtcl9tk9.0.so | MenuWidgetObjCmd -> strcpy @ 0020ca2c | unclassified |
| 109 | high | sink-reachability | python/lib/libtcl9tk9.0.so | MenuWidgetObjCmd -> strcpy @ 002f662e | unclassified |
| 110 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkDebugPhotoStringMatchDef -> strcpy @ 00314fa0 | unclassified |
| 111 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XkbSetAutoResetControls -> strcpy @ 00314fa0 | unclassified |
| 112 | high | sink-reachability | python/lib/libtcl9tk9.0.so | wire_to_event -> strcpy @ 00314fa0 | unclassified |
| 113 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkpWmSetState -> strcpy @ 00314fa0 | unclassified |
| 114 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XmbGenericTextEscapement -> strcpy @ 0030e967 | unclassified |
| 115 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TtkSquareWidget_Init -> strcpy @ 002d3faa | unclassified |
| 116 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimUnRegisterIMInstantiateCallback -> strcpy @ 00342333 | unclassified |
| 117 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimUnRegisterIMInstantiateCallback -> strcat @ 0034235b | unclassified |
| 118 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XimUnRegisterIMInstantiateCallback -> strcat @ 00342383 | unclassified |
| 119 | high | sink-reachability | python/lib/libtcl9tk9.0.so | XkbGetPerClientControls -> strcpy @ 00314fa0 | unclassified |
| 120 | high | sink-reachability | python/lib/libtcl9tk9.0.so | Tk_GetCursorFromData -> strcpy @ 00314fa0 | unclassified |
| 121 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XmbTextListToTextProperty -> strcpy @ 0035f3c6 | unclassified |
| 122 | high | sink-reachability | python/lib/libtcl9tk9.0.so | _XmbTextListToTextProperty -> strcpy @ 00314fa0 | unclassified |
| 123 | high | sink-reachability | python/lib/libtcl9tk9.0.so | TkpSetKeycodeAndState -> strcpy @ 00314fa0 | unclassified |
| 124 | high | sink-reachability | python/lib/libtcl9tk9.0.so | EntryTextVariableTrace -> strcpy @ 002cf309 | unclassified |
| 125 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XUpdateAtomCache -> strcpy | unclassified |
| 126 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_ClipboardAppend -> strcpy | unclassified |
| 127 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_BindtagsObjCmd -> strcpy | unclassified |
| 128 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XF86LoadQueryLocaleFont -> strcpy | unclassified |
| 129 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkSetGeometryContainer -> strcpy | unclassified |
| 130 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | UpdateStringOfMM -> strcpy | unclassified |
| 131 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | HandleTclCommand -> strcpy | unclassified |
| 132 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkSelDefaultSelection -> strcpy | unclassified |
| 133 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_RegisterStyledElement -> strcpy | unclassified |
| 134 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | NameWindow -> strcpy | unclassified |
| 135 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Ttk_BuildLayoutTemplate -> strcpy | unclassified |
| 136 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntrySetValue -> strcpy | unclassified |
| 137 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | DeleteChars -> strcpy | unclassified |
| 138 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | InsertChars -> strcpy | unclassified |
| 139 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | SetHelpMenu -> strcpy | unclassified |
| 140 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_CreatePhotoImageFormat -> strcpy | unclassified |
| 141 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_CreatePhotoImageFormatVersion3 -> strcpy | unclassified |
| 142 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkTextNewIndexObj -> strcpy | unclassified |
| 143 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntryDeleteCommand -> strcpy | unclassified |
| 144 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntryStoreValue -> strcpy | unclassified |
| 145 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | EntryInsertCommand -> strcpy | unclassified |
| 146 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Ttk_ParseLayoutTemplate -> strcpy | unclassified |
| 147 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XCreateFontSet -> strcpy | unclassified |
| 148 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TkSelEventProc -> strcpy | unclassified |
| 149 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_SetAppName -> strcpy | unclassified |
| 150 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | Tk_SendObjCmd -> strcpy | unclassified |
| 151 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | SendEventProc -> strcpy | unclassified |
| 152 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XSetCommand -> strcpy | unclassified |
| 153 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XStringListToTextProperty -> strcpy | unclassified |
| 154 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | XSetClassHint -> strcpy | unclassified |
| 155 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmClientCmd -> strcpy | unclassified |
| 156 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmGroupCmd -> strcpy | unclassified |
| 157 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmIconnameCmd -> strcpy | unclassified |
| 158 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | WmTitleCmd -> strcpy | unclassified |
| 159 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcDefaultMapModifiers -> strcpy | unclassified |
| 160 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | wcstocts -> strcpy | unclassified |
| 161 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | initialize -> strcpy | unclassified |
| 162 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcAddCT -> strcpy | unclassified |
| 163 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcResolveLocaleName -> strcpy | unclassified |
| 164 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | store_to_database -> strcpy | unclassified |
| 165 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | f_default -> strcpy | unclassified |
| 166 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | f_numeric -> strcpy | unclassified |
| 167 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | MakeLocale -> strcpy | unclassified |
| 168 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XimCreateDefaultTree -> strcpy | unclassified |
| 169 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | parseline -> strcpy | unclassified |
| 170 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | TransFileName -> strcpy | unclassified |
| 171 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XTextPropertyToTextList -> strcpy | unclassified |
| 172 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XomGenericOpenOM -> strcpy | unclassified |
| 173 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | create_oc -> strcpy | unclassified |
| 174 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | set_missing_list -> strcpy | unclassified |
| 175 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | parse_fontdata -> strcpy | unclassified |
| 176 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcLocaleDirName -> strcpy | unclassified |
| 177 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcLocaleLibDirName -> strcpy | unclassified |
| 178 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | f_double_quote -> strcpy | unclassified |
| 179 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | DoConfig -> strcpy | unclassified |
| 180 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | DoObjConfig -> strcpy | unclassified |
| 181 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XTextListToTextProperty -> strcpy | unclassified |
| 182 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | MakeLocale -> strcat | unclassified |
| 183 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XimEncodeICATTRIBUTE -> strcat | unclassified |
| 184 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | parse_fontdata -> strcat | unclassified |
| 185 | medium | unbounded-copy-call | python/lib/libtcl9tk9.0.so | _XlcDefaultMapModifiers -> strcat | unclassified |
| 186 | info | library-identification-status | python/lib/libtcl9tk9.0.so | (whole file) | unclassified |
| 187 | info | static-analysis-limited | python/lib/libtcl9tk9.0.so | (whole file) | unclassified |
| 188 | info | source-lane-notice | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 189 | info | source-language | python/lib/python3.15/_aix_support.py | _aix_support.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 190 | info | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:10 | false-positive-fixed (exact) |
| 191 | high | src-py-os-system | python/lib/python3.15/_aix_support.py | _aix_support.py:23 | true-capability-expected (exact) |
| 192 | info | source-lane-notice | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 193 | info | source-language | python/lib/python3.15/_osx_support.py | _osx_support.py | unclassified |
| 194 | info | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:58 | unclassified |
| 195 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:75 | unclassified |
| 196 | high | src-py-os-system | python/lib/python3.15/_osx_support.py | _osx_support.py:293 | unclassified |
| 197 | info | source-lane-notice | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 198 | info | source-language | python/lib/python3.15/_pydatetime.py | _pydatetime.py | unclassified |
| 199 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1020 | unclassified |
| 200 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1457 | unclassified |
| 201 | high | src-py-pickle-loads | python/lib/python3.15/_pydatetime.py | _pydatetime.py:1813 | unclassified |
| 202 | info | source-lane-notice | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 203 | info | source-language | python/lib/python3.15/_pyrepl/console.py | console.py | unclassified |
| 204 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/console.py | console.py:235 | unclassified |
| 205 | info | source-lane-notice | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 206 | info | source-language | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py | unclassified |
| 207 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 208 | info | src-eval-call | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 209 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:121 | unclassified |
| 210 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/fancycompleter.py | fancycompleter.py:157 | unclassified |
| 211 | info | source-lane-notice | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 212 | info | source-language | python/lib/python3.15/_pyrepl/main.py | main.py | unclassified |
| 213 | high | src-py-eval-exec | python/lib/python3.15/_pyrepl/main.py | main.py:46 | unclassified |
| 214 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:39 | unclassified |
| 215 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:41 | unclassified |
| 216 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:48 | unclassified |
| 217 | high | src-py-os-system | python/lib/python3.15/_pyrepl/pager.py | pager.py:175 | unclassified |
| 218 | high | src-py-subprocess-shell | python/lib/python3.15/_pyrepl/pager.py | pager.py:142 | unclassified |
| 219 | critical | source-composite-critical | python/lib/python3.15/_pyrepl/pager.py | pager.py | unclassified |
| 220 | info | source-lane-notice | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 221 | info | source-language | python/lib/python3.15/annotationlib.py | annotationlib.py | unclassified |
| 222 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 223 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 224 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 225 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 226 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 227 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 228 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 229 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 230 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 231 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 232 | info | src-eval-call | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 233 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:151 | unclassified |
| 234 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:173 | unclassified |
| 235 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:222 | unclassified |
| 236 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:237 | unclassified |
| 237 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:964 | unclassified |
| 238 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:978 | unclassified |
| 239 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:980 | unclassified |
| 240 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:983 | unclassified |
| 241 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:984 | unclassified |
| 242 | info | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1108 | unclassified |
| 243 | high | src-py-eval-exec | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 244 | info | src-perl-eval-dynamic | python/lib/python3.15/annotationlib.py | annotationlib.py:1116 | unclassified |
| 245 | info | source-lane-notice | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 246 | info | source-language | python/lib/python3.15/asyncio/__main__.py | __main__.py | unclassified |
| 247 | high | src-py-eval-exec | python/lib/python3.15/asyncio/__main__.py | __main__.py:108 | unclassified |
| 248 | info | source-lane-notice | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 249 | info | source-language | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py | file-level: false-positive-not-fixed (same file, other rule) |
| 250 | high | behavior-sensor-access | python/lib/python3.15/asyncio/windows_utils.py | windows_utils.py:56 | false-positive-not-fixed (exact) |
| 251 | info | source-lane-notice | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 252 | info | source-language | python/lib/python3.15/bdb.py | bdb.py | unclassified |
| 253 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 254 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 255 | info | src-eval-call | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 256 | info | src-shell-eval | python/lib/python3.15/bdb.py | bdb.py:1167 | unclassified |
| 257 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:898 | unclassified |
| 258 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:912 | unclassified |
| 259 | info | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:920 | unclassified |
| 260 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:932 | unclassified |
| 261 | high | src-py-eval-exec | python/lib/python3.15/bdb.py | bdb.py:1157 | unclassified |
| 262 | info | source-lane-notice | python/lib/python3.15/code.py | code.py | unclassified |
| 263 | info | source-language | python/lib/python3.15/code.py | code.py | unclassified |
| 264 | high | src-py-eval-exec | python/lib/python3.15/code.py | code.py:91 | unclassified |
| 265 | info | source-lane-notice | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 266 | info | source-language | python/lib/python3.15/collections/__init__.py | __init__.py | unclassified |
| 267 | info | src-eval-call | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 268 | high | src-py-eval-exec | python/lib/python3.15/collections/__init__.py | __init__.py:447 | unclassified |
| 269 | info | source-lane-notice | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 270 | info | source-language | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py | unclassified |
| 271 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:38 | unclassified |
| 272 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:106 | unclassified |
| 273 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:203 | unclassified |
| 274 | high | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:221 | unclassified |
| 275 | info | src-py-eval-exec | python/lib/python3.15/concurrent/interpreters/__init__.py | __init__.py:242 | unclassified |
| 276 | info | source-lane-notice | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh | unclassified |
| 277 | info | source-language | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh | unclassified |
| 278 | high | src-shell-eval | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:437 | unclassified |
| 279 | info | src-perl-eval-string | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:437 | unclassified |
| 280 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:255 | unclassified |
| 281 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:305 | unclassified |
| 282 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:312 | unclassified |
| 283 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:353 | unclassified |
| 284 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:361 | unclassified |
| 285 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:368 | unclassified |
| 286 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:425 | unclassified |
| 287 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:485 | unclassified |
| 288 | info | src-perl-system-interp | python/lib/python3.15/config-3.15-x86_64-linux-gnu/install-sh | install-sh:486 | unclassified |
| 289 | info | source-lane-notice | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 290 | info | source-language | python/lib/python3.15/dataclasses.py | dataclasses.py | unclassified |
| 291 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 292 | info | src-eval-call | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 293 | info | src-shell-eval | python/lib/python3.15/dataclasses.py | dataclasses.py:849 | unclassified |
| 294 | high | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:499 | unclassified |
| 295 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:789 | unclassified |
| 296 | info | src-py-eval-exec | python/lib/python3.15/dataclasses.py | dataclasses.py:791 | unclassified |
| 297 | info | source-lane-notice | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 298 | info | source-language | python/lib/python3.15/doctest.py | doctest.py | unclassified |
| 299 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:1428 | unclassified |
| 300 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2834 | unclassified |
| 301 | high | src-py-eval-exec | python/lib/python3.15/doctest.py | doctest.py:2841 | unclassified |
| 302 | info | source-lane-notice | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 303 | info | source-language | python/lib/python3.15/gettext.py | gettext.py | unclassified |
| 304 | high | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:223 | unclassified |
| 305 | info | src-py-eval-exec | python/lib/python3.15/gettext.py | gettext.py:231 | unclassified |
| 306 | info | source-lane-notice | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 307 | info | source-language | python/lib/python3.15/hashlib.py | hashlib.py | unclassified |
| 308 | high | src-py-eval-exec | python/lib/python3.15/hashlib.py | hashlib.py:291 | unclassified |
| 309 | info | source-lane-notice | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 310 | info | source-language | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py | file-level: true-capability-expected (same file, other rule) |
| 311 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | file-level: true-capability-expected (same file, other rule) |
| 312 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | file-level: true-capability-expected (same file, other rule) |
| 313 | info | src-eval-call | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | file-level: true-capability-expected (same file, other rule) |
| 314 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:189 | true-capability-expected (exact) |
| 315 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:193 | true-capability-expected (exact) |
| 316 | high | src-py-eval-exec | python/lib/python3.15/idlelib/autocomplete.py | autocomplete.py:225 | true-capability-expected (exact) |
| 317 | info | source-lane-notice | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 318 | info | source-language | python/lib/python3.15/idlelib/calltip.py | calltip.py | file-level: true-capability-expected (same file, other rule) |
| 319 | info | src-eval-call | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | file-level: true-capability-expected (same file, other rule) |
| 320 | info | src-shell-eval | python/lib/python3.15/idlelib/calltip.py | calltip.py:142 | file-level: true-capability-expected (same file, other rule) |
| 321 | high | src-py-eval-exec | python/lib/python3.15/idlelib/calltip.py | calltip.py:140 | true-capability-expected (exact) |
| 322 | info | source-lane-notice | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 323 | info | source-language | python/lib/python3.15/idlelib/debugobj.py | debugobj.py | file-level: true-capability-expected (same file, other rule) |
| 324 | info | src-eval-call | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | file-level: true-capability-expected (same file, other rule) |
| 325 | high | src-py-eval-exec | python/lib/python3.15/idlelib/debugobj.py | debugobj.py:37 | true-capability-expected (exact) |
| 326 | info | source-lane-notice | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 327 | info | source-language | python/lib/python3.15/idlelib/iomenu.py | iomenu.py | file-level: true-capability-expected (same file, other rule) |
| 328 | high | src-py-os-system | python/lib/python3.15/idlelib/iomenu.py | iomenu.py:363 | true-capability-expected (exact) |
| 329 | info | source-lane-notice | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 330 | info | source-language | python/lib/python3.15/idlelib/pyshell.py | pyshell.py | unclassified |
| 331 | info | src-eval-call | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 332 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:286 | unclassified |
| 333 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:790 | unclassified |
| 334 | high | src-py-eval-exec | python/lib/python3.15/idlelib/pyshell.py | pyshell.py:807 | unclassified |
| 335 | info | source-lane-notice | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 336 | info | source-language | python/lib/python3.15/idlelib/rpc.py | rpc.py | file-level: true-capability-expected (same file, other rule) |
| 337 | medium | behavior-remote-activation | python/lib/python3.15/idlelib/rpc.py | rpc.py:542 | true-capability-expected (exact) |
| 338 | high | src-py-pickle-loads | python/lib/python3.15/idlelib/rpc.py | rpc.py:396 | true-capability-expected (exact) |
| 339 | medium | src-py-socket | python/lib/python3.15/idlelib/rpc.py | rpc.py:540 | true-capability-expected (exact) |
| 340 | info | source-lane-notice | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 341 | info | source-language | python/lib/python3.15/idlelib/run.py | run.py | file-level: true-capability-expected (same file, other rule) |
| 342 | info | src-eval-call | python/lib/python3.15/idlelib/run.py | run.py:113 | file-level: true-capability-expected (same file, other rule) |
| 343 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:113 | true-capability-expected (exact) |
| 344 | high | src-py-eval-exec | python/lib/python3.15/idlelib/run.py | run.py:650 | true-capability-expected (exact) |
| 345 | info | source-lane-notice | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 346 | info | source-language | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py | unclassified |
| 347 | info | src-dynamic-import | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1464 | unclassified |
| 348 | high | src-py-eval-exec | python/lib/python3.15/importlib/_bootstrap.py | _bootstrap.py:1095 | unclassified |
| 349 | info | source-lane-notice | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 350 | info | source-language | python/lib/python3.15/inspect.py | inspect.py | unclassified |
| 351 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 352 | info | src-eval-call | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 353 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2204 | unclassified |
| 354 | high | src-py-eval-exec | python/lib/python3.15/inspect.py | inspect.py:2207 | unclassified |
| 355 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | import: accept | unclassified |
| 356 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | import: bind | unclassified |
| 357 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | import: connect | unclassified |
| 358 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | import: listen | unclassified |
| 359 | info | dangerous-import | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | import: socket | unclassified |
| 360 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __qam_delext_recover -> strcpy @ 001be0fc | unclassified |
| 361 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __qam_delext_recover -> strcpy @ 0025e55e | unclassified |
| 362 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __qam_delext_recover -> strcpy @ 001d5a0d | unclassified |
| 363 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __qam_delext_recover -> strcpy @ 001d5bf6 | unclassified |
| 364 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_dump_pp -> strcpy @ 001be0fc | unclassified |
| 365 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_dump_pp -> strcpy @ 0025e55e | unclassified |
| 366 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_dump_pp -> strcpy @ 001d5a0d | unclassified |
| 367 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_dump_pp -> strcpy @ 001d5bf6 | unclassified |
| 368 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bamc_close -> strcpy @ 001be0fc | unclassified |
| 369 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bamc_close -> strcpy @ 0025e55e | unclassified |
| 370 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bamc_close -> strcpy @ 001d5a0d | unclassified |
| 371 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bamc_close -> strcpy @ 001d5bf6 | unclassified |
| 372 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_chgpg_recover_func -> strcpy @ 001be0fc | unclassified |
| 373 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_chgpg_recover_func -> strcpy @ 0025e55e | unclassified |
| 374 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_chgpg_recover_func -> strcpy @ 001d5a0d | unclassified |
| 375 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_chgpg_recover_func -> strcpy @ 001d5bf6 | unclassified |
| 376 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_insdel_verify -> strcpy @ 0022870d | unclassified |
| 377 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_insdel_verify -> strcpy @ 0025e55e | unclassified |
| 378 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_insdel_verify -> strcpy @ 001be0fc | unclassified |
| 379 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_insdel_verify -> strcpy @ 001d5a0d | unclassified |
| 380 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ham_insdel_verify -> strcpy @ 001d5bf6 | unclassified |
| 381 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_regop_verify -> strcpy @ 0022870d | unclassified |
| 382 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_regop_verify -> strcpy @ 001be0fc | unclassified |
| 383 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_regop_verify -> strcpy @ 0025e55e | unclassified |
| 384 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_regop_verify -> strcpy @ 001d5a0d | unclassified |
| 385 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_regop_verify -> strcpy @ 001d5bf6 | unclassified |
| 386 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_put_pp -> strcpy @ 001be0fc | unclassified |
| 387 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_put_pp -> strcpy @ 0025e55e | unclassified |
| 388 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_put_pp -> strcpy @ 001d5a0d | unclassified |
| 389 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_put_pp -> strcpy @ 001d5bf6 | unclassified |
| 390 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __partc_put -> strcpy @ 001be0fc | unclassified |
| 391 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __partc_put -> strcpy @ 0025e55e | unclassified |
| 392 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __partc_put -> strcpy @ 001d5a0d | unclassified |
| 393 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __partc_put -> strcpy @ 001d5bf6 | unclassified |
| 394 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __dbc_get_pp -> strcpy @ 001be0fc | unclassified |
| 395 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __dbc_get_pp -> strcpy @ 0025e55e | unclassified |
| 396 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __dbc_get_pp -> strcpy @ 001d5a0d | unclassified |
| 397 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __dbc_get_pp -> strcpy @ 001d5bf6 | unclassified |
| 398 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __partition_set_dirs -> strcpy @ 00260f76 | unclassified |
| 399 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_relink_verify -> strcpy @ 0022870d | unclassified |
| 400 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_relink_verify -> strcpy @ 0025e55e | unclassified |
| 401 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_relink_verify -> strcpy @ 001be0fc | unclassified |
| 402 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_relink_verify -> strcpy @ 001d5a0d | unclassified |
| 403 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_relink_verify -> strcpy @ 001d5bf6 | unclassified |
| 404 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ramc_get -> strcpy @ 001be0fc | unclassified |
| 405 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ramc_get -> strcpy @ 0025e55e | unclassified |
| 406 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ramc_get -> strcpy @ 001d5a0d | unclassified |
| 407 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __ramc_get -> strcpy @ 001d5bf6 | unclassified |
| 408 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_rcuradj_recover -> strcpy @ 001be0fc | unclassified |
| 409 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_rcuradj_recover -> strcpy @ 0025e55e | unclassified |
| 410 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_rcuradj_recover -> strcpy @ 001d5a0d | unclassified |
| 411 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_rcuradj_recover -> strcpy @ 001d5bf6 | unclassified |
| 412 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_split_recover -> strcpy @ 001be0fc | unclassified |
| 413 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_split_recover -> strcpy @ 0025e55e | unclassified |
| 414 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_split_recover -> strcpy @ 001d5a0d | unclassified |
| 415 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __bam_split_recover -> strcpy @ 001d5bf6 | unclassified |
| 416 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_checkpoint_pp -> strcpy @ 001be0fc | unclassified |
| 417 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_checkpoint_pp -> strcpy @ 0025e55e | unclassified |
| 418 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_checkpoint_pp -> strcpy @ 001d5a0d | unclassified |
| 419 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __txn_checkpoint_pp -> strcpy @ 001d5bf6 | unclassified |
| 420 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_big_verify -> strcpy @ 0022870d | unclassified |
| 421 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_big_verify -> strcpy @ 0025e55e | unclassified |
| 422 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_big_verify -> strcpy @ 001be0fc | unclassified |
| 423 | high | sink-reachability | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __db_big_verify -> strcpy @ 001d5a0d | unclassified |
| 424 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __repmgr_share_netaddrs -> strcpy | unclassified |
| 425 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __os_getenv -> strcpy | unclassified |
| 426 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __qam_extent_names -> strcpy | unclassified |
| 427 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __repmgr_connect -> strcpy | unclassified |
| 428 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __repmgr_send_handshake -> strcpy | unclassified |
| 429 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __lv_seccbk_fname -> strcpy | unclassified |
| 430 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __lv_unpack_filereg -> strcpy | unclassified |
| 431 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __put_filereg_info -> strcpy | unclassified |
| 432 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __repmgr_site_list_int -> strcpy | unclassified |
| 433 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __log_file -> strcpy | unclassified |
| 434 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | __partition_set_dirs -> strcpy | unclassified |
| 435 | info | library-identification-status | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | (whole file) | unclassified |
| 436 | info | static-analysis-limited | python/lib/python3.15/lib-dynload/_dbm.cpython-315-x86_64-linux-gnu.so | (whole file) | unclassified |
| 437 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-x86_64-linux-gnu.so | _tkinter_create -> strcat @ 0010d718 | unclassified |
| 438 | high | sink-reachability | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-x86_64-linux-gnu.so | _tkinter_create -> strcpy @ 0010d5dc | unclassified |
| 439 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-x86_64-linux-gnu.so | Tkapp_New -> strcpy | unclassified |
| 440 | medium | unbounded-copy-call | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-x86_64-linux-gnu.so | Tkapp_New -> strcat | unclassified |
| 441 | info | library-identification-status | python/lib/python3.15/lib-dynload/_tkinter.cpython-315-x86_64-linux-gnu.so | (whole file) | unclassified |
| 442 | info | source-lane-notice | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 443 | info | source-language | python/lib/python3.15/logging/config.py | config.py | unclassified |
| 444 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 445 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 446 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 447 | info | src-eval-call | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 448 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:133 | unclassified |
| 449 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:155 | unclassified |
| 450 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:159 | unclassified |
| 451 | high | src-py-eval-exec | python/lib/python3.15/logging/config.py | config.py:161 | unclassified |
| 452 | info | source-lane-notice | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 453 | info | source-language | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 454 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:596 | unclassified |
| 455 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:598 | unclassified |
| 456 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:743 | unclassified |
| 457 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:896 | unclassified |
| 458 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:907 | unclassified |
| 459 | medium | src-py-socket | python/lib/python3.15/logging/handlers.py | handlers.py:949 | unclassified |
| 460 | high | behavior-covert-exfiltration | python/lib/python3.15/logging/handlers.py | handlers.py | unclassified |
| 461 | info | source-lane-notice | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 462 | info | source-language | python/lib/python3.15/multiprocessing/connection.py | connection.py | unclassified |
| 463 | medium | behavior-remote-activation | python/lib/python3.15/multiprocessing/connection.py | connection.py:652 | unclassified |
| 464 | high | behavior-sensor-access | python/lib/python3.15/multiprocessing/connection.py | connection.py:86 | unclassified |
| 465 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:644 | unclassified |
| 466 | medium | src-py-socket | python/lib/python3.15/multiprocessing/connection.py | connection.py:688 | unclassified |
| 467 | info | source-lane-notice | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 468 | info | source-language | python/lib/python3.15/multiprocessing/managers.py | managers.py | unclassified |
| 469 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/managers.py | managers.py:978 | unclassified |
| 470 | info | source-lane-notice | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 471 | info | source-language | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py | unclassified |
| 472 | high | src-py-eval-exec | python/lib/python3.15/multiprocessing/sharedctypes.py | sharedctypes.py:158 | unclassified |
| 473 | info | source-lane-notice | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 474 | info | source-language | python/lib/python3.15/multiprocessing/spawn.py | spawn.py | file-level: true-capability-expected (same file, other rule) |
| 475 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:130 | true-capability-expected (exact) |
| 476 | high | src-py-pickle-loads | python/lib/python3.15/multiprocessing/spawn.py | spawn.py:132 | true-capability-expected (exact) |
| 477 | info | source-lane-notice | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 478 | info | source-language | python/lib/python3.15/optparse.py | optparse.py | unclassified |
| 479 | high | src-py-eval-exec | python/lib/python3.15/optparse.py | optparse.py:862 | unclassified |
| 480 | info | source-lane-notice | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 481 | info | source-language | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 482 | high | behavior-covert-exfiltration | python/lib/python3.15/pathlib/__init__.py | __init__.py | unclassified |
| 483 | info | source-lane-notice | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 484 | info | source-language | python/lib/python3.15/pdb.py | pdb.py | unclassified |
| 485 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 486 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 487 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 488 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 489 | info | src-eval-call | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 490 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:233 | unclassified |
| 491 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1038 | unclassified |
| 492 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1046 | unclassified |
| 493 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1075 | unclassified |
| 494 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1145 | unclassified |
| 495 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:1598 | unclassified |
| 496 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2269 | unclassified |
| 497 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2277 | unclassified |
| 498 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2279 | unclassified |
| 499 | info | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:2862 | unclassified |
| 500 | high | src-py-eval-exec | python/lib/python3.15/pdb.py | pdb.py:3223 | unclassified |
| 501 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3025 | unclassified |
| 502 | medium | src-py-socket | python/lib/python3.15/pdb.py | pdb.py:3615 | unclassified |
| 503 | info | source-lane-notice | python/lib/python3.15/profile.py | profile.py | unclassified |
| 504 | info | source-language | python/lib/python3.15/profile.py | profile.py | unclassified |
| 505 | high | src-py-eval-exec | python/lib/python3.15/profile.py | profile.py:433 | unclassified |
| 506 | info | source-lane-notice | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 507 | info | source-language | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py | unclassified |
| 508 | high | src-py-eval-exec | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:201 | unclassified |
| 509 | medium | src-py-socket | python/lib/python3.15/profiling/sampling/_sync_coordinator.py | _sync_coordinator.py:96 | unclassified |
| 510 | high | src-dynamic-function | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 511 | high | src-child-process-exec-interp | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js:2 | unclassified |
| 512 | critical | source-composite-critical | python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js | d3.min.js | unclassified |
| 513 | info | source-lane-notice | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 514 | info | source-language | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py | unclassified |
| 515 | high | src-py-eval-exec | python/lib/python3.15/profiling/tracing/__init__.py | __init__.py:117 | unclassified |
| 516 | high | src-py-eval-exec | python/lib/python3.15/pydoc.py | pydoc.py:2070 | unclassified |
| 517 | high | behavior-covert-exfiltration | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 518 | critical | source-composite-critical | python/lib/python3.15/pydoc.py | pydoc.py | unclassified |
| 519 | info | source-lane-notice | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 520 | info | source-language | python/lib/python3.15/pydoc_data/topics.py | topics.py | unclassified |
| 521 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 522 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 523 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 524 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 525 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 526 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 527 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 528 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 529 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 530 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 531 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 532 | info | src-eval-call | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 533 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:1146 | unclassified |
| 534 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:4287 | unclassified |
| 535 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5032 | unclassified |
| 536 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5036 | unclassified |
| 537 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5117 | unclassified |
| 538 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5118 | unclassified |
| 539 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5235 | unclassified |
| 540 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5399 | unclassified |
| 541 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:5403 | unclassified |
| 542 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6503 | unclassified |
| 543 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:6506 | unclassified |
| 544 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:7103 | unclassified |
| 545 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8048 | unclassified |
| 546 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8212 | unclassified |
| 547 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:8216 | unclassified |
| 548 | high | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10082 | unclassified |
| 549 | info | src-py-eval-exec | python/lib/python3.15/pydoc_data/topics.py | topics.py:10083 | unclassified |
| 550 | info | src-py-os-system | python/lib/python3.15/pydoc_data/topics.py | topics.py:13852 | unclassified |
| 551 | info | source-lane-notice | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 552 | info | source-language | python/lib/python3.15/rlcompleter.py | rlcompleter.py | unclassified |
| 553 | info | src-eval-call | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 554 | high | src-py-eval-exec | python/lib/python3.15/rlcompleter.py | rlcompleter.py:158 | unclassified |
| 555 | info | source-lane-notice | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 556 | info | source-language | python/lib/python3.15/runpy.py | runpy.py | unclassified |
| 557 | high | src-py-eval-exec | python/lib/python3.15/runpy.py | runpy.py:87 | unclassified |
| 558 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 559 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | file-level: true-capability-expected (same file, other rule) |
| 560 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/cli/index_command.py | index_command.py | true-capability-expected (exact) |
| 561 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 562 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | file-level: true-capability-expected (same file, other rule) |
| 563 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/auth.py | auth.py | true-capability-expected (exact) |
| 564 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 565 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | file-level: true-capability-expected (same file, other rule) |
| 566 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/network/session.py | session.py | true-capability-expected (exact) |
| 567 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 568 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | file-level: true-capability-expected (same file, other rule) |
| 569 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/operations/install/wheel.py | wheel.py | true-capability-expected (exact) |
| 570 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 571 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | file-level: true-capability-expected (same file, other rule) |
| 572 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/req/req_install.py | req_install.py | true-capability-expected (exact) |
| 573 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 574 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | file-level: true-capability-expected (same file, other rule) |
| 575 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/utils/misc.py | misc.py | true-capability-expected (exact) |
| 576 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 577 | info | source-language | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | file-level: true-capability-expected (same file, other rule) |
| 578 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_internal/vcs/git.py | git.py | true-capability-expected (exact) |
| 579 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 580 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 581 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/__init__.py | __init__.py | true-capability-expected (exact) |
| 582 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 583 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | file-level: true-capability-expected (same file, other rule) |
| 584 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:27 | file-level: true-capability-expected (same file, other rule) |
| 585 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:36 | file-level: true-capability-expected (same file, other rule) |
| 586 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:69 | file-level: true-capability-expected (same file, other rule) |
| 587 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py:70 | file-level: true-capability-expected (same file, other rule) |
| 588 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/distlib/compat.py | compat.py | true-capability-expected (exact) |
| 589 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | import: IsDebuggerPresent | unclassified |
| 590 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | FUN_00401a4e -> CreateProcessW | unclassified |
| 591 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b0f4 | unclassified |
| 592 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | string @ 0041b240 | unclassified |
| 593 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 594 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t32.exe | (whole file) | unclassified |
| 595 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | FUN_140002da0 -> CreateProcessW | unclassified |
| 596 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 1400300f4 | unclassified |
| 597 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | string @ 140030240 | unclassified |
| 598 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 599 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64-arm.exe | (whole file) | unclassified |
| 600 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | import: IsDebuggerPresent | unclassified |
| 601 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | entry -> CreateProcessW | unclassified |
| 602 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f0f4 | unclassified |
| 603 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | string @ 14001f240 | unclassified |
| 604 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 605 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/t64.exe | (whole file) | unclassified |
| 606 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | import: IsDebuggerPresent | unclassified |
| 607 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | entry -> CreateProcessW | unclassified |
| 608 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 004190f4 | unclassified |
| 609 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | string @ 00419240 | unclassified |
| 610 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 611 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w32.exe | (whole file) | unclassified |
| 612 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | entry -> CreateProcessW | unclassified |
| 613 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d0f4 | unclassified |
| 614 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | string @ 14002d240 | unclassified |
| 615 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 616 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64-arm.exe | (whole file) | unclassified |
| 617 | medium | dangerous-import | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | import: IsDebuggerPresent | unclassified |
| 618 | high | sink-reachability | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | entry -> CreateProcessW | unclassified |
| 619 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e0f4 | unclassified |
| 620 | info | embedded-endpoint | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | string @ 14001e240 | unclassified |
| 621 | info | library-identification-status | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 622 | info | static-analysis-limited | python/lib/python3.15/site-packages/pip/_vendor/distlib/w64.exe | (whole file) | unclassified |
| 623 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 624 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py | file-level: false-positive-not-fixed (same file, other rule) |
| 625 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/distro/distro.py | distro.py:442 | false-positive-not-fixed (exact) |
| 626 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 627 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 628 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1714 | true-capability-expected (exact) |
| 629 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pkg_resources/__init__.py | __init__.py:1725 | true-capability-expected (exact) |
| 630 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 631 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 632 | info | src-eval-call | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 633 | info | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:91 | false-positive-fixed (exact) |
| 634 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/formatters/__init__.py | __init__.py:103 | true-capability-expected (exact) |
| 635 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 636 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py | file-level: true-capability-expected (same file, other rule) |
| 637 | info | src-shell-eval | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:144 | file-level: true-capability-expected (same file, other rule) |
| 638 | high | src-py-eval-exec | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/__init__.py | __init__.py:154 | true-capability-expected (exact) |
| 639 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 640 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py | file-level: false-positive-not-fixed (same file, other rule) |
| 641 | high | behavior-silent-persistence | python/lib/python3.15/site-packages/pip/_vendor/pygments/lexers/_mapping.py | _mapping.py:515 | false-positive-not-fixed (exact) |
| 642 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 643 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | file-level: true-capability-expected (same file, other rule) |
| 644 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:39 | file-level: true-capability-expected (same file, other rule) |
| 645 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py:48 | file-level: true-capability-expected (same file, other rule) |
| 646 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/sessions.py | sessions.py | true-capability-expected (exact) |
| 647 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 648 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | file-level: true-capability-expected (same file, other rule) |
| 649 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py:39 | file-level: true-capability-expected (same file, other rule) |
| 650 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/requests/utils.py | utils.py | true-capability-expected (exact) |
| 651 | info | source-lane-notice | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 652 | info | source-language | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | file-level: true-capability-expected (same file, other rule) |
| 653 | info | src-dynamic-import | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py:58 | file-level: true-capability-expected (same file, other rule) |
| 654 | high | behavior-covert-exfiltration | python/lib/python3.15/site-packages/pip/_vendor/urllib3/util/ssl_.py | ssl_.py | true-capability-expected (exact) |
| 655 | info | source-lane-notice | python/lib/python3.15/site.py | site.py | unclassified |
| 656 | info | source-language | python/lib/python3.15/site.py | site.py | unclassified |
| 657 | info | src-py-eval-exec | python/lib/python3.15/site.py | site.py:503 | unclassified |
| 658 | high | src-py-eval-exec | python/lib/python3.15/site.py | site.py:539 | unclassified |
| 659 | info | source-lane-notice | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 660 | info | source-language | python/lib/python3.15/subprocess.py | subprocess.py | unclassified |
| 661 | info | src-dynamic-import | python/lib/python3.15/subprocess.py | subprocess.py:82 | unclassified |
| 662 | info | src-py-eval-exec | python/lib/python3.15/subprocess.py | subprocess.py:824 | unclassified |
| 663 | high | src-py-subprocess-shell-alias | python/lib/python3.15/subprocess.py | subprocess.py:792 | unclassified |
| 664 | info | source-lane-notice | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 665 | info | source-language | python/lib/python3.15/timeit.py | timeit.py | unclassified |
| 666 | high | src-py-eval-exec | python/lib/python3.15/timeit.py | timeit.py:105 | unclassified |
| 667 | info | source-lane-notice | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 668 | info | source-language | python/lib/python3.15/tkinter/__init__.py | __init__.py | unclassified |
| 669 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2638 | unclassified |
| 670 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2643 | unclassified |
| 671 | high | src-py-eval-exec | python/lib/python3.15/tkinter/__init__.py | __init__.py:2648 | unclassified |
| 672 | info | source-lane-notice | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 673 | info | source-language | python/lib/python3.15/tkinter/ttk.py | ttk.py | unclassified |
| 674 | info | src-eval-call | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 675 | high | src-py-eval-exec | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 676 | info | src-perl-eval-string | python/lib/python3.15/tkinter/ttk.py | ttk.py:502 | unclassified |
| 677 | high | src-py-eval-exec | python/lib/python3.15/trace.py | trace.py:453 | unclassified |
| 678 | high | src-py-pickle-loads | python/lib/python3.15/trace.py | trace.py:173 | unclassified |
| 679 | critical | source-composite-critical | python/lib/python3.15/trace.py | trace.py | unclassified |
| 680 | info | source-lane-notice | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 681 | info | source-language | python/lib/python3.15/tracemalloc.py | tracemalloc.py | file-level: true-capability-expected (same file, other rule) |
| 682 | high | src-py-pickle-loads | python/lib/python3.15/tracemalloc.py | tracemalloc.py:439 | true-capability-expected (exact) |
| 683 | info | source-lane-notice | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 684 | info | source-language | python/lib/python3.15/turtle.py | turtle.py | unclassified |
| 685 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 686 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 687 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 688 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 689 | info | src-eval-call | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 690 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1419 | unclassified |
| 691 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1451 | unclassified |
| 692 | medium | behavior-remote-activation | python/lib/python3.15/turtle.py | turtle.py:1472 | unclassified |
| 693 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:122 | unclassified |
| 694 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:268 | unclassified |
| 695 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3946 | unclassified |
| 696 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3949 | unclassified |
| 697 | info | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3976 | unclassified |
| 698 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:3977 | unclassified |
| 699 | high | src-py-eval-exec | python/lib/python3.15/turtle.py | turtle.py:4080 | unclassified |
| 700 | info | source-lane-notice | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 701 | info | source-language | python/lib/python3.15/unittest/mock.py | mock.py | unclassified |
| 702 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:206 | unclassified |
| 703 | high | src-py-eval-exec | python/lib/python3.15/unittest/mock.py | mock.py:227 | unclassified |
| 704 | info | source-lane-notice | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 705 | info | source-language | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 706 | high | behavior-covert-exfiltration | python/lib/python3.15/urllib/request.py | request.py | unclassified |
| 707 | info | source-lane-notice | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 708 | info | source-language | python/lib/python3.15/webbrowser.py | webbrowser.py | unclassified |
| 709 | high | src-py-os-system | python/lib/python3.15/webbrowser.py | webbrowser.py:738 | unclassified |
| 710 | info | behavior-silent-persistence | python/lib/python3.15/webbrowser.py | webbrowser.py:537 | unclassified |
| 711 | info | source-lane-notice | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 712 | info | source-language | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 713 | high | behavior-covert-exfiltration | python/lib/python3.15/wsgiref/handlers.py | handlers.py | unclassified |
| 714 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolCreateObjCmd -> strcpy @ 00111d47 | unclassified |
| 715 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | NewThread -> strcpy @ 001090f7 | unclassified |
| 716 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | Thread_Init -> strcat @ 00109cc0 | unclassified |
| 717 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | Thread_Init -> strcat @ 00109ce1 | unclassified |
| 718 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00113a86 | unclassified |
| 719 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00113d4d | unclassified |
| 720 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00113d81 | unclassified |
| 721 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 00113dd5 | unclassified |
| 722 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 001141d1 | unclassified |
| 723 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 001141fc | unclassified |
| 724 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy @ 0011423e | unclassified |
| 725 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvKeylgetObjCmd -> strcpy @ 001163a2 | unclassified |
| 726 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | ThreadErrorProcObjCmd -> strcpy @ 00106bb9 | unclassified |
| 727 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRepShared -> strcpy @ 0011605b | unclassified |
| 728 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRep -> strcpy @ 00115df5 | unclassified |
| 729 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvKeyldelObjCmd -> strcpy @ 001163a2 | unclassified |
| 730 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvKeylsetObjCmd -> strcpy @ 001163a2 | unclassified |
| 731 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvArrayObjCmd -> strcpy @ 0010d097 | unclassified |
| 732 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvArrayObjCmd -> strcpy @ 0010d147 | unclassified |
| 733 | high | sink-reachability | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolPostObjCmd -> strcpy @ 0011267d | unclassified |
| 734 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | ThreadErrorProcObjCmd -> strcpy | unclassified |
| 735 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | NewThread -> strcpy | unclassified |
| 736 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SvArrayObjCmd -> strcpy | unclassified |
| 737 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolCreateObjCmd -> strcpy | unclassified |
| 738 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolPostObjCmd -> strcpy | unclassified |
| 739 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolWorker -> strcpy | unclassified |
| 740 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | TpoolEval -> strcpy | unclassified |
| 741 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | SetKeyedListFromAny -> strcpy | unclassified |
| 742 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRep -> strcpy | unclassified |
| 743 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | DupKeyedListInternalRepShared -> strcpy | unclassified |
| 744 | medium | unbounded-copy-call | python/lib/thread3.0.6/libtcl9thread3.0.6.so | Sv_RegisterCommand -> strcat | unclassified |
| 745 | info | library-identification-status | python/lib/thread3.0.6/libtcl9thread3.0.6.so | (whole file) | unclassified |
| 746 | info | static-analysis-limited | python/lib/thread3.0.6/libtcl9thread3.0.6.so | (whole file) | unclassified |
