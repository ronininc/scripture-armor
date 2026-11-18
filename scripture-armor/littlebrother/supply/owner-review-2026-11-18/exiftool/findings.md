# exiftool 13.64 (darwin-arm64) — every finding the acknowledgement covers

Artifact sha256 `dcb9f6be1f6705ee826a92d1522e3fec1d0b3749cdc061b03c46873d5fe204fc`. 311 row(s): critical 7, high 265, medium 1, info 28, gate 10. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).

| # | Severity | Rule | File | Location | Class (match) |
|---|---|---|---|---|---|
| 1 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/config_files/frameCount.config | (whole file) | unclassified |
| 2 | high | src-eval-call | Image-ExifTool-13.64/exiftool | exiftool:6217 | false-positive-not-fixed (exact) |
| 3 | high | src-shell-download | Image-ExifTool-13.64/exiftool | exiftool:8117 | false-positive-not-fixed (exact) |
| 4 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:27 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 5 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:433 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 6 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:435 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 7 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:595 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 8 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:612 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 9 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:799 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 10 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:802 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 11 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:1099 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 12 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:1317 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 13 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:1318 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 14 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:1458 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 15 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:1895 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 16 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:2219 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 17 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:2220 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 18 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:3579 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 19 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4063 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 20 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4072 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 21 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4136 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 22 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4160 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 23 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4225 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 24 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4319 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 25 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4451 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 26 | high | src-shell-eval | Image-ExifTool-13.64/exiftool | exiftool:4519 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 27 | high | src-py-eval-exec | Image-ExifTool-13.64/exiftool | exiftool:6217 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 28 | critical | source-composite-critical | Image-ExifTool-13.64/exiftool | exiftool | false-positive-not-fixed (exact) |
| 29 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/BuildTagLookup.pm | BuildTagLookup.pm | file-level: true-capability-expected (same file, other rule) |
| 30 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/BuildTagLookup.pm | BuildTagLookup.pm:1369 | file-level: true-capability-expected (same file, other rule) |
| 31 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/BuildTagLookup.pm | BuildTagLookup.pm:2208 | file-level: true-capability-expected (same file, other rule) |
| 32 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/Canon.pm | Canon.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 33 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Canon.pm | Canon.pm:11748 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 34 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Canon.pm | Canon.pm:11749 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 35 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/CanonCustom.pm | CanonCustom.pm | file-level: true-capability-expected (same file, other rule) |
| 36 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonCustom.pm | CanonCustom.pm:1405 | file-level: true-capability-expected (same file, other rule) |
| 37 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonCustom.pm | CanonCustom.pm:1406 | file-level: true-capability-expected (same file, other rule) |
| 38 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonCustom.pm | CanonCustom.pm:1431 | file-level: true-capability-expected (same file, other rule) |
| 39 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonCustom.pm | CanonCustom.pm:1432 | file-level: true-capability-expected (same file, other rule) |
| 40 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonCustom.pm | CanonCustom.pm:1433 | file-level: true-capability-expected (same file, other rule) |
| 41 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonCustom.pm | CanonCustom.pm:1434 | file-level: true-capability-expected (same file, other rule) |
| 42 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/CanonRaw.pm | CanonRaw.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 43 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonRaw.pm | CanonRaw.pm:776 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 44 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonRaw.pm | CanonRaw.pm:777 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 45 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonRaw.pm | CanonRaw.pm:791 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 46 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/CanonRaw.pm | CanonRaw.pm:792 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 47 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/Charset.pm | Charset.pm | unclassified |
| 48 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Charset.pm | Charset.pm:106 | unclassified |
| 49 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/DICOM.pm | DICOM.pm | file-level: false-positive-fixed (same file, other rule) |
| 50 | high | behavior-silent-persistence | Image-ExifTool-13.64/lib/Image/ExifTool/DICOM.pm | DICOM.pm:573 | false-positive-fixed (exact) |
| 51 | high | behavior-silent-persistence | Image-ExifTool-13.64/lib/Image/ExifTool/DICOM.pm | DICOM.pm:2665 | false-positive-fixed (exact) |
| 52 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/DNG.pm | DNG.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 53 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/DNG.pm | DNG.pm:414 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 54 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/DNG.pm | DNG.pm:415 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 55 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/DNG.pm | DNG.pm:425 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 56 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/DNG.pm | DNG.pm:426 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 57 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:6957 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 58 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7004 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 59 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:6535 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 60 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:6536 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 61 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:6631 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 62 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:6632 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 63 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:6956 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 64 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7003 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 65 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7008 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 66 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7009 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 67 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7082 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 68 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7084 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 69 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7157 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 70 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7158 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 71 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7164 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 72 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7165 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 73 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:6957 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 74 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm:7004 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 75 | critical | source-composite-critical | Image-ExifTool-13.64/lib/Image/ExifTool/Exif.pm | Exif.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 76 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/FLIF.pm | FLIF.pm | unclassified |
| 77 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/FLIF.pm | FLIF.pm:226 | unclassified |
| 78 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/Font.pm | Font.pm | unclassified |
| 79 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Font.pm | Font.pm:702 | unclassified |
| 80 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/Geotag.pm | Geotag.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 81 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Geotag.pm | Geotag.pm:1496 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 82 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Geotag.pm | Geotag.pm:1497 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 83 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/ICC_Profile.pm | ICC_Profile.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 84 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/ICC_Profile.pm | ICC_Profile.pm:1399 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 85 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/ICC_Profile.pm | ICC_Profile.pm:1400 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 86 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:1242 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 87 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:940 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 88 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:1241 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 89 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:1291 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 90 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:1426 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 91 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:1433 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 92 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:1466 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 93 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm:1242 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 94 | critical | source-composite-critical | Image-ExifTool-13.64/lib/Image/ExifTool/Jpeg2000.pm | Jpeg2000.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 95 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/MIE.pm | MIE.pm | unclassified |
| 96 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/MIE.pm | MIE.pm:821 | unclassified |
| 97 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/MIE.pm | MIE.pm:1133 | unclassified |
| 98 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1525 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 99 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1532 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 100 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1561 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 101 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1524 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 102 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1531 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 103 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1560 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 104 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1525 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 105 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1532 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 106 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm:1561 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 107 | critical | source-composite-critical | Image-ExifTool-13.64/lib/Image/ExifTool/MakerNotes.pm | MakerNotes.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 108 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/PDF.pm | PDF.pm | unclassified |
| 109 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/PDF.pm | PDF.pm:1612 | unclassified |
| 110 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/PICT.pm | PICT.pm | file-level: true-capability-expected (same file, other rule) |
| 111 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/PICT.pm | PICT.pm:1050 | file-level: true-capability-expected (same file, other rule) |
| 112 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/PICT.pm | PICT.pm:1062 | file-level: true-capability-expected (same file, other rule) |
| 113 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/Photoshop.pm | Photoshop.pm | unclassified |
| 114 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Photoshop.pm | Photoshop.pm:288 | unclassified |
| 115 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/QuickTime.pm | QuickTime.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 116 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/QuickTime.pm | QuickTime.pm:9515 | false-positive-fixed (exact) |
| 117 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/QuickTime.pm | QuickTime.pm:10492 | false-positive-fixed (exact) |
| 118 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/README | README | file-level: false-positive-not-fixed (same file, other rule) |
| 119 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/README | README:858 | false-positive-not-fixed (exact) |
| 120 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/RIFF.pm | RIFF.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 121 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/RIFF.pm | RIFF.pm:1820 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 122 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/RIFF.pm | RIFF.pm:1821 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 123 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl | file-level: true-capability-expected (same file, other rule) |
| 124 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl:37 | file-level: true-capability-expected (same file, other rule) |
| 125 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl:45 | file-level: true-capability-expected (same file, other rule) |
| 126 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl:46 | file-level: true-capability-expected (same file, other rule) |
| 127 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl:53 | file-level: true-capability-expected (same file, other rule) |
| 128 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl:54 | file-level: true-capability-expected (same file, other rule) |
| 129 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl:358 | file-level: true-capability-expected (same file, other rule) |
| 130 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Shift.pl | Shift.pl:400 | file-level: true-capability-expected (same file, other rule) |
| 131 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/TagInfoXML.pm | TagInfoXML.pm | unclassified |
| 132 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/TagInfoXML.pm | TagInfoXML.pm:691 | unclassified |
| 133 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/TagLookup.pm | TagLookup.pm | unclassified |
| 134 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/TagLookup.pm | TagLookup.pm:14154 | unclassified |
| 135 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm | Validate.pm:611 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 136 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm | Validate.pm:352 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 137 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm | Validate.pm:353 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 138 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm | Validate.pm:611 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 139 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm | Validate.pm:612 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 140 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm | Validate.pm:611 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 141 | critical | source-composite-critical | Image-ExifTool-13.64/lib/Image/ExifTool/Validate.pm | Validate.pm | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 142 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/WriteCanonRaw.pl | WriteCanonRaw.pl | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 143 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteCanonRaw.pl | WriteCanonRaw.pl:401 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 144 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteCanonRaw.pl | WriteCanonRaw.pl:402 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 145 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteCanonRaw.pl | WriteCanonRaw.pl:414 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 146 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteCanonRaw.pl | WriteCanonRaw.pl:415 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 147 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 148 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:850 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 149 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:851 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 150 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:894 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 151 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:895 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 152 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1156 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 153 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1533 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 154 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1534 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 155 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1657 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 156 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1658 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 157 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1669 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 158 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1670 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 159 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1783 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 160 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1784 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 161 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1791 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 162 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1792 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 163 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1964 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 164 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:1965 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 165 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:2396 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 166 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteExif.pl | WriteExif.pl:2397 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 167 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/WriteIPTC.pl | WriteIPTC.pl | unclassified |
| 168 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteIPTC.pl | WriteIPTC.pl:243 | unclassified |
| 169 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/WritePNG.pl | WritePNG.pl | unclassified |
| 170 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WritePNG.pl | WritePNG.pl:71 | unclassified |
| 171 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/WriteQuickTime.pl | WriteQuickTime.pl | file-level: true-capability-expected (same file, other rule) |
| 172 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteQuickTime.pl | WriteQuickTime.pl:555 | file-level: true-capability-expected (same file, other rule) |
| 173 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteQuickTime.pl | WriteQuickTime.pl:760 | file-level: true-capability-expected (same file, other rule) |
| 174 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteQuickTime.pl | WriteQuickTime.pl:1346 | file-level: true-capability-expected (same file, other rule) |
| 175 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/WriteQuickTime.pl | WriteQuickTime.pl:1941 | file-level: true-capability-expected (same file, other rule) |
| 176 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7395 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 177 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:702 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 178 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:939 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 179 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:940 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 180 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1169 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 181 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1170 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 182 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1171 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 183 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1594 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 184 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1771 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 185 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1772 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 186 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1965 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 187 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:1966 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 188 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2095 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 189 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2207 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 190 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2214 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 191 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2216 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 192 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2224 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 193 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2226 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 194 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2351 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 195 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2612 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 196 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2782 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 197 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2935 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 198 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2995 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 199 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:2996 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 200 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3051 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 201 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3057 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 202 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3058 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 203 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3373 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 204 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3382 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 205 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3383 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 206 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3391 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 207 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3392 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 208 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3561 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 209 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3568 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 210 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3698 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 211 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3699 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 212 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3719 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 213 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:3720 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 214 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:4408 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 215 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:5063 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 216 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:5091 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 217 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:5098 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 218 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:6996 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 219 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7023 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 220 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7053 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 221 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7063 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 222 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7065 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 223 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7069 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 224 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7108 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 225 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7260 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 226 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7261 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 227 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7394 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 228 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl:7395 | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 229 | critical | source-composite-critical | Image-ExifTool-13.64/lib/Image/ExifTool/Writer.pl | Writer.pl | file-level: true-capability-expected + false-positive-fixed (same file, other rule) |
| 230 | info | source-lane-notice | Image-ExifTool-13.64/lib/Image/ExifTool/ZIP.pm | ZIP.pm | unclassified |
| 231 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/ZIP.pm | ZIP.pm:537 | unclassified |
| 232 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool/ZIP.pm | ZIP.pm:568 | unclassified |
| 233 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10181 | false-positive-not-fixed (exact) |
| 234 | high | src-eval-call | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10189 | false-positive-not-fixed (exact) |
| 235 | medium | src-dynamic-import | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4827 | false-positive-not-fixed (exact) |
| 236 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2463 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 237 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2612 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 238 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2675 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 239 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2680 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 240 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2705 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 241 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2790 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 242 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2842 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 243 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2854 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 244 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2858 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 245 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2860 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 246 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2914 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 247 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2918 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 248 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2920 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 249 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2937 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 250 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:2939 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 251 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:3659 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 252 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:3665 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 253 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:3666 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 254 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4885 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 255 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4895 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 256 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4902 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 257 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4907 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 258 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4909 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 259 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4911 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 260 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4934 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 261 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4939 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 262 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4959 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 263 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:4960 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 264 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:5042 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 265 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:5044 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 266 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:5048 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 267 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:5131 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 268 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:5584 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 269 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:5632 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 270 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:5636 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 271 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:6518 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 272 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:6519 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 273 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:6635 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 274 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:6676 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 275 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:6682 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 276 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9016 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 277 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9227 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 278 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9436 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 279 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9437 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 280 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9450 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 281 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9451 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 282 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9556 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 283 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9558 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 284 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:9559 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 285 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10041 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 286 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10042 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 287 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10111 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 288 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10112 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 289 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10179 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 290 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10188 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 291 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10213 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 292 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10214 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 293 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10264 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 294 | high | src-shell-eval | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10278 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 295 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10181 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 296 | high | src-py-eval-exec | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm:10189 | file-level: false-positive-not-fixed + true-capability-expected (same file, other rule) |
| 297 | critical | source-composite-critical | Image-ExifTool-13.64/lib/Image/ExifTool.pm | ExifTool.pm | false-positive-not-fixed (exact) |
| 298 | info | source-lane-notice | Image-ExifTool-13.64/t/TestLib.pm | TestLib.pm | unclassified |
| 299 | high | src-shell-eval | Image-ExifTool-13.64/t/TestLib.pm | TestLib.pm:96 | unclassified |
| 300 | high | src-shell-eval | Image-ExifTool-13.64/t/TestLib.pm | TestLib.pm:101 | unclassified |
| 301 | high | src-shell-eval | Image-ExifTool-13.64/t/TestLib.pm | TestLib.pm:166 | unclassified |
| 302 | high | src-shell-eval | Image-ExifTool-13.64/t/TestLib.pm | TestLib.pm:186 | unclassified |
| 303 | gate | verdict:unscanned-engine-error | Image-ExifTool-13.64/t/images/EXE.a | (whole file) | gate-fact-not-a-behaviour (exact) |
| 304 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/FLIF.flif | (whole file) | gate-fact-not-a-behaviour (exact) |
| 305 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/JXL2.jxl | (whole file) | gate-fact-not-a-behaviour (exact) |
| 306 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/LNK.lnk | (whole file) | gate-fact-not-a-behaviour (exact) |
| 307 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/MP3.mp3 | (whole file) | gate-fact-not-a-behaviour (exact) |
| 308 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/MacOS.macos | (whole file) | gate-fact-not-a-behaviour (exact) |
| 309 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/RIFF.wav | (whole file) | gate-fact-not-a-behaviour (exact) |
| 310 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/WPG.wpg | (whole file) | gate-fact-not-a-behaviour (exact) |
| 311 | gate | verdict:executable-not-analysed | Image-ExifTool-13.64/t/images/ZIP.rar | (whole file) | gate-fact-not-a-behaviour (exact) |
