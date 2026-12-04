# exiftool 13.64 (darwin-arm64) — Run 2

Verdict: PASS exiftool: gate quarantined releasable true scans {"not-applicable":854,"pass":362,"critical":3,"warn":22,"executable-not-analysed":8} checksum verified sigs publisher-signature:none-published findings-to-ack 358 fixture exceptions 8 criticals 3 (new vs record 1) | {"tool":"exiftool","gate":"quarantined","scans":{"not-applicable":854,"pass":362,"critical":3,"warn":22,"executable-not-analysed":8},"checksum":"verified","signatures":["publisher-signature:none-published"]}

Artifact sha256 dcb9f6be1f6705ee826a92d1522e3fec1d0b3749cdc061b03c46873d5fe204fc; checksum verified; signatures publisher-signature:none-published

Findings to acknowledge: 358. Gate: quarantined, releasable true.

## Criticals (3), each named

- **Image-ExifTool-13.64/exiftool**: source-composite-critical @ exiftool
- **Image-ExifTool-13.64/lib/Image/ExifTool/BuildTagLookup.pm** — NEW vs the prior record: source-composite-critical @ BuildTagLookup.pm
- **Image-ExifTool-13.64/lib/Image/ExifTool.pm**: source-composite-critical @ ExifTool.pm

## Named exceptions (8), each listed

- fixture-exception: Image-ExifTool-13.64/t/images/FLIF.flif — fixture tree; content classes as data; executable by mode bits only
- fixture-exception: Image-ExifTool-13.64/t/images/JXL2.jxl — fixture tree; content classes as data; executable by mode bits only
- fixture-exception: Image-ExifTool-13.64/t/images/LNK.lnk — fixture tree; content classes as data; executable by mode bits only
- fixture-exception: Image-ExifTool-13.64/t/images/MP3.mp3 — fixture tree; content classes as data; executable by mode bits only
- fixture-exception: Image-ExifTool-13.64/t/images/MacOS.macos — fixture tree; content classes as data; executable by mode bits only
- fixture-exception: Image-ExifTool-13.64/t/images/RIFF.wav — fixture tree; content classes as data; executable by mode bits only
- fixture-exception: Image-ExifTool-13.64/t/images/WPG.wpg — fixture tree; content classes as data; executable by mode bits only
- fixture-exception: Image-ExifTool-13.64/t/images/ZIP.rar — fixture tree; content classes as data; executable by mode bits only

## Licence

Proposal carried over from the Nov 18 review (same artifact bytes): Artistic-1.0-Perl OR GPL-1.0-or-later — needs-owner-decision. Signing admission.UNSIGNED.json records redistribution 'yes' with that evidence.
