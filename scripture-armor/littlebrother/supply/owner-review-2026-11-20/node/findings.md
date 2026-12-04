# node 26.13.1 (darwin-arm64) — Run 1

Verdict: PASS node: gate quarantined releasable true scans {"not-applicable":1,"warn":13,"pass":1184} findings-to-ack 165 | {"tool":"node","gate":"quarantined","scans":{"not-applicable":1,"warn":13,"pass":1184},"checksum":"verified","signatures":["openpgp:verified"]}

Artifact sha256 af6202f5370a3a5209e85dc543758dfd9f44c8726626a236730cd603a67a8559; checksum verified; signatures openpgp:verified

Findings to acknowledge: 165. Gate: quarantined, releasable true.

## Coverage note

COVERAGE CHANGE, signed knowingly: the FAT-quarantined Run 1 (16:19 MST) scanned 4,744 files; the relaunch on the corrected definition (05def5e) scans the 1,198-file plan the normal-disk definition always used. Three Run 1 warnings fall out because their files are no longer scanned: lib/node_modules/npm/README.md, lib/node_modules/npm/node_modules/@npmcli/arborist/README.md, lib/node_modules/npm/node_modules/libnpmexec/package.json (non-executable docs/data, scanned in Run 1 only because the FAT card made every file look executable).

## Criticals (0), each named


## Named exceptions (0), each listed


## Licence

Proposal carried over from the Nov 18 review (same artifact bytes): MIT — needs-owner-decision. Signing admission.UNSIGNED.json records redistribution 'yes' with that evidence.
