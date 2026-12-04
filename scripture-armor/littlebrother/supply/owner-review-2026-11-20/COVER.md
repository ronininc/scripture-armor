# Scripture Armor 1.2.5 — ack draft set (2026-11-20)

One signature: `node littlebrother/supply/owner-ack.mjs sign-batch --dir littlebrother/supply/owner-review-2026-11-20 --private <owner key> --by NAME --statement TEXT`. The signing key's fingerprint is printed and must equal the pinned 47dd256c…cadf, or nothing is signed.

## Criticals NEW against the prior record (flagged)

- **exiftool: Image-ExifTool-13.64/lib/Image/ExifTool/BuildTagLookup.pm** (prior record 2026-11-17T11:40:49.220Z)

## Node coverage change

COVERAGE CHANGE, signed knowingly: the FAT-quarantined Run 1 (16:19 MST) scanned 4,744 files; the relaunch on the corrected definition (05def5e) scans the 1,198-file plan the normal-disk definition always used. Three Run 1 warnings fall out because their files are no longer scanned: lib/node_modules/npm/README.md, lib/node_modules/npm/node_modules/@npmcli/arborist/README.md, lib/node_modules/npm/node_modules/libnpmexec/package.json (non-executable docs/data, scanned in Run 1 only because the FAT card made every file look executable).

## Drafted (ack + admission)

- Run 1 node: 165 findings, 0 criticals, 0 named exceptions
- Run 2 python-runtime: 952 findings, 5 criticals, 0 named exceptions
- Run 2 exiftool: 358 findings, 3 criticals, 8 named exceptions
- Run 2 httpx: 8 findings, 0 criticals, 0 named exceptions
- Run 2 katana: 8 findings, 0 criticals, 0 named exceptions
- Run 2 subfinder: 8 findings, 0 criticals, 0 named exceptions
- Run 2 yara: 120 findings, 0 criticals, 37 named exceptions
- Run 3 clamav: 962 findings, 0 criticals, 0 named exceptions
- Run 4 dalfox: licence admission draft only

## Refused (outcome, not in this set)

- Run 3 ffuf: REFUSED ffuf (chain continues): provenance — publisher signs (openpgp) but the signature was not verified (unknown-signer) | scans {"not-applicable":1,"warn":1} | fixture exceptions 0 | {"tool":"ffuf","gate":"quarantined","scans":{"not-applicable":1,"warn":1},"checksum":"verified","signatures":["gh-attestation:none-published","openpgp:unknown-signer"]}
- Run 3 john: REFUSED john (chain continues): provenance — checksum not-verified: artifact signature weak-hash-rejected ; publisher signs (openpgp) but the signature was not verified (weak-hash-rejected) | scans {"not-applicable":661,"pass":1214,"warn":15,"critical":1,"executable-not-analysed":1} | fixture exceptions 0 | ALSO non-analysed outside the rulings (noted, tool refused regardless): john-1.9.0-jumbo-1/src/packaging/com.openwall.John.desktop: executable-not-analysed | {"tool":"john","gate":"quarantined","scans":{"not-applicable":661,"pass":1214,"warn":15,"critical":1,"executable-not-analysed":1},"checksum":"not-verified","signatures":["openpgp:weak-hash-rejected"]}

## Deferred (outcome, not in this set)

- Run 2 nuclei: DEFERRED nuclei (chain continues): this host cannot finish the analysis — nuclei: out-of-memory: the analysis JVM ran out of heap (max heap 5G) on a 130.5 MB binary — needs a larger host; no streaming method exists in the repo | scans {"not-applicable":1,"unscanned-engine-error":1} | {"tool":"nuclei","gate":"quarantined","scans":{"not-applicable":1,"unscanned-engine-error":1},"checksum":"verified","signatures":["gh-attestation:none-published"]}

## Stopped / not run

- none
