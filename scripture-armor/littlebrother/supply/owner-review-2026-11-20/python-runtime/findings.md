# python-runtime 3.15.2+20261110 (darwin-arm64) — Run 2

Verdict: PASS python-runtime: gate quarantined releasable true scans {"not-applicable":1,"pass":1081,"warn":84,"critical":5} checksum verified sigs gh-attestation:verified findings-to-ack 952 fixture exceptions 0 criticals 5 (new vs record 0) | {"tool":"python-runtime","gate":"quarantined","scans":{"not-applicable":1,"pass":1081,"warn":84,"critical":5},"checksum":"verified","signatures":["gh-attestation:verified"]}

Artifact sha256 7e58607647b5b4832092a339ff1c55eeeccee128221232509b8fc8d27957065e; checksum verified; signatures gh-attestation:verified

Findings to acknowledge: 952. Gate: quarantined, releasable true.

## Criticals (5), each named

- **python/lib/libtcl9.0.dylib**: sink-reachability @ Tcl_OpenCommandChannel -> execvp @ 0014e2c4
- **python/lib/python3.15/_pyrepl/pager.py**: source-composite-critical @ pager.py
- **python/lib/python3.15/profiling/sampling/_vendor/d3/7.8.5/d3.min.js**: source-composite-critical @ d3.min.js
- **python/lib/python3.15/pydoc.py**: source-composite-critical @ pydoc.py
- **python/lib/python3.15/trace.py**: source-composite-critical @ trace.py

## Named exceptions (0), each listed


## Licence

Proposal carried over from the Nov 18 review (same artifact bytes): PSF-2.0 — needs-owner-decision. Signing admission.UNSIGNED.json records redistribution 'yes' with that evidence.
