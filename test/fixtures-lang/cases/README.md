# Planted payloads used by the daemon suites

Each file here is a deliberate bad pattern that a test needs on disk. They
live here, not as strings inside the suites, so the scanner's fixture
allowlist (path + exact content hash, `scan.mjs`) covers them and the suites
themselves stay clean.

| File | Used by | What the test needs from it |
|---|---|---|
| `warn-subject.mjs` | `run-tests-v2-airlock` | a source file that scans as `warn` (one dynamic-code pattern) |
| `tier1-fixture.mjs` | `run-tests-v2-cell` | a tier-1 (`warn`/high) subject that still runs to completion |
| `keywordless-python.txt` | `run-tests-v2-phase4` | Python with no keyword to sniff: eval + os.system composes to critical |
| `subprocess-shell.py` | `run-tests-v2-phase4` | bare `shell=True`: crosses as `warn`, never `pass` |

Do not edit a file here without re-running the suite that uses it: the tests
depend on the exact verdict each one produces.
