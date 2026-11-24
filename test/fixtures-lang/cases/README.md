# Planted payloads used by the daemon suites

Each file here is a deliberate bad pattern that a test needs on disk. They
live here, not as strings inside the suites, so the scanner's fixture
allowlist (path + exact content hash, `scan.mjs`) covers them and the suites
themselves stay clean.

| File | Used by | What the test needs from it |
|---|---|---|
| `warn-subject.b64` | `run-tests-v2-airlock` | base64 bytes decoded into a source file that scans as `warn` |
| `tier1-fixture.b64` | `run-tests-v2-cell` | base64 bytes decoded into a tier-1 subject that runs to completion |
| `keywordless-python.b64` | `run-tests-v2-phase4` | base64 bytes decoded into keyword-less Python that composes to critical |
| `subprocess-shell.b64` | `run-tests-v2-phase4` | base64 bytes decoded into a bare shell-enabled subprocess fixture |

Do not edit a file here without re-running the suite that uses it: the tests
depend on the exact verdict each one produces.
