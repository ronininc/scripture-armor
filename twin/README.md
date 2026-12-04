# LOCAL TWIN — NOT A NIST ISSUANCE

# Test-apparatus digital twin — re-run guide

Rebuilds NIST's ACVP server and the FIPS 140-3 self-test battery locally and
runs them against the Node/OpenSSL PQ stack. See `TWIN-REPORT.md` for the
numbers, the fidelity statement, and the exact claim wording supported.

## Prerequisites

- Node 24 (OpenSSL 3.5.x) — `node --version`.
- The pinned ACVP-Server checkout at `../acvp-repo` (HEAD
  `975de31eb83d87039ec88934fdc47d8c312b892d`; git-ignored, provenance in
  `acvp/out/session-summary.json`).
- `../.venv-ref` with `dilithium-py` and `kyber-py` (reference
  implementations for fresh-vector expected values; git-ignored).

## Run everything

```bash
cd ~/workspace/scripture-armor-tests
.venv-ref/bin/python twin/acvp/ref-generate.py   # regenerate fresh vector sets
cd twin && node run-all.mjs                      # both apparatuses + summary.json
```

## Run one apparatus

```bash
node twin/acvp/session.mjs          # Twin 1: replay census (asserted) + fresh session
node twin/fips/fips-selftest.mjs all  # Twin 2: seal + battery + error-state demos
```

Exit codes: Twin 1 exits non-zero if the replay census differs from
534/534/0/1,236. Twin 2 exits 3 when the battery ends in ERROR state, 4 if
an error-state demo fails to fail closed.
