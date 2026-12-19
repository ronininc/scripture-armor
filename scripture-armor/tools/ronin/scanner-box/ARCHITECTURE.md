# Ronin isolation scanner box (Scripture Armor 1.3.0)

**Rule (owner, 2026-12-09):** Ronin detectors and scanners attack *only* files inside an
isolation box, and the box boundary is wrapped in post-quantum crypto so nothing escapes.
The host is never the target.

## How a run works
1. **Box root** — fresh `ronin-box-*` folder in the OS temp dir, mode 0700:
   `in/` (sealed samples, read-only), `work/` (the only writable place), `out/` (sealed result only), `keys/`.
2. **PQC seal on the boundary** — two ephemeral Scripture Armor v4 identities per run (host, box).
   Samples are sealed host→box; the result is sealed box→host. Primitives (unchanged shipped code,
   `armor.mjs` + `pqc-wrap.mjs`): **X25519 + ML-KEM-768** hybrid key establishment,
   **ChaCha20-Poly1305** AEAD, frames **dual-signed Ed25519 + ML-DSA-65**. The host accepts a result
   only if it is addressed to the host identity and signed by the pinned box identity; a tampered,
   stripped or classical-only envelope is refused. Plaintext samples exist only inside `work/`.
3. **OS confinement (the actual wall)** — the worker runs under a deny-default macOS seatbelt profile:
   no network at all; reads limited to the box, the Node runtime and its linked libraries, and the Ronin
   source; home secrets (`~/.ssh`, `~/.aws`, Keychains, Armor identity…) explicitly unreadable; writes
   limited to `work/` and `out/`; exec limited to the Node binary. PQC protects integrity and
   confidentiality across the boundary; the seatbelt is what stops escape.
4. **Escape detection (independent of the box's own report)** — a host canary folder outside the box and
   the Ronin source tree are fingerprinted before/after (any change → critical `box-escape-*`, result
   refused); anything in `out/` other than the sealed result → `box-unsealed-egress`, discarded unread;
   each write/connect refused by the in-box guard or the OS → `box-escape-attempt-blocked`.
5. **Teardown** — the box root is deleted. **Fails closed**: no seatbelt (non-macOS), running as root,
   or no ML-KEM/ML-DSA runtime → nothing is attacked.

Threat model note: the box key lives inside the box so the worker can open samples; the seal protects
samples at rest on the host and the result in transit from tampering by anything outside the box. It is
not a defense against Ronin's own module code — modules are readable Ronin-authored source.

## Modules (all read-only over boxed files; `node box-cli.mjs --module <id>`)
| id | replaces | ATT&CK |
|---|---|---|
| persistence (active probe: are boxed persistence dirs writable) | Atomic Red Team | T1543, T1053.003, T1037.002, T1546.004, T1137, T1546.014 |
| credential-stores (reports location/exposure, never secret values) | Atomic Red Team | T1552.001/.004, T1555 |
| evidence-tampering | Atomic Red Team | T1070.002/.003, T1562.001/.012 |
| lolbin-download | Atomic Red Team | T1105, T1218, T1059.*, T1140, T1553.001 |
| privilege-surface | Atomic Red Team | T1548.001/.004, T1574.007 |
| minidump (valid + intentionally-corrupted MDMP, LSASS module list) | Nanodump | T1003.001 |
| dotnet-deserialization | ysoserial.net | T1190 |

Detection tables live in `attack-surface-rules.json` (data). Default targets are the synthetic fixtures
in `fixtures.json` / `fixtures.mjs`; `--sample <path>` places authorized host files *into* the box.
Arsenal runner processes (third-party tools) are macOS-only. They run under
`arsenal-runner.mjs` `sandboxProfile`, a deny-default seatbelt: no network for
probes; a URL target may use TCP 80/443 and UDP 53 only toward addresses the
runner has already accepted; a host target may use UDP 500 (ike-scan) and UDP
161 (onesixtyone) toward those addresses and no other ports. Loopback, link-local,
and cloud-metadata addresses are denied. Writes stay in scratch. Only the
interpreter and the tool entry may execute. On Linux and every other OS the
runner refuses. `linux-review-inner.sh` confines the review lane and the SOFT
cell; it is not an arsenal runner.

Boxed arsenal entries (`boxed: true`) never use that host runner path. They
launch only through `runInBox` against files staged inside the PQC-sealed
`ronin-box-*` directory. The 174 previously unwired third-party entries are
replaced by Ronin `boxed-defense` analyzers: static IOC, secret, SBOM,
misconfiguration, and forensic inspection only. `runArsenalPass` refuses to
start without an explicit human confirmation of manual intake.
