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
No third-party tool runs. `probe-policy.mjs` allows Ronin's own read-only
analyzers by name and refuses everything else, and the sandbox command builder
refuses any network. The older URL and host network lanes in
`arsenal-runner.mjs` remain in the source but nothing can start them.

Boxed arsenal entries (`boxed: true`) never use that host runner path. They
launch only through `runInBox` against files staged inside the PQC-sealed
`ronin-box-*` directory. All 266 `boxed-defense` entries are
replaced by Ronin `boxed-defense` analyzers: static IOC, secret, SBOM,
misconfiguration, and forensic inspection only. `runArsenalPass` refuses to
start without an explicit human confirmation of manual intake.

## Repeat-until-clean code scan
`code-scan-loop.mjs` reads the code the owner picks. Each batch of copies goes
into a fresh sealed box (`code-box.mjs`; Seatbelt on macOS, namespaces with a
private root on Linux), and only a sealed result comes out. The box holds only
its own reader code: no network, no scanned folder, no host files.

| Pass | What it does |
|---|---|
| 1 | Common causes: one-line rules on ordinary files |
| 2 | Follows values through variables, helpers and split calls; large files, archives, encoded text |
| 3+ | Full pass: re-reads everything, widens the window, adds weak hints beside earlier findings |

It stops after N full passes find nothing new, at the time limit, or on Stop.
Only the first is called clean, and the wording is always "no more found by
these tools". The tools are deterministic, so extra clean passes confirm; they
do not prove the code is safe.

272 of the 274 registered tools take part, and each looks for flaws of its own.
Ghidra and the execution pass are left out because they do not read code; they
report flaws in compiled programs in the file check.

| Part | What it does |
|---|---|
| `code-flaws/` | The main reader: the common flaws, followed through variables and files |
| `tool-flaws/families/` | The checks of the 266 named tools, in nine families, as data |
| `tool-flaws/reader.mjs` | The one reader that applies them: statements, blocks, lines around |
| `tool-flaws/kinds.mjs`, `tool-flaws/text.mjs` | What a file is, and what in it is code, a comment or quoted text |
| `format-flaws/` | Files that are not text: key stores, certificates, archives, documents, databases, dumps, saved models, compiled files. No password is tried on anything |
| `../../sandbox-execute.mjs` | The execution pass. A program is started once plainly and once under macOS's own memory checker, with no input, and what it gives away is reported |

A check names the statement it starts on, what must and must not be in it, near
it, in the block it opens or in the rest of the file. A check is tried only on
lines that hold its rarest word, and each file is read once for all tools.
Every check is proven by a planted flaw on the right line and stays silent on
the repaired version (`test/tool-flaws.test.mjs`); samples written without
sight of the checks are kept apart in `test/fixtures/tool-flaws/held-out*/`.
Traces of the named hacking tools are still noted, apart from the flaws.
Practice files of tests and examples are left out of `format-flaws`.

**Measured** on three planted sets written without sight of the rules, scored
before any tuning on that set (flaw reported on the right line):

| Set | Flaws found | Safe look-alikes flagged | Logic flaws found |
|---|---|---|---|
| 1, reader alone | 53 / 69 | 7 / 46 | 0 / 7 |
| 2, full scan | 41 / 67 | 5 / 58 | 0 / 8 |
| 3, full scan, final rules | 56 / 65 | 9 / 64 | 1 / 8 |

Real projects are messier than planted ones, so expect lower numbers there.

## Live sites and bug reports
`live-source.mjs` fetches what an in-scope site serves to every visitor (pages,
scripts, source maps) at the program's speed limit, capped at two requests a
second. It submits nothing and skips links that might do something. `bounty.mjs`
reads the program page and writes one report per bug. A report stays a draft
until a person records how they reproduced it. Armor never submits.
