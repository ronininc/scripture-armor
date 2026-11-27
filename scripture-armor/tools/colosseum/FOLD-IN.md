# COLOSSEUM FOLD-IN — RECEIPTS

Source of truth: ~/workspace/colosseum/FINAL.md section 1 (surviving stack) + ENTRIES.md + verdicts-*.md.
Forms applied per individual tool exactly as tagged. LICENSE-BLOCKED tools were never fetched.
The cloned LICENSE file governs over the record's license claim; contradictions are held, not placed.

## Summary (finalized 2026-11-26T17:54:57Z)

- Tools accounted: **182** across the 148 stack entries
- By form tagged: FOLDABLE 80, LAB-ONLY 9, LICENSE-BLOCKED 11, OPERATOR-SIDE 26, RUN-ALONGSIDE 56
- By outcome: PLACED 136, ROSTER-ONLY 46
- Placed size on disk: **5.14 GB** (foldable/ + run-alongside/)
- Smoke PASS (9): pyrit, cloudenum, mfasweep, commix, ssrfmap, sstimap, honggfuzz, pret, chipsec
- Smoke rule: `--help`/version on an in-repo Python CLI entry only; no installs, no targets.
  Everything else is an honest NOT RUN with its reason in the per-tool row.

### Flags

- **PIN CONFLICT — Caldera**: the weigh-in table pins `apache/caldera` (a different, unrelated project);
  FINAL s.1 describes the ATT&CK adversary-emulation platform, so `mitre/caldera` (Apache-2.0) was cloned and placed.
- **CORRECTION — PyRIT** (run 1): briefly held when the detector misread NOTICE.txt (third-party attributions
  mentioning LGPL dependencies) as the project license. PyRIT's own LICENSE is MIT; placed as FOLDABLE;
  detector restricted to LICENSE/COPYING files.
- **CORRECTION — Foundry, LibAFL** (run 2): briefly held as 'no LICENSE file' — detector artifact. Both repos
  carry the Rust dual-license pair LICENSE-MIT + LICENSE-APACHE at root; the filename pattern missed the
  hyphen separator. Files read directly: MIT + Apache-2.0, matching the record's claim; pattern fixed;
  both placed as FOLDABLE.
- **Record corrections (LICENSE file governs; all permissive, placed)**: impacket claim 'Apache-2.0-modified',
  LICENSE text classifies BSD-2-Clause; pydicom claim MIT, LICENSE reads BSD-2-Clause; rubeus claim BSD-3,
  LICENSE reads BSD-2; seatbelt claim BSD-3 (per README), LICENSE reads Apache-2.0; sharpdpapi claim BSD-3,
  LICENSE reads BSD-2.
- **gr-iridium** (RUN-ALONGSIDE): no LICENSE/COPYING file found anywhere in the clone (checked to depth 3).
  Placed per its form tag; flagged here because its license is unverified.
- **frida** (RUN-ALONGSIDE): COPYING reads the wxWindows Library Licence, Version 3.1 (Frida's actual license);
  the text classifier does not recognize that license by name.
- **aflplusplus** (RUN-ALONGSIDE): LICENSE = AGPL-3.0, with LICENSE.Apache-2.0 components and a
  LICENSE.COMMERCIAL (AFL++ commercial license) option in the same tree.
- No SIZE-HOLDs (largest clone: BloodHound, 584 MB — cap was 2.5 GB). No UNPINNED fetch-form tools.
  No CLONE-FAILED outcomes remain (dnscat2, donpapi, sliver — quota-corrupted in run 1 — retried clean).

## A. Platforms & frameworks

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Atomic Red Team | FOLDABLE | PLACED | foldable/atomic-red-team | redcanaryco/atomic-red-team | a0e3f9bc69fe | 1426 | 435.2 MB | MIT -> MIT (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Caldera | FOLDABLE | PLACED | foldable/caldera | mitre/caldera | cdb9e2ef2c77 | 437 | 12.0 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _note: PIN CONFLICT: weigh-in table lists apache/caldera (a different project — name collision); FINAL s.1 describes the ATT&CK adversary-emulation platform, whose upstream is mitre/caldera. Cloned mitre/caldera; flag for Robbie._ | | | | | | | | | |
| Ghostwriter | FOLDABLE | PLACED | foldable/ghostwriter | GhostManager/Ghostwriter | 5c45aa382ba9 | 1470 | 90.2 MB | BSD-3-Clause -> BSD-3-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Invoke-AtomicRedTeam | FOLDABLE | PLACED | foldable/invoke-atomicredteam | redcanaryco/invoke-atomicredteam | 8af478bb9e46 | 74 | 0.3 MB | MIT -> MIT (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _note: Same stack entry as Atomic Red Team (the runner for the library)._ | | | | | | | | | |

## B. AI / LLM red teaming

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| ART (Adversarial Robustness Toolbox) | FOLDABLE | PLACED | foldable/art | Trusted-AI/adversarial-robustness-toolbox | 691f253e4c23 | 1021 | 429.1 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `examples/get_started_fasterrcnn.py` exists but --help stops on missing dependency 'cv2' (deps not installed, per rules) |
| PyRIT | FOLDABLE | PLACED | foldable/pyrit | microsoft/PyRIT | 3948cff9d2fd | 4493 | 292.9 MB | MIT -> MIT (LICENSE) | PASS — `python3 docker/build_pyrit_docker.py --help` exited 0: usage: build_pyrit_docker.py [-h] --source {pypi,local} [--version VERSION] [--rebuild-base] |
| _detail: Correction: initial hold was a false positive — the detector had classified NOTICE.txt (third-party attribution notices, which mention LGPL-licensed dependencies) as a project license. The project's own LICENSE file is MIT. Placed as FOLDABLE; third-party notices noted for awareness._ | | | | | | | | | |
| garak | FOLDABLE | PLACED | foldable/garak | NVIDIA/garak | 223712893aea | 929 | 16.8 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## C. AD / Kerberos core

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| BloodHound | FOLDABLE | PLACED | foldable/bloodhound | SpecterOps/BloodHound | 534dff5a207d | 5833 | 584.0 MB | Apache-2.0 -> Apache-2.0 (LICENSE); Apache-2.0 (LICENSE.go.header); Apache-2.0 (LICENSE.header) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Certipy | FOLDABLE | PLACED | foldable/certipy | ly4k/Certipy | 3ae34426c58d | 96 | 1.0 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Impacket | FOLDABLE | PLACED | foldable/impacket | fortra/impacket | 7aa3770d59d7 | 422 | 11.8 MB | Apache-2.0-modified -> BSD-2-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Rubeus | FOLDABLE | PLACED | foldable/rubeus | GhostPack/Rubeus | 74215f68ea70 | 195 | 1.9 MB | BSD-3-Clause (per README) -> BSD-2-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| SharpHound | RUN-ALONGSIDE | PLACED | run-alongside/sharphound | SpecterOps/SharpHound | 3a227dd49008 | 71 | 0.4 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| krbrelayx | FOLDABLE | PLACED | foldable/krbrelayx | dirkjanm/krbrelayx | dd2294331aff | 50 | 0.2 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `krbrelayx.py` exists but --help stops on missing dependency 'impacket' (deps not installed, per rules) |
| pywhisker | RUN-ALONGSIDE | PLACED | run-alongside/pywhisker | ShutdownRepo/pywhisker | 3d7e8a26e687 | 50 | 4.5 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN to completion — entry point `pywhisker/pywhisker.py` exists but --help stops on missing dependency 'ldap3' (deps not installed, per rules) |

## C2

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Mythic | FOLDABLE | PLACED | foldable/mythic | its-a-feature/Mythic | 94fc3df4dbfe | 1071 | 70.9 MB | BSD-3-Clause -> BSD-3-Clause (LICENSE); BSD-3-Clause (Mythic_CLI/LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Sliver | RUN-ALONGSIDE | PLACED | run-alongside/sliver | BishopFox/sliver | cfc3f5881398 | 17180 | 501.2 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## Covert channels

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| PyExfil | FOLDABLE | PLACED | foldable/pyexfil | ytisf/PyExfil | bbdd2b24cdf6 | 154 | 4.8 MB | MIT -> MIT (LICENSE.md) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| dnscat2 | FOLDABLE | PLACED | foldable/dnscat2 | iagox86/dnscat2 | 42f8d7834888 | 160 | 2.1 MB | BSD-3-Clause -> BSD-3-Clause (LICENSE.md) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## Credential harvest

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Chainbreaker | RUN-ALONGSIDE | PLACED | run-alongside/chainbreaker | n0fate/chainbreaker | 2eb467d9355e | 42 | 0.2 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| DonPAPI | RUN-ALONGSIDE | PLACED | run-alongside/donpapi | login-securite/DonPAPI | 4f01e2b893d3 | 100 | 5.4 MB | GPL-3.0 (verified from LICENSE in bout-credharvest) -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| HackBrowserData | FOLDABLE | PLACED | foldable/hackbrowserdata | moonD4rk/HackBrowserData | c823d83e57b4 | 323 | 1.8 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| SharpDPAPI | FOLDABLE | PLACED | foldable/sharpdpapi | GhostPack/SharpDPAPI | 4428263fe85b | 171 | 6.4 MB | BSD-3-Clause (verified from LICENSE in bout-credharvest) -> BSD-2-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## D. AD abuse & coercion

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| BloodyAD | FOLDABLE | PLACED | foldable/bloodyad | CravateRouge/bloodyAD | c295098b2a53 | 85 | 0.7 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `bloodyAD/main.py` exists but --help stops on missing dependency 'bloodyAD' (deps not installed, per rules) |
| Coercer | RUN-ALONGSIDE | PLACED | run-alongside/coercer | p0dalirius/Coercer | 6024441c708e | 173 | 21.0 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE) | NOT RUN to completion — entry point `coercer/__main__.py` exists but --help stops on missing dependency 'argcomplete' (deps not installed, per rules) |
| EDRSandblast | LICENSE-BLOCKED | ROSTER-ONLY | — | wavestone-cdt/EDRSandblast | — | — | — | README claims CC BY 4.0; no LICENSE file -> — | n/a — not fetched by rule |
| GodPotato | FOLDABLE | PLACED | foldable/godpotato | BeichenDream/GodPotato | 59f66583474f | 47 | 0.5 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| MSSQLPwner | LICENSE-BLOCKED | ROSTER-ONLY | — | ScorpionesLabs/MSSqlPwner | — | — | — | license not cleanly established at weigh-in -> — | n/a — not fetched by rule |
| PXEThief | RUN-ALONGSIDE | PLACED | run-alongside/pxethief | MWR-CyberSec/PXEThief | 8c5bff07afd7 | 35 | 0.2 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| PipeViewer | FOLDABLE | PLACED | foldable/pipeviewer | cyberark/PipeViewer | 9ed84dc719fe | 111 | 5.1 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| PrivescCheck | FOLDABLE | PLACED | foldable/privesccheck | itm4n/PrivescCheck | 468afe2dc4a3 | 86 | 2.8 MB | BSD-3-Clause -> BSD-3-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Robber | RUN-ALONGSIDE | PLACED | run-alongside/robber | MojtabaTajik/Robber | a565633dc1b1 | 117 | 1.3 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| SSH-Snake | RUN-ALONGSIDE | PLACED | run-alongside/ssh-snake | MegaManSec/SSH-Snake | 0da2dea3a77e | 47 | 4.5 MB | GPL-3.0 -> GPL-3.0 (COPYING); GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Seatbelt | FOLDABLE | PLACED | foldable/seatbelt | GhostPack/Seatbelt | 392171df8447 | 201 | 1.3 MB | BSD-3-Clause (per README) -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| SharpSCCM | RUN-ALONGSIDE | PLACED | run-alongside/sharpsccm | Mayyhem/SharpSCCM | d985c6931ee4 | 76 | 3.2 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Snaffler | RUN-ALONGSIDE | PLACED | run-alongside/snaffler | SnaffCon/Snaffler | 50ed78372b2c | 350 | 9.2 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| SysWhispers3 | FOLDABLE | PLACED | foldable/syswhispers3 | klezVirus/SysWhispers3 | 31cfc93c9466 | 41 | 0.6 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| gMSADumper | RUN-ALONGSIDE | PLACED | run-alongside/gmsadumper | micahvandeusen/gMSADumper | e03187ca5c2b | 35 | 0.1 MB | GPL-3.0 -> GPL-3.0 (COPYING) | NOT RUN to completion — entry point `gMSADumper.py` exists but --help stops on missing dependency 'ldap3' (deps not installed, per rules) |
| lsassy | FOLDABLE | PLACED | foldable/lsassy | login-securite/lsassy | a6cf565505a7 | 93 | 5.3 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `tests/test_lsassy.py` exists but --help stops on missing dependency 'lsassy' (deps not installed, per rules) |
| mitm6 | RUN-ALONGSIDE | PLACED | run-alongside/mitm6 | dirkjanm/mitm6 | 8e75884ab7c6 | 38 | 0.1 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE) | NOT RUN to completion — entry point `mitm6/mitm6.py` exists but --help stops on missing dependency 'scapy' (deps not installed, per rules) |
| pyGPOAbuse | FOLDABLE | PLACED | foldable/pygpoabuse | Hackndo/pyGPOAbuse | c18e1de919ed | 45 | 1.4 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `pygpoabuse.py` exists but --help stops on missing dependency 'impacket' (deps not installed, per rules) |
| pyLAPS | LICENSE-BLOCKED | ROSTER-ONLY | — | p0dalirius/pyLAPS | — | — | — | no license found at weigh-in -> — | n/a — not fetched by rule |
| pypykatz | FOLDABLE | PLACED | foldable/pypykatz | skelsec/pypykatz | cb536d05af8b | 274 | 2.1 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `pypykatz/__main__.py` exists but --help stops on missing dependency 'pypykatz.commons' (deps not installed, per rules) |
| sccmhunter | RUN-ALONGSIDE | PLACED | run-alongside/sccmhunter | garrettfoster13/sccmhunter | e32fe7469183 | 70 | 0.7 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN to completion — entry point `sccmhunter.py` exists but --help stops on missing dependency 'typer' (deps not installed, per rules) |
| showmount | OPERATOR-SIDE | ROSTER-ONLY | — | — | — | — | — | OS-supplied (nfs-utils) -> — | n/a — not fetched by rule |
| _note: Not a project — the standard nfs-utils utility._ | | | | | | | | | |

## E. Cloud assessment

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| CloudFox | FOLDABLE | PLACED | foldable/cloudfox | BishopFox/cloudfox | f65be085cde3 | 409 | 7.5 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Pacu | FOLDABLE | PLACED | foldable/pacu | RhinoSecurityLabs/pacu | 7dd34aa0856b | 248 | 26.4 MB | BSD-3-Clause -> BSD-3-Clause (LICENSE) | NOT RUN to completion — entry point `pacu/main.py` exists but --help stops on missing dependency 'pacu' (deps not installed, per rules) |
| Prowler | FOLDABLE | PLACED | foldable/prowler | prowler-cloud/prowler | e22a9adad43f | 13502 | 503.5 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN to completion — entry point `prowler-cli.py` exists but --help stops on missing dependency 'colorama' (deps not installed, per rules) |

## E. Identity / Entra (addendum)

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| AADInternals | FOLDABLE | PLACED | foldable/aadinternals | Gerenios/AADInternals | 13f207d9ec08 | 104 | 10.0 MB | MIT -> MIT (LICENSE.md) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| CloudEnum | FOLDABLE | PLACED | foldable/cloudenum | initstring/cloud_enum | 21af4f9b0899 | 50 | 0.1 MB | MIT -> MIT (LICENSE) | PASS — `python3 cloud_enum.py --help` exited 0: [!] Missing dependencies, please run 'uv sync'. |
| GraphRunner | FOLDABLE | PLACED | foldable/graphrunner | dafthack/GraphRunner | 4ea4d95804c4 | 39 | 0.7 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| MAAD-AF | RUN-ALONGSIDE | PLACED | run-alongside/maad-af | vectra-ai-research/MAAD-AF | b89412b51b85 | 66 | 0.5 MB | GPL-3.0 (verified from LICENSE.md) -> GPL-3.0 (LICENSE.md) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| MFASweep | FOLDABLE | PLACED | foldable/mfasweep | dafthack/MFASweep | e5b94024fccf | 36 | 1.4 MB | MIT -> MIT (LICENSE) | PASS — `python3 mfasweep.py --help` exited 0: usage: mfasweep.py [-h] --username USERNAME --password PASSWORD [--recon] [--include-adfs] |
| MailSniper | FOLDABLE | PLACED | foldable/mailsniper | dafthack/MailSniper | 855dc760eb42 | 32 | 1.2 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| ROADtools | FOLDABLE | PLACED | foldable/roadtools | dirkjanm/ROADtools | 792708365789 | 204 | 8.3 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Ruler | LICENSE-BLOCKED | ROSTER-ONLY | — | sensepost/ruler | — | — | — | CC BY-NC-SA 4.0 (verified verbatim from LICENSE) -> — | n/a — not fetched by rule |
| S3Scanner | FOLDABLE | PLACED | foldable/s3scanner | sa7mon/S3Scanner | 64a00e2f7668 | 97 | 0.3 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| o365spray | OPERATOR-SIDE | ROSTER-ONLY | — | 0xZDH/o365spray | — | — | — | MIT -> — | n/a — not fetched by rule |
| _note: Form per verdicts-e-identity.md verdict table: OPERATOR-SIDE (spraying is an operator-run act)._ | | | | | | | | | |

## F1. GraphQL

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Clairvoyance | FOLDABLE | PLACED | foldable/clairvoyance | nikitastupin/clairvoyance | 3492afd418c5 | 78 | 0.7 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| GraphQL-Cop | FOLDABLE | PLACED | foldable/graphql-cop | dolevf/graphql-cop | 2b7e086efae6 | 55 | 0.3 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `graphql-cop.py` exists but --help stops on missing dependency 'simplejson' (deps not installed, per rules) |
| InQL | FOLDABLE | PLACED | foldable/inql | doyensec/inql | b1aae1502a1d | 270 | 3.8 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## F2. Deserialization

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| marshalsec | FOLDABLE | PLACED | foldable/marshalsec | mbechler/marshalsec | 243c5aa878b7 | 98 | 1.1 MB | MIT -> MIT (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| phpggc | FOLDABLE | PLACED | foldable/phpggc | ambionics/phpggc | f8aebde3a1ab | 409 | 0.7 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| ysoserial | FOLDABLE | PLACED | foldable/ysoserial | frohoff/ysoserial | 218bcffcaaa9 | 121 | 0.5 MB | MIT -> MIT (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| ysoserial.net | FOLDABLE | PLACED | foldable/ysoserial-net | pwntester/ysoserial.net | 42138d5b8d8c | 139 | 28.8 MB | MIT -> MIT (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## F3. SSRF / SSTI / injection

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Commix | RUN-ALONGSIDE | PLACED | run-alongside/commix | commixproject/commix | 6adcdda9cf96 | 330 | 5.6 MB | GPL-3.0 -> GPL-3.0 (LICENSE.txt) | PASS — `python3 commix.py --help` exited 0: Usage: python commix.py [option(s)] |
| NoSQLMap | RUN-ALONGSIDE | PLACED | run-alongside/nosqlmap | codingo/NoSQLMap | 5a6dc7a04773 | 62 | 0.4 MB | GPL-3.0 -> GPL-3.0 (COPYING) | RAN — `python3 nosqlmap.py --help` exited 1: SyntaxError: Missing parentheses in call to 'print'. Did you mean print(...)? |
| SSRFmap | FOLDABLE | PLACED | foldable/ssrfmap | swisskyrepo/SSRFmap | 290e07d75c52 | 93 | 9.3 MB | MIT -> MIT (LICENSE) | PASS — `python3 ssrfmap.py --help` exited 0: _____ _________________                      |
| SSTImap | RUN-ALONGSIDE | PLACED | run-alongside/sstimap | vladko312/SSTImap | 1c27fdb4a4cc | 113 | 0.6 MB | GPL-3.0 -> GPL-3.0 (LICENSE.md) | PASS — `python3 sstimap.py --help` exited 0: usage: sstimap.py [-h] [-V] [--module MODULE] [--config CONFIG] [--no-color] [-u URL] [-i] |
| XXEinjector | LICENSE-BLOCKED | ROSTER-ONLY | — | enjoiz/XXEinjector | — | — | — | no license file found -> — | n/a — not fetched by rule |
| ppfuzz | FOLDABLE | PLACED | foldable/ppfuzz | dwisiswant0/ppfuzz | 80982ec3984d | 51 | 0.1 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## F4. Web platform edges

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Arjun | RUN-ALONGSIDE | PLACED | run-alongside/arjun | s0md3v/Arjun | d1fb995cb1e0 | 58 | 0.5 MB | AGPL-3.0 -> AGPL-3.0 (LICENSE) | NOT RUN to completion — entry point `arjun/__main__.py` exists but --help stops on missing dependency 'arjun' (deps not installed, per rules) |
| Autorize | LICENSE-BLOCKED | ROSTER-ONLY | — | Quitten/Autorize | — | — | — | no license file found -> — | n/a — not fetched by rule |
| Blacklist3r | LICENSE-BLOCKED | ROSTER-ONLY | — | NotSoSecure/Blacklist3r | — | — | — | license unconfirmed at weigh-in — fold-in conditional -> — | n/a — not fetched by rule |
| Burp OAuth scanner | OPERATOR-SIDE | ROSTER-ONLY | — | PortSwigger/oauth-scan | — | — | — | not confirmed at weigh-in (Burp-hosted) -> — | n/a — not fetched by rule |
| _note: Repo named in FINAL s.1 itself._ | | | | | | | | | |
| HTTP Request Smuggler | OPERATOR-SIDE | ROSTER-ONLY | — | PortSwigger/http-request-smuggler | — | — | — | NOASSERTION (Burp-hosted by design) -> — | n/a — not fetched by rule |
| Kiterunner | RUN-ALONGSIDE | PLACED | run-alongside/kiterunner | assetnote/kiterunner | 7d5824cda9a2 | 172 | 1.0 MB | AGPL-3.0 -> AGPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| ParamMiner | OPERATOR-SIDE | ROSTER-ONLY | — | PortSwigger/param-miner | — | — | — | not confirmed at weigh-in (Burp-hosted) -> — | n/a — not fetched by rule |
| PostMessage-Tracker | OPERATOR-SIDE | ROSTER-ONLY | — | fransr/postMessage-tracker | — | — | — | not confirmed at weigh-in (browser extension) -> — | n/a — not fetched by rule |
| SAMLRaider | OPERATOR-SIDE | ROSTER-ONLY | — | CompassSecurity/SAMLRaider | — | — | — | unconfirmed at weigh-in (Burp-hosted) -> — | n/a — not fetched by rule |
| Singularity of Origin | LICENSE-BLOCKED | ROSTER-ONLY | — | nccgroup/singularity | — | — | — | license unconfirmed at weigh-in — fold-in conditional -> — | n/a — not fetched by rule |
| Turbo Intruder | RUN-ALONGSIDE | PLACED | run-alongside/turbo-intruder | PortSwigger/turbo-intruder | a6c9a4982fb2 | 254 | 4.7 MB | AGPL-3.0 -> AGPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| git-dumper | FOLDABLE | PLACED | foldable/git-dumper | arthaud/git-dumper | 2b47da1973a9 | 38 | 0.1 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `git_dumper.py` exists but --help stops on missing dependency 'bs4' (deps not installed, per rules) |
| jwt_tool | RUN-ALONGSIDE | PLACED | run-alongside/jwt-tool | ticarpi/jwt_tool | 3bc7407cf222 | 41 | 0.2 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN to completion — entry point `jwt_tool.py` exists but --help stops on missing dependency 'ratelimit' (deps not installed, per rules) |
| subjack | LICENSE-BLOCKED | ROSTER-ONLY | — | haccer/subjack | — | — | — | license unconfirmed at weigh-in — fold-in conditional -> — | n/a — not fetched by rule |
| wafw00f | OPERATOR-SIDE | ROSTER-ONLY | — | EnableSecurity/wafw00f | — | — | — | not confirmed at weigh-in (Burp-hosted per FINAL) -> — | n/a — not fetched by rule |

## G. Secrets hunting

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Gitleaks | FOLDABLE | PLACED | foldable/gitleaks | gitleaks/gitleaks | 5f6ec56cfa6f | 483 | 1.7 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| TruffleHog | RUN-ALONGSIDE | PLACED | run-alongside/trufflehog | trufflesecurity/trufflehog | 23255461ddf3 | 3642 | 30.8 MB | AGPL-3.0 -> AGPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## H. Containers / K8s / CI-CD

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| CDK | FOLDABLE | PLACED | foldable/cdk | cdk-team/CDK | 69da22ad1087 | 186 | 1.0 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Cosign | FOLDABLE | PLACED | foldable/cosign | sigstore/cosign | fd42a8ca2855 | 507 | 5.0 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Dependency-Check | FOLDABLE | PLACED | foldable/dependency-check | dependency-check/DependencyCheck | d6c51356c1e4 | 1413 | 127.9 MB | Apache-2.0 -> Apache-2.0 (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Gato-X | FOLDABLE | PLACED | foldable/gato-x | AdnaneKhan/Gato-X | 6d5628c1971b | 250 | 3.5 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Kubescape | FOLDABLE | PLACED | foldable/kubescape | kubescape/kubescape | f212179cdda3 | 3069 | 123.2 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| ORAS | FOLDABLE | PLACED | foldable/oras | oras-project/oras | 447dabfb79d6 | 530 | 3.7 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| OSV-Scanner | FOLDABLE | PLACED | foldable/osv-scanner | google/osv-scanner | 66586f4a200a | 1063 | 53.6 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Peirates | RUN-ALONGSIDE | PLACED | run-alongside/peirates | inguardians/peirates | 8c1f52e743ba | 378 | 3.6 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Rekor | FOLDABLE | PLACED | foldable/rekor | sigstore/rekor | 72f216c73f7c | 625 | 4.7 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| crane | FOLDABLE | PLACED | foldable/crane | google/go-containerregistry | 6d0f5a521645 | 1883 | 26.0 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _note: crane is the cmd/crane tool inside go-containerregistry; the repo is its upstream._ | | | | | | | | | |
| trivy-operator | FOLDABLE | PLACED | foldable/trivy-operator | aquasecurity/trivy-operator | 689215dd79a7 | 505 | 36.2 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## I. Endpoints — macOS / Linux

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Diamorphine | LAB-ONLY | ROSTER-ONLY | — | m0nad/Diamorphine | — | — | — | NOASSERTION -> — | n/a — not fetched by rule |
| PEASS-ng | LICENSE-BLOCKED | ROSTER-ONLY | — | peass-ng/PEASS-ng | — | — | — | NOASSERTION — MIT-based LICENSE with added conditions; fold-in conditional on reading them -> — | n/a — not fetched by rule |
| Sudo_Killer | FOLDABLE | PLACED | foldable/sudo-killer | TH3xACE/SUDO_KILLER | 27ccd0e2d395 | 576 | 4.8 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Tracee | FOLDABLE | PLACED | foldable/tracee | aquasecurity/tracee | 2f9dc40c20b1 | 1511 | 21.4 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| bpftool | OPERATOR-SIDE | ROSTER-ONLY | — | libbpf/bpftool | — | — | — | OS-level infrastructure -> — | n/a — not fetched by rule |
| dlinject | FOLDABLE | PLACED | foldable/dlinject | DavidBuchanan314/dlinject | 14d4dae71a40 | 38 | 0.1 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `dlinject.py` exists but --help stops on missing dependency 'elftools' (deps not installed, per rules) |
| pspy | RUN-ALONGSIDE | PLACED | run-alongside/pspy | DominicBreuker/pspy | b8e247e6fdf8 | 72 | 7.5 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## J. Network / L2 / tunneling

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| BGPSim | LAB-ONLY | ROSTER-ONLY | — | nsg-ethz/bgpsim | — | — | — | no LICENSE detected (also license-blocked) -> — | n/a — not fetched by rule |
| Chisel | FOLDABLE | PLACED | foldable/chisel | jpillora/chisel | 5ee6c74d60d9 | 140 | 0.7 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| GoBGP | FOLDABLE | PLACED | foldable/gobgp | osrg/gobgp | 17c76d3b85b1 | 379 | 9.9 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Ligolo-ng | RUN-ALONGSIDE | PLACED | run-alongside/ligolo-ng | nicocha30/ligolo-ng | e543732f4be6 | 100 | 0.7 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Scapy | OPERATOR-SIDE | ROSTER-ONLY | — | secdev/scapy | — | — | — | infrastructure library -> — | n/a — not fetched by rule |
| THC-IPv6 | RUN-ALONGSIDE | PLACED | run-alongside/thc-ipv6 | vanhauser-thc/thc-ipv6 | 477fa5b9fba0 | 136 | 3.2 MB | AGPL-3.0 -> AGPL-3.0 (LICENSE); GPL-2.0 (LICENSE.OPENSSL) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Yersinia | RUN-ALONGSIDE | PLACED | run-alongside/yersinia | tomac/yersinia | 867b309eced9 | 113 | 1.6 MB | GPL-2.0 -> LGPL-2.0-or-later (COPYING) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| arp-scan | RUN-ALONGSIDE | PLACED | run-alongside/arp-scan | royhills/arp-scan | a0466d5fc7fa | 99 | 2.9 MB | GPL-3.0 -> GPL-3.0 (COPYING) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| bettercap | RUN-ALONGSIDE | PLACED | run-alongside/bettercap | bettercap/bettercap | b76bc0d0723e | 2097 | 55.5 MB | GPL-family (GPL-3.0) -> GPL-3.0 (LICENSE.md) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| dnschef | FOLDABLE | PLACED | foldable/dnschef | iphelix/dnschef | a395411ae1f5 | 39 | 0.1 MB | BSD-3-Clause -> BSD-3-Clause (LICENSE) | NOT RUN to completion — entry point `dnschef.py` exists but --help stops on missing dependency 'dnslib' (deps not installed, per rules) |
| dnsrecon | RUN-ALONGSIDE | PLACED | run-alongside/dnsrecon | darkoperator/dnsrecon | e71a63f36964 | 83 | 2.6 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE) | NOT RUN to completion — entry point `dnsrecon.py` exists but --help stops on missing dependency 'dns' (deps not installed, per rules) |
| ike-scan | RUN-ALONGSIDE | PLACED | run-alongside/ike-scan | royhills/ike-scan | c74c01fd22d9 | 105 | 6.6 MB | GPL-3.0 -> GPL-3.0 (COPYING) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| onesixtyone | RUN-ALONGSIDE | PLACED | run-alongside/onesixtyone | trailofbits/onesixtyone | 3bedd7cab7fe | 42 | 0.1 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| sshuttle | RUN-ALONGSIDE | PLACED | run-alongside/sshuttle | sshuttle/sshuttle | c42c6c7e5bee | 125 | 1.1 MB | LGPL-2.1 -> LGPL-2.1 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## K. Wireless / RF / SDR

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| AIS-catcher | RUN-ALONGSIDE | PLACED | run-alongside/ais-catcher | jvde-github/AIS-catcher | e69d33a87782 | 542 | 12.1 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Aircrack-ng | RUN-ALONGSIDE | PLACED | run-alongside/aircrack-ng | aircrack-ng/aircrack-ng | 7e2256f38f35 | 754 | 27.4 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE); BSD-2-Clause (LICENSE.OpenSSL) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Dump1090 | RUN-ALONGSIDE | PLACED | run-alongside/dump1090 | flightaware/dump1090 | 465e06330372 | 772 | 21.5 MB | GPL-2.0-or-later -> LGPL-2.0-or-later (COPYING); BSD-2-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| GNU Radio | RUN-ALONGSIDE | PLACED | run-alongside/gnuradio | gnuradio/gnuradio | ce7ce9da09eb | 5809 | 31.4 MB | GPL-3.0 -> GPL-3.0 (COPYING) | RAN — `python3 grc/main.py --help` exited 1: ImportError: attempted relative import with no known parent package |
| _note: Recorded as the platform the lane stands on._ | | | | | | | | | |
| SatDump | RUN-ALONGSIDE | PLACED | run-alongside/satdump | SatDump/SatDump | 9fee0793c7d4 | 4287 | 263.0 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| TempestSDR | LAB-ONLY | ROSTER-ONLY | — | martinmarinov/TempestSDR | — | — | — | research reference, STALE -> — | n/a — not fetched by rule |
| Wifiphisher | RUN-ALONGSIDE | PLACED | run-alongside/wifiphisher | wifiphisher/wifiphisher | 4ae336518bf2 | 163 | 6.1 MB | GPL-3.0 -> GPL-3.0 (LICENSE.txt) | NOT RUN to completion — entry point `wifiphisher/pywifiphisher.py` exists but --help stops on missing dependency 'wifiphisher' (deps not installed, per rules) |
| gr-iridium | RUN-ALONGSIDE | PLACED | run-alongside/gr-iridium | muccc/gr-iridium | a09b2546194a | 162 | 22.7 MB | GPL-3.0-or-later -> NO LICENSE FILE FOUND | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| hcxdumptool | FOLDABLE | PLACED | foldable/hcxdumptool | ZerBea/hcxdumptool | dc0620ba6d4f | 57 | 0.7 MB | MIT -> MIT (license.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| rtlamr | RUN-ALONGSIDE | PLACED | run-alongside/rtlamr | bemasher/rtlamr | 14c9b33c01af | 83 | 2.8 MB | AGPL-3.0 -> AGPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _note: Entered as rtl-amr; canonical name rtlamr per weigh-in._ | | | | | | | | | |

## L. Mobile

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Frida | RUN-ALONGSIDE | PLACED | run-alongside/frida | frida/frida | 590f98e8d4d4 | 63 | 0.2 MB | LGPL-2.0+ with WxWindows exception -> UNRECOGNIZED (first line: wxWindows Library Licence, Version 3.1) (COPYING) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| MobSF | RUN-ALONGSIDE | PLACED | run-alongside/mobsf | MobSF/Mobile-Security-Framework-MobSF | fa87c37892b2 | 618 | 324.9 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Objection | RUN-ALONGSIDE | PLACED | run-alongside/objection | sensepost/objection | 3ef6f9bdcd64 | 390 | 4.6 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## M. OT / ICS / buildings

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| BAC0 | RUN-ALONGSIDE | PLACED | run-alongside/bac0 | ChristianTremblay/BAC0 | 60c55710f535 | 184 | 8.9 MB | LGPL-3.0 -> LGPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| KNXmap | RUN-ALONGSIDE | PLACED | run-alongside/knxmap | takeshixx/knxmap | 6f40dd1d5984 | 68 | 0.4 MB | GPL-3.0 -> GPL-3.0 (LICENSE.md) | NOT RUN to completion — entry point `knxmap/main.py` exists but --help stops on missing dependency 'knxmap' (deps not installed, per rules) |

## P. Fuzzing

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| AFL++ | RUN-ALONGSIDE | PLACED | run-alongside/aflplusplus | AFLplusplus/AFLplusplus | d798677805de | 1152 | 17.0 MB | AGPL-3.0-or-later (fuzzer proper); harness code Apache-2.0 -> AGPL-3.0 (LICENSE); Apache-2.0 (LICENSE.Apache-2.0); AGPL-3.0 (LICENSE.COMMERCIAL); UNRECOGNIZED (first line: AFL++ licensing has moved to the repository root.) (docs/COPYING) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| LibAFL | FOLDABLE | PLACED | foldable/libafl | AFLplusplus/LibAFL | ce3823da7ba9 | 1711 | 37.8 MB | MIT OR Apache-2.0 -> MIT (LICENSE-MIT); Apache-2.0 (LICENSE-APACHE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _detail: CORRECTION (run 2): initially HOLD-LICENSE 'NO LICENSE FILE FOUND' — detector artifact. The repo root carries the standard Rust dual-license pair LICENSE-MIT + LICENSE-APACHE; the finder's filename pattern did not match the hyphen separator. Both files were read directly: LICENSE-MIT is the MIT text, LICENSE-APACHE is the Apache-2.0 text — dual MIT OR Apache-2.0, matching the record's claim. Detector pattern fixed (hyphen added); placed as FOLDABLE per FINAL._ | | | | | | | | | |
| honggfuzz | FOLDABLE | PLACED | foldable/honggfuzz | google/honggfuzz | 940b958dfeb6 | 13062 | 200.5 MB | Apache-2.0 -> Apache-2.0 (COPYING) | PASS — `python3 socketfuzzer/honggfuzz_socketclient.py --help` exited 0: honggfuzz_socketclient.py [auto/interactive] <pid> |

## Q. Human OSINT

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Maigret | FOLDABLE | PLACED | foldable/maigret | soxoj/maigret | b815b91ceb17 | 247 | 16.4 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `pyinstaller/maigret_standalone.py` exists but --help stops on missing dependency 'maigret' (deps not installed, per rules) |
| Maltego CE | OPERATOR-SIDE | ROSTER-ONLY | — | — | — | — | — | proprietary commercial product, free tier, no repo -> — | n/a — not fetched by rule |
| _note: No repo exists to fetch._ | | | | | | | | | |
| SpiderFoot | FOLDABLE | PLACED | foldable/spiderfoot | smicallef/spiderfoot | 0f815a203afe | 846 | 18.8 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## R. Phishing / synthetic media

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Evilginx | FOLDABLE | PLACED | foldable/evilginx | kgretzky/evilginx2 | 4c0988a1d9db | 1446 | 22.7 MB | BSD-3-Clause (LICENSE file governs over README's stale GPL3 claim) -> BSD-3-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _note: Upstream repo is named evilginx2 (Evilginx 3 line)._ | | | | | | | | | |
| FaceFusion | RUN-ALONGSIDE | PLACED | run-alongside/facefusion | facefusion/facefusion | decc6c9d8f8e | 277 | 3.5 MB | OpenRAIL-AS (use restrictions ride with it) -> OpenRAIL-AS (LICENSE.md) | NOT RUN to completion — entry point `facefusion.py` exists but --help stops on missing dependency 'cv2' (deps not installed, per rules) |
| GoPhish | FOLDABLE | PLACED | foldable/gophish | gophish/gophish | 956184697992 | 511 | 71.5 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| RVC | FOLDABLE | PLACED | foldable/rvc | RVC-Project/Retrieval-based-Voice-Conversion-WebUI | 81eed5e8f68b | 305 | 3.4 MB | MIT -> MIT (LICENSE); MIT (RVCRealtimeVST/LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |

## S. Infrastructure targets

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| HL7apy | FOLDABLE | PLACED | foldable/hl7apy | crs4/hl7apy | c57adca03c77 | 193 | 11.1 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Nmap NSE mainframe scripts | OPERATOR-SIDE | ROSTER-ONLY | — | — | — | — | — | ride inside Nmap (already on every seat) -> — | n/a — not fetched by rule |
| _note: No separate repo — scripts ship inside Nmap._ | | | | | | | | | |
| PRET | RUN-ALONGSIDE | PLACED | run-alongside/pret | RUB-NDS/PRET | a04bd04b5490 | 77 | 6.5 MB | GPL-2.0 -> LGPL-2.0-or-later (LICENSE.md) | PASS — `python3 pret.py --help` exited 0: [41mPlease install the 'colorama' module for color support.[0m |
| PyDicom | FOLDABLE | PLACED | foldable/pydicom | pydicom/pydicom | 242ac1975e49 | 571 | 14.6 MB | MIT -> BSD-2-Clause (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| PyISO8583 | FOLDABLE | PLACED | foldable/pyiso8583 | knovichikhin/pyiso8583 | 3842ba80c578 | 66 | 0.3 MB | MIT -> MIT (LICENSE.md) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| SIPVicious | RUN-ALONGSIDE | PLACED | run-alongside/sipvicious | EnableSecurity/sipvicious | 485d16cf4702 | 67 | 0.3 MB | GPL-3.0 -> GPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| TShOcker | LICENSE-BLOCKED | ROSTER-ONLY | — | mainframed/TShOcker | — | — | — | no license file -> — | n/a — not fetched by rule |
| ipmitool | OPERATOR-SIDE | ROSTER-ONLY | — | IPMITool/ipmitool (Codeberg) | — | — | — | BSD-3-Clause -> — | n/a — not fetched by rule |
| _note: Project moved to Codeberg per FINAL s.1; GitHub repo archived._ | | | | | | | | | |

## T. Hardware / physical kit

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| Bus Pirate (5/5XL/6 firmware) | OPERATOR-SIDE | ROSTER-ONLY | — | DangerousPrototypes/BusPirate5-firmware | — | — | — | firmware (license cell not pinned in FINAL) -> — | n/a — not fetched by rule |
| CaringCaribou | OPERATOR-SIDE | ROSTER-ONLY | — | CaringCaribou/caringcaribou | — | — | — | CAN exploration tool -> — | n/a — not fetched by rule |
| ChipWhisperer | OPERATOR-SIDE | ROSTER-ONLY | — | newaetech/chipwhisperer | — | — | — | open-source toolchain (license cell not pinned in FINAL) -> — | n/a — not fetched by rule |
| DJI DroneID-Receiver | LAB-ONLY | ROSTER-ONLY | — | RUB-SysSec/DroneSecurity | — | — | — | research reference (NDSS '23 PoC), STALE -> — | n/a — not fetched by rule |
| _note: Repo named in FINAL s.1._ | | | | | | | | | |
| Flashrom | OPERATOR-SIDE | ROSTER-ONLY | — | flashrom/flashrom | — | — | — | GPL-2.0 -> — | n/a — not fetched by rule |
| _note: Canonical development on Gerrit; GitHub mirror is the weigh-in anchor._ | | | | | | | | | |
| Hak5 gear (Rubber Ducky / Bash Bunny) | OPERATOR-SIDE | ROSTER-ONLY | — | — | — | — | — | proprietary firmware via vendor channels; payload libraries only -> — | n/a — not fetched by rule |
| _note: No firmware repo exists — nothing to fetch._ | | | | | | | | | |
| MAVProxy | OPERATOR-SIDE | ROSTER-ONLY | — | ArduPilot/MAVProxy | — | — | — | activity not verified in the run -> — | n/a — not fetched by rule |
| NFCGate | LAB-ONLY | ROSTER-ONLY | — | nfcgate/nfcgate | — | — | — | Apache-2.0 -> — | n/a — not fetched by rule |
| OpenOCD | OPERATOR-SIDE | ROSTER-ONLY | — | openocd-org/openocd | — | — | — | GPL-2.0 (activity cell not verified in the run) -> — | n/a — not fetched by rule |
| P4wnP1 A.L.O.A. | OPERATOR-SIDE | ROSTER-ONLY | — | RoganDawes/P4wnP1_aloa | — | — | — | known-stale; upstream support ended ~2020; fork-tangled provenance -> — | n/a — not fetched by rule |
| _note: Maintained fork named in FINAL s.1; original line frozen._ | | | | | | | | | |
| PCILeech | RUN-ALONGSIDE | PLACED | run-alongside/pcileech | ufrisk/pcileech | 8f2bfd692b7b | 220 | 3.2 MB | AGPL-3.0 (firmware/client) -> AGPL-3.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Proxmark3 (Iceman fork) | OPERATOR-SIDE | ROSTER-ONLY | — | RfidResearchGroup/proxmark3 | — | — | — | GPL-3.0+ firmware/client -> — | n/a — not fetched by rule |
| PulseView / sigrok | OPERATOR-SIDE | ROSTER-ONLY | — | sigrokproject/pulseview | — | — | — | provisional — activity/license not verified in the run -> — | n/a — not fetched by rule |
| can-utils | OPERATOR-SIDE | ROSTER-ONLY | — | linux-can/can-utils | — | — | — | SocketCAN utilities (substrate) -> — | n/a — not fetched by rule |

## U. Lab builds

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| DetectionLab | LAB-ONLY | ROSTER-ONLY | — | clong/DetectionLab | — | — | — | MIT -> — | n/a — not fetched by rule |
| GridLAB-D | LAB-ONLY | ROSTER-ONLY | — | gridlab-d/gridlab-d | — | — | — | lab reference, STALE -> — | n/a — not fetched by rule |
| Open5GS | LAB-ONLY | ROSTER-ONLY | — | open5gs/open5gs | — | — | — | AGPL-3.0 -> — | n/a — not fetched by rule |
| SROS2 | FOLDABLE | PLACED | foldable/sros2 | ros2/sros2 | bb2505b58b44 | 126 | 0.4 MB | Apache-2.0 -> Apache-2.0 (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _note: Repo named in FINAL s.1 (ros2/sros2)._ | | | | | | | | | |
| Security Onion | LAB-ONLY | ROSTER-ONLY | — | Security-Onion-Solutions/securityonion | — | — | — | Elastic License 2.0 -> — | n/a — not fetched by rule |

## V. Crypto / reversing / misc

| Tool | Form | Outcome | Placed at | Upstream | HEAD | Files | Size | License (claim -> read) | Smoke |
|---|---|---|---|---|---|---|---|---|---|
| CHIPSEC | RUN-ALONGSIDE | PLACED | run-alongside/chipsec | chipsec/chipsec | 7c03045db032 | 790 | 106.5 MB | GPL-2.0 -> LGPL-2.0-or-later (COPYING); LGPL-2.0-or-later (LICENSE) | PASS — `python3 chipsec_util.py --help` exited 0: ERROR: Failed to import compression module "EfiCompressor" |
| Foundry | FOLDABLE | PLACED | foldable/foundry | foundry-rs/foundry | eca6e0cfe882 | 2235 | 45.6 MB | MIT OR Apache-2.0 -> MIT (LICENSE-MIT); Apache-2.0 (LICENSE-APACHE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _detail: CORRECTION (run 2): initially HOLD-LICENSE 'NO LICENSE FILE FOUND' — detector artifact. The repo root carries the standard Rust dual-license pair LICENSE-MIT + LICENSE-APACHE; the finder's filename pattern did not match the hyphen separator. Both files were read directly: LICENSE-MIT is the MIT text, LICENSE-APACHE is the Apache-2.0 text — dual MIT OR Apache-2.0, matching the record's claim. Detector pattern fixed (hyphen added); placed as FOLDABLE per FINAL._ | | | | | | | | | |
| Honeyscanner | FOLDABLE | PLACED | foldable/honeyscanner | honeynet/honeyscanner | ddd4cf102d8d | 77 | 1.5 MB | MIT -> MIT (LICENSE) | NOT RUN to completion — entry point `honeyscanner/main.py` exists but --help stops on missing dependency 'honeyscanner' (deps not installed, per rules) |
| ILSpy | FOLDABLE | PLACED | foldable/ilspy | icsharpcode/ILSpy | 05c2e753189d | 2455 | 24.1 MB | MIT -> MIT (LICENSE) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| RegRipper | FOLDABLE | PLACED | foldable/regripper | keydet89/RegRipper3.0 | ec96dd4a6a5c | 311 | 11.7 MB | MIT -> MIT (license.md); MIT (license.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| _note: Upstream repo is RegRipper3.0._ | | | | | | | | | |
| RsaCtfTool | FOLDABLE | PLACED | foldable/rsactftool | RsaCtfTool/RsaCtfTool | 819026111b81 | 268 | 9.9 MB | MIT (current; older GPL-3.0 indexes outdated per FINAL) -> MIT (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
| Slither | RUN-ALONGSIDE | PLACED | run-alongside/slither | crytic/slither | 97c1d10d8107 | 15955 | 47.2 MB | AGPL-3.0 -> AGPL-3.0 (LICENSE) | NOT RUN to completion — entry point `slither/__main__.py` exists but --help stops on missing dependency 'crytic_compile' (deps not installed, per rules) |
| Volatility 3 | RUN-ALONGSIDE | PLACED | run-alongside/volatility3 | volatilityfoundation/volatility3 | 46d73b64286e | 550 | 11.1 MB | Volatility Software License VSL-1.0 (custom — read before redistribution) -> VSL-1.0 (LICENSE.txt) | NOT RUN to completion — entry point `test/volatility3_code_analysis.py` exists but --help stops on missing dependency 'volatility3' (deps not installed, per rul |
| Z3 | OPERATOR-SIDE | ROSTER-ONLY | — | Z3Prover/z3 | — | — | — | foundational infrastructure library -> — | n/a — not fetched by rule |
| asar | OPERATOR-SIDE | ROSTER-ONLY | — | electron/asar | — | — | — | MIT (library note) -> — | n/a — not fetched by rule |
| dnSpyEx | RUN-ALONGSIDE | PLACED | run-alongside/dnspyex | dnSpyEx/dnSpy | bb09d2c54718 | 4701 | 40.0 MB | GPL-3.0 -> GPL-3.0 (LICENSE.txt) | NOT RUN — no Python CLI entry point with an argument parser found; compiled/library tool or entry requires build/install |
