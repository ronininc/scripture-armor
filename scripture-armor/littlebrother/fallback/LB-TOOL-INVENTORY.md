# Little Brother tool inventory — traced, not assumed (2026-11-17)

## The "20 tools" claim
No source, manifest, catalog, document, built app or image on this Mac states a list of 20 Little Brother tools (searched
Armor, Kingmaker, kingmaker-private, the CRM repos, the proofs, and the installed apps). What exists:
- **Kingmaker `catalog/tools/index.json` → `kali-bench`**: 28 `provides` entries = **26 distinct tools** (ghidraRun +
  analyzeHeadless are both Ghidra; msfconsole + msfvenom are both Metasploit). Verified inside the image (below): 25 present,
  Ghidra absent.
- **`artex` image** (running container): 5 more tools not in the bench (ProjectDiscovery httpx, katana, subfinder, dalfox, bbot)
  plus duplicates of nmap/nuclei/sqlmap/ffuf.
- **Inside Scripture Armor itself (native)**: Ghidra 12.2 headless + Temurin JDK 25 + REA (static reader) + the governed LB module
  (5 public OSINT methods). These are the only tools actually *shipped* in Armor today.
- Present but not probed: `ghcr.io/zaproxy/zaproxy:stable` (ZAP 2.17.0, arm64), `owasp/nettacker` (exited container),
  `sundowndev/phoneinfoga` (amd64 only — full/tap-gated class). Native on this Mac (not shipped): nuclei 3.11.1 and UPX 5.3.0
  (Homebrew builds), maigret 0.6.6, theHarvester 5.0.0, holehe (**refused by LB's boundary**: uses password-reset flows).
If the owner's 20 is a specific subset, it is not written down anywhere found; the table below is the evidence-based set.

## Linux tools in the managed isolated fallback (NOT NATIVE) — `littlebrother/fallback/images.json`
Execution evidence: `littlebrother/fallback/probe-in-container.sh` / `probe-artex.sh`, run with `--network none --read-only
--cap-drop ALL --security-opt no-new-privileges --user 65534:65534`; every target is a fixture on the container's own loopback.
"ran" = a real run against that fixture (or, for msfconsole, the framework console started); "help-only" = the binary
started but needs a target type the probe did not create (TLS/SSH/SMB/WinRM/LAN/GUI/internet sources).

| Tool | Location | Version | Licence | Platform | Licence class | Execution evidence |
|---|---|---|---|---|---|---|
| nmap | `nmap` in kali-bench (sha256:c960c418394d…) | 7.991+dfsg-1kali1 | NPSL 0.95 upstream (Debian repackages as nmap+dfsg) — no redistribution in proprietary products without Nmap OEM | linux-arm64 only | licensing-decision | ran (exit 0): 8000/tcp open  http-alt |
| sqlmap | `sqlmap` in kali-bench (sha256:c960c418394d…) | 1.10.10-1 | GPL-2.0+ with sqlmap derived-work interpretation; commercial licence sold | linux-arm64 only | licensing-decision | ran (exit 0):  |
| metasploit | `msfconsole` in kali-bench (sha256:c960c418394d…) | 6.5.7-0kali1 | BSD-3-Clause framework; bundled third-party components vary | linux-arm64 only | licensing-decision | ran (exit 0): Framework: 6.5.7-dev |
| nikto | `nikto` in kali-bench (sha256:c960c418394d…) | 1:2.6.1-0kali1 | GPL-3.0 code (upstream 2.6.1 COPYING states version 3 — corrected 2026-11-17, see littlebrother/supply/licence-matrix-2026-11-17.json); databases only distributable inside the official package | linux-arm64 only | licensing-decision | ran (exit 0): + Target IP:          127.0.0.1 + Target Hostname:    127.0.0.1 + Target Port:        8000 + Server: SimpleHTT |
| nuclei | `nuclei` in kali-bench (sha256:c960c418394d…) | 3.11.1-0kali1 | MIT (Go module notices required) | linux-arm64 only | redistributable-permissive | ran (exit 0): [lb-fixture-title] [http] [info] http://127.0.0.1:8000/ |
| ffuf | `ffuf` in kali-bench (sha256:c960c418394d…) | 2.3.0-1 | MIT | linux-arm64 only | redistributable-permissive | ran (exit 0): admin index.html |
| gobuster | `gobuster` in kali-bench (sha256:c960c418394d…) | 3.8.2-1 | Apache-2.0 | linux-arm64 only | redistributable-permissive | ran (exit 0): index.html           (Status: 200) [Size: 69] admin                (Status: 301) [Size: 0] [--> /admin/] |
| whatweb | `whatweb` in kali-bench (sha256:c960c418394d…) | 0.6.4-1 | GPL-2.0+ | linux-arm64 only | licensing-decision | ran (exit 0): http://127.0.0.1:8000 [200 OK] Country[RESERVED][ZZ], HTTPServer[SimpleHTTP/0.6 Python/3.14.8], IP[127.0.0.1], |
| wapiti | `wapiti` in kali-bench (sha256:c960c418394d…) | 3.2.10+dfsg-4 | GPL-2.0+ | linux-arm64 only | licensing-decision | ran (exit 0): [*] Generating report... A report has been generated in the file /tmp/w/wapiti.txt |
| burpsuite | `burpsuite` in kali-bench (sha256:c960c418394d…) | 2026.10.1-0kali1 | Proprietary (PortSwigger) — not redistributable | linux-arm64 only | not-redistributable | help-only (exit 0): /usr/bin/burpsuite /usr/share/burpsuite/burpsuite.jar  (proprietary; GUI) |
| john | `john` in kali-bench (sha256:c960c418394d…) | 1.9.0-Jumbo-1+git20261011-0kali1 | GPL-2.0+ (jumbo: mixed, some relaxed) | linux-arm64 only | licensing-decision | ran (exit 0): Session completed 0 password hashes cracked, 1 left |
| hashcat | `hashcat` in kali-bench (sha256:c960c418394d…) | 7.1.2+ds1-4 | MIT | linux-arm64 only | redistributable-permissive | help-only (exit 0): v7.1.2 hashcat (v7.1.2) starting in backend information mode  /nonexistent/.local/share/hashcat/sessions/backe |
| hydra | `hydra` in kali-bench (sha256:c960c418394d…) | 9.7-2 | AGPL-3.0 with OpenSSL exception | linux-arm64 only | licensing-decision | ran (exit 0): 1 of 1 target successfully completed, 2 valid passwords found |
| netexec | `netexec` in kali-bench (sha256:c960c418394d…) | 1.5.1-0kali2 | BSD-2-Clause | linux-arm64 only | redistributable-permissive | help-only (exit 0): [*] First time use detected [*] Creating home directory structure  (needs SMB/WinRM/etc. targets) |
| responder | `responder` in kali-bench (sha256:c960c418394d…) | 3.2.2.0-0kali2 | GPL-3.0 | linux-arm64 only | licensing-decision | help-only (exit 0): __   .----.-----.-----.-----.-----.-----.-- |
| evil-winrm | `evil-winrm` in kali-bench (sha256:c960c418394d…) | 4.1-0kali3 | LGPL-3.0 | linux-arm64 only | licensing-decision | help-only (exit 0): v4.1  (needs a WinRM target) |
| searchsploit | `searchsploit` in kali-bench (sha256:c960c418394d…) | 20261027-0kali1 | GPL-2.0+ (tool); Exploit-DB content terms not verified | linux-arm64 only | licensing-decision | ran (exit 0): ---------------------------------------------- ---------------------------------  Exploit Title |
| setoolkit | `setoolkit` in kali-bench (sha256:c960c418394d…) | 8.1.3+git20260604-0kali1 | BSD-style + others (Debian: GPL-2+, Other, UNKNOWN) | linux-arm64 only | licensing-decision | help-only (exit 0): /usr/bin/setoolkit /usr/share/set/setoolkit  (interactive; social engineering) |
| beef-xss | `beef-xss` in kali-bench (sha256:c960c418394d…) | 0.6.0.0-0kali6 | GPL-2.0 with derived-work interpretation; commercial licence sold | linux-arm64 only | licensing-decision | help-only (exit 0): /usr/share/beef-xss/beef  (server; needs a configured service) |
| yara | `yara` in kali-bench (sha256:c960c418394d…) | 4.5.8-1 | BSD-3-Clause | linux-arm64 only | redistributable-permissive | ran (exit 0): lb /tmp/fx/index.html |
| binwalk | `binwalk` in kali-bench (sha256:c960c418394d…) | 2.4.3+dfsg1-3 | MIT (v2 python) | linux-arm64 only | redistributable-permissive | ran (exit 0): DECIMAL       HEXADECIMAL     DESCRIPTION 0             0x0             HTML document header 62            0x3 |
| exiftool | `exiftool` in kali-bench (sha256:c960c418394d…) | 13.55+dfsg-1 | Perl terms (Artistic or GPL-1+) | linux-arm64 only | licensing-decision | ran (exit 0): File Type                       : HTML File Type Extension             : html |
| clamav | `clamscan` in kali-bench (sha256:c960c418394d…) | 1.4.6+dfsg-1 | GPL-2.0; signature DB downloaded separately (not shipped) | linux-arm64 only | licensing-decision | ran (exit 1): /tmp/w/sample.bin: LB-Fixture-Sig.UNOFFICIAL FOUND  (custom fixture signature; no ClamAV database is shipped) |
| testssl.sh | `testssl` in kali-bench (sha256:c960c418394d…) | 3.2.4+dfsg-2 | GPL-2.0 | linux-arm64 only | licensing-decision | help-only (exit 0): #####################################################################   (no TLS fixture in this probe) |
| ssh-audit | `ssh-audit` in kali-bench (sha256:c960c418394d…) | 3.3.0-2 | MIT | linux-arm64 only | redistributable-permissive | help-only (exit 0): # ssh-audit v3.3.0, https://github.com/jtesta/ssh-audit    (no SSH fixture in this probe) |
| httpx-projectdiscovery | `httpx` in artex (sha256:00d606d0b487…) | (see image) | MIT | linux-arm64 only | redistributable-permissive | ran (exit 0): http://127.0.0.1:8000 [LB fixture] |
| katana | `katana` in artex (sha256:00d606d0b487…) | (see image) | MIT | linux-arm64 only | redistributable-permissive | ran (exit 0): http://127.0.0.1:8000 http://127.0.0.1:8000/a?q=1 |
| dalfox | `dalfox` in artex (sha256:00d606d0b487…) | (see image) | MIT | linux-arm64 only | redistributable-permissive | invoked-args-rejected (exit 2): dalfox v3 rejected the probe arguments (exit 2); not re-run — no successful run recorded |
| subfinder | `subfinder` in artex (sha256:00d606d0b487…) | (see image) | MIT | linux-arm64 only | redistributable-permissive | help-only (exit 0): Subfinder is a subdomain discovery tool that discovers subdomains for websites by using passive online sources |
| bbot | `bbot` in artex (sha256:00d606d0b487…) | (see image) | AGPL-3.0 | linux-arm64 only | licensing-decision | help-only (exit 0): ______   _____   ____ _______ |

Bundling reality: these are Debian/Kali packages (and Go/Python installs in artex) for **linux-arm64**. None is a macOS or
Windows binary; none is copied into Armor's app. They run only through `lb-container-fallback.mjs` (opt-in per run, image
pinned by content id, `--network none`). **A real assessment target is refused** (`container-egress-scoping-not-implemented`):
no mechanism yet limits a container's network to the approved scope, so nothing runs against a real host through the fallback.
Linux x64 / Windows: no images present (bench and artex are arm64 only).

## Native (inside Armor) — what is ready / missing / needs a decision
| Tool | darwin-arm64 | Other platforms | Licence | Status |
|---|---|---|---|---|
| Ghidra 12.2 headless + Temurin 25 | **shipped in Armor** (Developer-ID-signed natives); never run in place (per-user verified copy) | no linux_arm_64 / mac_x86_64 natives in the bundle | Apache-2.0 (+GPL/ subdir), GPL-2.0+CPE | ready (macOS arm64) |
| REA static reader | shipped (own code) | all (Node) | own | ready |
| LB governed module (5 public methods) | shipped (own code) | all (Node) | own | ready; transport = local file |
| nuclei 3.11.1 | Homebrew local build present (MIT), **not an upstream release**; Go module notices missing; needs Developer ID re-signing | upstream assets exist but not present (no download) | MIT | needs licence notices + signing decision |
| curl (http-probe) | /usr/bin/curl is an Apple system binary — **not shippable** | none | curl | missing a shippable build |
| UPX 5.3.0 (used by Armor's scan if present) | Homebrew build present, not bundled | — | GPL-2.0+ w/ exception | licensing decision |
| Everything in the fallback table | no native macOS build present | — | see table | Linux-only via fallback |

## Per-class decisions the owner must make (nothing downloaded, deleted or replaced)
- **Permissive, could ship natively after fetching upstream builds + notices (download needs approval):** nuclei, ffuf, gobuster,
  hashcat, netexec, yara, binwalk, ssh-audit, httpx (PD), katana, dalfox, subfinder.
- **Licensing decision (copyleft / special terms):** nmap (NPSL — OEM licence needed for proprietary bundling), sqlmap, nikto
  (DB terms), whatweb, wapiti, john, hydra (AGPL), responder, evil-winrm (LGPL), searchsploit/Exploit-DB, SET, BeEF, exiftool,
  ClamAV (+ signature DB), testssl.sh, bbot (AGPL), Metasploit (mixed).
- **Not redistributable:** Burp Suite (proprietary).
- **Scope/boundary review regardless of licence:** Metasploit/msfvenom, hydra, responder, evil-winrm, SET, BeEF, netexec
  (exploitation, credential attacks, LAN poisoning, social engineering) — LB currently has adapters only for http-probe and nuclei.

## Supply-chain clearance (2026-11-17)
Per-tool provenance, scan, licence and admission status for the quarantined native artifacts: `littlebrother/supply/CLEARANCE-REPORT.md`. Today zero third-party tools are packaged.
