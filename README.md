**Version in use: 1.4.4 — still under ongoing testing.** The latest published release is 1.4.2.

<p align="center"><img src=".github/scripture-armor-logo.png" width="240"></p>

# Scripture Armor

## Evidence, verification, and release doctrine

Ronin Inc applies this evidence standard across its products and libraries. It is a documentation and acceptance standard, not a claim that every component is production-qualified or that a feature is already available.

- **Evidence before claims.** Distinguish observed facts, independently verified calculations, model drafts, proposed changes, and unknowns. Never invent source material, successful work, outputs, availability, permissions, or a result of checking. An absence claim requires evidence of the scope actually checked; missing evidence is not proof of absence. Confidence and correct formatting are not substitutes for factual verification.
- **Traceable evidence.** Record the source revision or artifact version, stable evidence IDs, provenance and applicable license, exact test inputs and outputs, and hashes where meaningful. Preserve unsuccessful and inconclusive tests as historical findings. Corrections append a new record naming what is superseded; dependent claims must be rechecked and stale claims must not remain active. Only independently checked, approved passing evidence may serve as the active reference for a capability; a passing test proves only its stated scope.
- **Benchmark discipline.** Freeze the candidate, dataset revision, sample IDs, rubric, held-out gold, and hardware/software profile before measuring. Record raw results, accuracy, latency, memory, context, failure cases, and whether inference was actually local. A restricted subset, fixture, static review, dry run, or emulator is not a full published leaderboard, physical-device proof, or production qualification. Report unverified, failed, partly supported, and verified claims distinctly; do not pool unlike measures into a misleading score.
- **Acceptance and human review.** Verify individual components with reproducible isolated tests, then independently check the complete user-facing path with the actual candidate artifact. Keep exact failing cases, diagnose the cause, make a bounded correction, and rerun both the regression and held-out cases. Human review and applicable consent precede promotion or action. Do not claim a release until applicable CI, signature, update compatibility, packaging, and installation acceptance have passed for that exact artifact. A draft PR, local build, or signed test candidate is not a live release.
- **Privacy and responsibility.** Default to private, owner-controlled data and local processing when feasible. External disclosure, data access, and side effects require appropriate authorization, consent, and least privilege. Keep secrets and private evidence out of public documentation. Do not execute untrusted material, weaken existing safeguards, or treat a model's output as authorization. Preserve the separation between businesses, tenants and test data.
- **Separate scorecards.** Keep internal engineering qualification distinct from commercial readiness and marketing claims. Publish only supported, appropriately scoped evidence and limitations. User-facing uncertainty should be intelligible, not hidden behind a score or status label.

For Scripture Armor, distinguish documented protective capabilities from independently verified protections. Maintain strictly scan-only, owner-authorized and least-privilege boundaries; no exploit execution or target mutation. A signed candidate, isolated test, or proof of one cryptographic operation does not establish universal protection or live vault readiness.


**A sealed vault for your keys, your data, and your software — where nothing gets in or out without the owner's approval.**

Scripture Armor seals what matters into packages that stay unreadable to everyone but their owner. A sealed package doesn't open on a stranger's machine, doesn't open because someone holds the file, and doesn't open because a password leaked — there is no password. It opens where its owner sealed it, when the owner approves, and it can prove it hasn't been touched: alter a byte and the seal says so. A compromised machine knocks on a sealed door; it doesn't become the door. You don't need a password or a lock and key — for a door that no one can find.

**Getting Armor.** Armor is a standalone app. It does not need Kingmaker or any other Ronin app.

| Where | Status |
|---|---|
| [ronininc.org](https://ronininc.org/scripture-armor) | Downloads are paused for now |
| Ronin Launcher | Offers Armor as its own download. Ronin sets the Launcher up for clients, by appointment |
| This repository | The [newest release](https://github.com/ronininc/scripture-armor/releases/latest), signed and notarized |

Downloads are linked to each person's account email. You sign in to Armor with that email and a one-time code.

**What Armor does**

- **Seals** files and whole repositories so only their matching copy can open them, with your approval each time.
- **Reads code for security flaws** and drafts one bug report per finding.
- **Reviews files, links and programs** in a sandbox before you trust them.
- **Keeps apps out of your personal information** unless you allow it on Armor's own Permissions page, even when macOS already said yes. (Mac only for now. On macOS 27 and newer this covers 4 of the 24 permissions, see [App permissions](#app-permissions-blocked-unless-you-allow-it).)
- **Filters DNS** for your devices.
- **Calls home** when one of your sealed files turns up in someone else's Armor, or when a decoy file you planted is opened. You get an email. File contents are never sent, and you can turn it off. (The desktop app does this; the command-line tools never connect to anything.)

**What's in this repository**

| Path | What it holds |
|---|---|
| `scripture-armor/` | The desktop product: owner panel, scanner box, sandboxes, installers for macOS, Linux and Windows |
| top level (`armor.mjs`, `vaultd.mjs`, …) | The command-line tools and vault daemon |
| `lib/` | Shared engines, including REA |
| `android/companion/` | The Android companion app |
| `docs/` | Technical brief, security reviews, screenshots, DNS Shield and custody notes |

The command-line tools need **Node 24 or newer** and have no npm dependencies. The Mac app brings its own Node.

**Price:** Armor is free. Ronin Inc charges only if you want us to set it up and configure it for you.

> A verified email account is all activation needs; the app no longer checks for payment. The licence files and `docs/` still describe the earlier paid membership and have not been changed to match yet. The licence files are the terms in force until they are updated. See [License](#license).

*How it works — the mechanism, for the technical reader — is documented below.*

---

## The Ronin family

Every public app works on its own. None of them needs the Launcher. Where an app has an account, it is your email address.

| App | What it does | How to get it |
|---|---|---|
| Kingmaker | A voice-driven agent that runs on your own computer | [Public repo](https://github.com/ronininc/kingmaker). Free for independent creators; companies need a paid licence |
| **Scripture Armor** (this one) | Seals your files, reads code for flaws, and keeps apps out of your personal information | [Public repo](https://github.com/ronininc/scripture-armor). The app is free |
| Brain Library | Which local AI models work best on which Mac, with the benchmarks | [Public repo](https://github.com/ronininc/kingmaker-brain-library) |
| Skill Library | 344 reusable build skills for coding agents | [Public repo](https://github.com/ronininc/ronin-skill-library) |
| Ronin Home | An Android home screen and keyboard | [Public repo](https://github.com/ronininc/ronin-os). Open source |
| Ronin Launcher | One place to install and set up every Ronin app, and to reach your computer from your phone | Private. Ronin installs it for you, [by appointment](https://www.ronininc.org/schedule/) |
| Solomon | The paid layer on top: takes the request in, checks the result, hands it over | Private. Comes with the Launcher |

Ronin Inc charges when you want us to set things up and configure them for you.

## What it looks like

Every page of the desktop app. The pictures use demo data: the firewall numbers, alerts, addresses and accounts in them are made up.

### HOME

| | |
|---|---|
| **STATUS**<br><img src="docs/screenshots/home-status.png" alt="HOME page, STATUS" width="400"> | **NUMBERS**<br><img src="docs/screenshots/home-numbers.png" alt="HOME page, NUMBERS" width="400"> |
| **DEVICE**<br><img src="docs/screenshots/home-device.png" alt="HOME page, DEVICE" width="400"> | **HOW IT WORKS**<br><img src="docs/screenshots/home-how-it-works.png" alt="HOME page, HOW IT WORKS" width="400"> |
| **RUN**<br><img src="docs/screenshots/run.png" alt="HOME page, RUN" width="400"> |  |

### FIND FLAWS

| | |
|---|---|
| **SCAN**<br><img src="docs/screenshots/find-flaws-scan.png" alt="FIND FLAWS page, SCAN" width="400"> | **RULES**<br><img src="docs/screenshots/find-flaws-rules.png" alt="FIND FLAWS page, RULES" width="400"> |
| **REPORTS**<br><img src="docs/screenshots/find-flaws-reports.png" alt="FIND FLAWS page, REPORTS" width="400"> |  |

### LIVE

| | |
|---|---|
| **FEED**<br><img src="docs/screenshots/live-feed.png" alt="LIVE page, FEED" width="400"> | **TRY IT**<br><img src="docs/screenshots/live-try-it.png" alt="LIVE page, TRY IT" width="400"> |

### SEALED

| | |
|---|---|
| **FILES**<br><img src="docs/screenshots/sealed-files.png" alt="SEALED page, FILES" width="400"> | **DECOYS**<br><img src="docs/screenshots/sealed-decoys.png" alt="SEALED page, DECOYS" width="400"> |
| **ALERTS**<br><img src="docs/screenshots/sealed-alerts.png" alt="SEALED page, ALERTS" width="400"> |  |

### PHONES

| | |
|---|---|
| **PHONES**<br><img src="docs/screenshots/phones.png" alt="PHONES page" width="400"> |  |

### PERMISSIONS

| | |
|---|---|
| **YOUR APPS**<br><img src="docs/screenshots/permissions.png" alt="PERMISSIONS page, one row per app" width="400"> | **ONE APP**<br><img src="docs/screenshots/permissions-app.png" alt="PERMISSIONS page, the popup for one app" width="400"> |

### ACCOUNT

| | |
|---|---|
| **Sign in**<br><img src="docs/screenshots/sign-in.png" alt="ACCOUNT page, Sign in" width="400"> | **Activate**<br><img src="docs/screenshots/activate.png" alt="ACCOUNT page, Activate" width="400"> |
| **ACCOUNT**<br><img src="docs/screenshots/account.png" alt="ACCOUNT page, ACCOUNT" width="400"> | **SUPPORT**<br><img src="docs/screenshots/account-support.png" alt="ACCOUNT page, SUPPORT" width="400"> |
| **LINKS**<br><img src="docs/screenshots/account-links.png" alt="ACCOUNT page, LINKS" width="400"> | **BRAIN**<br><img src="docs/screenshots/account-brain.png" alt="ACCOUNT page, BRAIN" width="400"> |
| **UPDATES**<br><img src="docs/screenshots/account-updates.png" alt="ACCOUNT page, UPDATES" width="400"> |  |

### PALETTE

| | |
|---|---|
| **PALETTE**<br><img src="docs/screenshots/palette.png" alt="PALETTE page, PALETTE" width="400"> |  |

### Android companion

| CHECK FILES | MACS | PHOTO | MAC TOOLS |
|---|---|---|---|
| <img src="docs/screenshots/companion-check.png" alt="Companion, CHECK FILES" width="190"> | <img src="docs/screenshots/companion-macs.png" alt="Companion, MACS" width="190"> | <img src="docs/screenshots/companion-photo.png" alt="Companion, PHOTO" width="190"> | <img src="docs/screenshots/companion-tools.png" alt="Companion, MAC TOOLS" width="190"> |

See [the companion's README](android/companion/README.md).

## Find Flaws: read code and write bug reports

The **FIND FLAWS** tab reads code for security flaws, again and again, until
nothing new turns up. It only reads. Nothing is attacked, changed or run.

1. **Pick what to read.** A code folder, or a live address that is in scope for
   a bug bounty program. Source, dependencies, app and infrastructure files
   (Docker, Kubernetes, Terraform, CI, nginx) and archives are all read.
2. **Confirm the program's rules.** Paste the program page. Armor picks out the
   scope, speed limit, required headers and what is not eligible, and you
   confirm with a button. Needed for live addresses and for reports.
3. **Let it run.** It stops when several full passes in a row find nothing new,
   at your time limit, or when you press Stop.
4. **Finish the reports.** Each distinct bug gets its own draft files: one
   Markdown file and one JSON file, plus an index. A draft says where the flaw
   is, how someone could get in, the impact and the fix. A draft unlocks only
   after you record how you reproduced it. Armor never submits anything.

On a live site Armor's own fetcher reads what every visitor is served (pages,
scripts and source maps), at the program's speed limit and never above two
requests a second. It sends no forms or made-up values and skips links that
might do something. The tools only see the copies.

From a terminal:

```sh
cd scripture-armor
node code-scan-loop.mjs /full/path/to/project --minutes 15 --clean 2
```

Everything runs on your own machine. An 8 GB Mac is enough: the scan sizes
itself to the memory it finds and opens one box at a time there, which peaked
at about 750 MB on a 62 MB test project. Bigger machines run up to four.

**How well it works.** Measured on small projects with planted flaws that were
written without sight of the rules: it found 56 of 65 flaws and 1 of 8 logic
flaws, and wrongly flagged 9 of 64 safe look-alikes. Expect less on real
projects. "No more found" never means "no bugs exist". This scan does not take
compiled programs apart, and it does not look up known-vulnerable package
versions.

263 of the 266 named tools were measured on their own, with flaws planted by
someone who had not seen their checks: 1,539 of 1,749 found at the
first try, and 13 of 1,269 safe files reported by mistake. What was
missed was repaired afterwards. The other three, for air-gap tricks, blinking
lights and medical devices, were only tried on samples by their own writer.

### Use it from the Mac app

The Mac app (1.4.4 and later) includes the bug-hunt MCP server at
`Contents/Resources/armor/tools/armor-bughunt-mcp/` and the trusted Gitleaks
config. Run it with the app's bundled Node and `--print-config` to print a
ready-to-paste MCP client config. Setup and tools:
[tools/armor-bughunt-mcp/README.md](tools/armor-bughunt-mcp/README.md). Local
Gitleaks details: [docs/BUG-HUNT-GITLEAKS.md](docs/BUG-HUNT-GITLEAKS.md).

## App permissions: blocked unless you allow it

The **PERMISSIONS** page lists every app on your Mac with its name and logo.
Click one to see everything it could use: contacts, calendar, photos, camera,
microphone, screen, keyboard, files and more, 24 in all. Everything starts as
blocked. Press a switch to allow it.

1. Give Armor **Full Disk Access** once. macOS keeps its list of app
   permissions behind that switch.
2. Allow what your trusted apps need.
3. Press **TURN BLOCKING ON**. Armor changes nothing before that.

From then on Armor checks every four seconds. If an app has a macOS permission
you have not allowed in Armor, Armor has macOS take it back, checks that it is
gone, and writes it on the LIVE page. An allowed app still needs macOS to say yes:
macOS asks you as usual, and some permissions, such as all files, you turn on
yourself in System Settings.

**What it cannot do**

- It works while Armor is open. An app that has just been let in can look for
  up to a few seconds, and one that is already using something may keep it until
  you quit that app.
- Location is kept apart by macOS and is set in System Settings; the page has a
  button for it.
- macOS has no permission for a Mac's name, serial number or similar details, so
  no app can hide them from other apps.
- Command-line programs cannot be blocked. The page names them.
- macOS keeps the permissions that a work or school profile gives out apart.
  Armor cannot see or block those. On a Mac with such a profile the page says so.
- On macOS 27 and newer, most of it is out of reach. Since macOS 27, apps are no
  longer allowed to read macOS's full list of app permissions. With Full Disk
  Access, Armor can still see and block 4 of the 24: screen recording, keyboard
  and mouse, control of the Mac, and all files. From macOS 27.3 on, macOS asks how
  much that switch should cover. Armor needs **Bypass System Protections** there;
  **Choose Folders** is not enough. For the other 20 the page says that it cannot
  see them and opens System Settings, where you can look and change them yourself.
- Mac only for now. Windows and Linux are not covered.

When Armor could not read the list, the page says so. It never says that an app
has nothing because it could not look.

Your choices are signed with this installation's own key, so another program
cannot allow itself by editing the list. The code is
`scripture-armor/app-permissions.mjs`, and CI proves it against macOS's real
permission record on a real Mac with macOS 26. The same tests also passed on a
real Mac with macOS 27.0. macOS 27.3 has only been tried with made-up lists.

## The 274 tools, and the probe-only rule

Every registered tool may look; none may attack, leave its sandbox or reach
another program. `probe-policy.mjs` allows tools by name and refuses all
others, and no tool process can be given a network.

| Tools | What they are |
|---|---|
| 269 | Ronin's own read-only analyzers. They run only inside the sealed scanner box. |
| 3 | Built-in reading stages: source, REA and format inspection |
| 1 | Binary analysis with Ghidra (and UPX). Outside programs, run locally with their network cut off. |
| 1 | The execution pass: runs an uploaded program inside a sealed sandbox and reports what that gives away. macOS only. |

**All 274 look for real flaws.** 266 of them carry the name of a well-known
security tool. Each has checks of its own for the weakness that tool goes
after, such as company log-on settings for Rubeus or login tokens for jwt_tool,
and says where the flaw is, how someone could get in and how to fix it. Format
inspection does the same for files that are not text: key stores, certificates,
archives, documents, databases and saved models. Ghidra looks inside compiled
programs, and the execution pass reports crashes, damaged memory, printed
passwords and files left open to everyone. The full list is in the app under
FIND FLAWS, TOOLS. No third-party hacking tool is run or included.

The scanner box uses Seatbelt on macOS and namespaces on Linux. Files cross
into it, and results out of it, sealed with the same post-quantum format as
packages. With no such sandbox available, nothing runs. Binary analysis is
refused on Windows, because its network cannot be cut off there yet. Details
and test results: `ARCHITECTURE.md` in `scripture-armor/tools/ronin/scanner-box/`.

## The doctrine

This section is the design in its author's own terms. It is reproduced
in full because everything after it — every mechanism in this README —
exists to implement exactly this, and nothing else.

**Scripture Armor forms a CLOSED LOOP within whatever system it is
applied to.**

**The daemon checks GENERATED HASHES when data packets LEAVE the
system** — egress is when a packet becomes an attack surface. **Hashes
are generated when the information leaves.**

**The armor is a CONTAINMENT layer**: a "trojan chameleon" that does no
damage — a reactionary, metadata-filled skin of randomly generated
unreadable glyphs around the packet while it is outside the loop.

**The machine that created the hash waits for the RETURN HASH to
match.** Every request already has a hash; now every hash gets
Scripture Armor.

**The trust anchor is the loop's own machine and the hashes it issued —
NOT sender identity between strangers.** A returning packet is valid
because its hash matches one the machine generated.

**Scripture Armor is an EXTENSION with completely agnostic train
tracks**: it bolts onto the boundary of whatever system it is applied
to, rides the hashes that system already generates per request, and
requires no changes to the host's internals or request formats.
Payload-, platform-, and host-agnostic.

**The glyphs are NOT letters.** The author's correction, verbatim:
*"Not letters — unreadable, untranslatable glyphs with metadata for
location and identity reporting."* A letter belongs to a language and
can be read and translated. These glyphs cannot. There is no underlying
language to translate from — the glyph mapping is re-shuffled per packet
from the Rosetta key, and much of the alphabet does not even render
without the bundled font. Untranslatable by construction, not by
difficulty. The metadata frame is the reporter: packet identity and
location are frame functions, by design.

**If the hashes don't match, the stolen data is a built-in homing
beacon.** The author's words: *"Plus if the hashes don't match the
stolen data is a built in homing beacon."* A stolen armored packet that
surfaces with a non-matching hash identifies itself: the signed frame's
canary names *which* packet was taken, the mismatch proves it left the
loop, and the network it wakes on is what it reports. Theft converts
the data from an asset into evidence against the thief. The posture is
**sight, not strike**: the beacon lawfully reports where it woke; there
is no hack-back.

---

## What a package is

```
SCRIPTURE-ARMOR v1
{ …metadata frame as JSON, Ed25519-signed… }
<glyph armor, one glyph per ciphertext byte, 48 per line>
```

- **Layer 1 — the math.** The content is sealed with ChaCha20-Poly1305
  (AEAD) under a random per-package file key. The file key is sealed to
  the recipient (X25519 ECDH + HKDF-SHA256 → ChaCha20-Poly1305).
  Tampering fails closed: a flipped glyph, a cut line, a swapped key
  block — the AEAD tag or the frame signature refuses it. **This layer,
  and only this layer, is the secrecy.**
- **Layer 2 — the skin.** The ciphertext is re-encoded in a glyph
  alphabet: 128 Private Use Area codepoints (U+E000–U+E07F, which do not
  render without a bundled font) mixed with 64 Linear A and 64 Cuneiform
  signs as decoys — 256 glyphs, one per byte. The alphabet's order is
  permuted per package by an HKDF stream seeded from that package's
  `armor_seed` — the Rosetta key — so the same file wrapped twice reads
  as two different unreadable texts, and there is no fixed mapping for
  anyone to learn. **Honest framing: the glyph layer is keyed
  obfuscation — a skin, not the lock.** It defeats eyeballs, casual
  tooling, and foreign fonts. It is never asked to defeat cryptanalysis;
  Layer 1 is the security foundation. The glyphs are not letters and
  there is no language here to translate.
- **The frame.** Every package carries a metadata frame, Ed25519-signed
  by the sender over the canonical frame fields plus a SHA-256 of the
  glyph body:

  | Field | What it is / does |
  |---|---|
  | `v` | Format version (1). |
  | `canary` | Random UUID minted at wrap time. The packet's identity — the name the registry knows it by and the name a beacon event reports. |
  | `created` | Wrap timestamp (ISO 8601). |
  | `expiry` | Optional expiry timestamp, or null. Policy stated by the frame, enforced by an honest daemon. Registered at egress and compared at return, so editing it breaks the return-match even if the frame is re-signed. |
  | `sha256` | SHA-256 of the *plaintext*. The hash generated when the information leaves; the return-match compares it, and a successful unwrap re-verifies the opened plaintext against it. |
  | `sender_sign_fp` | SHA-256 fingerprint of the sender's Ed25519 signing key. Registered at egress; a return signed by any other key fails the return-match. |
  | `sender_sign_pub` | The sender's Ed25519 public key (JWK `x`). The signature verifies against it. |
  | `recipient_seal_fp` | SHA-256 fingerprint of the recipient's X25519 sealing key — the copy this package was sealed to. The daemon refuses any package not sealed to itself. |
  | `armor_seed` | Seed for this package's glyph-alphabet permutation. |
  | `eph_pub`, `key_nonce`, `key_ct` | The sealed file key: ephemeral X25519 public key, nonce, and the AEAD-sealed file key. **Inside the signed canonical frame** — swapping the key block breaks the signature (proven under attack; see the test suite). |
  | `file_nonce` | The content AEAD nonce. |
  | `sig` | Ed25519 signature over the canonical frame + body hash. |
  | `sig_pq` | **(v4)** ML-DSA-65 signature over the same data. A v4 frame verifies only when BOTH signatures verify. |
  | `kem_alg`, `kem_ct` | **(v4)** `ML-KEM-768` and the 1088-byte KEM ciphertext of the hybrid key seal (below). Inside the signed canonical frame — stripping it breaks both signatures and the unseal. |
  | `sender_mldsa_fp`, `sender_mldsa_pub` | **(v4)** The sender's ML-DSA-65 fingerprint and public key. |
  | `recipient_kem_fp` | **(v4)** SHA-256 fingerprint of the recipient's ML-KEM-768 public key — the KEM half of the copy this package was sealed to. The daemon refuses a v4 package whose KEM half names a different copy. |

  **The post-quantum closure (v4, shipped).** Earlier versions named
  two classical parts and called them swappable: the Ed25519 frame
  signature and the X25519 key seal. Naming a swap is not shipping
  one, so v4 shipped both. The key seal is now **hybrid**: X25519 ECDH
  *and* ML-KEM-768 encapsulation, the two shared secrets concatenated
  into a single HKDF — an attacker must break both, so a future
  quantum machine that shatters X25519 still faces the ML-KEM secret,
  and harvest-now/decrypt-later is closed for every v4 package. The
  frame is **dual-signed**: Ed25519 *and* ML-DSA-65 over the same
  signed data; a v4 frame whose PQ signature or KEM block is stripped
  does not verify and does not open — downgrade is a refusal, never a
  fallback. Sealing to a pre-v4 identity (no ML-KEM key) is refused
  for the same reason. Pre-v4 identities gain PQ keys automatically,
  in place, the first time they are loaded — seal/sign fingerprints,
  trust relationships, and registry entries are untouched. Legacy
  v1–v3 packages still open, under exactly the cryptography they were
  honestly sealed with; re-seal them to move them under v4. The
  runtime requirement moved with the math: **Node ≥ 24** (ML-KEM /
  ML-DSA in the standard library), and the armor fails closed on a
  runtime that lacks them rather than sealing classical-only.

## Also shipped with v4 (the register, closing)

- **First contact (M.17).** `trust` now records an *introduction* —
  who introduced the identity, when, and a pairing SAS (Short
  Authentication String) computed over the peer's FULL key material,
  classical and post-quantum — printed at pairing time for the two
  humans to compare out-of-band. Re-trusting an existing label with
  different key material is refused outright: an introduction is
  replaced only by an explicit `untrust` first, never overwritten in
  silence.
- **Defenses that can't be fired at the owner (M.19).** The daemon
  budgets its own surfaces: pendings per origin are capped at 32
  (excess is shed and *counted* — the owner sees a count in the log,
  not a flood of approvals) and registrations per sender are capped
  per hour (registry bloat is a cost, so it is budgeted). Quarantine
  and beacon decisions continue to require authenticated events;
  unauthenticated noise dies at the signature gate before any state
  is touched.
- **The scanner's verdict is evidence, not a gate (M.11/M.12).** A
  Ghidra verdict can refuse a wrap and can demand the owner's
  override, but no verdict — clean or dirty — changes what an
  activated program *is*: code runs inside cells under the cell
  tiers' confinement, and content crossing inward arrives as data on
  a channel that cannot command. A document that scans clean can
  still be a lie; the armor governs crossings, not meanings, and
  says so.
- **No orphan packages (adoption).** `FORMAT.md` specifies the
  package format (v1–v4) completely, and `open-standalone.mjs` — a
  single file importing nothing from this codebase — opens every
  version. If this project died tomorrow, your packages would not
  die with it.

## The closed loop in operation

### Egress — the hash is generated when the information leaves

`armor.mjs wrap` / `wrap-repo` seal the package, write it, and then
**register the issuance** with the vault daemon of the loop it was
sealed for: `{canary, sha256, recipient_seal_fp, sender_sign_fp,
expiry, issued_at}` per package (repo mode registers every part and the
manifest). The daemon records it in its **issued-hash registry**
(`registry.json` in its identity dir, mode 0600, rewritten atomically
on every change and held in memory — re-read whenever the file
changes on disk — so registrations survive daemon restarts). The
registry, the address book's key material, and the identity itself
carry HMAC integrity tags keyed from the identity: an outside edit
to any of the three stores is detected on load and fails closed
rather than passing in silence. Registration is bound to the daemon's own
identity: an entry whose recipient is a different copy is refused, and
re-registering a canary with a different hash or expiry is refused as a
conflict.

**If the daemon is unreachable at wrap time, the issuance is not
silently skipped.** It is queued in `registry-outbox.jsonl` (mode
0600) in the wrapping identity's store, and the queue syncs on the
next successful registration contact — any later wrap, or an explicit:

```sh
node armor.mjs register somefile.scripture --socket <daemon-socket>
```

Until an issuance syncs, the daemon refuses that package as
*never-issued*. That is the doctrine working as designed: the loop only
opens what it knows it sent out.

The queue is not invisible while it waits: `armor.mjs identity` and
the daemon's owner status report how many issuances sit unsynced and
how old the oldest is, and a new wrap flushes the queue before it
proceeds whenever the daemon is reachable. If the queue itself is
ever lost, the refusal is no longer a dead end either: the package
still beacons *never-issued* — the testimony never changes — but when
its frame signature verifies and its sender is this copy or a trusted
peer, the daemon also records a **recovery candidate**. Only the
owner's explicit approval on the owner channel (`vaultd.mjs
recovery`, then `vaultd.mjs approve --id …`) derives the issuance
from the package itself, registers it, and opens it. A presentation
alone never registers anything.

### Transit — containment

Outside the loop, a package is the trojan chameleon: inert, unreadable,
untranslatable glyphs around AEAD ciphertext, carrying a signed frame
that names it (canary) and states its terms (expiry). It does no
damage, runs no code, phones nothing home by itself. It waits.

### Return — the daemon waits for the return hash to match

An unwrap request to the daemon passes these gates **in order**:

1. **Parse.** Not a `SCRIPTURE-ARMOR v1` package → refused.
2. **Recipient.** Sealed to a different copy → refused
   (`recipient-mismatch`).
3. **RETURN-MATCH.** The presented frame is compared against the
   registry entry for its canary:
   - no entry → **beacon event**, refused (`never-issued`);
   - entry already consumed by a successful return → **beacon event**,
     refused (`replay-consumed`);
   - `sha256` differs from the issued hash → **beacon event**, refused
     (`hash-mismatch`, with the expected hash recorded);
   - `expiry` differs from the issued expiry → **beacon event**,
     refused (`expiry-mismatch`) — this is what kills the re-sign
     attack: editing an expired package's expiry to 2099 and re-signing
     it under a fresh attacker key still fails, because the *issued*
     expiry is on record and the presented one no longer matches it;
   - `sender_sign_fp` differs from the issued sender → **beacon
     event**, refused (`sender-mismatch`) — a frame re-signed under
     any key but the one that issued it is not the packet that left.
4. **Signature.** Frame signature invalid → refused
   (`bad-frame-signature`). **Expiry.** Past the frame's expiry → refused (`expired`). **Decode.** Glyph body corrupt → refused (`armor-corrupt`). **Owner approval.** Only now does the request become *pending*,
   held for the approval window (default 120 s) — and pending is a
   **claim**: in the same atomic registry write, the daemon marks the
   entry claimed by this pending request. A second presentation of
   the same canary while a claim is live — even concurrently, on
   another connection — is a **beacon event**, refused
   (`replay-claimed`); it never creates a twin pending, so two
   approvals can never both unwrap the same packet. The pending entry
   the owner sees carries: request id, canary, plaintext SHA-256, file
   path, age, **sender sign fingerprint**, **registry status**
   (`issued-by-this-machine`), and any context the requester attached
   (repo restores attach their declared scale — see *Repo mode*). No
   approval in the window, the request dies **and the claim is
   released** — as it is if the requester disconnects unapproved, or
   on daemon shutdown. A released claim is not a consumption: the
   package has not returned until an unwrap succeeds, and it may pend
   again. **Unwrap.** Approval executes only for the pending that
   holds the claim (re-validated at approval time; a stale or foreign
   approval is refused as `claim-not-held` and consumes nothing).
   After approval the daemon unseals the file key, opens the AEAD,
   **re-verifies the plaintext SHA-256 against the frame**, writes
   the file (mode 0600) into its out dir, and **consumes the registry
   entry** (marked returned, with timestamp, claim cleared in the
   same write). Returns are one-shot: the same packet can never be
   opened twice — sequentially or concurrently.

### Beacon events and the testimony

Every boundary mismatch writes a first-class **beacon record** to the
daemon's testimony log (`vaultd.log`, mode 0600):

```json
{"ts":"…","event":"beacon","canary":"…","sha256":"…",
 "reason_class":"never-issued | hash-mismatch | expiry-mismatch | sender-mismatch | replay-consumed | replay-claimed",
 "presented_path":"/path/the/package/was/presented/from",
 "surface":{"daemon_label":"vault-b","seal_fp":"…","socket":"/path/vaultd.sock"},
 "expected_sha256":"… (when a registered hash exists)"}
```

The record names *which* packet (canary), *what* was wrong
(reason_class), *where it was presented from* (path), and *which
surface received it* (this daemon's label, seal fingerprint, socket).
That is the homing beacon: stolen data that surfaces at any copy of
this tool announces itself in that copy's testimony. `inspect` — the
tool you would point at a surfaced package anywhere — emits the **same
record shape** (to stderr, and appended to `beacon.log` in the identity
dir) whenever a package's frame signature does not verify
(reason_class `signature-invalid`, surface marked `"via":"inspect"`).

Posture, again: **sight, not strike.** Nothing in this tool calls out,
retaliates, or reaches back. The beacon fires where the packet wakes —
in the log of the machine it was presented to, for the owner of that
machine to testify from.

The testimony log also records registrations, pending requests,
approvals, refusals (including refused approvals, oversized frames,
and timeouts), and every successful unwrap. **The log is the receipt.**

## Repo mode — wrap an entire tree

```sh
node armor.mjs wrap-repo ./my-repo --to vault
# → ./my-repo.scripture-repo/
#     MANIFEST.scripture          (the sealed index package)
#     RESTORE-INFO.json           (cleartext restore-scale sidecar)
#     files/<path>.partNNNN.scripture   (one package per chunk)
```

The scan is recursive and total: everything is wrapped except `.git/`
and `node_modules/` (skipped by rule). Symlinks are never followed;
they are recorded in the manifest as skipped. Relative paths are
preserved under `files/`.

**Scale.** Files are read in fixed-size chunks (default 4 MiB,
`--chunk-size <bytes>`). Each chunk becomes its own complete package —
own file key, own frame, own signature, own registry entry. The
manifest records every file's path, size, mode, whole-file SHA-256, and
each part's SHA-256 and canary, and is then sealed as one ordinary
package itself (and registered like one). Peak memory is a few
chunk-sized buffers plus one chunk's glyph text, **no matter how large
the file or the repo** — a 10 GB file wraps exactly like a 10 KB one;
it just produces more parts. A zero-byte file produces zero parts: it
exists only in the sealed manifest and is recreated on unwrap.

**Verify without opening anything:**

```sh
node armor.mjs verify ./my-repo.scripture-repo
```

Checks every package's frame signature, sender/recipient consistency
with the manifest package, part sequencing, and expiry. It never
unwraps: full content-hash verification against the manifest happens
inside `unwrap-repo`, after the daemon approves each package. Two
honest limits: zero-byte files leave no package on disk, so `verify`
cannot see them — they are vouched for by the sealed manifest alone;
and `verify` cannot detect two part packages swapped on disk — the
manifest hash chain catches that at restore, and the test suite proves
both behaviors.

**Restore, and the hardening around it:**

```sh
node armor.mjs unwrap-repo ./my-repo.scripture-repo --into ./my-repo-restored
# each package prints "pending approval: <canary> — owner runs: …"
node vaultd.mjs approve --id <request-id>   # once per package
```

Every package goes through the daemon and is individually approved and
individually return-matched; there is no batch key and no silent path.
`unwrap-repo` verifies every part's SHA-256 against the manifest, then
every file's whole-file SHA-256, before it reports success. Around
that, the restore path is hardened, in this order:

- **Restore scale in the approval prompt.** The wrapped tree carries
  `RESTORE-INFO.json`, a cleartext sidecar declaring the restore scale
  (file count, part count, total bytes). When the manifest package is
  presented, that scale travels with the request and appears in the
  pending entry the owner approves — a manifest that would restore
  20,000 files says so *before* the owner approves it. The sidecar is
  **advisory and untrusted**: before the manifest's one-shot return is
  spent, the manifest is opened verify-only — every gate and the
  owner's approval, but no consumption — and the sidecar's declared
  counts are cross-checked against the sealed manifest. Any
  divergence aborts the restore with the manifest's return unburned:
  fix the sidecar and re-run. (The cross-check once ran only after
  the consuming open, so a corrupted sidecar burned the manifest
  permanently; the verify-first order is the fix.) Trees
  wrapped before the sidecar existed declare nothing in the prompt —
  their counts are still validated against themselves (next point) —
  and the prompt says exactly that.
- **Manifest count validation.** The manifest's declared
  `fileCount` / `partCount` / `totalBytes` must equal its own contents
  (entries, parts, summed sizes). A lying manifest restores nothing.
- **Symlink refusal.** Every component of every restore path — the
  target itself, manifest dirs, file parents, the file — is `lstat`ed;
  if any existing component is a symlink, the restore refuses. A
  pre-planted symlink inside the target cannot redirect a write
  outside it.
- **Mode masking.** Manifest modes are applied masked to `0o777`:
  setuid/setgid/sticky bits recorded in a manifest are never applied
  to restored files.
- **Part containment.** Every `part.package` must resolve inside the
  wrapped tree before it is read; a manifest pointing outside the tree
  is refused before any package is opened.

## The daemon

On the loop's machine (the matching copy):

```sh
node vaultd.mjs serve                     # socket: ~/.scripture-armor/vaultd.sock
node vaultd.mjs serve --out-dir ~/vault-out --approval-window-ms 120000
```

### Default install posture — always-on vaultd

**The vault daemon is always on by default.** A daemon that only runs
when somebody remembers to start it is not a boundary keeper, so the
standard install registers `vaultd` as a boot-level service wherever
the tree ships a service path:

| Platform | Default service registration |
|---|---|
| **macOS** | **Implemented — the default.** `mac/install-armor.sh` installs vaultd as a system **LaunchDaemon** (`org.ronininc.scripture-vaultd`, `RunAtLoad` + `KeepAlive`): started by launchd at boot, **before any login**, running as the owner user, surviving logout. A pre-existing per-user LaunchAgent install is booted out and its plist is moved aside as a backup, never deleted. |
| **Linux** | **Implemented in `scripture-armor/`.** `scripture-armor/linux/install-armor.sh` installs vaultd as a systemd service that starts at boot, before any login. The top-level tree has no Linux installer. |
| **Windows** | **Implemented in `scripture-armor/`, not yet run on a live Windows machine.** `scripture-armor/windows/install-armor.ps1` registers vaultd as a boot task. |

**Designated hosts (macOS).** On a host designated as an always-on
armor node, the standard install also sets the system sleep policy so
sleep and lid-close cannot take the daemon down:

```sh
bash mac/install-armor.sh --designated-host
# (or: SCRIPTURE_ARMOR_DESIGNATED_HOST=1 bash mac/install-armor.sh)
```

That runs `pmset -a disablesleep 1` — and the installer **prints**
that it did, with the revert (`sudo pmset -a disablesleep 0`). No
system change is made silently: the daemon install, the agent
migration, and the sleep-policy change are each printed as they
happen, and a non-designated install leaves sleep untouched and says
so.

**Opting out (macOS).** The always-on daemon is the default, not a
trap:

- Lighter fallback (starts at login, can be stopped by logout/sleep):
  `bash mac/install-armor.sh --user-agent` — a per-user LaunchAgent.
- No service at all: `bash mac/install-armor.sh --no-daemon`
  (or `SCRIPTURE_ARMOR_DAEMON=off`). vaultd then runs only when
  started manually: `node vaultd.mjs serve`.
- Removing the default daemon later:
  `sudo launchctl bootout system /Library/LaunchDaemons/org.ronininc.scripture-vaultd.plist`
  and delete that plist; restore sleep with
  `sudo pmset -a disablesleep 0` if the designated-host policy was set.

The manual `serve` commands above remain the way to run the daemon in
the foreground (development, or under Kingmaker's launcher).

Request an unwrap (from the same host), then approve it as the owner:

```sh
node vaultd.mjs unwrap ~/release-key.p12.scripture release-key.p12
# → {"state":"pending-approval", …} — the daemon holds it
node vaultd.mjs pending                   # see what's waiting, with sender + registry status
node vaultd.mjs approve                   # the owner's hand on the gate
# → the waiting client receives {"state":"unwrapped", "out": "…", "sha256": "…"}
```

Approval is a **local owner action on the host** — the `approve`
command above. That is deliberate: the closed loop means no network
caller, token, or script option can open a package without the owner
of the matching copy acting, per package, in the open.

### Daemon protocol (Unix socket, one JSON object per line)

| Request | Response |
|---|---|
| `{"cmd":"status"}` | label, seal/sign fingerprints, uptime, pending count, registry counts (issued / returned) |
| `{"cmd":"register","entries":[{canary, sha256, recipient_seal_fp, sender_sign_fp, expiry, issued_at}, …]}` | `{ok:true, registered:n, canaries:[…], refused:[{canary, error}, …]}` — entries sealed to a different copy, and canaries re-registered with a different hash/expiry, are refused per entry |
| `{"cmd":"unwrap","path":"…","out":"…","context":"…"}` | streams: `pending-approval` (with id, sender fp, registry status, context) → after owner approval `unwrapped`; or an immediate refusal / beacon object |
| `{"cmd":"pending"}` | the pending list, each entry with sender sign fingerprint + registry status + context |
| `{"cmd":"approve","id":"…"}` | approves one pending request; an unknown, consumed, or expired id is refused (`no-matching-pending-request`) and the refusal is logged |

A request line is capped at 1 MiB; an oversized unterminated frame is
dropped and logged (`oversized-frame`). Packages travel by filesystem
path, never by socket — the socket carries only control records.

## Setup — two copies

On each machine (or each identity dir):

```sh
node armor.mjs identity --label vault        # prints a public block
node armor.mjs identity --label laptop
```

`identity` creates `~/.scripture-armor/identity.json` (mode 0600, dir
0700): an X25519 sealing keypair + an Ed25519 signing keypair. It
prints **one portable public block** (base64). That block is the only
thing that travels. Give each copy the other's block:

```sh
node armor.mjs trust vault '<public-block-from-the-vault-copy>'
```

`trust` validates the block's key material — a garbage block or one
carrying fake keys is refused on the spot, not discovered at first
wrap. Private keys are never printed, never exported, never leave the
store.

## Commands

```sh
node armor.mjs identity [--label <name>] [--identity-dir <dir>]
node armor.mjs trust <label> <public-identity-block> [--identity-dir <dir>]
node armor.mjs wrap <file> --to <label> [--expires <ISO date>] \
    [--identity-dir <dir>] [--register-socket <path>]
node armor.mjs register <file.scripture>… [--socket <path>] [--identity-dir <dir>]
node armor.mjs inspect <file.scripture> [--identity-dir <dir>]
node armor.mjs wrap-repo <dir> --to <label> [--out <dir>] \
    [--chunk-size <bytes>] [--expires <ISO date>] \
    [--identity-dir <dir>] [--register-socket <path>]
node armor.mjs unwrap-repo <wrapped-dir> --into <dir> [--socket <path>] \
    [--daemon-out-dir <dir>] [--identity-dir <dir>]
node armor.mjs verify <wrapped-dir>
node vaultd.mjs serve [--identity-dir <dir>] [--socket <path>] \
    [--out-dir <dir>] [--approval-window-ms <n>]
node vaultd.mjs status|pending|approve|unwrap … [--socket <path>] [--identity-dir <dir>]
```

`inspect` reads a frame — canary, dates, plaintext SHA-256, sender,
recipient, signature validity — **without** unwrapping, and beacons
(see above) when the signature does not verify.

## Files

| Path | What |
|---|---|
| `~/.scripture-armor/identity.json` | this copy's private identity (0600) — sealed under the unlock passphrase after `seal-identity` |
| `~/.scripture-armor/custody.json` | the record of a split identity: threshold, custodians, public keys — never key material (0600) |
| `~/.scripture-armor/addressbook.json` | trusted peers' public blocks |
| `~/.scripture-armor/registry.json` | the daemon's issued-hash registry (0600) |
| `~/.scripture-armor/registry-outbox.jsonl` | issuances queued while the daemon was unreachable (0600) |
| `~/.scripture-armor/vaultd.sock` | daemon socket (default) |
| `~/.scripture-armor/vaultd.log` | the testimony: registrations, matches, beacons, approvals, unwraps |
| `~/.scripture-armor/beacon.log` | beacon records emitted by `inspect` |
| `~/.scripture-armor/out/` | daemon unwrap output (default `--out-dir`) |
| `<file>.scripture` | a wrapped package — inert anywhere else |
| `<dir>.scripture-repo/` | a wrapped repo: `MANIFEST.scripture` + `RESTORE-INFO.json` + `files/…` |
| `dns-profiles/` | DNS configuration profiles for phones and computers (below) |
| `mac/install-armor.sh` | the standard Mac install — identity + the default always-on daemon (below, *Default install posture*) |
| `mac/install-daemon.sh` | renders + installs the vaultd service (system LaunchDaemon by default; LaunchAgent only as explicit fallback) |
| `mac/org.ronininc.scripture-vaultd.plist` | the launchd template the daemon installer renders with the owner's paths |
| `/Library/LaunchDaemons/org.ronininc.scripture-vaultd.plist` | the installed default daemon (macOS, after install) |

## DNS: the agnostic-tracks surface for traffic

DNS is the one lookup protocol every operating system already speaks —
phones, laptops, servers, all of them, with no host changes and no app
support required. That makes DNS the natural place for Scripture
Armor's agnostic-tracks idea to reach *traffic*: the `dns-profiles/`
directory ships configuration profiles that point a device's lookups at
a resolver running **inside the operator's own closed loop**, so the
queries travel between the device and the loop on encrypted DNS
(DNS over HTTPS / DNS over TLS) instead of going to whatever resolver
the local network hands out — the same boundary posture as the armor
itself, applied to the one flow every device always emits.

**Honest mechanics — read this before the profiles.** A DNS profile
wraps the **DNS layer: the queries**. It does **not** wrap all of the
device's traffic, and nothing in this directory claims it does.
Wrapping the full traffic is a separate posture (VPN On Demand — the
Apple template carries a commented, inactive sketch of it, and the
distinction is stated there too). Anyone who tells you a DNS setting
"encrypts your traffic" is selling you the confusion this paragraph
exists to prevent: what rides inside the loop under these profiles is
*which names the device asks about*, asked of *your* resolver, over an
encrypted channel — which is precisely the metadata that open-network
resolvers otherwise collect.

What's in `dns-profiles/`:

| File | For |
|---|---|
| `scripture-armor-dns.mobileconfig` | iOS + macOS — one Apple configuration profile: DNS Settings payload, DNS over HTTPS, with a commented optional VPN On Demand section |
| `android-private-dns.md` | Android — Private DNS (DoT) hostname steps |
| `windows-doh.md` | Windows — encrypted DNS settings steps + registry snippet |
| `linux-resolved.conf` | Linux — systemd-resolved drop-in (DoT, fail-closed) |
| `linux-stubby.yaml` | Linux/BSD — stubby upstream config (DoT) |

**Operator fields.** Every server value in these files is a marked
placeholder — `https://dns.example-loop.invalid/dns-query` and the
TEST-NET-1 address `192.0.2.53`. `.invalid` can never resolve and
192.0.2.0/24 is a documentation range: the templates cannot
accidentally point a real device at a real server. Replace them with
your loop resolver's hostname/address (and mint fresh profile UUIDs)
before enrolling anything.

**Running the resolver on the loop's node.** The resolver itself is
the operator's choice and nothing here vendors one. Real, open
options that serve DoH/DoT and are commonly run exactly this way:
**dnscrypt-proxy**, **AdGuard Home**, **Technitium DNS Server** —
pick one, run it on a node inside your loop (the same machine that
hosts your vault is the natural home), bind it to your loop's
interfaces, and point the profiles at it. Loop discipline applies:
give enrolled devices *only* loop resolvers (a foreign fallback
quietly routes lookups back outside), and prefer the fail-closed
modes the platform offers (e.g. "Encrypted only" on Windows,
`DNSOverTLS=yes` on systemd-resolved).

**How enrolled devices relate to the loop.** An enrolled device is a
client of the loop's resolver, nothing more: enrollment does not give
the device the loop's keys, does not make it a vault copy, and does
not let it open packages. It means one thing — when that device asks
"name, please," it asks *your machine*, inside *your boundary*, over
an encrypted channel, and your machine's resolver logs are the
testimony of what was asked. The loop gained ears at its edge; the
keys stayed home.

## Identity sealed at rest

`identity.json` used to carry the four private keys in the clear, with
file mode 0600 as the only defence. A sealed store keeps the whole
identity as one ChaCha20-Poly1305 ciphertext under a key derived (scrypt)
from an unlock passphrase that is **not in the store**. The public keys
stay readable beside it and are bound into the ciphertext, so they
cannot be swapped.

```
export SCRIPTURE_IDENTITY_PASSPHRASE='…at least 12 characters…'
node armor.mjs seal-identity            # seal an existing store in place
node armor.mjs identity                 # "at rest: sealed"
node vaultd.mjs serve                   # the daemon unlocks with the same variable
```

**If the identity may have been copied, rotate it.** Sealing protects the
file from now on; it cannot un-copy a key that was already readable.

```bash
node armor.mjs rotate-identity --new-identity-dir ~/.scripture-armor-new
```

This mints a new identity in the new folder (sealed, so a passphrase must be
set), has the old identity sign a succession record naming it, and marks the
old store as rotated. The rotated store still opens what was sealed to it,
but refuses to seal anything new. Afterwards: have each peer `trust` the new
public block (compare the printed SAS out of band — a thief holding the old
key could sign a succession record too), re-seal what the old store holds
from the new one, then delete the old store. Anyone who already holds both a
copy of the old key and a copy of a package can still open that copy.


- The passphrase is read from `SCRIPTURE_IDENTITY_PASSPHRASE`, or from
  the file named by `SCRIPTURE_IDENTITY_PASSPHRASE_FILE` (a mounted
  secret or service credential). It is never taken as an argument. A
  passphrase file inside the identity store is refused.
- With either variable set, a **new** identity is born sealed; its
  private keys never reach the disk in the clear.
- Sealing re-reads and opens the new file before it removes
  `identity.json.pre-migration-backup`, which holds the same keys in the
  clear.
- Without the passphrase the daemon exits 78 and says why. With a
  plaintext store it still starts, warns on stderr, and its owner
  `status` reports `identity_at_rest: "plaintext"`.
- Any edit to a sealed file — a swapped public key, a changed label, a
  flipped byte, weakened derivation parameters — refuses to open.
- Sandboxed cells are spawned with a constructed environment and do not
  inherit the passphrase.

**Lose the passphrase and the identity is gone**, along with every
package sealed to it. Keep it somewhere that is not this machine's disk.

**What this does not close.** A process running as the owner while the
daemon is unlocked can read the daemon's memory, and on some systems its
environment. An existing plaintext store stays plaintext until
`seal-identity` is run on it. The overwrite of the old backup is best
effort on SSDs and copy-on-write filesystems. `license-wrap.key` is
still a plain file in the store.

## Threshold identity custody

`identity.json` holds the vault identity's four private keys whole, and in
the clear unless the store is sealed (above). On an unsealed store, file mode
0600 is all that stands between them and anyone who can read it — a backup, a disk image, another process under the
same uid. `custody.mjs` removes that condition for a store that opts in:

- **Split.** `splitIdentity` cuts each private key — X25519, Ed25519,
  ML-KEM-768 and ML-DSA-65, all four — into k-of-n Shamir shares
  (default 2-of-3). Each share is sealed as an ordinary v4 package to
  one custodian and written into that custodian's store. `custody.json`
  records the split and holds public data only. Nothing is deleted.
- **Ceremony.** `reconstructIdentity` takes shares released by k
  custodians, rebuilds the keys in memory, and checks every rebuilt key
  against the recorded public key before returning it. Below the
  threshold, or with a wrong, foreign or tampered share, it refuses.
  Call `zero()` on the result when done.
- **Retire.** `retireIdentity` is the step that takes the whole key off
  the machine. It first proves the shares it is handed reconstruct the
  identity on disk, then overwrites and removes `identity.json` and
  `identity.json.pre-migration-backup`. It is irreversible: lose the
  custodians' shares below the threshold and every package sealed to
  that identity is gone.
- **Recovery legs.** `buildRecoveryLeg` bundles one custodian's sealed
  shares into a package sealed to the vault identity; the floor is three
  legs in three places, and recovery also needs a custodian-signed
  recovery act.

Splitting, reconstructing, threshold-signing, retiring and building a
recovery leg are protected operations: they run only on a store the
license gate (`license.mjs`) clears, like the daemon's own commands.

**Limits, stated plainly.** Custody is for an estate that must survive
one whole machine being taken; sealing at rest (above) is what protects
a single machine's store. `vaultd` starts from `identity.json` — sealed
or not — and does not run the ceremony itself, so a store whose identity
was retired cannot serve as a daemon store. The
overwrite before removal is best effort — on SSDs and copy-on-write
filesystems old blocks can survive, so a disk that ever held the whole
key should be treated as having held it. A reconstructed key lives in
process memory while it is used. `license-wrap.key` is still a plain
file in the store.

## Threat model

**What this is for.** Content that must survive exposure of the
transport or the storage: leaked backups, seized drives, a mesh/vault
host someone else can see, a public release of sealed material — and
content whose movement you must be able to *testify* about: what left,
when, under which hash, and what came back. The attacker is assumed to
hold the `.scripture` packages forever and to throw offline compute at
them. Against that attacker, confidentiality rests on ChaCha20-Poly1305
with a random per-package key, sealed by a hybrid X25519 + ML-KEM-768
key seal (v4) — symmetric AEAD has the large margin cryptographers
point to when they warn about the public-key side, which is why the
design puts the content there and says so plainly; the frame's
signatures (Ed25519, and ML-DSA-65 on v4) are authentication only and
never carry confidentiality.

**What this is not.**
- Not protection against compromise of the loop's own machine. Whoever
  holds the daemon identity's `identity.json` *is* the vault — and
  whoever can edit `registry.json` edits the loop's memory of what it
  issued. Guard both like the crown jewels; the identity needs its own
  cold, sealed backup, and a lost vault identity means every package
  sealed to it is gone forever, by design.
- The loop's own records are local files — stated plainly. The
  **issued-hash registry** (`registry.json`) carries an HMAC
  integrity tag keyed from the daemon's identity (HKDF from the
  seal key): it is verified on every load, and a mismatch fails
  closed — entries are not trusted for opening until the store is
  repaired. (That is tamper-EVIDENCE, not countersignature: a
  writer who holds the whole store, identity included, stands
  inside the local trust boundary and can re-derive the tag.) The
  **registration outbox** (`registry-outbox.jsonl`) lines carry an
  HMAC under the same store key. A line with a missing or wrong
  MAC is quarantined and is not synced; a corrupt line is no
  longer silently dropped with the whole queue, and the
  corruption is counted in daemon status. A holder of the
  identity can still produce a valid MAC — that is the
  store-compromise void, not a gap in the check. The **testimony log**
  (`vaultd.log`) is an HMAC-sealed hash chain keyed from the
  daemon's identity — alter, insert, reorder, or truncate a line
  and `vaultd.mjs log-verify` names where the chain breaks. A
  truncate or outside edit while the daemon is running is recorded
  on the next line (`chain_break`) and fails verification. On
  daemon start the closed log is rotated into `log-segments/`,
  sealed as an ordinary v4 package to the same identity, so
  history at rest is ciphertext. `beacon.log` (inspect) uses the
  same chain; `log-verify` checks it too. A file wiped to empty
  before any process is watching is indistinguishable from a new
  log. Their only protection is the store
  itself — identity directory mode 0700, files mode 0600, one owner's
  uid. This is a known limit, not an oversight that snuck in: an
  attacker who can write inside the store already holds the very
  access that exposes `identity.json` — the private keys themselves —
  which is the voiding condition named above. Inside that boundary
  the records are exact; across it, nothing in this tool pretends
  otherwise.
- Not sender authentication between strangers. The loop does not need
  it: the return-match keys on what *this machine issued*. The frame
  signature proves a specific signing key wrapped the package, and the
  registry proves whether that key, that hash, and that expiry are the
  ones recorded at egress. A package from outside the loop is refused
  as never-issued no matter how beautiful its signature is.
- Not metadata privacy. Frames are cleartext by design
  (inspect-without-unwrap): canary, dates, and sender and recipient
  fingerprints are visible. (v1/v2 frames also carry the plaintext
  SHA-256 — a guessing oracle, and the reason v3 replaced it with a
  keyed commitment that only the recipient can compute; v3/v4 frames
  expose no content-derived value at all.) In repo mode the wrapped
  tree also preserves the source tree's relative paths. Content is
  sealed; structure is visible.
- Not a phone-home. The canary is an identifier, not a transmitter.
  Sealing, opening and inspecting packages call out to nobody. (The desktop
  app does contact ronininc.org for sign-in, activation and updates, and DNS
  Shield contacts its DNS servers.) The beacon fires when the packet
  *wakes on an observed network*: when it is presented to a daemon of
  this tool (return-match) or pointed at with `inspect`. A packet that
  is never presented anywhere is never reported — its confidentiality
  does not depend on being reported, but its beacon does.
- Expiry is policy enforced by an honest daemon; the frame states the
  terms, the registry remembers them, and the return-match enforces
  the remembered ones.

## Format compatibility

Packages are written as `SCRIPTURE-ARMOR v4` — hybrid-sealed
(X25519 + ML-KEM-768) and dual-signed (Ed25519 + ML-DSA-65);
v1–v3 packages still open, under exactly the cryptography they
were sealed with (see FORMAT.md). Identities are interchangeable
via `--identity-dir`; an identity created by either tool works
in both, and packages wrapped by either open in both. One operational consequence of the closed loop:
packages wrapped by an older tool that never registered issuances are
refused by this daemon as never-issued until their issuances are
recorded — `node armor.mjs register <file.scripture>` does exactly
that, deliberately, in the open.

## Tests

```sh
node test/run-all-tests.mjs    # or: npm test — every suite, in order;
                               # any non-allowlisted FAIL/SKIP line
                               # fails the run (see
                               # test/aggregate-allowlist.txt)
node test/run-tests.mjs        # the default suite alone
```

Builds identities and a fixture repo (nested dirs, a 10 MiB file, a
binary file, an empty file, an empty dir), wraps it, verifies it,
flips one glyph and watches verify fail on the named file, asks the
wrong daemon and watches it refuse, then unwraps the whole tree
through per-package owner approvals and compares every restored file
byte-for-byte. Around that baseline it proves the closed loop:
registration at egress and consumption on return; replay refused as a
beacon; a re-signed expiry extension (the attack that beat the
pre-fix daemon) refused as `expiry-mismatch`; an edited hash refused
as `hash-mismatch`; a never-issued package refused as `never-issued`;
the outbox queue and its sync; registry persistence across restarts;
claim-at-pend one-shot enforcement — two concurrent presentations of
one package produce exactly one pending and one output, the twin
beacon-refused as `replay-claimed`, and claims released (never
consumed) on window expiry and on requester disconnect; sender +
registry status on the approval surface; oversized socket
frames dropped; approve-after-window and double-approve refused;
restore hardening (symlink refusal, setuid stripping, part
containment, manifest count validation, restore scale in the approval
prompt, a 20,000-zero-byte-file flood restored only under an informed
approval); `trust` refusing garbage; store permissions; and the
`dns-profiles/` templates parsing with their placeholders intact.

`run-all-tests.mjs` runs every top-level suite in order. It needs Ghidra set up
(`SCRIPTURE_GHIDRA_HOME`) for the binary checks.

The desktop product has its own tests:

```sh
cd scripture-armor
node --test test/*.test.mjs
```

Thirteen of these currently fail on Linux and are known; some need a Mac or a
running account service. GitHub runs the containment, code reader and bug
report tests on both macOS and Linux for every change.

## Release verification and limits

- **Updates:** Armor asks `ronininc.org` for the newest version a minute after it starts and twice a day, and shows a button. If the site does not answer, it takes the same signed release from GitHub. It sends nothing about your computer. Copies older than 1.3.0 need one manual download.
- **macOS:** the [newest release](https://github.com/ronininc/scripture-armor/releases/latest) is signed and notarized.
- **macOS firewall:** having an installer or an installed service is not proof of first-run setup, active rule enforcement, or whole-device coverage.
- **Linux and Windows:** installers are in `scripture-armor/`, but there is no packaged release for either. The Windows one has not been run on a live machine.
- **Find Flaws:** tested on Linux and macOS, and in a browser with a stubbed account. It builds into the Mac app, but nobody has clicked through it there yet, and live reading has only been tested against a fake site.
- **Release build:** the macOS app is built on the owner's Mac with `node scripture-armor/mac/release.mjs check`, then `build`, then `publish` (see `docs/OWNER-MAC-RELEASE.md`). `check` names any missing tool: `swiftc` from the Xcode Command Line Tools, `curl` or `tar`. GitHub's Mac runners are not used.

## License

| Part | Terms |
|---|---|
| Top level | [PolyForm Noncommercial 1.0.0](LICENSE), with the [AI Exclusion Rider](AI-EXCLUSION.md) |
| `scripture-armor/` | [Proprietary](scripture-armor/LICENSE). No licence is granted by having a copy. |

Ronin Inc charges only for setting Armor up and configuring it for you. A verified email account is all activation needs; the app no longer checks for payment. The licence files and `docs/` still describe the earlier paid membership and have not been changed to match yet.

Versions published before the licence change were released under the
Apache License 2.0 and remain available under those terms.

AI training and crawling by automated agents is excluded — see AI-EXCLUSION.md.

## Origin

Designed by Robbie Glover (Ronin Inc) — Scripture Armor: a closed loop
that generates a hash as information leaves, wraps it in unreadable,
untranslatable glyphs under symmetric math, and waits for the return
hash to match.

## DNS Shield (iPhone over OpenHead)

`dns-shield.mjs` is a filtering DNS resolver for the owner's Mac that
serves other devices (the iPhone) over the Headscale tailnet: loopback +
tailnet IP only, DoH upstream (Quad9/Cloudflare), HaGeZi threat + tracker
blocklists with an allowlist, and a hash-chained query/block log the
beacon log can cite. Install with `sudo bash mac/install-dns-shield.sh --install-and-start`
(LaunchDaemon, `_scripturearmor` service account).
`dns-profiles/dns-shield.mobileconfig` is the tunnel-off fallback.

**Honest scope: this is DNS filtering, not file encryption.** Sealed-file
protection still only applies on the Mac. See `docs/dns-shield.md`.
