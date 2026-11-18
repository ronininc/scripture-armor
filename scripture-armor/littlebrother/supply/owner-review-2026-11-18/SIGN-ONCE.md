# Sign once — the owner's exact commands (2026-11-18)

Run from the `scripture-armor/` folder of the repository, in a normal Terminal (the passphrase is read without echo). Every step is your own act; no agent runs any of it. Read `REVIEW.md` first.

## 0. One time only: your key (skip if you already have one)

```sh
mkdir -p ~/scripture-owner-key && chmod 700 ~/scripture-owner-key
node littlebrother/supply/owner-ack.mjs keygen --private ~/scripture-owner-key/owner-ack.key
#   -> prints the key fingerprint; asks for a passphrase of at least 12 characters (keep it; it is never stored)
cp ~/scripture-owner-key/owner-ack.key.pub.pem littlebrother/supply/owner-ack-key.pub.pem   # install the PUBLIC key (pins it)
git add littlebrother/supply/owner-ack-key.pub.pem && git commit -m "supply gate: pin the owner acknowledgement key"
```

Keep `~/scripture-owner-key/owner-ack.key` off the repository and off any shared drive; only the `.pub.pem` is committed.

## 1. Sign everything in one sitting

The command shows a summary (every tool, its finding counts, and every licence decision being made), then asks you to type one confirmation line. One passphrase entry signs the whole batch.

As recommended (leaves the tools recommended NOT to ship unsigned: ffuf, dalfox, sqlmap, nikto, john, hydra, clamav, and — added 2026-11-18 — chromium-headless-shell, whose bytes are not on this host so it cannot be admitted):

```sh
node littlebrother/supply/owner-ack.mjs sign-batch --dir littlebrother/supply/owner-review-2026-11-18 \
  --private ~/scripture-owner-key/owner-ack.key --by "<your name>" \
  --statement "I reviewed REVIEW.md and every finding listed in each acknowledgement; I accept the licence obligations in each licence-proposal.json" \
  --exclude ffuf,dalfox,sqlmap,nikto,john,hydra,clamav,chromium-headless-shell
#   type at the prompt exactly: SIGN 42 DRAFTS FOR 25 ENTRIES
```

To sign everything instead, drop the `--exclude` line (the prompt then asks for `SIGN 57 DRAFTS FOR 33 ENTRIES`). Signing an admission IS the licence decision 'yes' for that tool; signing ffuf, john, clamav or chromium-headless-shell changes nothing (provenance refuses them at apply).

**Added 2026-11-18 — PenClaw card package.** This batch now also covers `penclaw` (MIT), `trivy` (Apache-2.0) and `semgrep` (**LGPL-2.1 — ship the licence text and a written source offer**); `nuclei` was already here and is part of the same package. Signing `semgrep`'s admission commits you to the LGPL-2.1 obligations in its licence-proposal.json. `chromium-headless-shell` cannot be admitted until its pinned revision-1208 binary is on disk and scanned (apply-batch refuses it meanwhile). See the "PenClaw card package" section of REVIEW.md. Note: `trivy` is now a second single-binary tool with admissible evidence and local bytes (like gobuster), though it belongs to the PenClaw package, which the card layout cannot assemble yet (see REVIEW.md "Card layout").

## 2. Apply (records only what verifies under your pinned key)

```sh
node littlebrother/supply/owner-ack.mjs apply-batch --dir littlebrother/supply/owner-review-2026-11-18
#   prints per tool: admitted / security-released / refused (with reasons) / not-signed
git add littlebrother/supply/inventory.json littlebrother/supply/owner-review-2026-11-18 && git commit -m "supply gate: owner-signed acknowledgements and admissions (2026-11-18)"
```

## 3. Build with the admitted tools and rerun the product-flow gate

```sh
S=/private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad
$S/heavy-run.sh stage-toolkit-and-gate 3600 test/release/stage-toolkit-and-gate.sh \
  --payload-dir $S/lb-supply/stage/quarantine --scratch $S/stage-toolkit --evidence ~/Documents/Codex/2026-11-16/grok-handoff/proofs/release-readiness-2026-11-17/product-flow-toolkit
```

The script assembles the toolkit only from tools the gate now admits (re-verifying security, provenance, licence and your admission for the exact bytes), builds the unsigned candidate with it, runs `test/release/run-product-flow.sh`, and deletes the build afterwards. The payload folder is the scratch quarantine; bytes that are not there (nuclei, httpx, subfinder, katana) must first be re-downloaded from their recorded official URL and are accepted only if their sha256 equals the inventory record.

## What will still not be clean after signing

- The product-flow check after "ships a verified Little Brother toolkit" runs an `http-probe` plan, which needs a shippable `curl` in the toolkit. None of the reviewed tools is curl (macOS `/usr/bin/curl` is a system binary that is never shipped), so that run step will be reported unavailable until a separately licensed curl build is gated and admitted.
- Go module notices are missing for every Go tool (assembly marks `releaseReady: false` while `notices.status` is missing).
- Two unit tests assert that NO owner key exists in the tree (they guard against an agent creating one): `test/lb-assemble.test.mjs` ("no owner key exists; none was created") and `test/runtime-admission.test.mjs` ("no owner acknowledgement key may be created by an agent"). Once you pin your key they fail by design; they should then be changed to assert your key's fingerprint (printed by keygen) instead.
- Only gobuster is packageable from this set today: the other single-binary tools either fail provenance (ffuf), have no licence text (dalfox) or are not on this Mac (nuclei, httpx, subfinder, katana); script trees, source trees, the ClamAV pkg, the JDK and the runtimes have no place in the one-executable-per-tool toolkit layout.

