# Scripture Armor — Home Surface Prototype (design-first mockup)

**Date:** 2026-11-18 · **Status:** DESIGN REVIEW ONLY — nothing wired, nothing shipped.
**Branch:** `design/armor-home-ui` (worktree from `build/armor-local-vault` @ `b88d782`).

This is a clickable, offline HTML prototype of the **one simple home surface** that ties the
existing Scripture Armor features together: one home screen, six luxury buttons labelled by what
the user *gets*, a neon-HUD progress-ring board, and every pop-up/flow the owner asked to see.

- **Prototype:** `prototype/index.html` (open in any browser; renders offline). Reuses the real
  crest PNG from `scripture-armor/ui/scripture-armor-crest.png` → `prototype/assets/crest.png`.
- **Screenshots:** `screenshots/NN-name.{phone,desktop}.png` (phone 390×844, desktop 1280×900, @2x).
- Use the thin **Prototype scenes** bar at the top to jump to any screen/state. That bar is hidden
  in all screenshots (`body.shot`).

## Style
Neon HUD: near-black (`#05070b`) with glowing circular rings, segmented bars, glass panels.
Luxury kept disciplined — **ONE glow colour per state**, no rainbow:
- Home / neutral luxury: **violet**
- Protection ON / good / card-in / active job: **cyan**
- Attention / protection OFF / card-out / authorize / issues: **amber**
- Finished-and-held verdict: **green**

Large hit areas, outcome labels, one primary action per screen. No jargon on any customer surface
(no "vaultd", "daemon", "netns", "pf", "entitlement", "PenClaw", no model names).

---

## Screens

### 01 · First install
`screenshots/01-first-install.{phone,desktop}.png`
Armor reads the Mac and configures itself; the user sees one plain confirmation and a single button.
Example probed values are mocked. If a component doesn't fit, it says what was adjusted (never a silent degrade).
- "You're set up." / "Scripture Armor read this Mac and configured itself. There is nothing to fill in."
- Probed: This Mac `macOS 26.6` · Chip `Apple M-series` · Memory `8 GB memory` · Free disk `5.8 GB free`
- "What Armor adjusted for this Mac": streaming build (free disk below full-build need — "Nothing was skipped silently"); Local AI set to the small model that fits 8 GB.
- **"Set up for this Mac. Protection is on."**
- Single button: **Protect This Device**

### 02 · Home — idle (no jobs)
`screenshots/02-home-idle.{phone,desktop}.png`
No active jobs → no rings (never decorative empty rings). Just the six luxury buttons.
- Primary: **Protect This Device** / "Turn protection on or off"
- **Run a Security Test** / "Check this device for weak spots"
- **Am I Protected?** / "See exactly what is on right now"
- **My Membership** / "Trial, plan and cancel"
- **Stronger Vault Protection** / "Add administrator-level protection"
- **My Reports** / "Test reports and certificates"

### 03 · Home — with rings
`screenshots/03-home-rings.{phone,desktop}.png`
One ring per active job (each a button). Two running jobs + one finished job.
- Henderson Law — office Mac · **42%** (cyan, filling) · "Working…"
- Personal — backup drive · **71%** (cyan, filling) · "Working…"
- Riverside Clinic — audit · **solid amber + check** · "Done — 3 issues found" · has an **×** to clear
- Hint: "Tap a ring to see what each tool is doing. Finished jobs stay here until you tap the × to clear them."
- (A finished-and-held job would read "Done — everything held" with a green ring.)

### 04 · Progress pop-up (per job)
`screenshots/04-progress-popup.{phone,desktop}.png`
Opened by tapping a ring. Titled **"Progress"**, with an **×** (also closes on outside-tap / Esc — never traps).
One segmented bar per **tool working the job**, each with its own REAL % and one plain state line:
- Scanner — **42%** — "Checking files for risky code — 42% (412 of 980)"
- Test runner — **35%** — "Testing who can reach what — 35% (7 of 20)"
- Vault — **67%** — "Sealing results so they can't be changed — 67% (2 of 3)"
- Local AI — **25%** — "Explaining findings in plain words — 25% (1 of 4)"

### 05 · Protect This Device — ON
`screenshots/05-protect-on.{phone,desktop}.png`
Big cyan ring (full), shield + check. "Protection is on." One action: **Turn Protection Off**.

### 06 · Protect This Device — OFF
`screenshots/06-protect-off.{phone,desktop}.png`
Big ring empty, amber state. "Protection is off." One action: **Turn Protection On**.

### 07 · Run a Security Test (authorization step)
`screenshots/07-security-test-authorize.{phone,desktop}.png`
Plain description + an explicit authorization checkbox; **nothing runs without it**.
- "…safely tries to reach out from this device, the way an attacker would… Nothing runs until you authorize it."
- Checkbox: "I authorize this test. I own this device, or I have written permission to test it. I understand the test sends real outbound traffic from this Mac."
- Buttons: **Authorize & Start Test** → a confirm pop-up ("This is the one step that lets a test run. Without it, nothing starts.") / Not now
- Starting the test drops you on Home with the job's ring + Progress pop-up.

### 08 · Am I Protected? — card IN
`screenshots/08-am-i-protected-card-in.{phone,desktop}.png`
Honest live status; nothing guessed or faked. Ends with exactly one line: **"Local AI: Ready."**
- Protection — ON — "On. Scripture Armor is guarding this Mac."
- Membership card — ON — "In. Your card is connected to this Mac."
- If your card leaves — "The protection you installed on this Mac keeps running even after you remove the card: it keeps custody of your vault and your approval log."
- Mac firewall — OFF — "Not turned on by Scripture Armor. Armor does not control this Mac's built-in firewall…"
- Device scanning — OFF — "Off right now. It runs only when you are signed in with an active paid membership."

### 09 · Am I Protected? — card OUT
`screenshots/09-am-i-protected-card-out.{phone,desktop}.png`
Same screen, card removed (amber state). Honest persistence wording:
- Membership card — OFF — "Removed. Your card is not connected right now."
- If your card leaves — "The protection you installed on this Mac is still running… A session run only from the card leaves nothing running once the card is out."
- Firewall OFF and Device scanning OFF stated plainly, same as card-in.

### 10 · My Membership
`screenshots/10-membership.{phone,desktop}.png`
- "Free trial" · "11 days left (ends 29 Nov 2026). Nothing is charged automatically. Membership continues after the trial only if you choose to pay."
- Button: **Cancel Free Trial**; note: "Cancelling the trial never charges you — not now, not later."

### 11 · Cancel confirm (no-charge wording, verbatim)
`screenshots/11-membership-cancel-confirm.{phone,desktop}.png`
Pop-up, **exact** `TRIAL_CANCEL_NOTICE` from `membership-trial.mjs`:
> "Cancelling ends your free trial now. You will not be charged. No payment or repayment will be requested — not now and not later. Your trial membership access ends immediately when you confirm."
- Buttons: **Yes, cancel my free trial now** / Keep my trial.

### 12 · Stronger Vault Protection (host-tier guide)
`screenshots/12-stronger-vault.{phone,desktop}.png`
Plain-language rewrite of `card/HOST-TIER.txt` — optional, off by default. 3 plain steps, **Open the Setup Guide**.
Keeps the honest limits from HOST-TIER.txt in plain words:
- "this does not turn on the Mac's firewall, and it cannot stop someone who copies Armor elsewhere and runs a changed copy against your files. It guarantees the protection installed on this Mac will never accept a vault that isn't yours."

### 13 · My Reports
`screenshots/13-my-reports.{phone,desktop}.png`
Test reports and certificates, **newest first**. Issue / held / certificate rows with dates.

### 14 · F-4 approve-once pop-up (restyle only)
`screenshots/14-f4-popup.{phone,desktop}.png`
Same luxury component. Behaviour unchanged: shown once, approve-once, never blocks start, host-tier button.
**The wording is a clearly-labelled PLACEHOLDER** — see the Open Items below.

---

## >>> DATA HOOK — how real percentages plug in <<<

Everything on the ring board and in the Progress pop-up is computed from an explicit
done/total model in `prototype/index.html` (`const MODEL`). **No looping animation is ever
dressed as progress** — a number only moves when `done`/`total` move.

```
MODEL.jobs = [ { id, name, status:'running'|'done', verdict?, issues?, tools:[
  { name, done, total, line }   // integer work units + a plain state sentence
] } ]

toolPct = round(100 * done / total)                       // one bar per tool
jobPct  = round(100 * sum(all done) / sum(all total))     // the ring's centre number
```

To wire for real: replace `MODEL.jobs` with live job records from the running protection service
(files checked / total, checks run / total), and call `renderHome()` on each update tick. `status:"done"`
makes the ring solid and shows `verdict`; finished rings stay on the board until the user taps ×.

---

## Open items / could-not-represent

- **Reference image:** the owner's neon-HUD reference image is **not on this machine**. The look was
  built from the written description (glowing rings + segmented bars, near-black, one glow per state).
  Colours/spacing are a best-faith interpretation and are the main thing to confirm from screenshots.
- **F-4 pop-up copy:** `card/f4-notice.json` is `approved: "no"` with empty `heading`/`body` (copy not
  received as of 2026-11-18). The pop-up is restyled with **placeholder** text, clearly tagged in-screen.
  The real wording ships from that signed file once the owner marks it approved; the restyle drops in unchanged.
- **Stronger Vault / host-tier:** customer-facing copy is a plain-language *rewrite* of `card/HOST-TIER.txt`
  (which contains CLI/jargon). The jargon version stays in the Terminal guide the button opens.
