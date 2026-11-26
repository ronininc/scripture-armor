# Plain-language / no-jargon audit — Scripture Armor home prototype

**Date:** 2026-11-18. Every user-visible string in `prototype/index.html` is listed below and
checked against the rule: **no machinery words on any customer surface** — no "vaultd", "daemon",
"netns", "pf", "entitlement", "airlock", "Ghidra", "REA", "PenClaw", no model names, no file paths.

## Result: PASS — no jargon leaks on customer surfaces.

The only machinery-sounding words that appear are the **tool names the owner explicitly approved as
plain** (Scanner, Test runner, Vault, Local AI) and the design-note text inside the F-4 pop-up that is
clearly marked as a developer note (it names the `card/f4-notice.json` file on purpose, to document the
wiring; see note at the end).

## Strings by screen

**Brand / chrome (all screens):** "Scripture Armor" · "by Ronin Inc" · status pill "Protected" / "Off".

**First install:** "You're set up." · "Scripture Armor read this Mac and configured itself. There is nothing to fill in." · "This Mac / Chip / Memory / Free disk" · "macOS 26.6 / Apple M-series / 8 GB memory / 5.8 GB free" · "What Armor adjusted for this Mac" · "Installed the streaming build — your free disk is below what the full build needs, so Armor loads parts as needed instead of leaving them out. Nothing was skipped silently." · "Set the Local AI to the small model that fits 8 GB memory." · "Set up for this Mac. Protection is on." · button "Protect This Device".

**Home (six buttons):** "Protect This Device / Turn protection on or off" · "Run a Security Test / Check this device for weak spots" · "Am I Protected? / See exactly what is on right now" · "My Membership / Trial, plan and cancel" · "Stronger Vault Protection / Add administrator-level protection" · "My Reports / Test reports and certificates".

**Ring board:** job names "Henderson Law — office Mac", "Personal — backup drive", "Riverside Clinic — audit" · "Working…" · "Done — 3 issues found" · hint "Tap a ring to see what each tool is doing. Finished jobs stay here until you tap the × to clear them."

**Progress pop-up:** title "Progress" · "Overall 42% — Henderson Law — office Mac" · tool names "Scanner / Test runner / Vault / Local AI" · state lines "Checking files for risky code", "Testing who can reach what", "Sealing results so they can't be changed", "Explaining findings in plain words" · counts "(412 of 980)" etc.

**Protect:** "Protect This Device" · "One switch. When it is on, Scripture Armor guards the files and work on this Mac." · "On"/"Off" · "Protection is on." / "Protection is off." · "Guarding this Mac now. You can turn it off any time." / "This Mac is not being guarded right now." · buttons "Turn Protection On" / "Turn Protection Off".

**Security test:** "Run a Security Test" · "Scripture Armor safely tries to reach out from this device, the way an attacker would, and shows you what got through. Nothing runs until you authorize it." · "Before anything runs" · "A security test sends real traffic out of this device. It only runs on devices and networks you own or have written permission to test." · checkbox "I authorize this test. I own this device, or I have written permission to test it. I understand the test sends real outbound traffic from this Mac." · buttons "Authorize & Start Test" / "Not now" · confirm pop-up "Authorize this test / This is the one step that lets a test run. Without it, nothing starts." / "Start the test" / "Cancel".

**Am I Protected?:** "Am I Protected?" · "The honest answer, right now. Nothing here is guessed or faked." · "Protection / Membership card / If your card leaves / Mac firewall / Device scanning" with the honest descriptions (see SCREENS.md 08/09) · "Local AI: Ready." · prototype toggle "Prototype: show card in/removed".

**Membership:** "My Membership" · "Your plan and your free trial, in plain terms." · "Free trial" · "11 days left (ends 29 Nov 2026). Nothing is charged automatically. Membership continues after the trial only if you choose to pay." · button "Cancel Free Trial" · "Cancelling the trial never charges you — not now, not later." · confirm: the exact TRIAL_CANCEL_NOTICE · buttons "Yes, cancel my free trial now" / "Keep my trial".

**Stronger Vault:** "Stronger Vault Protection" · "An optional extra layer. It stops another program on this Mac from quietly swapping your vault for a fake one. Off by default." · "What this adds" + plain paragraph · 3 steps (Install… / Turn on the extra protection / Check it's on) · "Open the Setup Guide" · honest-limits note.

**My Reports:** "My Reports" · "Your test reports and certificates, newest first." · row titles + "3 issues found · full report + fixes" / "Everything held · nothing to fix" / "Signed record for your files" etc. + dates.

**F-4 pop-up:** tag "Placeholder wording" · "One thing to know about card mode" · plain body about card-mode vault swap + optional admin-level protection · "You only see this once. Approving it does not stop anything from starting, and it changes nothing on its own." · "Got it" / "Stronger Vault Protection".

## Honest-status statements (where reality had to be stated plainly)

Per the real `mac/card-host/device-protection-status.sh` and `card/LIMITS.txt`, the mockup never
over-claims. On **Am I Protected?** (both card states):
1. **Mac firewall NOT enforced** — "Not turned on by Scripture Armor. Armor does not control this Mac's built-in firewall, so it is not filtering this Mac's traffic."
2. **Device scanning OFF** unless signed-in + paid — "Off right now. It runs only when you are signed in with an active paid membership."
3. **Card-out persistence** — only the host-installed protection (vault custody + approval log) stays live; a pure card session leaves nothing running once the card is out.

These three are also the items the owner's status script treats as the honest truth, so the UI matches it word-for-intent.

## One intentional exception (developer note, not a customer string)
The F-4 pop-up contains a visible **design note** that names `card/f4-notice.json` and the behaviour
("shown once, approve-once, never blocks start"). This is deliberately present in the mockup so the
reviewer/owner sees why the wording is a placeholder; it would be removed before any real build. It is
styled as a footnote, not body copy.
