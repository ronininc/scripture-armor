# Daily bounty routine

This kit runs a fixed set of authorized, read-only scans overnight. You check in each morning. We triage the results and do submissions together until you can run the routine alone.

## What the kit never does

- It never submits a report, sends a message to a program, or asks for a payout.
- It never sends a form, a made-up value, or a login. It only reads pages, scripts and source maps that any visitor gets.
- It never goes faster than 1 request per second (Armor's own hard ceiling is 2).
- It never reads a token. The Intigriti token stays in project secrets.
- It never targets an address outside the confirmed profile scope.

A finding from the scan is a lead, not proof. A person must reproduce it before any submission.

## Files

| File | What it is |
|---|---|
| `bounty/jobs.json` | The defined job set. Five enabled jobs, picked 2026-12-27: `capitalcom-web`, `torfs-web`, `lightspark-web`, `portofantwerp-web`, `nmt-web`. All need no researcher header. |
| `bounty/programs/capitalcom.json` | Capital.com profile: 15,000 EUR max, 1 req/s cap, confirmed 2026-12-27. |
| `bounty/programs/torfs.json` | Torfs profile: 6,500 EUR max, 1 req/s cap, confirmed 2026-12-27. |
| `bounty/programs/lightspark.json` | Lightspark profile: 5,000 USD max, 13 listed in-scope URLs, 1 req/s cap, confirmed 2026-12-27. |
| `bounty/programs/portofantwerp.json` | Port of Antwerp-Bruges profile: 4,500 EUR max, 1 req/s cap, confirmed 2026-12-27. |
| `bounty/programs/nmt.json` | Axel Springer NMT profile: 2,500 EUR max, 1 req/s cap, confirmed 2026-12-27. |
| `bounty/programs/rivian.json` | Rivian profile kept for later. Its job is paused because it needs `INTIGRITI_USERNAME`. |
| `bounty/run-jobs.mjs` | The overnight runner and morning report tool. |
| `bounty/intigriti-submission.mjs` | Turns each finding into one Intigriti-shaped submission file under `submissions/`. |
| `bounty/runs/` | Local results, one folder per date. Ignored by git. |
| `bounty/outcomes.csv` | Your log of decisions, submissions and responses. |
| `docs/intigriti-program-findings-lightspark-rivian-arm-bmw-automotive.md` | Source findings for rules and scope. |

## One-time setup (on the Mac that will run the scans)

Run these from the repository root. Use the Mac where Armor's sealed code box works.

1. Check the plan. This sends no network requests.

   ```sh
   node bounty/run-jobs.mjs plan
   ```

   The last line should say the Armor code box is available.

2. The five profiles were read from the live Intigriti API on 2026-12-27 and confirmed with the rule hash. Check the plan again. All five jobs should say `confirmed`.

   If you change a profile or a program changes its rules, confirm it again after reading the live page:

   ```sh
   node bounty/run-jobs.mjs confirm <program> --reviewed
   ```

   The profile pages:

   - Capital.com: https://app.intigriti.com/programs/capitalcom/capitalcom/detail
   - Torfs: https://app.intigriti.com/programs/torfs/torfs/detail
   - Lightspark: https://app.intigriti.com/programs/lightspark/lightsparkpublicbugbounty/detail
   - Port of Antwerp-Bruges: https://app.intigriti.com/programs/portofantwerp/portofantwerp/detail
   - Axel Springer NMT: https://app.intigriti.com/programs/axelspringer/nmt/detail

3. No researcher handle is needed for these five jobs. They send no special header.

Rules and scope can change. Check the live Intigriti page before each submission.

### Cloud workspace note (2026-12-27)

The Freebuff cloud workspace is a normal Linux user without the `uidmap` package. It can map only its own login id into a user namespace, so the box's drop to uid 65534 cannot work there.

One opt-in fallback makes the box start anyway: `SCRIPTURE_ARMOR_USERNS_BOX=1`. Run the jobs like this in the cloud workspace:

```sh
SCRIPTURE_ARMOR_USERNS_BOX=1 unshare -Ur node bounty/run-jobs.mjs run
```

The box keeps its mount, network and PID namespaces, its private root (`pivot_root`), read-only binds, rlimits, `no_new_privs`, timeout and sealed upload/result. It runs as the only id that exists in that user namespace (the caller's own login id on the host), so there is no uid drop. The default path is unchanged: without the flag, a host without `uidmap` still refuses to run. On a Mac the box works as designed and needs no flag.

## Each night

Run the enabled jobs:

```sh
node bounty/run-jobs.mjs run
```

Or ask me: "Run tonight's bounty job set. Do not submit anything." I will start the same command.

The runner does this:

1. Loads `bounty/jobs.json` and the five profiles.
2. Refuses to start if a profile is unconfirmed, changed, or out of scope.
3. Refuses to start if the sealed code box is not available.
4. Fetches the listed pages at 1 req/s or slower.
5. Runs Armor's read-only code scan on the copies.
6. Writes results to `bounty/runs/YYYY-MM-DD/` and prints the morning report.
7. Writes one Intigriti-shaped submission draft per finding under `submissions/<report-id>.md`.

Expected time: up to about 4 hours (23 page seeds across 5 jobs, 15 minutes each). The Mac must stay awake and online. Start it before bed, or schedule it.

Optional cron line (01:00 each day; adjust the repo path and the node path):

```cron
0 1 * * * cd /path/to/scripture-armor && /usr/local/bin/node bounty/run-jobs.mjs run >> /path/to/scripture-armor/bounty/runs/cron.log 2>&1
```

Useful flags:

- `--only capitalcom-web` runs one job. Job ids: `capitalcom-web`, `torfs-web`, `lightspark-web`, `portofantwerp-web`, `nmt-web`.
- `--force` re-runs targets already finished today. Without it, finished targets are skipped so a stopped run can resume.
- `--date 2026-12-27` writes to a specific day folder.

## Each morning with me

Bring today's report into the chat:

> Morning bounty review. Read `bounty/runs/YYYY-MM-DD/report.md` and walk me through triage and submissions one finding at a time. Do not submit anything for me.

The session is five steps:

1. **Read the report (5 minutes).** Look at counts and the top findings for each target.
2. **Triage (15 to 30 minutes).** For each finding, pick one:
   - **Drop:** false positive, low value, or banned by the rules.
   - **Check:** looks possible but needs a closer look before testing.
   - **Reproduce:** likely real and inside scope.
3. **Reproduce safely.** Use only your own accounts. Never touch another customer's account or data. Stop if the site rate-limits you or asks for a real payment.
4. **Write the report together.** Open the finding's `submissions/<id>.md` file. It has the Intigriti form fields. We fill it from the draft, then add your proof: steps, what you saw, and the impact. Keep the AI-use disclosure.
5. **You submit on Intigriti.** We check the rules and scope one last time. You press submit. Then add the row to `bounty/outcomes.csv`.

If there are no usable findings, we record that and adjust tomorrow's job set.

## Submission walkthrough (for each finding)

Use this checklist every time. Say the answer out loud.

1. **Allowed?** Is the asset in scope? Is this bug type accepted? Is it banned as theoretical or out of scope? Does the program allow automated tools for the steps you used?
2. **Real?** Did you see the behavior yourself? Is there evidence (request and response, page state, or a code path a person can trigger)?
3. **Impact?** What could another person do with it? Who is harmed? If the answer is "nothing real", drop it.
4. **Reproduce.** Write numbered steps that another person can follow. Use your own test accounts only.
5. **Report.**
   - Title: type of bug and the affected component.
   - Asset and endpoint.
   - Type and CWE. Severity and CVSS, with a short reason.
   - Where the flaw is (file and line, or the request path).
   - Steps and result.
   - Impact.
   - Recommended fix.
   - AI use: say that Scripture Armor, an automated code reader, found the location and helped draft the text. Say that you reproduced it and checked the details yourself.
   - Testing IP address, if the program asks.
6. **Final rule check.** Re-read the live program page. Check scope, required headers, disclosure rules, and duplicates.
7. **You submit.** Never automate the submit. Then log the date, finding ID, decision and response in `bounty/outcomes.csv`.

## Learning plan until you can do it alone

- **Nights 1 to 3:** I lead. I explain each triage call and each report section. You approve, reproduce, and submit.
- **Nights 4 to 7:** You lead. You pick the triage call and write the report. I check your work before you submit.
- **Week 2 and after:** You triage, reproduce, write, and submit alone. I review after you submit.

Each night, name one skill you practiced: scope check, triage, reproduction, writing, severity, or disclosure.

## Add a program later

1. Read the rules and scope on the live program page.
2. Make `bounty/programs/<name>.json` from the findings. Put only listed in-scope URLs in `inScope` (as host or host/path rules). Put exclusions in `outOfScope`. Set `maxPerSecond` to 1 or lower.
3. Add a job to `bounty/jobs.json` with page seeds from that scope. Do not use API write endpoints as seeds.
4. Run `node bounty/run-jobs.mjs plan`.
5. Read the page and run `node bounty/run-jobs.mjs confirm <name> --reviewed`.

## Limits

- A scan that finds nothing does not prove the target is safe.
- Automated reading misses logic flaws and compiled programs.
- Rules, scope and payout terms can change at any time.
- The runner uses no Intigriti token. It cannot submit, read your account, or collect payouts.
- This is not legal advice. Follow the program rules and the law.
