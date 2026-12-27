# Intigriti program findings: Lightspark, Rivian, Arm, BMW Group Automotive

Checked: 2026-12-27 (UTC).

Source: Intigriti Researcher API v1.0 (beta), read-only: `GET /v1/programs` and `GET /v1/programs/{id}` with `INTIGRITI_TOKEN`. No report was submitted and no program was contacted.

Each program was checked for: testing requirements, full rules-of-engagement text, scope list, and (for Rivian) the linked legal page. 

## Summary

| Program | Handle | Rank score | Bounty max / min | Access | API automated limit | Scanner ban in rules | Fits Scripture Armor web scan? |
|---|---|---:|---|---|---|---|---|
| Lightspark Public Bug Bounty | `lightsparkpublicbugbounty` | 72 | 5,000 USD / 0 | Public | blank (not set) | No | **Yes** — web scope |
| Rivian Bug Bounty | `rivianbugbounty` | 72 | 5,000 USD / 100 | Public | blank (not set) | No | **Yes** — web scope |
| Arm | `arm` | 69 | 20,000 USD / 500 | Public | blank (not set) | No | No — not web scope |
| BMW Group Automotive | `bmwgroup-automotive` | 57 | 15,000 EUR / 100 | Public | blank (not set) | No | No — not web scope |

**Web scope that fits Scripture Armor: Lightspark and Rivian.**

Arm and BMW Group Automotive have no live web scope. Arm is firmware and GPU driver code. BMW Group Automotive is vehicle functions and two mobile apps.

None of the four programs bans automated scanning in the API fields or the rules text. None of the four sets a rate limit. For Lightspark and Rivian, run below Armor's 2 req/s ceiling (1 req/s is a safe starting cap).

---

## Lightspark Public Bug Bounty (`lightsparkpublicbugbounty`)

- Intigriti page: https://app.intigriti.com/auth/dashboard?redirect=/programs/lightspark/lightsparkpublicbugbounty/detail
- Status: Open; access: Public
- Bounty: max 5,000 USD, min 0 USD
- Rank score: 72 (Kingmaker ranking: max bounty, scope count, recent activity, type)
- Recent activity: 1 event, latest 2026-12-16T23:25:17.000Z
- Safe harbour flag: True; `intigritiMe` test accounts: True
- User agent rule: not set
- Request header rule: not set
- Rules-of-engagement version id: `27c3d9be-9f0e-4996-a5c0-785c11be6b21`; attachments: 0

### Web scan fit: **Yes** — web scope

Web and API URLs, plus source code (no bounty). No automated-scanning ban. Use only the listed assets.

- Scope leniency: only assets explicitly listed in scope are accepted. `support.lightspark.com` and `support@lightspark.com` are out of scope. Do not crawl outside the listed URLs.

### Automated-scanning check

- API `automatedTooling`: blank (not set).
- Full rules-of-engagement text has no mention of automated scanning, scanners, tools, rate limits, crawling or robots.
- Rules include a good-faith duty to avoid privacy violations, destruction of data, and interruption or degradation of the service.
- No rate limit is published. Keep any Armor run at or below 1 request per second (Armor has its own ceiling of 2).

### Scope (22 entries)

| Endpoint / asset | Type | Tier | Notes |
|---|---|---|---|
| `https://app.uma.money` | Url | Tier 1 | Login and signup for Lightspark Extend for UMA. |
| `https://link.uma.me` | Url | Tier 1 | Login and signup for Lightspark Extend for UMA. |
| `https://api.lightspark.com` | Url | Tier 1 | APIs for our core backend, both our Lightning node products and our Spark SO. |
| `https://app.lightspark.com` | Url | Tier 1 |  |
| `https://9b10d44d-1499-4a2f-86bc-fda178acdfdc.striga.com/` | Url | Tier 1 |  |
| `https://sandbox.striga.com/api/v1` | Url | Tier 1 |  |
| `https://www.sandbox.striga.com/api/v1/` | Url | Tier 1 |  |
| `https://sandbox.striga.com/api/v0` | Url | Tier 1 |  |
| `https://hooks.striga.com/core/` | Url | Tier 1 |  |
| `sandbox.striga.com` | Url | Tier 1 |  |
| `https://sandbox.striga.com/backoffice` | Url | Tier 1 |  |
| `https://tfr-sandbox.striga.com/` | Url | Tier 1 |  |
| `https://www.vault.striga.eu/web/sandbox/` | Url | Tier 1 |  |
| `lightsparkdev/lightspark-crypto-uniffi` | SourceCode | No Bounty |  |
| `https://github.com/lightsparkdev/kotlin-sdk` | SourceCode | No Bounty |  |
| `https://github.com/lightsparkdev/js-sdk` | SourceCode | No Bounty |  |
| `https://github.com/lightsparkdev/flutter-sdk` | SourceCode | No Bounty |  |
| `https://github.com/lightsparkdev/go-sdk` | SourceCode | No Bounty |  |
| `https://github.com/lightsparkdev/lightspark-rs` | SourceCode | No Bounty |  |
| `https://github.com/lightsparkdev/python-sdk` | SourceCode | No Bounty |  |
| `lightsparkdev/swift-wallet-sdk` | SourceCode | No Bounty |  |
| `support.lightspark.com` | Url | Out Of Scope |  |

### Rules of engagement (full text from API)

```text
#### By participating in this program, you agree to:

* Respect the [Community Code of Conduct](https://go.intigriti.com/coc)
* Respect the Intigriti [Terms and Conditions](https://go.intigriti.com/tac)
* Respect the scope of the program
* Not discuss or disclose vulnerability information without prior written consent (including PoCs on YouTube and Vimeo)

#### Scope Leniency
This program will not accept submissions for assets that are not listed as explicitly in scope.

#### Program Rules

- Please provide detailed reports with reproducible steps. If the report is not detailed enough to reproduce the issue, the issue will not be eligible for a reward.
- Submit one vulnerability per report, unless you need to chain vulnerabilities to provide impact.
- When duplicates occur, we only award the first report that was received (provided that it can be fully reproduced).
- Multiple vulnerabilities caused by one underlying issue will be awarded one bounty.
- Make a good faith effort to avoid privacy violations, destruction of data, and interruption or degradation of our service. Only interact with accounts you own or with explicit permission of the account holder.
- Note that the domain support.lightspark.com and the email address support@lightspark.com are out-of-scope. Please do not attempt to use this domain or email address as their use will potentially disqualify you from future rewards.
```

---

## Rivian Bug Bounty (`rivianbugbounty`)

- Intigriti page: https://app.intigriti.com/auth/dashboard?redirect=/programs/rivian/rivianbugbounty/detail
- Status: Open; access: Public
- Bounty: max 5,000 USD, min 100 USD
- Rank score: 72 (Kingmaker ranking: max bounty, scope count, recent activity, type)
- Recent activity: 1 event, latest 2026-12-17T15:49:02.000Z
- Safe harbour flag: False; `intigritiMe` test accounts: True
- User agent rule: not set
- Request header rule: X-Intigriti-Username: <Your Username>
- Rules-of-engagement version id: `5256924d-c450-4a62-b6a5-59eee0cd784e`; attachments: 0

### Web scan fit: **Yes** — web scope

Web and API URLs with a wildcard and explicit out-of-scope subdomains. No automated-scanning ban. Header required.

- The API `safeHarbour` flag is `false`, but the program rules text says "Rivian participates in Safe Harbor" and the linked legal page grants safe harbour under its conditions. The platform flag is still off; treat that as a mismatch to keep in mind.

- `*.rivian.com` is in scope at Tier 2, but the ten subdomains listed as Out Of Scope must be excluded (see scope table).

### Automated-scanning check

- API `automatedTooling`: blank (not set).
- Full rules-of-engagement text has no mention of automated scanning, scanners, tools, rate limits, crawling or robots.
- Linked Rivian page (https://rivian.com/legal/vulnerability, read 2026-12-27) bans brute-force attacks and denial-of-service attacks. It does not ban automated scanning. It also says do not interrupt or degrade Rivian software or services.
- No rate limit is published. Keep any Armor run at or below 1 request per second (Armor has its own ceiling of 2).

### Scope (19 entries)

| Endpoint / asset | Type | Tier | Notes |
|---|---|---|---|
| `https://business.rivian.com/api` | Url | Tier 1 |  |
| `https://rivian.com/api/gql/content/graphql` | Url | Tier 1 |  |
| `https://rivian.com/api/gql/gateway/graphql` | Url | Tier 1 |  |
| `https://rivian.com/api/gql/orders/graphql` | Url | Tier 1 |  |
| `*.rivian.com` | Wildcard | Tier 2 |  |
| `Rivian iOS Application` | iOS | Tier 2 | Skills: Mobile Hacking |
| `basecamp.rivian.com` | Url | Tier 2 |  |
| `Rivian Android Application` | Android | Tier 2 | Skills: Mobile Hacking |
| `rivian.com` | Url | Tier 2 |  |
| `assets.rivian.com` | Url | Out Of Scope |  |
| `careers.rivian.com` | Url | Out Of Scope |  |
| `cloud.e.rivian.com` | Url | Out Of Scope |  |
| `demovehicles.rivian.com` | Url | Out Of Scope |  |
| `feedback.rivian.com` | Url | Out Of Scope |  |
| `internalshop.rivian.com` | Url | Out Of Scope |  |
| `media.rivian.com` | Url | Out Of Scope |  |
| `offlease.rivian.com` | Url | Out Of Scope |  |
| `stories.rivian.com` | Url | Out Of Scope |  |
| `view.e.rivian.com` | Url | Out Of Scope |  |

### Rules of engagement (full text from API)

```text
#### By participating in this program, you agree to:

* Respect the [Community Code of Conduct](https://go.intigriti.com/coc)
* Respect the Intigriti [Terms and Conditions](https://go.intigriti.com/tac)
* Respect the terms at [Rivian Cybersecurity Vulnerabilities](https://rivian.com/legal/vulnerability)
* You may not participate in this program if you are ordinarily resident in, or located in, any country or region subject to comprehensive sanctions, or if you are an individual or entity identified on any applicable sanctions list (including those administered by OFAC, the EU, the UN, or the UK's OFSI).
* Respect the scope of the program
* You are not currently, nor have you been an employee/under contract of Rivian, or any of its subsidiaries, within 6 months prior to submitting a report.
* You are neither a family nor household member of any individual who currently or within the past 6 months meets or met the criteria listed in the bullet point directly above
* Not discuss or disclose vulnerability information without prior written consent (including, but not limited to, PoC's on YouTube and Vimeo)
* Rivian participates in Safe Harbor

#### Safe Harbor

Rivian will not initiate legal action under the Computer Fraud and Abuse Act (“CFAA”), Digital Millennium Copyright Act (“DMCA”), or similar law against you nor request law enforcement to investigate you for activities conducted in a manner consistent with the Program Rules, the Rivian Terms, and the Intigriti Community Code of Conduct and Researcher Terms and Conditions.


**Validation times**

We will validate all submissions within the below timelines, once your submission has been verified by Intigriti.
Submissions validated outside of this may be awarded a **$25 bonus**.

| Vulnerability Severity | Time to validate |
| -------- | -------- |
| Exceptional | 2 Working days |
| Critical | 2 Working days |
| High     | 5 Working days |
| Medium   | 15 Working days |
| Low      | 15 Working days |

This remains at the discretion of Rivian to award.

**Check our fix**
We offer up to **$50 bonus** to verify a resolved issue for us (when requested).
This remains at the discretion of Rivian to award.
```

---

## Arm (`arm`)

- Intigriti page: https://app.intigriti.com/auth/dashboard?redirect=/programs/arm/arm/detail
- Status: Open; access: Public
- Bounty: max 20,000 USD, min 500 USD
- Rank score: 69 (Kingmaker ranking: max bounty, scope count, recent activity, type)
- Recent activity: 2 events, latest 2026-12-23T22:01:41.000Z
- Safe harbour flag: False; `intigritiMe` test accounts: False
- User agent rule: not set
- Request header rule: not set
- Rules-of-engagement version id: `16ff2df0-6d77-4397-96bf-4feccf3799d7`; attachments: 0

### Web scan fit: No — not web scope

Firmware and GPU kernel driver code only. Scripture Armor live web scan has no target here.

- Scope is code and firmware the researcher supplies (`mali_csffw.bin`, `mali_kbase.ko`), not hosted web pages.

### Automated-scanning check

- API `automatedTooling`: blank (not set).
- Full rules-of-engagement text has no mention of automated scanning, scanners, tools, rate limits, crawling or robots.
- Automated tooling is not the blocker. The blocker is that the scope is firmware and kernel driver code, not live web pages.

### Scope (2 entries)

| Endpoint / asset | Type | Tier | Notes |
|---|---|---|---|
| `Firmware: Mali Command Stream Frontend (CSF) Firmware` | Other | Tier 2 | #### Arm GPU Firmware running on the Command Stream Frontend (CSF): 'CSFFW' (`mali_csffw.bin`) Only vulnerabilities that are exploitable through userspace mapped Command Buffers, and/or Kbase syscalls available to unprivileged userspace ... |
| `Software: Mali GPU Kernel Driver` | Other | Tier 3 | #### Arm Mali GPU Kernel Driver 'Kbase' (`mali_kbase.ko`) In scope versions of the Arm Kbase driver version are: - The latest Arm Bifrost, Valhall, or 5th Gen GPU Kernel driver versions, as found on <https://developer.arm.com/downloads/-... |

### Rules of engagement (full text from API)

```text
#### To be eligible for the Arm Bug Bounty Program, you **must not**:

- Be a resident of, or make your submission from, a country against which the US, UK or EU has embargoed, sanctioned, or otherwise controlled/restricted (e.g., Cuba, Iran, North Korea, Sudan, Syria, Russia, etc.).
- Be, be affiliated with or work for, an entity which the US, UK or EU has embargoed, sanctioned, or otherwise controlled/restricted.
- Be legally prohibited from being rewarded by Arm or Intigriti for any reason.
- Be a current employee of Arm, its affiliates or subsidiaries, or an employee who has left Arm, its affiliates or subsidiaries within the past 12 months.
- Be an immediate family member of a current employee of Arm, its affiliates or subsidiaries, or an immediate family member of an employee who has left Arm, its affiliates or subsidiaries within the past 12 months.
- Be less than 18 years of age.

#### By participating in this program, you agree **to**:

* Respect the [Community Code of Conduct](https://go.intigriti.com/coc)
* Respect the Intigriti [Terms and Conditions](https://go.intigriti.com/tac)
* Respect the scope of the program
* Not discuss or disclose vulnerability information without prior written consent from Arm PSIRT (including PoC's on YouTube and Vimeo)
* Your relationship with Arm in the context of your participation in any Arm Program (as defined in the Researcher T&C) is exclusively governed by the law of England & Wales, and the courts of London, England, will have sole jurisdiction for any claims or disputes between you and Arm in the context thereof.

#### Safe harbor for researchers is applied

Arm considers ethical hacking activities conducted consistent with the Researcher Guidelines, the Program description and restrictions (the Terms) to constitute “authorized” conduct under criminal law. Arm will not pursue civil action or initiate a complaint for accidental, good faith violations, nor will they file a complaint for circumventing technological measures used by us to protect the scope as part of your ethical hacking activities.

Please note that Arm is not able to grant authority or safe harbor to researchers for any security vulnerability testing of third-party software or systems.

```

---

## BMW Group Automotive (`bmwgroup-automotive`)

- Intigriti page: https://app.intigriti.com/auth/dashboard?redirect=/programs/bmw/bmwgroup-automotive/detail
- Status: Open; access: Public
- Bounty: max 15,000 EUR, min 100 EUR
- Rank score: 57 (Kingmaker ranking: max bounty, scope count, recent activity, type)
- Recent activity: 0 events, latest none seen in the latest 500 activity rows
- Safe harbour flag: True; `intigritiMe` test accounts: False
- User agent rule: not set
- Request header rule: not set
- Rules-of-engagement version id: `733c311f-900d-4e4b-97bc-a8ecd91b5dab`; attachments: 0

### Web scan fit: No — not web scope

Vehicle functions and two mobile apps only. Scripture Armor live web scan has no target here.

- Rules require research on your own BMW products. Scope is vehicle functions plus the iPhone app `1519034860` and Android package `de.bmw.connected.mobile20.row`.

### Automated-scanning check

- API `automatedTooling`: blank (not set).
- Full rules-of-engagement text has no mention of automated scanning, scanners, tools, rate limits, crawling or robots.
- Automated tooling is not the blocker. The blocker is that the scope is vehicle functions and mobile apps, not live web pages.

### Scope (4 entries)

| Endpoint / asset | Type | Tier | Notes |
|---|---|---|---|
| `Functions dealing with vehicle access and immobilizer` | Device | Tier 1 |  |
| `1519034860` | iOS | Tier 2 |  |
| `de.bmw.connected.mobile20.row` | Android | Tier 2 |  |
| `Remaining functions` | Device | Tier 2 |  |

### Rules of engagement (full text from API)

```text
### Policies
#### By participating in this program, you agree to:

* Respect the [Community Code of Conduct](https://go.intigriti.com/coc)
* Respect the Intigriti [Terms and Conditions](https://go.intigriti.com/tac)
* Respect the scope of the program
* Not discuss or disclose vulnerability information without prior written consent (including PoC's on YouTube and Vimeo)

### General Rules
* Research must be done using your own BMW products. You should not modify products owned by other BMW customers.
* BMW is not responsible if you damage your product in any way during your research.
* Multiple vulnerabilities caused by one underlying issue will be awarded one bounty.
* We will not reimburse you for any costs related to proof of concepts (or else) created by the researcher.

### Response Targets
BMW Automotive Team will make a best effort to meet the following SLAs for hackers participating in our program:

| Type of Response | SLA in business days |
| ------------- | ------------- |
| First Response | 2 days |
| Time to Triage | 4 days |
| Time to Bounty | 28 days |
| Time to Resolution | depends on severity and complexity |

We’ll try to keep you informed about our progress throughout the process.

**Check our fix**
We offer up to **€50 bonus** to verify a resolved issue for us (when requested).
This remains at the discretion of BMW to award.
```

---

## Notes and limits

- This file records the API response and the linked Rivian legal page as read on 2026-12-27. Check the live program page again before each run, because rules and scope can change.
- The four `automatedTooling` fields are blank. Intigriti shows this as "not applicable" or no rate set, not as permission. The rules text was checked in full for scan bans; no ban was found.
- Scripture Armor live scan is passive: it reads pages, scripts and source maps that any visitor gets, sends no forms or made-up values, skips links that might act, and never exceeds 2 requests per second.
- Lightspark and Rivian are the two programs that fit that web scan. Rank order by score: Lightspark 72, Rivian 72 (tie, sorted by max bounty then name), Arm 69, BMW Group Automotive 57.

---

## Addendum 2026-12-27: the five-job set

Picked for the daily passive web scan: public web scope, no scanner ban in the rules text, no VPN or shared-IP ban, and no required researcher request header.

| Job | Program | Max bounty | Web assets | API automatedTooling | Why it fits |
|---|---|---:|---:|---|---|
| `capitalcom-web` | Capital.com | 15,000 EUR | 6 | 10 | Public pages, no header, no ban |
| `torfs-web` | Torfs | 6,500 EUR | 6 | 1 | Six listed shop pages, no header, no ban |
| `lightspark-web` | Lightspark | 5,000 USD | 13 | blank | Listed pages, no header, no ban |
| `portofantwerp-web` | Port of Antwerp-Bruges | 4,500 EUR | 45 URL assets | 5 | Public web apps, no header, no ban |
| `nmt-web` | Axel Springer NMT | 2,500 EUR | 40 | blank | Public news pages, no header; rules forbid intrusive commands in production, so read-only only |

Considered and left out:

- Rivian, Capture Our Flag, Monzo, Kruidvat, Superdrug, ICI PARIS XL, Nexo, Fluvius, Adobe: they require an `X-Intigriti-Username` (or similar) header with your researcher handle, which was not set on this workspace.
- Delen Private Bank: rules ban VPN, TOR, proxy, shared and anonymised IPs. A cloud workspace IP is shared, so it does not fit.
- Social Deal: rules say "Do not use automated test-tools on our domains, IP will be blocked."
- InnoGames, SBB, Intergamma, DPG Media and others: rules ban automatic scanners.
- Arm, BMW Group Automotive: no live web scope.
