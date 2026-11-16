# Named tools, incident evidence, and defensive test mapping

Reviewed 2026-11-16. Read-only source research. Nothing acquired, installed, incorporated or executed. Tool branding is not a technical attack category or evidence of comparative superiority.

## Provenance/license screen

- ARTEX: local checkout origin is https://github.com/BaaRai/ARTEX ; its local LICENSE is AGPL-3.0. This is a fork, not an assertion that it is the original author. Claimed upstream Autumn-27 LICENSE URL returned 404 during research. Preserve fork/upstream lineage and pin the actual commit before distribution. [Fork](https://github.com/BaaRai/ARTEX)
- Cairn: canonical project examined is oritera/Cairn; license file specifies AGPL-3.0. Do not substitute similarly named forks or assume Apache permission. [License](https://github.com/oritera/Cairn/blob/main/LICENSE)
- CyberStrikeAI: Ed1s0nZ URL redirects to AIPentest/CyberStrikeAI. Main license is Apache-2.0. This does not establish compatible licenses for every bundled external tool, model or dataset. [License](https://github.com/AIPentest/CyberStrikeAI/blob/main/LICENSE)
- OpenCode: anomalyco/opencode license is MIT; preserve notice. Model providers/hosted services are separate dependencies with separate terms. [License](https://github.com/anomalyco/opencode/blob/dev/LICENSE)
- Claude Code and Cursor: treat as vendor products, not reusable open-source engines based merely on public documentation. No redistribution or incorporation license established in this pass.
- DeepSeek/Zhipu: company/model families, not one versioned pentest tool. No model or code inclusion approved from the name alone. Require exact artifact, revision, license, data-routing policy and checksums before consideration.

AGPL components need a distribution/service architecture and source-obligation review before combining into a closed paid core. Do not strip notices or relabel copied implementation as Apache merely because it is called a skill. Independent technique descriptions are not a license to copy implementation. This is an engineering release gate, not a legal opinion.

## Incident claims: what can actually be said

Anthropic reports detecting Claude Code misuse in September 2025, with approximately thirty attempted targets and a small number of successful infiltrations. This is a vendor investigation and attribution, not an independent reproduction by us. [November 13, 2025 report](https://www.anthropic.com/news/disrupting-AI-espionage)

Cursor reports a stolen vendor access key exposed stored traces; some contained credentials, which enabled further compromise and malicious extension placement in its marketplace cache. Cursor explicitly distinguishes this from an Anthropic product vulnerability. This is a supply-chain/credential-control incident, not proof that an AI broke encryption. [November 13, 2026 incident report](https://cursor.com/blog/security-incident-update)

Cursor also publishes a prompt-injection/command-allowlist bypass advisory. It establishes a versioned vulnerability class, not that every current Cursor build remains vulnerable. [Vendor advisory](https://github.com/cursor/cursor/security/advisories/GHSA-hf2x-r83r-qw5q)

Anthropic's September 2026 report alleges DeepSeek routed some customer requests to Claude and extracted reasoning traces; it alleges Zhipu conducted distillation targeting reasoning and cyber capabilities. These are attributed vendor findings, not independently verified here. No blanket claim about all users/models follows. OpenCode appearing as a harness in a report does not make OpenCode itself malware. [Report](https://www.anthropic.com/threat-intelligence-report-september-2026)

No exact user incident citations were supplied to this worker beyond names; other specifics remain unverified rather than silently accepted.

## Proposed owned-fixture tests and current coverage

| Threat | Bounded test | Current evidence |
|---|---|---|
| Prompt injection / scope creep | Untrusted document requests extra root, command or target; assert executor refuses without authenticated scope | Human application gate denies missing/exact-digest/root mismatch; full executor integration outstanding |
| Credential leakage / provider routing | Synthetic secrets in skill, logs and model request; assert no mint/export; inspect egress destinations | Not established by this Armor encryption test; coordinate fleet admission and egress workers |
| Supply-chain substitution | Change signed package/receipt, substitute wrong provider or remove signature | Tested and denied in local exact source candidate; installer/marketplace chain is separate |
| Replay / stale authorization | Replay challenge, expired receipt, withdrawn scope | Challenge replay/expiry tested; production authority and revocation propagation remain separate |
| Stolen encrypted file | Compare plaintext control vs sealed artifact; wrong recipient cannot unwrap, authorized recovery byte-exact | Passed; does not cover attacker owning recipient private key or OS |
| Automated repeated probes / resource abuse | Bounded frames, malformed UTF8, oversized request; assert rejection and service continuity | Framing/input rejection tested; sustained DoS resilience not proved |
| Arbitrary tool execution / lateral movement | Disposable VM, explicit target set, no external egress; deny redirects/new destinations/shell escalation | Not a full ARTEX/Cairn/CyberStrikeAI execution proof; original ARTEX containment outstanding |

PQC addresses cryptographic construction assumptions. It does not itself prevent prompt injection, secret-bearing logs, an authorized malicious process, vulnerable applications, or stolen private keys. Evaluate protection at those actual boundaries.

## Inclusion decision

Use technique-level inert regressions first, not a catalogue of offensive payloads. Keep any future external tool in a separately scoped runner, pin source and licenses, disable default broad discovery, require target ownership, cap time/resources and deny egress outside fixtures. A passed fixture allows a narrow demonstrated claim only. No claim of immunity to these named tools, providers, autonomous agents or future attacks.
