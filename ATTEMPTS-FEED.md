# The attempt feed — `scripture-armor.attempts/1`

Owner ruling, 2026-10-29: the vault daemon **publishes** its refused
consumption attempts, so surfaces above it (the Ronin Launcher's
attempted-breaches views) have records to render instead of counts.
Before this change the daemon published status fields only — counts of
anomalies, never what was attempted, by what route, or why it was
refused. This closes that ceiling. Observation only: the daemon refuses
exactly as before; the feed changes no sealing, key, registry, or
consumption behavior.

## The contract (for the Launcher 0.3.8 wiring pass)

The feed is read over the daemon's **owner channel** — the same Unix
socket pair and token the Launcher's `armor.rs` client already uses for
`status` (owner socket = `<identity-dir>/owner.sock`, token read from
the owner token file beside it, one JSON object per line each way).

Request (one line, owner socket):

```json
{"cmd":"attempts","owner_token":"<owner token>","limit":100}
```

`limit` is optional (default: the whole retained feed, newest first;
clamped to the retention cap). Response (one line):

```json
{
  "ok": true,
  "schema": "scripture-armor.attempts/1",
  "generated_at": "2026-10-29T21:23:20.742Z",
  "window_ms": 600000,
  "cap": 500,
  "total": 3,
  "attempts": [
    {
      "at": "2026-10-29T21:20:01.000Z",
      "lastSeen": "2026-10-29T21:24:41.000Z",
      "count": 15,
      "canaryId": "9f1c…",
      "class": "never-issued",
      "reason_class": "never-issued",
      "nature": "presented a package naming canary 9f1c… that this vault never issued",
      "source": { "kind": "local", "channel": "requester", "socket": "/path/to/vaultd.sock" }
    }
  ]
}
```

Record fields:

| field | meaning |
|---|---|
| `at` | first-seen timestamp (ISO 8601) of this aggregated entry |
| `lastSeen` | most recent occurrence |
| `count` | occurrences folded into this entry (≥ 1) |
| `canaryId` | the canary the attempt named, or `null` when the attempt carried no readable canary (e.g. an unparseable file) |
| `class` | feed family: `never-issued`, `superseded`, `expired`, `revoked`, `store-integrity`, `anomaly-held`, `replay`, `tamper-evidence`, `policy-hold`, `recipient-mismatch`, `other` |
| `reason_class` | the daemon's own refusal vocabulary, verbatim (`never-issued`, `superseded`, `replay-consumed`, `replay-claimed`, `hash-mismatch`, `expiry-mismatch`, `sender-mismatch`, `revoked-sender`, `register-revoked`, `scan-mismatch`, `tier-mismatch`, `bad-frame-signature`, `image-mismatch`, `armor-corrupt`, `expired`, `store-integrity`, `recipient-mismatch`, `recipient-kem-mismatch`, `quarantined`, `anomaly-hold`, `anomaly-set`, `reseal-overdue`, `not-activatable`, `scan-critical`, `unparseable`, …) |
| `nature` | one short human line derived from the reason class and the attempt's context (what was presented vs. why it was refused) |
| `source` | see "Sources" below |
| `anomalySet` | present and `true` only on records that mark the moment an anomaly hold was **placed** (reason_class `anomaly-set`) |

CLI equivalent: `vaultd.mjs attempts [--limit N]` (owner token handled
by the CLI, as with `status` / `estate-status`).

### Channel discipline

- The command is owner-gated exactly like every other owner act
  (`ownerGate`): on the requester channel it refuses
  `owner-channel-required`; on the owner socket without a valid token,
  `owner-auth-required`.
- The **public status is unchanged** — it carries counts alone, and the
  owner status gains no `attempts` field either; the feed is its own
  command. (Precedent: commit `1da6fab` put `anomaly_canaries` on the
  owner status only; this feed follows the same rule one step further.)

## What becomes a record

Every refusal the daemon already makes, recorded at the refusal site:

- **Consumption beacons** (`beacon()`, vaultd.mjs): never-issued,
  superseded, replay-consumed, replay-claimed, hash-mismatch,
  expiry-mismatch, sender-mismatch, revoked-sender, scan-mismatch,
  tier-mismatch, bad-frame-signature, image-mismatch — from unwrap,
  activation, and the repo/manifest handlers alike.
- **Unwrap refusals** (`refuse()`): recipient-mismatch,
  recipient-kem-mismatch, store-integrity, quarantined, anomaly-hold,
  reseal-overdue, bad-frame-signature, expired, armor-corrupt — plus
  files that do not parse at all (`unparseable`, canaryId null).
- **Activation refusals** (`refuseActivation()` and its direct sends):
  not-activatable, quarantined, anomaly-hold, reseal-overdue, expired,
  scan-critical, recipient-mismatch, recipient-kem-mismatch,
  unparseable.
- **Registration refusals**: `register-revoked` — a revoked sender's
  packages reaching for new registry memory, whether they arrived
  locally or over the mesh.
- **Anomaly placements**: when a beacon trips a Tier-2 entry into the
  anomaly hold (or an airlock session violation places one), a second
  record with `reason_class: "anomaly-set"` and `anomalySet: true` is
  written, so the feed shows both the attempt and the hold it caused.

Recording is wrapped so it can never throw into a refusal path: if the
feed store fails, the refusal proceeds exactly as before.

## Sources — what the daemon can honestly say

Consumption (unwrap / activate) arrives **only** over this machine's
Unix sockets: the requester socket and the owner socket. There is no
network listener for consumption — the mesh TCP listener carries
estate RPC (register / sync-registry / revoke / status) only. Node
exposes no peer pid/uid and no remote address for a Unix socket, so
for a consumption attempt the truthful source is:

```json
{"kind":"local","channel":"requester","socket":"/path/to/vaultd.sock"}
```

Airlock-session records carry the dock's own peer description
(`{"kind":"local","peer":"<peerDesc>","detail":"airlock session <id>"}`).
Mesh-carried registration refusals are the one network-shaped source,
and they name the **signer fingerprint** that presented the document —
`{"kind":"network","detail":"register via mesh","peer":"<sign_fp>"}` —
because the estate protocol authenticates signers, not IP addresses;
the daemon never sees (and never invents) a peer IP. Anything else is
`{"kind":"unknown"}` rather than a guess.

## Aggregation — the 20-second churn

Identical attempts fold into one standing entry. A new occurrence
folds when **canary, family, reason class, anomaly-placement flag, and
source all match** and the last occurrence is within the rolling
window; the entry's `count` grows and `lastSeen` advances while `at`
keeps the first sighting. A ~20 s re-presentation loop therefore reads
as one line with an honest count instead of flooding the feed — and
the count itself is the signal that something is churning.

- **Window: 10 minutes** (`--attempts-window-ms`, default 600000) —
  30× the observed ~20 s cadence, so a churn burst is one entry, while
  a genuinely separate incident hours later opens a fresh entry.
- The daemon's own code contains **no ~20 s timer** (its timers are a
  2 s activation cell heartbeat, a 10 s dock delivery timeout, and
  30 s–120 s approval windows). The churn the radar sees is a client
  re-presenting to the daemon on that cadence — from the daemon's side
  it is simply repeated presentations, which is exactly what the
  aggregation collapses. If the presenting client stops being refused
  (or stops presenting), nothing appears — the feed records attempts,
  not heartbeats.

## Retention

- **Cap: the last 500 aggregated entries** (`--attempts-cap`, default
  500), newest kept. At 500 the store is ~200 KB — bounded, and deep
  enough that a 20 s churn (one entry) cannot evict real history.
- **Persistence:** entries persist across daemon restarts in
  `attempts.json` in the identity directory, written with the same
  durable pattern as the registry (temp file + rename + directory
  fsync) on every record. Unlike the registry it carries **no HMAC
  tag**: the feed is testimony, never a trust input — nothing in the
  daemon decides anything from it.

## Tests

`test/run-tests-v2-attempts.mjs` (in the aggregate runner): one fixture
refusal per headline class; 30 identical refusals aggregating to one
entry with count 30; the window honored when shrunk to 1 ms; the cap
enforced at 5; persistence across a restart; the owner-channel gates;
and the public status key set asserted exactly (byte-level: no attempt
fields leak).
