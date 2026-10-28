# Commercial seat keys (Ronin Inc)

Scripture Armor is source-available under **PolyForm Noncommercial 1.0.0**.
Individuals and other noncommercial use are free. **Companies and any
commercial use need a paid seat: USD $1,500 per seat**, issued by Ronin Inc
(Hoid Dismas).

## How to buy a seat

1. Buy a seat in the **Ronin Inc Discord**.
2. Pay in **crypto via K-Pay** to the owner's wallet (the Discord flow
   shows the payment path; no wallet address is published in this repo).
3. After payment clears, Ronin Inc **issues the seat key**.

Discord invite link is not published in this repository yet. Until it is,
start at <https://ronininc.org/contact> and ask for the Ronin Inc Discord.

## What a seat key is

An offline-verifiable Ed25519 signature over a small JSON seat record.
Only the **public** authority key ships in this repository
(`LICENSE_AUTHORITY_PUB_X` in `license.mjs`). The matching private key is
held offline by Ronin Inc and is **never** committed.

Seat record fields:

| field | meaning |
| --- | --- |
| `v` | schema version (`1`) |
| `seat_id` | unique id (hex) |
| `seats` | number of seats covered |
| `org` | organization name |
| `issued_at` | ISO timestamp |
| `expires_at` | ISO timestamp or `null` |
| `price_usd_per_seat` | `1500` |
| `issuer` | `"Ronin Inc"` |

Wire format: base64url(`{"seat":{…},"sig":"<base64url Ed25519 sig over UTF-8 JSON.stringify(seat)>"}`).

## How Ronin Inc mints a seat (after payment)

After K-Pay payment clears in Discord, an operator with the authority
private key mints the seat key on a private machine (JWK `d`):

```bash
export RONIN_LICENSE_PRIV_D='<authority-private-d-base64url>'
# Public x is the one published in license.mjs — keep them paired.
node --input-type=module <<'JS'
import crypto from 'node:crypto';
const x = 'CRJKsYrY5aSfh36jBxyZG8vs2MnsZ_VImtKGro9yOzU';
const d = process.env.RONIN_LICENSE_PRIV_D;
const priv = crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x, d }, format: 'jwk' });
const org = process.argv[1] || 'Example Corp';
const seats = Number(process.argv[2] || 1);
const seat = {
  v: 1,
  seat_id: crypto.randomBytes(16).toString('hex'),
  seats,
  org,
  issued_at: new Date().toISOString(),
  expires_at: null,
  price_usd_per_seat: 1500,
  issuer: 'Ronin Inc',
};
const body = Buffer.from(JSON.stringify(seat), 'utf8');
const sig = crypto.sign(null, body, priv).toString('base64url');
process.stdout.write(Buffer.from(JSON.stringify({ seat, sig }), 'utf8').toString('base64url') + '\n');
JS
"Acme Corp" 1
```

Deliver the printed string to the buyer (Discord). They install it as one of:

- `policy.json` → `"license": { "seat_key": "<string>" }`
- file `seat.key` inside the identity store
- env `SCRIPTURE_SEAT_KEY=<string-or-path>`

## How the daemon enforces

`vaultd` imports `license.mjs` (no architecture change — a contained call):

1. On serve start it runs `evaluateLicense`.
2. Hard commercial signals without a valid seat → writes `license-ban.json`
   in the identity store, logs `license-ban`, and refuses protected RPCs
   (`unwrap`, `activate`, `register`, docks, mesh, …).
3. `status` / `terms` / `license-status` / `pending` still answer so the
   operator can see why and that seats are sold in the Ronin Inc Discord
   (crypto via K-Pay; key after payment; fallback https://ronininc.org/contact).
4. A later-valid seat clears the ban automatically.

### Hard signals (any one → commercial)

- `license.commercial: true` or `license.use: "commercial"` in `policy.json`
- `license.org` / `license.company` set
- `license.email` on a non-free-mail domain
- `license.seats > 1`
- env `SCRIPTURE_COMMERCIAL=1`
- identity label that looks like an org (`Inc`, `LLC`, `Corp`, …)

### Soft signals (reported, do not ban alone)

- CI environments (`CI`, `GITHUB_ACTIONS`, …)
- Server/systemd (`SCRIPTURE_SERVER=1`, `INVOCATION_ID`)

Soft signals alone stay free so an individual's personal CI does not get
banned. Combine with a hard signal, or set `SCRIPTURE_COMMERCIAL=1`, to
force commercial.

## Verify a key

```bash
node license.mjs verify --key '<seat-key-string>'
node vaultd.mjs license-status --identity-dir ~/.scripture-armor
```

## Limits (source-available)

This is an honesty gate and a paper trail, not DRM. Anyone who can edit
`license.mjs` or `vaultd.mjs` can remove the check. The signed seat still
proves purchase; the ban record still testifies. Companies that want to
hack around it can — and still owe Ronin Inc the seat.
