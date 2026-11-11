# Commercial seat keys + login gate (Ronin Inc)

Scripture Armor is source-available under **PolyForm Noncommercial 1.0.0**.
**Individuals get free access ONLY if they have been admitted to the Ronin
Inc Discord library** (after **TOTP 2FA**). Being an individual is no longer
enough on its own.
**Companies need a paid seat: USD $1,500 per seat** (unchanged — library
membership does not exempt a company).

## Login flow

1. **2FA first** — enroll TOTP (`license-enroll-2fa` / `license.mjs enroll-2fa`).
   The vault stores only an **AES-GCM encrypted** copy of the secret plus a
   SHA-256 fingerprint — never plaintext. Verify with `license-verify-2fa`.
2. **Individuals** (no commercial signals) — after 2FA, free **only** with a
   Discord-library membership token whose SHA-256 is in
   `library-registry.json`. No token / unknown token → **pending-library**
   (not a ban). See [library-membership.md](library-membership.md).
3. **Commercial** without a registered seat hash — **pending-payment**
   (not a ban). Protected ops wait; buy a seat in the **Ronin Inc Discord**,
   pay in **crypto via K-Pay**; the seat key is issued after payment.
4. **Ban only on circumvention**
   - TOTP failures ≥ 5
   - Forged seat key (bad signature) or **unregistered** seat hash
   - Tampering with `license.mjs` or `seat-registry.json` (integrity mismatch)
   - Protected ops while unpaid ≥ 5 times
   - Claiming free individual access without valid library membership ≥ 5
     times (unrecognized library tokens and/or protected ops while
     pending-library) — kind `library-claim`
   - Tampering with `library-registry.json`

While banned the daemon **blocks and ignores** that identity apart from
`status`.

## How to buy a seat

1. Buy in the **Ronin Inc Discord**.
2. Pay in **crypto via K-Pay** (Discord shows the path; no wallet address
   is published in this repo).
3. After payment, Ronin Inc issues the seat key **and** registers its
   SHA-256 in the vault allowlist (`seat-registry.json` — hash only, never
   the key).

Discord invite: `DISCORD_INVITE_TBD` (placeholder — also
`DISCORD_LIBRARY_INVITE` in `license.mjs`). K-Pay wallet: `KPAY_WALLET_TBD`
(placeholder; given in Discord). Fallback: <https://ronininc.org/contact>.

## Seat hash allowlist

File: `<identity-dir>/seat-registry.json`

- Maps `sha256(seat_key_utf8) → { added_at, org, seat_id }`
- HMAC-sealed with a local wrap key; also pins `license.mjs` SHA-256
- Ronin registers after payment:

```bash
node license.mjs register-seat-hash --identity-dir <dir> --key '<seat-key>'
```

On every login/start the daemon hashes the presented seat key and looks it
up. Missing hash → ban (unregistered). No key while commercial →
pending-payment.

## Optional Discord stream

Set `SCRIPTURE_DISCORD_WEBHOOK` to a Discord webhook URL. On each login
check the daemon POSTs an embed with: result, seat hash **prefix** (12 hex
chars), state, commercial flag, host, timestamp. **No seat keys, no TOTP
secrets.** Unset = off.

## How Ronin Inc mints a seat (after payment)

On a private machine that holds the authority private key (JWK `d`):

```bash
export RONIN_LICENSE_PRIV_D='<authority-private-d-base64url>'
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

Then register the hash into the buyer's vault allowlist (see above) and
deliver the key for `policy.json` / `seat.key` / `SCRIPTURE_SEAT_KEY`.

## Owner config checklist

| What | Where |
| --- | --- |
| TOTP enrollment | `license-enroll-2fa` once per identity store |
| Seat key (after K-Pay) | `policy.json` `license.seat_key`, or `seat.key`, or `SCRIPTURE_SEAT_KEY` |
| Library membership token (individuals) | `policy.json` `license.library_token`, or `library.token`, or `SCRIPTURE_LIBRARY_TOKEN` |
| Library allowlist | `license.mjs register-library-member` / `revoke-library-member` |
| Seat hash allowlist | `license.mjs register-seat-hash` (Ronin after payment) |
| Discord stream (optional) | env `SCRIPTURE_DISCORD_WEBHOOK` |
| Force commercial (test) | env `SCRIPTURE_COMMERCIAL=1` or `policy.json` `license.commercial` |
| Authority private key | Offline only — never in this repo (`RONIN_LICENSE_PRIV_D` when minting) |

## Limits (source-available)

Honesty gate + paper trail, not DRM. Editing the module out is possible;
integrity checks ban tampering when the sealed registry is present.

## Account passes (owner, free start, monthly membership)

An account pass is issued by the Ronin site to a signed-in account and
verified by the app offline. It is checked after 2FA and before the seat /
library flow above, which is unchanged when no pass is present.

| Kind | Meaning | Expiry |
| --- | --- | --- |
| `owner` | The owner's account — no payment | optional |
| `lifetime` | Free for life, granted by Ronin Inc at will | optional |
| `trial` | The 30-day free start | required |
| `member` | A paid month ($99/month) | required; reissued at each renewal |

Format: base64url of `{ pass: { v: 1, kind, account, issued_at, expires_at }, sig }`,
Ed25519 over `JSON.stringify(pass)`, signed by a key in
`ACCOUNT_PASS_AUTHORITY_PUB_XS` (`license.mjs`).

Where the app reads it: `SCRIPTURE_ACCOUNT_PASS`, `policy.json`
`account_pass`, or `account.pass` in the store.

- Valid pass: allowed (`account-owner`, `account-trial`, `account-member`).
- Expired pass: `pending-payment` — protected work stops; not a ban.
- Unsigned, edited or wrong-key pass: ban, as for a forged seat key.

Not built yet: the site endpoint that issues a pass to a signed-in account,
and the app fetching it at sign-in. A pass is not bound to one machine.

### Issuing a pass (owner, on the private machine)

```bash
RONIN_LICENSE_PRIV_D='<authority-private-d-base64url>' node scripts/issue-pass.mjs --kind lifetime --account someone@example.com --note "why"
```

`--kind` is `owner`, `lifetime`, `trial` (30 days unless `--days`) or `member`
(needs `--days`). The pass is printed; the recipient saves it as
`account.pass` in their store. There is no revocation list yet: a lifetime
pass, once issued, keeps working.
