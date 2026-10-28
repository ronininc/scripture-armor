# Free individual tier — Ronin Inc Discord library only

**Individuals get Scripture Armor free ONLY if they have been admitted to the
Ronin Inc Discord library.** Companies pay **USD $1,500 per seat** via the
Ronin Inc Discord, in crypto via **K-Pay** (see [seat-keys.md](seat-keys.md)).

| Who | Access |
| --- | --- |
| Individual, admitted to the Discord library | Free (after TOTP 2FA) |
| Individual, not admitted | `pending-library` — protected ops wait |
| Company / commercial signals | $1,500/seat; library membership does **not** exempt |

## Placeholders (to fill in)

| Placeholder | Where |
| --- | --- |
| Discord invite — `https://discord.gg/REPLACE_WITH_RONIN_INC_INVITE` | `DISCORD_LIBRARY_INVITE` in `license.mjs`, this doc, seat-keys.md |
| K-Pay wallet address — `KPAY_WALLET_TBD` | posted in Discord only (never in this repo) |
| Discord webhook (optional stream) | env `SCRIPTURE_DISCORD_WEBHOOK` (never committed) |

Fallback contact: <https://ronininc.org/contact>

## How admission works

1. The person joins the Ronin Inc Discord and asks for library admission.
2. Ronin Inc admits them and issues a random **library membership token**.
3. Ronin Inc registers the token's **SHA-256** (never the token) in the
   member's vault allowlist:

   ```bash
   node license.mjs register-library-member --identity-dir <dir> \
     --token '<membership-token>' --member-id '<discord-user-id>'
   ```

   `library-registry.json` maps `sha256(token) → { added_at, member_id }`,
   HMAC-sealed with the local wrap key and pinned to the `license.mjs` hash,
   exactly like `seat-registry.json`. Use an opaque `member_id` (Discord id),
   not a real name.
4. The member supplies the token via `policy.json` `license.library_token`,
   a `library.token` file in the identity dir, or `SCRIPTURE_LIBRARY_TOKEN`.
5. At each login (after 2FA) the daemon hashes the token and checks the
   allowlist. Match → `noncommercial-free`.

Removing someone from the library:

```bash
node license.mjs revoke-library-member --identity-dir <dir> --token '<token-or-sha256>'
```

They fall back to `pending-library` on the next login.

## Bans (circumvention only)

Not being a member is **not** a ban. A ban (`kind: library-claim`) is written
after **5** attempts to claim free access without valid membership — each
unrecognized library token at login and each protected op attempted while
`pending-library` counts. A valid membership login resets the counter.
Hand-editing `library-registry.json` breaks its seal → integrity ban.

Existing bans are unchanged: 5 TOTP failures, forged/unregistered seat key,
tampering, 5 unpaid protected ops.

## Limits

Source-available: this is an honesty gate with a paper trail, not DRM.
