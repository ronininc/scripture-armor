# DNS Shield — Cloudflare Worker (always-on DoH filter)

RFC 8484 DoH (GET `?dns=` / POST `application/dns-message`) at
`https://scripture-dns-shield.robbiebrown2026.workers.dev/dns-query/<TOKEN>`.
workers.dev only — no routes, no custom domains. Wrong/missing token → 404 (not an open resolver).

- Upstreams: Quad9 DoH, fallback Cloudflare 1.1.1.1 DoH.
- Blocklist: HaGeZi TIF medium + Pro mini (~507k domains), stored as a sorted array of
  64-bit hashes (~4 MB) in D1 `blocklist_chunks` (48 KiB BLOB rows), binary-searched in
  memory; name and every parent suffix are checked (subdomain blocking). Blocked → NXDOMAIN.
- Allowlist (wins over blocklist): ronininc.org (+headscale), Apple push/iCloud domains.
- Block log: D1 `block_log`, SHA-256 hash chain (`prev_id UNIQUE` prevents forks); client IP
  stored only as /24 (v4) or /48 (v6).
- Cron `17 */8 * * *` refreshes the list. Building the set takes ~260 ms CPU; on the Workers
  Free plan a cron may exceed CPU limits — then the old list stays and you can reseed from a box
  (build with `buildSet`, insert hex chunks via `wrangler d1 execute --file`).

KV/R2 weren't used because the deploy token lacks those permissions; D1 holds both tables.

Deploy: `wrangler d1 execute scripture-dns-shield-log --remote --file schema.sql && wrangler deploy && wrangler secret put TOKEN`
