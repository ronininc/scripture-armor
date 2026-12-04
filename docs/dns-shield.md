# Scripture Armor DNS Shield

A filtering DNS resolver that runs on the owner's Mac and serves the
owner's iPhone (and any other node) over the OpenHead / Headscale
tailnet.

## Be clear about what this is

**This is DNS filtering, not file encryption.** It decides which domain
names a device may look up, and blocks known malware, phishing,
command-and-control and tracker domains. It does **not** seal files,
does not encrypt or inspect the phone's traffic, and does not extend
vault/docking protection to the phone. **Sealed-file protection still
only applies on the Mac.** An app that connects to a raw IP address, or
uses its own built-in DNS-over-HTTPS, bypasses DNS filtering.

## How it works

```
iPhone (Tailscale app, OpenHead login)
   │  every DNS lookup, inside the WireGuard tunnel
   ▼
Mac 100.64.x.y:53  dns-shield.mjs  (user _scripturearmor)
   │  allowlist → blocklists (HaGeZi TIF medium + Pro mini) → NXDOMAIN
   │  otherwise forward over DNS-over-HTTPS
   ▼
Quad9 (dns.quad9.net, 9.9.9.9) → Cloudflare (1.1.1.1) fallback
```

- **Listens** on 127.0.0.1 and the Mac's tailnet IPv4 (100.64.0.0/10),
  discovered at runtime and re-checked every 30 s, port 53 UDP+TCP.
  It refuses to bind any other address (LAN, 0.0.0.0). With the tunnel
  down it serves loopback only. `--ipv6` adds ::1 and fd7a:115c:a1e0::/48.
- **Upstream** is DoH only. Bootstrap IPs are pinned so the resolver
  never needs DNS to find its upstream; TLS is verified by hostname.
- **Blocklists**: `hagezi/dns-blocklists` wildcard lists, refreshed every
  8 h (the lists' declared expiry), cached under
  `/var/db/scripture-armor/dns-shield/lists` so a reboot without
  network still filters. A listed domain blocks its subdomains.
  ~520k domains, ~180 MB RSS. The full TIF list (2M+) can be swapped in
  via `DEFAULT_LISTS` if memory allows.
- **Allowlist**: `dns-shield/allowlist.txt` (installed copy in
  `/usr/local/libexec/scripture-armor/dns-shield/`). Allowlist beats
  every blocklist. Headscale's own domain and Apple push are in it.
- **Log**: `/var/log/scripture-armor/dns-shield.jsonl`, one JSON line per
  decision (`pass` / `allow` / `block` / `servfail`) with `id`
  (`dns-<12 hex>`), client IP, name, type, list, rcode, and a SHA-256
  hash chain (`prev`, `h`). A beacon.log entry can cite a block by its
  `id`; `verifyLog()` in `dns-shield.mjs` detects edits or deletions.
  `--blocks-only` stops logging allowed queries.

## Install on the Mac (owner runs these; nothing here has been installed)

Prerequisites: the Mac is itself a node on OpenHead (Tailscale app
logged in to `https://headscale.ronininc.org`) and Node is installed.

```bash
cd ~/path/to/scripture-armor && git fetch && git checkout dns-shield   # or main after merge
bash mac/install-dns-shield.sh --render-only    # preview the LaunchDaemon, changes nothing
sudo bash mac/install-dns-shield.sh --install-and-start  # service account + daemon
tailscale ip -4                                  # the Mac's tailnet IP, e.g. 100.64.0.2
```

Check it (`dig` ships with macOS):

```bash
dig @127.0.0.1 example.com +short                # answers
dig @127.0.0.1 app-measurement.com               # status: NXDOMAIN
dig @100.64.0.2 example.com +short               # answers over the tailnet IP
sudo lsof -nP -iUDP:53 | grep node               # only 127.0.0.1 and 100.x — never 192.168.x
tail -f /var/log/scripture-armor/dns-shield.jsonl
```

The installer changes no DNS or network setting on the Mac. Uninstall:
`sudo bash mac/install-dns-shield.sh --uninstall`.

## Headscale v0.29.6 config change

Field names checked against headscale v0.29.6 `config-example.yaml`
(`dns.magic_dns`, `dns.base_domain`, `dns.override_local_dns`,
`dns.nameservers.global`). Replace `100.64.0.2` with the output of
`tailscale ip -4` on the Mac. Keep your existing `base_domain`.

```diff
 dns:
-  magic_dns: false
+  # MagicDNS on: Tailscale clients install Headscale's DNS config.
+  magic_dns: true
   base_domain: <your existing base_domain>   # must differ from headscale.ronininc.org
-  override_local_dns: false
+  # Force every node (the iPhone) to use the resolvers below instead of
+  # Wi-Fi/carrier DNS while the tunnel is up.
+  override_local_dns: true
   nameservers:
     global:
-      - 1.1.1.1
-      - 1.0.0.1
-      - 2606:4700:4700::1111
-      - 2606:4700:4700::1001
+      # Scripture Armor DNS Shield on the Mac's tailnet IP.
+      - 100.64.0.2
+      # PUBLIC FALLBACK NOTE: Tailscale treats every entry in `global`
+      # as a usable resolver, not a strict ordered fallback, so adding a
+      # public server here lets some lookups skip the filter. Leave it
+      # out for full filtering. If the Mac must be allowed to be off
+      # without breaking DNS, uncomment Quad9's encrypted endpoint
+      # (still filters malware, but not the Mac's lists/log):
+      # - https://dns.quad9.net/dns-query
     split: {}
```

(The `-` lines are the v0.29.6 defaults; the live file may differ.
Only the four keys above matter.) Then restart Headscale and on the
iPhone's Tailscale app confirm **Use Tailscale DNS settings** is on.
If the Mac is off or asleep while the tunnel is up, the phone's DNS
stops resolving — turn the tunnel off and the profile below takes over.

## iPhone fallback profile (tunnel off)

`dns-profiles/dns-shield.mobileconfig` — DoH to Quad9 (Quad9's own
malware filtering, not the Mac's lists). Unsigned; iOS will say "Not
Signed", which is expected. To use a self-hosted DoH later, edit
`ServerURL` (needs a publicly trusted TLS cert) — see the comment in the
file.

1. AirDrop or email the file to the iPhone (or open it in Safari from
   a URL). iOS says "Profile Downloaded".
2. Settings → **Profile Downloaded** (top of Settings) → **Install** →
   passcode → **Install** again.
3. Settings → General → **VPN & Device Management** → **DNS** → make sure
   *Scripture Armor DNS Shield* is selected.
4. When the Tailscale tunnel is on with Headscale's DNS, the tunnel's
   DNS is used; when off, this profile is.

Remove: Settings → General → VPN & Device Management → the profile →
Remove Profile.

## Tests

`node test/run-tests-dns-shield.mjs` (also part of `npm test`).
`DNS_SHIELD_LIVE=1` adds a live Quad9 DoH round trip.
