# Scripture Armor baseline firewall policy (human-readable)

This document explains `policy/baseline-policy.v2.json` (policy `scripture-armor-baseline`, revision 1, schema `scripture-armor.firewall-policy/2`). The JSON file is the enforced policy. If this text and the JSON disagree, the JSON wins, and the difference is a bug in this document.

The product ships the baseline together with `policy/test-blocklist-feed.json`. Their sha256 values are pinned in `baseline.mjs`:

| File | sha256 |
|---|---|
| `baseline-policy.v2.json` | `1e8a70d2…0b59` |
| `test-blocklist-feed.json` | `b7f901c8…bd22b` |

Applying the baseline needs no server, no receipt, no enrollment and no issuer key.

## Scope

- **Address families:** IPv4 and IPv6.
- **Interfaces:** every interface, including Wi-Fi, Ethernet, a second NIC and VPN/tun devices. Only loopback gets a rule of its own.
- **Protocols:** every IP protocol. The blocklist and the default rules carry no protocol predicate, so they also cover ICMP, GRE (47), SCTP (132) and any other protocol number.
- **Inspection:** `inspection: "none"` is mandatory in the schema. That means:
  - no TLS interception and no interception certificate,
  - no payload capture,
  - no DNS rewriting.
- **Encrypted traffic:** handled only by address, port and protocol.

## Defaults

| Direction | Default | Meaning |
|---|---|---|
| Inbound | **block** | Unsolicited connections and packets to this device are dropped silently. Replies to traffic this device started are still allowed. |
| Outbound | **allow** | Ordinary traffic is allowed. Destinations in the signed blocklist feed are rejected locally, so they fail fast and nothing is sent. |
| Forward | **unmanaged** | Armor does not touch routed traffic (Internet Sharing, containers or VMs routed through this host). Policy can opt in with `defaults.forward: "blocklist"`, which drops blocklisted sources and destinations in FORWARD. |

## Rules and precedence

The same precedence is used in the evaluator (`policy-v2.mjs` `decide`) and in every compiler (Linux, pf, WFP):

0. Forwarded traffic while forward is `unmanaged`: not decided by Armor.
1. **Blocklist feed**, for the directions listed in `blocklist.directions` (outbound, inbound, forward). This beats everything else, including established connections, so an existing connection to a newly listed host is cut.
2. Explicit block rules. The baseline has none.
3. **Loopback** (`lo`/`lo0`): allowed in both directions (`loopback: "allow"`).
4. **Replies:** established and related traffic is allowed (`stateful.allowEstablishedRelated`). This includes ICMP errors that belong to a connection, such as fragmentation-needed and packet-too-big, so path MTU discovery keeps working.
5. Explicit allow rules (the essentials below).
6. The direction default.

### Inbound essentials (exceptions to default-deny)

| Rule id | Traffic | Why it is needed |
|---|---|---|
| `in-dhcpv4-client` | UDP from port 67 to port 68 | DHCPv4 offers and acks are often broadcast, so they are not matched as replies. |
| `in-dhcpv6-client` | UDP from fe80::/10, port 547, to port 546 | DHCPv6 replies. |
| `in-ndp-router-solicit` / `-advert` (133/134) | ICMPv6, hop limit 255 | IPv6 default route and SLAAC. |
| `in-ndp-neighbor-solicit` / `-advert` (135/136) | ICMPv6, hop limit 255 | IPv6 address resolution. Without these rules IPv6 stops working. The netns bench depends on them. |
| `in-mld-query` (130) | ICMPv6 from fe80::/10 | Multicast-snooping switches keep forwarding NDP multicast to this host. |

The hop-limit 255 condition means only on-link senders are accepted, because routers decrement the hop limit. pf cannot match on hop limit, so the macOS anchor handles these rules differently:

- RS and RA (133/134) are restricted to link-local or unspecified sources.
- NS and NA (135/136) are left unscoped, because neighbour discovery can legitimately use global source addresses. The remaining on-link spoofing risk is the same as with no firewall.

### Outbound "dangerous patterns"

The baseline adds **no** outbound block rules beyond the feed. We considered blocking outbound SMB/445, telnet/23 and SMTP/25 to the internet and rejected the idea for the default. Each of these breaks legitimate uses (corporate file shares over VPN, network equipment management, self-hosted mail). None is "known malicious" in itself, and blocking them belongs in a reviewed, optional profile. A device owner can add such rules as an owner edit.

### Blocklist feed

The feed is a separate signed and versioned object (`scripture-armor.blocklist-feed/1`). The current feed is a **TEST feed only**: it lists RFC 5737 `203.0.113.0/24` and RFC 3849 `2001:db8::/32`. These are documentation ranges standing in for "known malicious" destinations. **No real threat feed exists, and none was invented.**

Feed validation refuses entries that:

- overlap loopback,
- are broader than /8 (IPv4) or /16 (IPv6), which guards against locking the device out,
- are duplicates.

A policy names the minimum feed revision it accepts.

## Dependencies and how the baseline treats them

| Dependency | Effect of the baseline |
|---|---|
| DNS | Outbound to any resolver is allowed; replies come back as established. A resolver address in the feed is blocked (probe `dns4/6-blocked-resolver`). DoH and DoT are only opaque TCP/UDP 443/853 flows. There is no hostname-based filtering. |
| DHCPv4 / DHCPv6 | Allowed by the rules above. |
| IPv6 NDP / RA / MLD | Allowed by the rules above (hop limit 255 where the OS can match it). |
| Captive portals | Outbound HTTP/HTTPS is allowed by default, so portal detection and login work. A portal inside a blocklisted range would be blocked. |
| VPNs | The tun or utun interface is covered like any other interface. A VPN client that puts its own ACCEPT rule ahead of Armor's hook bypasses Armor for that interface. The Linux adapter detects this as `hook-present-not-first`, the status shows degraded, and the bench demonstrates it. Inbound traffic arriving over the VPN is default-deny like any other. |
| Local discovery (mDNS 5353, SSDP 1900, LLMNR 5355, AirPlay, printers) | Unsolicited inbound is **blocked**, so this device does not answer discovery and does not accept incoming casting or shares. Outbound discovery and the replies to it still work. Users who need these services add an owner edit. |
| Local servers (SSH, file sharing, dev servers) | Inbound connections are blocked until the owner adds an allow rule (an owner edit, authorized locally, works offline). |

## Changing the policy

- **Vendor updates** arrive as signed policy bundles. A bundle is applied only if:
  - its Ed25519 signature verifies against the pinned issuer key set,
  - it is bound to this device's key,
  - it is not on the signed revocation list,
  - its revision is strictly higher than the current one,
  - the membership is current.
- **Owner edits** are applied offline after local owner authorization (`policy-store.applyLocal`, `source: "owner-edit"`). They are stored signed with the local device key, so tampering on disk is detected at boot. Revisions stay monotonic across local and vendor policies.
- Every update is applied atomically per address family. If the apply fails or the post-apply health check fails (DNS plus a rule verification), the previous verified policy is restored.

## Recovery

- **Safe mode / rollback:** at boot the newest *verified* stored policy (current, otherwise previous) is restored. A tampered or revoked current policy falls back to the previous one.
- **Lapse or revocation:** never removes enforcement.
  - A lapse pauses updates.
  - A revocation also blocks new enrollment and new policy, and raises an alert.
- **Uninstall:** removes only Armor's own artifacts.
  - Linux: `ARMOR-IN`, `ARMOR-OUT` and `ARMOR-FWD` plus their jump rules. The bench verifies that foreign rules survive.
  - macOS: flushes only the `com.ronininc.scripture-armor` anchor and releases the pf token.
  - Other firewalls are never flushed.
- **If the device loses connectivity after an update:** the health check rolls the update back automatically. If that also fails, uninstall as above and then re-run setup, which applies the bundled baseline offline.
