# macOS pf firewall — enforcement + card-driven persistence

Branch `build/armor-pf-firewall`. Scope: turn the macOS outbound firewall from parse-checked-only
into REAL per-flow enforcement, and make that enforcement card-driven and persistent. Honest by
construction: every privileged step that this build cannot run without the owner's root is STAGED as
an exact command, never faked.

## What actually enforces, and how

The adapter `firewall/adapters/macos-pf.mjs` compiles the bundled baseline policy into a real pf
anchor `com.ronininc.scripture-armor`. The baseline blocklist already contains the synthetic
destination `203.0.113.0/24` (RFC 5737 TEST-NET-3), so the anchor contains:

    table <armor_block4> const { 203.0.113.0/24 }
    block return out quick inet from any to <armor_block4> # armor:blocklist
    ...
    pass quick on lo0 all no state                          # loopback still passes
    block drop in quick all                                 # default-deny inbound

Enforcement is performed by `mac/card-host/firewall-pf-install.sh` (root), which runs exactly:

    pfctl -a com.ronininc.scripture-armor -f <anchor-file>          # load the anchor rules
    pfctl -f <(/etc/pf.conf + anchor "…" + load anchor "…" from …)  # reference it from the main ruleset
    pfctl -E                                                        # enable pf, keep the reference token
    launchctl bootstrap system /Library/LaunchDaemons/org.ronininc.scripture-armor-firewall.plist

The LaunchDaemon re-runs `firewall-boot-reload.sh` at every boot (load anchor + reference + `pfctl -E`),
which is what makes the firewall PERSIST across reboots. `firewall/adapters/pf-anchor-cli.mjs` emits
the anchor file from the pinned, integrity-checked baseline and refuses to emit if the policy would
not actually block the synthetic destination.

Reverse everything with `mac/card-host/firewall-pf-uninstall.sh` (root): it flushes only Armor's
anchor, reloads the untouched `/etc/pf.conf`, and releases the pf reference token with `pfctl -X`.
Because `pfctl -E/-X` is reference-counted, pf returns to exactly the enable-state it had before.

## The one command the owner runs to enable + prove (and to revert)

    sudo /bin/zsh mac/card-host/firewall-pf-verify.sh            # enable, PROVE a real block, then revert
    sudo /bin/zsh mac/card-host/firewall-pf-verify.sh --keep     # same, but leave enforcement loaded

It proves enforcement three independent ways:
1. a TCP connect to the blocked `203.0.113.9:80` is REFUSED (pf `block return`);
2. pf's own per-rule packet counter for that block rule INCREMENTS across the attempt (direct proof
   pf matched and dropped the packet — not mere unreachability);
3. a loopback connect to a local listener SUCCEEDS (allowed traffic still passes; nothing else broke).
Then it prints `pfctl -s info` and the loaded anchor rules, and (default) reverts cleanly.

Card-in/card-out persistence capture (reads pf, so sudo):

    sudo /bin/zsh mac/card-host/firewall-pf-verify.sh --keep           # make it live first
    sudo /bin/zsh mac/card-host/firewall-capture.sh --out ~/fw-capture # capture card-IN then card-OUT
    sudo /bin/zsh mac/card-host/firewall-pf-uninstall.sh               # remove afterwards

If the firewall was installed from the card, the `macOS FIREWALL` line in `card-IN-firewall.txt` and
`card-OUT-firewall.txt` both read LIVE — identical with the card OUT — which is the persistence proof.

## Card-driven, one-time, user-approved (how insert/remove behaves)

Ground truth: macOS does NOT auto-run code from inserted removable media, and a process running from a
mounted card image dies when the card is pulled. So auto-start-on-insert and persist-after-removal
REQUIRE a host-resident component. The honest realization implemented here: the card CARRIES the
installer; `mac/card-host/firewall-card-trigger.sh`, invoked by the card-host watcher only for a card
that explicitly carries `ScriptureArmor/firewall-opt-in`, triggers a ONE-TIME, user/admin-APPROVED
install on first insertion (a macOS administrator-privileges prompt the user must accept). It records
`~/Library/Application Support/ScriptureArmorCardHost/firewall-installed-from-card`. Thereafter,
inserting the card finds the marker and does nothing (already applied); removing the card leaves the
firewall running via the root LaunchDaemon. This is NOT zero-host-footprint autorun, and is not
claimed to be.

## Validated WITHOUT root (done here) vs NEEDS the owner's root run

Validated now (no root; keychain tripwire clean throughout):
- anchor compiles from the pinned baseline; `pfctl -nvf <anchor-file>` parse is clean, exit 0 (non-mutating);
- the LaunchDaemon plist passes `plutil -lint`; the generated boot reloader passes `zsh -n`;
- install captures the pf reference token and uninstall releases it (`pfctl -X`), exact pfctl/launchctl
  sequence asserted via shims; install is idempotent; both scripts refuse non-root with the sudo command;
- the one-time card trigger offers once and no-ops once the marker exists;
- `firewall/test/pf-firewall-anchor.test.mjs` (5 checks) + existing adapter/coverage tests: 21/21 pass;
- `test/release/firewall-pf.e2e.sh` dry-run: 29/29 pass.

Needs the owner's root run (STAGED, not faked):
- the live packet block proof (`firewall-pf-verify.sh` — needs `/dev/pf`);
- the real `pfctl -a/-f/-E` load, the system LaunchDaemon bootstrap, the osascript admin-approved apply;
- the card-IN/card-OUT LIVE capture.

## Two honest limits (restated)

1. pf enforcement is PER-FLOW (IP / port / CIDR / protocol), NOT per-application. Per-app attribution
   needs a signed, Apple-entitled Network Extension (NEFilterDataProvider) in a system extension —
   NOT available here (no production signing / entitlement). `firewall/coverage.mjs` still declares the
   per-app NEFilter path unimplemented; the pf path does not upgrade it.
2. Auto-start-on-insert / persist-after-removal require a host-resident component. The card triggers a
   one-time, admin-approved install; it is not an autorun from the card.

## Defect status against the Addendum 12 spec

Spec: insert card → protection applies automatically → remove card → firewall + device protection
PERSIST on the device.

- Defect 1 (enforced macOS firewall) — **MET for the macOS pf per-flow path, conditional on the
  owner's one-time root-approved install.** The anchor is real, the load/enable commands are real and
  idempotent/reversible, and `firewall-pf-verify.sh` proves a real outbound packet is dropped while
  loopback passes. It is NOT MET as PER-APPLICATION filtering (needs a signed Network Extension — not
  available). Before the owner's root run, the live block is staged, not yet captured on this device.
- Defect 2 (card-driven persistence) — **MET, conditional on the one-time admin approval.** The install
  is now triggered by the card (opt-in card → one-time admin-approved install), and persistence is a
  root LaunchDaemon that re-applies the anchor at boot and survives card removal. The honest caveat
  stands: it is a one-time host-resident install triggered by the card, not zero-footprint autorun.

Still genuinely NOT MET: per-application attribution on macOS (no production signing/entitlement for a
Network Extension); and the live enforcing capture itself, which is staged for the owner's sudo run.
