#!/bin/zsh
# device-protection-status.sh — what Scripture Armor protection is LIVE on this device right now, item by item, in
# plain words. Run it with the card IN and again with the card OUT: the difference is the evidence of what persists.
# Read-only: it probes and reports, changes nothing. No secrets are printed.
emulate -L zsh
setopt no_unset
H="$HOME/Library/Application Support/ScriptureArmorCardHost"
VL=org.ronininc.scripture-armor-cardhost.vaultd
WL=org.ronininc.scripture-armor-cardhost.watch
# The daemon runs in the console (logged-in GUI) user's launchd domain. Under sudo, $UID is 0 and gui/0 is the wrong
# domain — it would falsely read NOT LIVE. Resolve the console user's uid so the probe is correct whether run as the
# user or via sudo (root may query another user's gui domain).
GUI_UID=$(stat -f %u /dev/console 2>/dev/null); [[ -n "$GUI_UID" && "$GUI_UID" != 0 ]] || GUI_UID=${SUDO_UID:-$UID}
line() { printf '%s\n' "------------------------------------------------------------------------"; }
yn() { [[ $1 == yes ]] && printf 'LIVE    ' || printf 'NOT LIVE'; }
print -r -- "Scripture Armor — device protection status   $(date -u +%FT%TZ)   host $(scutil --get LocalHostName 2>/dev/null || hostname -s)"
line

# 1. Is a Scripture Armor card mounted right now?
card=""; for v in /Volumes/*(N/); do [[ -f "$v/ScriptureArmor/manifest.json" ]] && card="$v"; done
if [[ -n $card ]]; then print -r -- "CARD          : a Scripture Armor card IS mounted at $card"
else print -r -- "CARD          : no Scripture Armor card is mounted (card is OUT)"; fi

# 2. Host-installed protection daemon (runs from a HOST copy, not the card)
pid=$(launchctl print "gui/$GUI_UID/$VL" 2>/dev/null | awk '/pid =/{print $3; exit}')
sock="$H/identity/vaultd.sock"
if [[ -n ${pid:-} ]] && kill -0 ${pid:-0} 2>/dev/null; then
  exe=$(ps -o comm= -p $pid 2>/dev/null)
  answers=no
  if [[ -x "$H/current/armor/runtime/node/bin/node" && -S "$sock" ]]; then
    "$H/current/armor/runtime/node/bin/node" "$H/current/armor/vaultd.mjs" status --identity-dir "$H/identity" >/dev/null 2>&1 && answers=yes
  fi
  print -r -- "$(yn yes)  PROTECTION DAEMON: running as pid $pid from the host copy ($(readlink "$H/current" 2>/dev/null | sed "s#$H/##")); owner channel answers: $answers"
  # does it hold anything on a card?
  oncard=$(lsof -p $pid 2>/dev/null | grep -c "/Volumes/")
  print -r -- "                  it holds $oncard open file(s) under /Volumes (0 = it does not depend on any card)"
else
  print -r -- "$(yn no)  PROTECTION DAEMON: not running (the host-installed card-host service is not active)"
fi

# 3. Any portable-session daemon (vaultd launched FROM a card mount)?
portable=$(pgrep -fl "vaultd.mjs .*serve" 2>/dev/null | grep "/Volumes/" | wc -l | tr -d ' ')
if [[ ${portable:-0} -gt 0 ]]; then print -r -- "PORTABLE SESS : $portable Armor process(es) are running FROM a card mount (these stop when the card is pulled)"
else print -r -- "PORTABLE SESS : no Armor process is running from a card mount (a portable session leaves none once the card is out)"; fi

line
# 4. macOS firewall — REAL pf anchor probe (never hardcoded). Reports LIVE only when the Scripture
#    Armor anchor is actually loaded AND pf is enabled. Reading pf needs root, so when run without
#    sudo it says so and reports whether the persistence component is installed, instead of guessing.
ANC=com.ronininc.scripture-armor
FWPLIST=/Library/LaunchDaemons/org.ronininc.scripture-armor-firewall.plist
FWANCHOR="/Library/Application Support/ScriptureArmor/firewall/armor-anchor.conf"
fw_installed=no; [[ -f $FWPLIST && -f $FWANCHOR ]] && fw_installed=yes
fw_rules=$(/sbin/pfctl -a "$ANC" -sr 2>/dev/null); fw_pfrc=$?
fw_info=$(/sbin/pfctl -s info 2>/dev/null)
if [[ $fw_pfrc -ne 0 && -z $fw_rules && $EUID -ne 0 ]]; then
  print -r -- "????????  macOS FIREWALL: cannot read pf without sudo. Persistence component installed: $fw_installed."
  print -r -- "                  Confirm enforcement with:  sudo /sbin/pfctl -a $ANC -sr   and   sudo /sbin/pfctl -s info"
elif print -r -- "$fw_rules" | grep -q 'armor_block4' && print -r -- "$fw_info" | grep -q 'Status: Enabled'; then
  print -r -- "$(yn yes)  macOS FIREWALL: LIVE — the pf anchor $ANC is loaded and pf is enabled; this Mac's packets are"
  print -r -- "                  filtered per the baseline policy (persistence LaunchDaemon installed: $fw_installed)."
  print -r -- "                  LIMIT: per-FLOW only (IP/port/CIDR/proto), NOT per-application. Per-app attribution needs a"
  print -r -- "                  signed, Apple-entitled Network Extension (NEFilterDataProvider), which is not installed."
else
  print -r -- "$(yn no)  macOS FIREWALL: NOT LIVE — the pf anchor $ANC is not loaded or pf is disabled; nothing here is"
  print -r -- "                  filtering this Mac's traffic right now (persistence component installed: $fw_installed)."
  print -r -- "                  Enable + prove it with:  sudo /bin/zsh \"${0:A:h}/firewall-pf-verify.sh\" --keep"
fi
line
print -r -- "WHAT IS NOT LIVE ON THIS DEVICE (stated plainly, not claimed):"
# 5. Device protection scanning — needs sign-in + paid entitlement
print -r -- "$(yn no)  DEVICE SCAN  : background device scanning is NOT running. It requires a signed-in account (Keychain-backed,"
print -r -- "                  under owner hold) and an activated paid entitlement (issuer not provisioned)."
# 6. Red-team tools
print -r -- "$(yn no)  RED-TEAM KIT : no red-team tools are installed from the card (the toolkit is quarantined until owner-signed)."
# 7. F-4 host pin
pindir=/Library/Application\ Support/ScriptureArmor/pins
if [[ -d $pindir ]] && ls "$pindir" >/dev/null 2>&1 && [[ -n "$(ls -A "$pindir" 2>/dev/null)" ]]; then
  print -r -- "$(yn yes)  F-4 HOST PIN : a root-owned vault pin is installed (same-user vault swap is refused by the pinned daemon)."
else
  print -r -- "$(yn no)  F-4 HOST PIN : not installed. A same-user attacker can still swap the vault (portable-mode limit)."
fi
line
print -r -- "SUMMARY: with the card OUT, the Armor protection that stays live on this device is (a) the host-installed"
print -r -- "protection daemon above (vault custody, owner-approved release, testimony log), and (b) the macOS pf firewall"
print -r -- "IF it was installed from the card (one-time owner-approved install): its anchor + boot LaunchDaemon persist and"
print -r -- "re-apply at boot — the FIREWALL line above reports its real state (run with sudo to read pf). A pure portable"
print -r -- "session with neither installed leaves NO running Armor protection once the card is removed. Device scan is not live."
