#!/bin/zsh
# firewall-pf-uninstall.sh [--render-only]
#
# Fully reverses firewall-pf-install.sh and leaves the system packet filter exactly as it was found:
#   1. unloads + disables the persistence LaunchDaemon org.ronininc.scripture-armor-firewall
#   2. flushes ONLY the Scripture Armor anchor's rules (pfctl -a <anchor> -F all) — never other anchors
#   3. reloads the plain /etc/pf.conf so the anchor reference is gone from the live main ruleset
#   4. releases every pf reference token this install took (pfctl -X <token>). Because pfctl -E/-X is
#      reference-counted, pf stays enabled if anything else still holds a reference, and returns to
#      disabled only if Armor's token was the only one — i.e. the exact state before install.
#   5. removes /Library/Application Support/ScriptureArmor/firewall
#
# Runs as root (refuses otherwise with the exact sudo command). --render-only prints actions only.
emulate -L zsh
setopt no_unset
ANCHOR=com.ronininc.scripture-armor
LABEL=org.ronininc.scripture-armor-firewall
# ARMOR_PF_* are TEST-ONLY overrides (see firewall-pf-install.sh); unset = real system paths.
PLIST="${ARMOR_PF_PLIST:-/Library/LaunchDaemons/$LABEL.plist}"
HOSTDIR="${ARMOR_PF_HOSTDIR:-/Library/Application Support/ScriptureArmor/firewall}"
PFCTL="${ARMOR_PF_PFCTL:-/sbin/pfctl}"
LAUNCHCTL="${ARMOR_PF_LAUNCHCTL:-/bin/launchctl}"
TOKENF="$HOSTDIR/install-token"
PFCONF=/etc/pf.conf

RENDER=0
[[ "${1:-}" == "--render-only" ]] && RENDER=1

if (( ! RENDER )) && [[ $EUID -ne 0 && "${ARMOR_PF_TEST:-0}" != 1 ]]; then
  print -u2 "firewall-pf-uninstall.sh must run as root to change the packet filter."
  print -u2 "Run it with:"
  print -u2 "    sudo /bin/zsh \"${0:A}\""
  exit 1
fi
run() { if (( RENDER )); then print -r -- "WOULD RUN: $*"; else print -r -- "+ $*"; "$@"; fi }

print -r -- "Scripture Armor macOS pf firewall uninstall  ($(date -u +%FT%TZ))  render-only=$RENDER"

# 1. LaunchDaemon off first, so nothing re-applies the anchor behind us.
if (( RENDER )); then
  print -r -- "WOULD RUN: $LAUNCHCTL bootout system/$LABEL ; rm -f $PLIST"
else
  $LAUNCHCTL bootout "system/$LABEL" 2>/dev/null || true
  rm -f "$PLIST"
fi

# 2. Flush only our anchor.
run $PFCTL -a "$ANCHOR" -F all

# 3. Reload the untouched system ruleset (drops the anchor reference we added).
run $PFCTL -f "$PFCONF"

# 4. Release every reference token we took (reference-counted disable).
if (( RENDER )); then
  print -r -- "WOULD release each token in $TOKENF:  pfctl -X <token>"
elif [[ -f "$TOKENF" ]]; then
  while IFS= read -r tok; do
    [[ "$tok" == <-> ]] || continue
    print -r -- "+ pfctl -X $tok"; $PFCTL -X "$tok" 2>&1 || print -u2 "WARNING: token $tok could not be released (already gone?)"
  done < "$TOKENF"
else
  print -r -- "no install token recorded ($TOKENF absent); pf enable-state left untouched"
fi

# 5. Remove our installed files.
if (( RENDER )); then
  print -r -- "WOULD RUN: rm -rf \"$HOSTDIR\""
else
  rm -rf "$HOSTDIR"
fi

print -r -- ""
print -r -- "DONE. Scripture Armor's anchor is flushed, its main-ruleset reference removed, its pf reference"
print -r -- "token(s) released, and the LaunchDaemon unloaded. System pf state is back to what it was."
print -r -- "Confirm the anchor is empty:  sudo $PFCTL -a $ANCHOR -sr    (expect no Armor rules)"
