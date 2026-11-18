#!/bin/zsh
# firewall-capture.sh [--out <dir>] [--render-only]
#
# Card-IN / card-OUT capture that INCLUDES the real macOS pf firewall state, so the persistence of the
# firewall across a card removal is evidenced the same way as the protection daemon. Reading pf needs
# root, so the owner runs this with sudo:
#
#     sudo /bin/zsh mac/card-host/firewall-capture.sh --out ~/armor-firewall-capture
#
# It captures, at two moments:
#   CARD-IN  : device-protection-status.sh (the macOS FIREWALL line reads LIVE/NOT LIVE from pf),
#              plus raw `pfctl -s info` and `pfctl -a <anchor> -sr -v`.
#   CARD-OUT : the same, AFTER the card has left the mount table.
# If the firewall was installed from the card (one-time, firewall-card-trigger.sh), both captures show
# the anchor LOADED and pf ENABLED — that identical FIREWALL=LIVE line with the card OUT is the proof
# that the firewall PERSISTS on the device without the card (host LaunchDaemon + anchor, not card autorun).
#
# This harness only READS state. To create the enforcing state first, the owner runs (once):
#     sudo /bin/zsh mac/card-host/firewall-pf-verify.sh --keep      # enable + prove a real block, leave loaded
# and to remove it afterwards:
#     sudo /bin/zsh mac/card-host/firewall-pf-uninstall.sh
emulate -L zsh
setopt no_unset
HERE=${0:A:h}
ANC=com.ronininc.scripture-armor
STATUS="$HERE/device-protection-status.sh"
PFCTL="${ARMOR_PF_PFCTL:-/sbin/pfctl}"
OUT="$HOME/armor-firewall-capture"; RENDER=0
while (( $# )); do
  case "$1" in
    --out) shift; OUT=${1:?--out needs a dir} ;;
    --render-only) RENDER=1 ;;
    *) print -u2 "unknown option: $1"; exit 2 ;;
  esac
  shift
done
mkdir -p "$OUT"

if (( ! RENDER )) && [[ $EUID -ne 0 ]]; then
  print -u2 "firewall-capture.sh should run as root so the FIREWALL line can read pf state."
  print -u2 "Owner runs:  sudo /bin/zsh \"${0:A}\" --out \"$OUT\""
  exit 1
fi

is_card_mounted() { local v; for v in /Volumes/*(N/); do [[ -f "$v/ScriptureArmor/manifest.json" ]] && return 0; done; return 1; }
cap() { # $1 = label
  local f="$OUT/$1.txt"
  { print -r -- "===== $1 ($(date -u +%FT%TZ)) ====="
    if (( RENDER )); then print -r -- "(render-only: would run device-protection-status.sh + pfctl reads here)"; else
      /bin/zsh "$STATUS"
      print -r -- ""; print -r -- "----- pfctl -s info -----"; $PFCTL -s info 2>&1
      print -r -- "----- pfctl -a $ANC -sr -v -----"; $PFCTL -a "$ANC" -sr -v 2>&1
    fi
    print -r -- ""; } | tee "$f"
}

print -r -- "Scripture Armor firewall capture -> $OUT   ($(date -u +%FT%TZ))   render-only=$RENDER"
print -r -- ">>> CARD-IN capture"
cap card-IN-firewall

if (( RENDER )); then
  print -r -- "(render-only) would now wait for the card to leave the mount table, then capture CARD-OUT"
  cap card-OUT-firewall
else
  print -r -- ">>> Remove the Scripture Armor card now. Waiting for it to leave the mount table..."
  for i in {1..600}; do is_card_mounted || break; sleep 1; done
  if is_card_mounted; then print -r -- "card still mounted after wait; aborting"; exit 2; fi
  print -r -- "card is OUT; waiting ~10s for the watcher to settle"; sleep 10
  print -r -- ">>> CARD-OUT capture (the persistence evidence)"
  cap card-OUT-firewall
fi

print -r -- ""
print -r -- "DONE. Compare the 'macOS FIREWALL' line in $OUT/card-IN-firewall.txt and $OUT/card-OUT-firewall.txt."
print -r -- "Same LIVE line with the card OUT = the firewall persists on the device without the card."
