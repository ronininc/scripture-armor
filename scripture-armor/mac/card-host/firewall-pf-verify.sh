#!/bin/zsh
# firewall-pf-verify.sh [--revert] [--keep] [--render-only] [--anchor-file <f>]
#
# OWNER-RUN, ROOT-REQUIRED proof that the Scripture Armor macOS pf firewall actually ENFORCES.
# It is the single staged command referenced in the firewall report. It:
#   1. compiles the bundled-baseline anchor (node firewall/adapters/pf-anchor-cli.mjs) unless given one
#   2. loads it into anchor com.ronininc.scripture-armor, references it from the main ruleset, enables pf
#   3. PROVES A REAL OUTBOUND BLOCK: a TCP connect to the synthetic blocked destination 203.0.113.9:80
#      (RFC 5737 TEST-NET-3, in the baseline blocklist) is REFUSED, and pf's own per-rule packet
#      counter for the block rule increments — direct proof pf matched and dropped it.
#   4. PROVES ALLOWED TRAFFIC STILL PASSES: a loopback TCP connect to a local listener SUCCEEDS.
#   5. prints `pfctl -s info` and the loaded anchor rules with counters.
#   6. reverts by default (--keep to leave it loaded): flushes the anchor, reloads /etc/pf.conf,
#      releases the pf reference token, so system pf state is exactly what it was.
#
# Because it needs root it is NOT run by the build agent — the owner runs it with sudo (below).
# --render-only prints the plan without touching pf or the network (used by the dry-run test).
emulate -L zsh
setopt no_unset pipe_fail
ANCHOR=com.ronininc.scripture-armor
PFCONF=/etc/pf.conf
REPO=${0:A:h:h:h}
PFCTL="${ARMOR_PF_PFCTL:-/sbin/pfctl}"   # absolute by default; ARMOR_PF_PFCTL overrides for the dry-run test
NC="${ARMOR_PF_NC:-/usr/bin/nc}"
NODE="${ARMOR_PF_NODE:-node}"
BLOCK_IP=203.0.113.9; BLOCK_PORT=80           # synthetic: RFC 5737 TEST-NET-3, baseline blocklist
LOOP_PORT=52741

REVERT=1; RENDER=0; ANCHOR_FILE=""
while (( $# )); do
  case "$1" in
    --revert) REVERT=1 ;;
    --keep) REVERT=0 ;;
    --render-only) RENDER=1 ;;
    --anchor-file) shift; ANCHOR_FILE=${1:?--anchor-file needs a path} ;;
    *) print -u2 "unknown option: $1"; exit 2 ;;
  esac
  shift
done

if (( ! RENDER )) && [[ $EUID -ne 0 ]]; then
  print -u2 "firewall-pf-verify.sh must run as root (it enables pf and loads the anchor)."
  print -u2 "Owner runs:"
  print -u2 "    sudo /bin/zsh \"${0:A}\"            # enable, prove the block, then revert"
  print -u2 "    sudo /bin/zsh \"${0:A}\" --keep     # enable + prove, leave enforcement loaded"
  exit 1
fi

say() { print -r -- "$*"; }
line() { print -r -- "----------------------------------------------------------------------"; }

say "Scripture Armor macOS pf firewall VERIFY  ($(date -u +%FT%TZ))  anchor=$ANCHOR  revert=$REVERT  render-only=$RENDER"
line

# --- compile the anchor (unless one was supplied) ---------------------------------------------------
TMPDIR_V=$(mktemp -d /tmp/armor-pf-verify.XXXXXX)
cleanup() { rm -rf "$TMPDIR_V" 2>/dev/null; [[ -n "${LPID:-}" ]] && kill "$LPID" 2>/dev/null; }
trap cleanup EXIT INT TERM
if [[ -z "$ANCHOR_FILE" ]]; then
  ANCHOR_FILE="$TMPDIR_V/armor-anchor.conf"
  if (( RENDER )); then
    say "WOULD RUN: $NODE $REPO/firewall/adapters/pf-anchor-cli.mjs --out $ANCHOR_FILE"
    # still emit it for real so the dry-run can parse-check it (generation is non-privileged)
    $NODE "$REPO/firewall/adapters/pf-anchor-cli.mjs" --out "$ANCHOR_FILE" 2>/dev/null || :
  else
    $NODE "$REPO/firewall/adapters/pf-anchor-cli.mjs" --out "$ANCHOR_FILE" || { print -u2 "failed to compile anchor"; exit 1; }
  fi
fi

run() { if (( RENDER )); then say "WOULD RUN: $*"; else say "+ $*"; "$@"; fi }

# --- load + reference + enable ----------------------------------------------------------------------
run $PFCTL -a "$ANCHOR" -f "$ANCHOR_FILE"
if (( RENDER )); then
  say "WOULD compose $PFCONF + anchor \"$ANCHOR\" + load anchor, then pfctl -f <composed>; then pfctl -E (store token)"
  TOKEN=""
else
  COMPOSED="$TMPDIR_V/armor-pf.conf"
  { cat "$PFCONF"; print -r -- "anchor \"$ANCHOR\""; print -r -- "load anchor \"$ANCHOR\" from \"$ANCHOR_FILE\""; } > "$COMPOSED"
  $PFCTL -f "$COMPOSED"
  etmp="$TMPDIR_V/e.txt"; $PFCTL -E 2> "$etmp"; cat "$etmp"
  TOKEN=$(grep -o 'Token : [0-9]*' "$etmp" | awk '{print $3}')
  say "pf reference token: ${TOKEN:-<none: pf already enabled by system>}"
fi
line

# --- counters BEFORE -------------------------------------------------------------------------------
pkts_of() { # read Packets counter of the first block rule touching armor_block4
  (( RENDER )) && { print 0; return; }
  $PFCTL -a "$ANCHOR" -sr -v 2>/dev/null | awk '
    /block return out quick inet from any to <armor_block4>/ {hit=1; next}
    hit && /Packets:/ {for(i=1;i<=NF;i++) if($i=="Packets:"){print $(i+1); exit}}'
}
before=$(pkts_of); say "block-rule Packets counter BEFORE the attempt: ${before:-0}"

# --- PROVE ALLOWED (loopback) PASSES ---------------------------------------------------------------
if (( RENDER )); then
  say "WOULD start loopback listener on 127.0.0.1:$LOOP_PORT and connect (expect SUCCESS)"
  LOOP_OK="(render)"
else
  ( $NC -l 127.0.0.1 "$LOOP_PORT" >/dev/null 2>&1 & echo $! > "$TMPDIR_V/lpid" ); LPID=$(cat "$TMPDIR_V/lpid" 2>/dev/null || echo)
  sleep 1
  if $NC -z -w 2 127.0.0.1 "$LOOP_PORT" >/dev/null 2>&1; then LOOP_OK=yes; else LOOP_OK=no; fi
  [[ -n "${LPID:-}" ]] && kill "$LPID" 2>/dev/null
  say "LOOPBACK allowed-traffic connect to 127.0.0.1:$LOOP_PORT : ${LOOP_OK} (expected: yes)"
fi

# --- PROVE BLOCKED DESTINATION IS REFUSED ----------------------------------------------------------
if (( RENDER )); then
  say "WOULD attempt: nc -z -G 3 -w 3 $BLOCK_IP $BLOCK_PORT  (expect FAIL: pf block return)"
  BLOCK_OK="(render)"
else
  if $NC -z -G 3 -w 3 "$BLOCK_IP" "$BLOCK_PORT" >/dev/null 2>&1; then BLOCK_RES=connected; else BLOCK_RES=refused-or-failed; fi
  say "BLOCKED-dest connect to $BLOCK_IP:$BLOCK_PORT : $BLOCK_RES (expected: refused-or-failed)"
  [[ "$BLOCK_RES" == refused-or-failed ]] && BLOCK_OK=yes || BLOCK_OK=no
fi

# --- counters AFTER --------------------------------------------------------------------------------
after=$(pkts_of); say "block-rule Packets counter AFTER the attempt:  ${after:-0}"
line

# --- pf info + loaded rules ------------------------------------------------------------------------
if (( ! RENDER )); then
  say "=== pfctl -s info ==="; $PFCTL -s info 2>/dev/null
  say "=== pfctl -a $ANCHOR -sr -v ==="; $PFCTL -a "$ANCHOR" -sr -v 2>/dev/null
  line
fi

# --- verdict ---------------------------------------------------------------------------------------
if (( ! RENDER )); then
  counter_up=no; [[ "${after:-0}" -gt "${before:-0}" ]] && counter_up=yes
  say "VERDICT:"
  say "  allowed (loopback) passes      : $LOOP_OK      (need yes)"
  say "  blocked destination refused    : $BLOCK_OK      (need yes)"
  say "  pf block-rule counter advanced : $counter_up (${before:-0} -> ${after:-0})  (need yes)"
  if [[ "$LOOP_OK" == yes && "$BLOCK_OK" == yes && "$counter_up" == yes ]]; then
    say "  => ENFORCEMENT PROVEN: pf matched and dropped a real outbound packet to the blocked range,"
    say "     while loopback/allowed traffic still passed. This is per-FLOW enforcement, NOT per-app."
  else
    say "  => NOT PROVEN on this run — inspect the output above."
  fi
  line
fi

# --- revert (default) ------------------------------------------------------------------------------
if (( REVERT )); then
  say ">>> reverting (anchor flush, reload $PFCONF, release token) — leaving pf as found"
  run $PFCTL -a "$ANCHOR" -F all
  run $PFCTL -f "$PFCONF"
  if (( ! RENDER )) && [[ -n "${TOKEN:-}" ]]; then say "+ pfctl -X $TOKEN"; $PFCTL -X "$TOKEN" 2>&1 || :; fi
  say "reverted."
else
  say ">>> --keep: anchor left LOADED and pf enabled. Remove later with:"
  say "    sudo /bin/zsh ${0:A:h}/firewall-pf-uninstall.sh"
fi
