#!/bin/zsh
# firewall-pf-reload.sh [--render-only]
#
# The root side of the Scripture Armor pf anchor reload channel. Installed into
# /Library/Application Support/ScriptureArmor/firewall/ by firewall-pf-install.sh and run by the
# LaunchDaemon org.ronininc.scripture-armor-firewall at boot (RunAtLoad) and every 30 s
# (StartInterval). It does two things:
#
#   1. RELOAD REQUESTS. The app stages a compiled anchor + reload-request.json into the
#      drop-box $HOSTDIR/incoming (created by the installer, mode 0733: the app's user can
#      drop files in but cannot read or list the directory). A staged anchor is loaded ONLY
#      after three checks, in order:
#        a. its sha256 equals the sha256 named in reload-request.json (the pair arrived
#           together, unaltered);
#        b. it carries the Scripture Armor guard line `table <armor_block4>`;
#        c. pfctl parses it (`pfctl -nvf`, the parse-only validation the adapter's load
#           plan names).
#      It is then installed root-owned as $HOSTDIR/armor-anchor.conf, loaded with
#      `pfctl -a com.ronininc.scripture-armor -f`, the request files are consumed, and a
#      receipt is written to $HOSTDIR/last-reload.json (world-readable: the app reads it
#      back as the only proof the reload landed). A staged anchor that fails any check is
#      REFUSED out loud and left in place for inspection; the running anchor is untouched.
#
#   2. BOOT RECOVERY. If the main ruleset does not currently reference the anchor or pf
#      is not enabled (the state after every reboot — the composed ruleset lives in a
#      temp file, never in /etc/pf.conf), the installed anchor is loaded, the main
#      ruleset is recomposed from the live /etc/pf.conf + the anchor reference (the
#      installer's own composition, so the two can never drift), and pf is enabled —
#      exactly what the previous boot script did, now as this script's second job.
#      The probe (not a blind re-run) is what keeps the 30 s periodic runs from
#      re-enabling pf: pfctl -E is reference-counted, so it runs only when the probe
#      says the boot path has not run since boot.
#
# Trust note, stated plainly like the rest of this set: any process running as the app's
# user can drop a file into the drop-box. What it can achieve is bounded by the checks
# above and by pf itself: the file must be a parseable Scripture Armor anchor, and pf
# rules filter packets — they execute no code. A hostile local user could at most change
# which addresses THIS machine's Armor anchor blocks. The policy half of the anchor is
# never taken from the drop-box: the staged file is a full compiler output whose policy
# section the checks do not re-derive, so this channel is for the owner's own app on the
# owner's own machine — the same trust the feed itself already carries.
#
# --render-only : print every privileged action WITHOUT running pfctl or writing outside
#                 $HOSTDIR's receipt/consume steps are also printed, not done. No root
#                 needed. ARMOR_PF_* are TEST-ONLY overrides (host dir, pfctl path,
#                 pf.conf path) mirroring firewall-pf-install.sh; ARMOR_PF_TEST=1 bypasses
#                 the root gate for the shimmed dry-run tests.
emulate -L zsh
setopt no_unset pipe_fail
ANCHOR=com.ronininc.scripture-armor
HOSTDIR="${ARMOR_PF_HOSTDIR:-/Library/Application Support/ScriptureArmor/firewall}"
PFCTL="${ARMOR_PF_PFCTL:-/sbin/pfctl}"
PFCONF="${ARMOR_PF_PFCONF:-/etc/pf.conf}"
INCOMING="$HOSTDIR/incoming"
INSTALLED="$HOSTDIR/armor-anchor.conf"
RECEIPT="$HOSTDIR/last-reload.json"

RENDER=0
while (( $# )); do
  case "$1" in
    --render-only) RENDER=1 ;;
    -*) print -u2 "unknown option: $1"; exit 2 ;;
    *) print -u2 "unexpected argument: $1"; exit 2 ;;
  esac
  shift
done

if (( ! RENDER )) && [[ $EUID -ne 0 && "${ARMOR_PF_TEST:-0}" != 1 ]]; then
  print -u2 "firewall-pf-reload.sh must run as root (it is the LaunchDaemon's program)."
  exit 1
fi

run() { # run a privileged command, or just print it under --render-only
  if (( RENDER )); then print -r -- "WOULD RUN: $*"; return 0; fi
  print -r -- "+ $*"; "$@"
}

json_field() { # $1 = file, $2 = field name -> value (our own writers' stable JSON shape)
  sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$1" | head -1
}
json_num() { # $1 = file, $2 = field name -> number or empty
  sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" "$1" | head -1
}

# --- 1. a staged reload request? -------------------------------------------------------------
DID_RELOAD=0
REQ="$INCOMING/reload-request.json"
STAGED="$INCOMING/armor-anchor.conf"
if [[ -f "$REQ" && -f "$STAGED" ]]; then
  want=$(json_field "$REQ" sha256)
  got=$(shasum -a 256 "$STAGED" | cut -d' ' -f1)
  if [[ -z "$want" || "$want" != "$got" ]]; then
    print -u2 "REFUSED: staged anchor sha256 ($got) does not match reload-request.json ($want); running anchor untouched, staged files left in place"
    exit 3
  fi
  if ! grep -q 'table <armor_block4>' "$STAGED"; then
    print -u2 "REFUSED: staged anchor is not a Scripture Armor pf anchor (no armor_block4 table); running anchor untouched"
    exit 3
  fi
  if (( RENDER )); then
    print -r -- "WOULD RUN: $PFCTL -nvf $STAGED   (parse-only validation)"
  elif ! "$PFCTL" -nvf "$STAGED" > /dev/null 2>&1; then
    print -u2 "REFUSED: pfctl could not parse the staged anchor; running anchor untouched"
    exit 3
  fi
  feedrev=$(json_num "$REQ" feedRevision); [[ -n "$feedrev" ]] || feedrev=null
  revtag=$(json_field "$REQ" revisionTag)
  if (( RENDER )); then
    print -r -- "WOULD install staged anchor -> $INSTALLED (mode 644, root-owned)"
    print -r -- "WOULD RUN: $PFCTL -a $ANCHOR -f $INSTALLED"
    print -r -- "WOULD write receipt -> $RECEIPT (sha256 $got, feedRevision $feedrev)"
    print -r -- "WOULD consume $REQ + $STAGED"
  else
    install -m 644 "$STAGED" "$INSTALLED"
    run "$PFCTL" -a "$ANCHOR" -f "$INSTALLED"
    cat > "$RECEIPT.tmp" <<EOF
{
  "schema": "scripture-armor.pf-reload/1",
  "anchor": "$ANCHOR",
  "sha256": "$got",
  "feedRevision": $feedrev,
  "revisionTag": "$revtag",
  "loadedAt": "$(date -u +%FT%TZ)"
}
EOF
    mv "$RECEIPT.tmp" "$RECEIPT"; chmod 644 "$RECEIPT"
    rm -f "$REQ" "$STAGED"
    print -r -- "RELOADED anchor $ANCHOR from the app feed (sha256 $got, feed r$feedrev)"
  fi
  DID_RELOAD=1
fi

# --- 2. boot recovery: main ruleset not referencing / pf not enabled -> boot path ------------
referenced_and_enabled() {
  if (( RENDER )); then return 1; fi  # render shows the full boot path deterministically
  "$PFCTL" -sr 2> /dev/null | grep -q "anchor \"$ANCHOR\"" || return 1
  "$PFCTL" -s info 2> /dev/null | grep -q 'Status: Enabled' || return 1
  return 0
}
if ! referenced_and_enabled; then
  if [[ -f "$INSTALLED" ]]; then
    if (( ! DID_RELOAD )); then run "$PFCTL" -a "$ANCHOR" -f "$INSTALLED"; fi
    if (( RENDER )); then
      print -r -- "WOULD compose ruleset = $PFCONF + anchor \"$ANCHOR\" + load anchor \"$ANCHOR\" from \"$INSTALLED\", then: pfctl -f <composed>"
      print -r -- "WOULD RUN: $PFCTL -E"
    else
      TMP=$(mktemp /tmp/armor-pf-reload.XXXXXX) || exit 1
      { cat "$PFCONF"; print -r -- "anchor \"$ANCHOR\""; print -r -- "load anchor \"$ANCHOR\" from \"$INSTALLED\""; } > "$TMP"
      run "$PFCTL" -f "$TMP"
      rm -f "$TMP"
      run "$PFCTL" -E
    fi
    (( RENDER )) || print -r -- "BOOT RECOVERY: anchor $ANCHOR loaded, referenced from the main ruleset, pf enabled"
  else
    # No installed anchor: the privileged install never ran on this machine (or was
    # uninstalled). Nothing to load and nothing to reference — not an error.
    (( RENDER )) && print -r -- "WOULD do nothing: no installed anchor at $INSTALLED"
    true
  fi
fi

# --- 3. heartbeat receipt ---------------------------------------------------------------
# The panel cannot read pf directly without root. Publish the result of a fresh root
# probe on every LaunchDaemon cadence, including a negative result after a deliberate
# anchor unload. A prior successful load must never remain a permanent "loaded" claim.
if (( RENDER )); then
  print -r -- "WOULD probe anchor rules + pf enabled and write cadence receipt -> $RECEIPT"
else
  loaded=false
  rules=$("$PFCTL" -a "$ANCHOR" -sr 2>/dev/null) || rules=""
  count=$(printf "%s\n" "$rules" | awk 'NF { n++ } END { print n+0 }')
  if printf "%s\n" "$rules" | grep -q 'armor_block4' \
    && "$PFCTL" -s info 2>/dev/null | grep -q 'Status: Enabled'; then
    loaded=true
  fi
  # Running totals for the app's LIVE page: packets matched by this anchor's block and
  # pass rules. Read-only. -v adds the counters; no address or program is published.
  totals=$("$PFCTL" -a "$ANCHOR" -vsr 2>/dev/null | awk '
    /^(block|pass)/ { kind = $1 }
    /Evaluations:/ { for (i = 1; i < NF; i++) if ($i == "Packets:") sum[kind] += $(i + 1) }
    END { printf "%.0f %.0f", sum["block"], sum["pass"] }')
  installed_sha=""
  [[ -f "$INSTALLED" ]] && installed_sha=$(shasum -a 256 "$INSTALLED" | cut -d' ' -f1)
  cat > "$RECEIPT.tmp" <<EOF
{
  "schema": "scripture-armor.pf-reload/1",
  "anchor": "$ANCHOR",
  "loaded": $loaded,
  "anchorRules": $count,
  "packetsBlocked": ${totals% *},
  "packetsAllowed": ${totals#* },
  "sha256": "$installed_sha",
  "observedAt": "$(date -u +%FT%TZ)"
}
EOF
  mv "$RECEIPT.tmp" "$RECEIPT"; chmod 644 "$RECEIPT"
fi
exit 0
