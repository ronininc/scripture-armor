#!/bin/zsh
# firewall-card-trigger.sh --card <mountpoint> --armor <armor-bundle-dir> [--apply|--render-only]
#
# The CARD-DRIVEN, ONE-TIME trigger for the macOS pf firewall install. Called by the card-host watcher
# (card-host-watch.zsh) right after a verified Armor card build is installed to the host, and could
# equally be called from card/start. It encodes the honest card model:
#
#   macOS does NOT auto-run code from inserted media, and a process from a card image dies when the
#   card is pulled. So auto-start-on-insert and persist-after-removal REQUIRE a host-resident
#   component. This trigger is that honest realization: the card CARRIES the installer; on FIRST
#   insertion it triggers a ONE-TIME, user/admin-APPROVED install (a macOS administrator-privileges
#   prompt the user must accept). Thereafter inserting the card finds the marker and does nothing —
#   the firewall is already applied — and removing the card leaves it running via the root
#   LaunchDaemon that firewall-pf-install.sh installed. There is NO zero-host-footprint autorun.
#
# One-time: a marker ($H/firewall-installed-from-card) records the card id, timestamp and anchor
# sha256. If it exists, the trigger is a no-op (idempotent across every later insertion).
#
# Modes:
#   --render-only (default) : decide + print the exact admin-approval command; change nothing.
#   --apply                 : actually run the one-time install behind a macOS admin-privileges
#                             prompt (osascript). Only an interactive GUI session can approve it.
emulate -L zsh
setopt no_unset pipe_fail
HERE=${0:A:h}
H="${ARMOR_CARDHOST_DIR:-$HOME/Library/Application Support/ScriptureArmorCardHost}"
MARKER="$H/firewall-installed-from-card"
LOGD="$HOME/Library/Logs/ScriptureArmorCardHost"; LOG="$LOGD/firewall.log"
ANC=com.ronininc.scripture-armor

CARD=""; ARMOR=""; MODE=render
while (( $# )); do
  case "$1" in
    --card) shift; CARD=${1:?--card needs a mountpoint} ;;
    --armor) shift; ARMOR=${1:?--armor needs the armor bundle dir} ;;
    --apply) MODE=apply ;;
    --render-only) MODE=render ;;
    *) print -u2 "unknown option: $1"; exit 2 ;;
  esac
  shift
done
mkdir -p "$LOGD" "$H" 2>/dev/null || true
log() { print -r -- "$(date -u +%FT%TZ) $*" >> "$LOG" 2>/dev/null; print -r -- "$*"; }

[[ -n "$CARD" ]] || { print -u2 "usage: firewall-card-trigger.sh --card <mnt> --armor <dir> [--apply|--render-only]"; exit 2; }

# One-time guard: already installed from a card -> nothing to do.
if [[ -f "$MARKER" ]]; then
  log "firewall already installed from a card ($(cat "$MARKER" 2>/dev/null | head -1)); insertion applies nothing new, removal leaves it running. (no-op)"
  exit 0
fi

# Single-flight: the watcher can fire this twice for one insertion (double-mount events). Only one offer at a time.
LOCK="$H/firewall-trigger.lock"
if ! mkdir "$LOCK" 2>/dev/null; then
  if [[ -n "$(find "$LOCK" -maxdepth 0 -mmin +5 2>/dev/null)" ]]; then rm -rf "$LOCK"; mkdir "$LOCK" 2>/dev/null || { log "firewall offer already in progress; skipping this pass"; exit 0; }
  else log "firewall offer already in progress; skipping this pass"; exit 0; fi
fi
trap 'rm -rf "$LOCK"' EXIT

# Resolve node + the anchor compiler from the installed armor bundle (falls back to this repo's copy).
NODE="${ARMOR_PF_NODE:-}"
CLI=""
if [[ -n "$ARMOR" && -x "$ARMOR/runtime/node/bin/node" && -f "$ARMOR/firewall/adapters/pf-anchor-cli.mjs" ]]; then
  NODE="$ARMOR/runtime/node/bin/node"; CLI="$ARMOR/firewall/adapters/pf-anchor-cli.mjs"
elif [[ -f "$HERE/../../firewall/adapters/pf-anchor-cli.mjs" ]]; then
  : ${NODE:=node}; CLI="${HERE:h:h}/firewall/adapters/pf-anchor-cli.mjs"
fi
[[ -n "$CLI" ]] || { log "REFUSED: cannot find pf-anchor-cli.mjs (armor bundle '$ARMOR' incomplete); firewall not offered"; exit 1; }

# Compile the anchor the install will load (non-privileged generation).
STAGE="$H/firewall-stage"; mkdir -p "$STAGE"
AF="$STAGE/armor-anchor.conf"
COMPILE_OUT=$("$NODE" "$CLI" --out "$AF" 2>&1); COMPILE_RC=$?
print -r -- "$COMPILE_OUT" >>"$LOG"
# Fail CLOSED before any admin prompt: the compiler must have exited 0 AND written a non-empty, real pf anchor whose
# sha256 is 64 hex. (The host path can silently no-op if the CLI's main-guard misfires; never prompt on an empty anchor.)
ANCHOR_SHA=$([[ -s "$AF" ]] && shasum -a 256 "$AF" | cut -d' ' -f1 || echo "")
if (( COMPILE_RC != 0 )) || [[ ! -s "$AF" ]] || ! grep -q "table <armor_block4>" "$AF" 2>/dev/null || [[ ! "$ANCHOR_SHA" == [0-9a-f](#c64) ]]; then
  log "REFUSED: anchor did not compile to a valid pf anchor (rc=$COMPILE_RC, file=$AF, sha='$ANCHOR_SHA'); firewall NOT offered. Compiler output: ${COMPILE_OUT:0:300}"
  exit 1
fi
CARDID=$(plutil -extract cardId raw -o - "$CARD/ScriptureArmor/manifest.json" 2>/dev/null || echo "unknown-card")
INSTALLER="$HERE/firewall-pf-install.sh"

# The one-time admin-approved command. firewall-pf-install.sh itself requires root; the user approves
# the macOS administrator-privileges prompt. On approval it loads the anchor, references it, enables
# pf, and installs the boot LaunchDaemon (persistence).
SH_CMD="/bin/zsh '$INSTALLER' '$AF' --source 'card:$CARDID'"

if [[ "$MODE" == render ]]; then
  log "CARD-DRIVEN FIREWALL OFFER (one-time) for card $CARDID; anchor sha256 $ANCHOR_SHA"
  log "  would prompt the user for administrator approval, then run:"
  log "    sudo $SH_CMD"
  log "  (render-only: nothing was applied; marker NOT written)"
  exit 0
fi

# --apply: run the install behind a macOS admin-privileges prompt. osascript shows the auth dialog;
# the user must authenticate. Only then does anything change. Records the one-time marker on success.
log "CARD-DRIVEN FIREWALL INSTALL (one-time) for card $CARDID: requesting administrator approval..."
PROMPT="Scripture Armor wants to enable its macOS firewall from this card (one-time). It will filter this Mac's network traffic and keep running after the card is removed."
if /usr/bin/osascript -e "do shell script \"$SH_CMD\" with prompt \"$PROMPT\" with administrator privileges" >>"$LOG" 2>&1; then
  print -r -- "$CARDID $ANCHOR_SHA $(date -u +%FT%TZ) installed-from-card" > "$MARKER"
  log "firewall installed from card $CARDID and recorded in $MARKER; it now persists via the boot LaunchDaemon."
  exit 0
else
  log "firewall install was declined or failed at the admin prompt; no change, marker not written (will offer again next insertion)."
  exit 1
fi
