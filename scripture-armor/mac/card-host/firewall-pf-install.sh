#!/bin/zsh
# firewall-pf-install.sh <anchor-file> [--render-only] [--source <tag>]
#
# Installs REAL macOS pf enforcement of the Scripture Armor anchor `com.ronininc.scripture-armor`.
# Runs as root (refuses otherwise, printing the exact sudo command). It:
#   1. loads the compiled anchor file into the anchor   : pfctl -a com.ronininc.scripture-armor -f <file>
#   2. references the anchor from the main ruleset       : pfctl -f <(/etc/pf.conf + anchor + load anchor)
#   3. enables pf with a reference token (idempotent)    : pfctl -E   (token stored for clean release)
#   4. installs a root LaunchDaemon that re-does 1-3 at boot so protection PERSISTS across reboots.
#
# Honest limits (printed, never hidden):
#   - pf enforcement is PER-FLOW (IP / port / CIDR / protocol), NOT per-application. Per-app
#     attribution needs a signed, Apple-entitled Network Extension (NEFilterDataProvider), which is
#     NOT installed here (no production signing / entitlement).
#   - This filters THIS Mac's packets. It is reversible with firewall-pf-uninstall.sh, which releases
#     the pf reference token so system pf state returns to exactly what it was.
#
# --render-only : print every privileged action WITHOUT running pfctl, without writing to /Library,
#                 and without loading the LaunchDaemon. Used by the unit/dry-run tests (no root needed).
emulate -L zsh
setopt no_unset pipe_fail
ANCHOR=com.ronininc.scripture-armor
LABEL=org.ronininc.scripture-armor-firewall
# Paths are the real system locations by default. ARMOR_PF_* are TEST-ONLY overrides so the
# non-root dry-run test can exercise real file generation + plutil lint against a scratch dir; they
# never change production behaviour (unset = system paths). ARMOR_PF_TEST=1 additionally bypasses the
# root gate for that generation test, where pfctl/launchctl are shimmed to no-ops.
PLIST="${ARMOR_PF_PLIST:-/Library/LaunchDaemons/$LABEL.plist}"
HOSTDIR="${ARMOR_PF_HOSTDIR:-/Library/Application Support/ScriptureArmor/firewall}"
# Tool paths: absolute by default (PATH-independent); ARMOR_PF_* override them for the shimmed test.
PFCTL="${ARMOR_PF_PFCTL:-/sbin/pfctl}"
LAUNCHCTL="${ARMOR_PF_LAUNCHCTL:-/bin/launchctl}"
ANCHOR_INSTALLED="$HOSTDIR/armor-anchor.conf"
BOOT="$HOSTDIR/firewall-boot-reload.sh"
TOKENF="$HOSTDIR/install-token"
PFCONF=/etc/pf.conf

RENDER=0; SRCTAG="manual"; ANCHOR_SRC=""
while (( $# )); do
  case "$1" in
    --render-only) RENDER=1 ;;
    --source) shift; SRCTAG=${1:?--source needs a value} ;;
    -*) print -u2 "unknown option: $1"; exit 2 ;;
    *) ANCHOR_SRC="$1" ;;
  esac
  shift
done
[[ -n "$ANCHOR_SRC" ]] || { print -u2 "usage: firewall-pf-install.sh <anchor-file> [--render-only] [--source <tag>]"; exit 2; }
[[ -f "$ANCHOR_SRC" ]] || { print -u2 "anchor file not found: $ANCHOR_SRC"; exit 2; }
# The reload companion (firewall-pf-reload.sh) ships beside this installer and is placed
# under $HOSTDIR by section 1; without it the LaunchDaemon would have nothing to run.
RELOAD_SRC="${0:A:h}/firewall-pf-reload.sh"
[[ -f "$RELOAD_SRC" ]] || { print -u2 "refusing: firewall-pf-reload.sh not found beside the installer ($RELOAD_SRC)"; exit 2; }
grep -q "table <armor_block4>" "$ANCHOR_SRC" || { print -u2 "refusing: $ANCHOR_SRC is not a Scripture Armor pf anchor"; exit 2; }

if (( ! RENDER )) && [[ $EUID -ne 0 && "${ARMOR_PF_TEST:-0}" != 1 ]]; then
  print -u2 "firewall-pf-install.sh must run as root to change the packet filter."
  print -u2 "Run it with:"
  print -u2 "    sudo /bin/zsh \"${0:A}\" \"$ANCHOR_SRC\" --source \"$SRCTAG\""
  exit 1
fi

run() { # run a privileged command, or just print it under --render-only
  if (( RENDER )); then print -r -- "WOULD RUN: $*"; return 0; fi
  print -r -- "+ $*"; "$@"
}

# The single source of truth for the composed main ruleset: the live /etc/pf.conf plus the two
# directives that make pf evaluate our anchor and load its rules from the installed file. Both the
# interactive install and the boot reload build it this way, so they can never drift.
compose_ruleset() { # $1 = anchor-file path to reference, $2 = output path
  { cat "$PFCONF"
    print -r -- "anchor \"$ANCHOR\""
    print -r -- "load anchor \"$ANCHOR\" from \"$1\""
  } > "$2"
}

print -r -- "Scripture Armor macOS pf firewall install  ($(date -u +%FT%TZ))  anchor=$ANCHOR  source=$SRCTAG  render-only=$RENDER"

# --- 1. place the anchor file + boot reloader under /Library (root-owned) ---------------------------
print -r -- "ARMOR_INSTALL_STEP=place-anchor"
if (( RENDER )); then
  print -r -- "WOULD install anchor file -> $ANCHOR_INSTALLED"
  print -r -- "WOULD install boot reloader -> $BOOT"
  print -r -- "WOULD install reload script -> $HOSTDIR/firewall-pf-reload.sh"
  print -r -- "WOULD create reload drop-box -> $HOSTDIR/incoming (mode 0733)"
else
  install -d -m 755 "$HOSTDIR"
  install -m 644 "$ANCHOR_SRC" "$ANCHOR_INSTALLED"
  install -m 755 "$RELOAD_SRC" "$HOSTDIR/firewall-pf-reload.sh"
  install -d -m 0733 "$HOSTDIR/incoming"
  cat > "$BOOT.tmp" <<BOOTEOF
#!/bin/zsh
# firewall-boot-reload.sh — run by LaunchDaemon $LABEL at boot (RunAtLoad) and every 30 s
# (StartInterval). Hands off to firewall-pf-reload.sh, which applies any anchor reload the
# app has staged through the drop-box and, when the main ruleset does not reference the
# anchor or pf is off (the state after every reboot), re-loads the installed anchor,
# re-references it from the live main ruleset and enables pf. This is what makes the
# firewall PERSIST across reboots AND keeps app verdicts enforced between them.
# Installed by firewall-pf-install.sh; do not edit.
emulate -L zsh
exec /bin/zsh "$HOSTDIR/firewall-pf-reload.sh"
BOOTEOF
  install -m 755 "$BOOT.tmp" "$BOOT"; rm -f "$BOOT.tmp"
  print -r -- "$SRCTAG $(shasum -a 256 "$ANCHOR_INSTALLED" | cut -d' ' -f1) $(date -u +%FT%TZ)" > "$HOSTDIR/installed-from"
fi

# --- 2. load the anchor now + reference it from the main ruleset ------------------------------------
print -r -- "ARMOR_INSTALL_STEP=load-ruleset"
run $PFCTL -a "$ANCHOR" -f "$ANCHOR_SRC"
if (( RENDER )); then
  print -r -- "WOULD compose ruleset = $PFCONF + anchor \"$ANCHOR\" + load anchor, then: pfctl -f <composed>"
else
  COMPOSED=$(mktemp /tmp/armor-pf-install.XXXXXX)
  compose_ruleset "$ANCHOR_INSTALLED" "$COMPOSED"
  run $PFCTL -f "$COMPOSED"
  rm -f "$COMPOSED"
fi

# --- 3. enable pf with a reference token (idempotent; store token for clean release) ----------------
print -r -- "ARMOR_INSTALL_STEP=enable-pf"
if (( RENDER )); then
  print -r -- "WOULD RUN: pfctl -E   (capture 'Token : <n>' -> $TOKENF for reference-counted release)"
else
  etmp=$(mktemp); $PFCTL -E 2> "$etmp"; cat "$etmp"
  tok=$(grep -o 'Token : [0-9]*' "$etmp" | awk '{print $3}'); rm -f "$etmp"
  if [[ -n "${tok:-}" ]]; then
    print -r -- "$tok" >> "$TOKENF"   # append: each install holds its own ref; uninstall releases ours
    print -r -- "pf enabled; reference token $tok recorded"
  else
    print -u2 "WARNING: pfctl -E printed no token; pf may already be enabled by the system (no new ref held)"
  fi
fi

# --- 4. install + load the persistence LaunchDaemon -------------------------------------------------
print -r -- "ARMOR_INSTALL_STEP=bootstrap-daemon"
if (( RENDER )); then
  print -r -- "WOULD write + plutil -lint $PLIST  (RunAtLoad root daemon running $BOOT)"
  print -r -- "WOULD RUN: $LAUNCHCTL bootout system/$LABEL (if loaded); $LAUNCHCTL bootstrap system $PLIST"
else
  cat > "$PLIST.tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>/bin/zsh</string><string>$BOOT</string></array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>30</integer>
  <key>KeepAlive</key><false/>
  <key>StandardOutPath</key><string>/var/log/scripture-armor-firewall.log</string>
  <key>StandardErrorPath</key><string>/var/log/scripture-armor-firewall.log</string>
</dict></plist>
EOF
  plutil -lint "$PLIST.tmp" > /dev/null && mv "$PLIST.tmp" "$PLIST" || { print -u2 "plist failed lint; not installed"; rm -f "$PLIST.tmp"; exit 1; }
  chown root:wheel "$PLIST" 2>/dev/null || true; chmod 644 "$PLIST"
  $LAUNCHCTL bootout "system/$LABEL" 2>/dev/null || true
  $LAUNCHCTL bootstrap system "$PLIST" || $LAUNCHCTL kickstart -k "system/$LABEL"
  print -r -- "LaunchDaemon $LABEL installed (reloads the anchor at boot -> persistence)"
fi

print -r -- ""
print -r -- "DONE. The pf anchor $ANCHOR is loaded, referenced from the main ruleset, pf is enabled, and a"
print -r -- "root LaunchDaemon re-applies it at every boot. Verify with:  sudo $PFCTL -a $ANCHOR -sr"
print -r -- "LIMIT: per-FLOW enforcement only (IP/port/CIDR/proto); NOT per-application. Per-app attribution"
print -r -- "       needs a signed, Apple-entitled Network Extension, which is not installed."
print -r -- "Reverse everything with:  sudo /bin/zsh ${0:A:h}/firewall-pf-uninstall.sh"
