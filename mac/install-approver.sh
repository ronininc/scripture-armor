#!/bin/bash
# Scripture Armor — install the approver (approverd.mjs) under its own
# macOS service account. Run with sudo. UNTESTED on real macOS hardware
# at the time of writing (authored and unit-tested on Linux) — review
# before running, see docs/approval-hardening.md.
#
# What it does:
#   1. creates the hidden service account _scripturearmor (if missing)
#   2. copies approverd.mjs into a root-owned code dir (the owner's user
#      cannot edit the approver's code)
#   3. creates the approver state dir 0700 owned by _scripturearmor
#   4. creates /var/run/scripture-armor-approver (root 0755) + a socket
#      subdir owned by the service account
#   5. enrolls the TOTP secret AS the service account and prints it ONCE
#      for the human to add to an authenticator app
#   6. installs + starts a LaunchDaemon running approverd as that account
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
SVC=_scripturearmor
LABEL=org.ronininc.scripture-approverd
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CODE_DIR="/Library/Application Support/ScriptureArmor/approver"
STATE_DIR="/var/db/scripture-armor-approver"
RUN_DIR="/var/run/scripture-armor-approver"
SOCK_DIR="$RUN_DIR/s"
NODE_BIN="${NODE_BIN:-$(command -v node)}"

if ! dscl . -read "/Users/$SVC" >/dev/null 2>&1; then
  UIDN=$(dscl . -list /Users UniqueID | awk '$2>=300 && $2<400 {print $2}' | sort -n | tail -1)
  UIDN=$(( ${UIDN:-299} + 1 ))
  dscl . -create "/Users/$SVC"
  dscl . -create "/Users/$SVC" UniqueID "$UIDN"
  dscl . -create "/Users/$SVC" PrimaryGroupID -2
  dscl . -create "/Users/$SVC" UserShell /usr/bin/false
  dscl . -create "/Users/$SVC" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$SVC" IsHidden 1
  echo "created service account $SVC (uid $UIDN)"
fi

install -d -o root -g wheel -m 0755 "$CODE_DIR"
install -o root -g wheel -m 0644 "$REPO_DIR/approverd.mjs" "$CODE_DIR/approverd.mjs"
install -d -o "$SVC" -m 0700 "$STATE_DIR"
install -d -o root -g wheel -m 0755 "$RUN_DIR"
install -d -o "$SVC" -m 0755 "$SOCK_DIR"

if [ ! -f "$STATE_DIR/approver.json" ]; then
  echo "=== Add this approver secret to your authenticator app NOW (shown once) ==="
  sudo -u "$SVC" "$NODE_BIN" "$CODE_DIR/approverd.mjs" enroll --dir "$STATE_DIR"
fi

PLIST="/Library/LaunchDaemons/$LABEL.plist"
cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>UserName</key><string>$SVC</string>
  <key>ProgramArguments</key><array>
    <string>$NODE_BIN</string><string>$CODE_DIR/approverd.mjs</string>
    <string>serve</string><string>--dir</string><string>$STATE_DIR</string>
    <string>--socket</string><string>$SOCK_DIR/approver.sock</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
PL
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"
launchctl enable "system/$LABEL"
echo "approver running. vaultd must be started with SCRIPTURE_APPROVER_SOCKET=$SOCK_DIR/approver.sock"
echo "(mac/install-daemon.sh sets this in the vaultd plist)."
