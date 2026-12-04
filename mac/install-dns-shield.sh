#!/bin/bash
# Scripture Armor DNS Shield — installer (macOS).
#
# Installs dns-shield.mjs as a system LaunchDaemon (RunAtLoad + KeepAlive)
# running as the _scripturearmor service account — not root, not the
# owner. Prints every system change it makes. Changes NO network or DNS
# settings on this Mac: it only starts a resolver on loopback + the
# tailnet IP. Pointing devices at it is a separate, explicit step
# (Headscale dns.nameservers.global — see docs/dns-shield.md).
#
#   sudo bash mac/install-dns-shield.sh --install-and-start  install / upgrade
#   bash mac/install-dns-shield.sh --render-only   print the plist, change nothing
#   sudo bash mac/install-dns-shield.sh --uninstall
set -e

LABEL="org.ronininc.scripture-dns-shield"
SERVICE_USER="_scripturearmor"
INSTALL_DIR="/usr/local/libexec/scripture-armor"
STATE_DIR="/var/db/scripture-armor/dns-shield"
LOG_DIR="/var/log/scripture-armor"
QUERY_LOG="$LOG_DIR/dns-shield.jsonl"
DAEMON_LOG="$LOG_DIR/dns-shield.launchd.log"
DAEMON_PLIST="/Library/LaunchDaemons/$LABEL.plist"
NODE_BIN=""
RENDER_ONLY=0
UNINSTALL=0
INSTALL_AND_START=0

while [ $# -gt 0 ]; do
  case "$1" in
    --node-bin) NODE_BIN="$2"; shift 2 ;;
    --render-only) RENDER_ONLY=1; shift ;;
    --install-and-start) INSTALL_AND_START=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --help|-h) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TEMPLATE="$SCRIPT_DIR/$LABEL.plist"
[ -f "$TEMPLATE" ] || { echo "error: plist template not found: $TEMPLATE" >&2; exit 1; }
[ -f "$REPO_DIR/dns-shield.mjs" ] || { echo "error: dns-shield.mjs not found in $REPO_DIR" >&2; exit 1; }

if [ -z "$NODE_BIN" ]; then NODE_BIN="$(command -v node 2>/dev/null || true)"; fi
if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then
  for c in /opt/homebrew/bin/node /usr/local/bin/node; do [ -x "$c" ] && { NODE_BIN="$c"; break; }; done
fi
[ -n "$NODE_BIN" ] && [ -x "$NODE_BIN" ] || { echo "error: no node binary (pass --node-bin)" >&2; exit 1; }

render() {
  sed -e "s|__SERVICE_USER__|$SERVICE_USER|g" -e "s|__NODE_BIN__|$NODE_BIN|g" \
      -e "s|__INSTALL_DIR__|$INSTALL_DIR|g" -e "s|__STATE_DIR__|$STATE_DIR|g" \
      -e "s|__QUERY_LOG__|$QUERY_LOG|g" -e "s|__DAEMON_LOG__|$DAEMON_LOG|g" "$TEMPLATE"
}
if [ "$RENDER_ONLY" = "1" ]; then render; exit 0; fi
if [ "$UNINSTALL" = "0" ] && [ "$INSTALL_AND_START" = "0" ]; then
  echo "No changes made. --install-and-start creates a service account and a persistent launchd DNS service (RunAtLoad, KeepAlive)."
  echo "Use --render-only to preview the service."
  exit 2
fi
[ "$(id -u)" = "0" ] || { echo "error: must run as root (sudo)." >&2; exit 1; }

if [ "$UNINSTALL" = "1" ]; then
  launchctl bootout system "$DAEMON_PLIST" 2>/dev/null || true
  rm -f "$DAEMON_PLIST"; echo "  [done] daemon stopped, plist removed: $DAEMON_PLIST"
  echo "  [kept] $INSTALL_DIR, $STATE_DIR, $LOG_DIR and the $SERVICE_USER account (remove by hand if wanted)"
  exit 0
fi

echo "Scripture Armor DNS Shield install"
# 1. Service account (hidden system user, no login shell, no home).
if ! dscl . -read "/Users/$SERVICE_USER" >/dev/null 2>&1; then
  ID=""; for c in $(seq 400 499); do
    if ! dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$c" && ! dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$c"; then ID=$c; break; fi
  done
  [ -n "$ID" ] || { echo "error: no free uid/gid in 400-499" >&2; exit 1; }
  dscl . -create "/Groups/$SERVICE_USER" PrimaryGroupID "$ID"
  dscl . -create "/Users/$SERVICE_USER" UniqueID "$ID"
  dscl . -create "/Users/$SERVICE_USER" PrimaryGroupID "$ID"
  dscl . -create "/Users/$SERVICE_USER" UserShell /usr/bin/false
  dscl . -create "/Users/$SERVICE_USER" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$SERVICE_USER" RealName "Scripture Armor service"
  dscl . -create "/Users/$SERVICE_USER" IsHidden 1
  echo "  [done] created service account $SERVICE_USER (uid/gid $ID, shell /usr/bin/false)"
else
  echo "  [ok]   service account $SERVICE_USER exists"
fi
# 2. Code: root-owned copy outside the owner's home (service user can't read ~).
install -d -m 0755 -o root -g wheel "$INSTALL_DIR" "$INSTALL_DIR/dns-shield"
install -m 0644 -o root -g wheel "$REPO_DIR/dns-shield.mjs" "$INSTALL_DIR/dns-shield.mjs"
install -m 0644 -o root -g wheel "$REPO_DIR/dns-shield/allowlist.txt" "$INSTALL_DIR/dns-shield/allowlist.txt"
echo "  [done] code installed: $INSTALL_DIR (root:wheel, read-only to the service)"
# 3. State + logs owned by the service account.
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$STATE_DIR" "$LOG_DIR"
touch "$QUERY_LOG" "$DAEMON_LOG"; chown "$SERVICE_USER:$SERVICE_USER" "$QUERY_LOG" "$DAEMON_LOG"; chmod 0640 "$QUERY_LOG" "$DAEMON_LOG"
echo "  [done] state $STATE_DIR, logs $QUERY_LOG / $DAEMON_LOG (0640, $SERVICE_USER)"
# 4. LaunchDaemon.
TMP="$(mktemp /tmp/dns-shield-plist.XXXXXX)"; trap 'rm -f "$TMP"' EXIT
render > "$TMP"; plutil -lint "$TMP"
launchctl bootout system "$DAEMON_PLIST" 2>/dev/null || true
install -m 0644 -o root -g wheel "$TMP" "$DAEMON_PLIST"
launchctl bootstrap system "$DAEMON_PLIST"; launchctl enable "system/$LABEL"; launchctl kickstart -k "system/$LABEL"
echo "  [done] LaunchDaemon installed + started: system/$LABEL (RunAtLoad, KeepAlive)"
echo "  [unchanged] this Mac's DNS settings, Headscale, and every network setting."
echo
echo "Verify:  dig @127.0.0.1 example.com    (answers)"
echo "         dig @127.0.0.1 <blocked-name> (NXDOMAIN; see $QUERY_LOG)"
echo "         sudo lsof -nP -iUDP:53 -iTCP:53 | grep node   (only 127.0.0.1 and 100.x)"
