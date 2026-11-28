#!/bin/sh
# install-host.sh — install the canonical firewall host payload (reload
# script + LaunchDaemon plist) onto this Mac. Run with sudo:
#   sudo sh install-host.sh
# Copies the two files that sit beside this script into /Library,
# reloads the daemon, and waits for the first reload receipt so the
# result is proven, not claimed. Idempotent: safe to re-run.
set -e
HERE=$(dirname "$0")
DIR="/Library/Application Support/ScriptureArmor/firewall"
PLIST="/Library/LaunchDaemons/org.ronininc.scripture-armor-firewall.plist"
if [ "$(id -u)" != "0" ]; then echo "STOP: run with sudo"; exit 1; fi
mkdir -p "$DIR"
cp "$HERE/firewall-boot-reload.sh" "$DIR/firewall-boot-reload.sh"
chmod 755 "$DIR/firewall-boot-reload.sh"
cp "$HERE/org.ronininc.scripture-armor-firewall.plist" "$PLIST"
chmod 644 "$PLIST"
launchctl bootout system/org.ronininc.scripture-armor-firewall 2>/dev/null || true
launchctl bootstrap system "$PLIST"
echo "daemon loaded; waiting for the first reload receipt…"
i=0
while [ $i -lt 20 ]; do
  if [ -f "$DIR/last-reload.json" ]; then cat "$DIR/last-reload.json"; echo "HOST INSTALL DONE"; exit 0; fi
  sleep 2; i=$((i+1))
done
echo "STOP: no receipt after 40s — check /var/log/scripture-armor-firewall.log"
exit 1
