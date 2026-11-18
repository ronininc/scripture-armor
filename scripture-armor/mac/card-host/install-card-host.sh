#!/bin/zsh
# install-card-host.sh <card-signing public key .pem> — installs the Scripture Armor card-host service for THIS user:
#   ~/Library/Application Support/ScriptureArmorCardHost/{bin/card-host-watch.zsh, pinned/card-signing.pub.pem}
#   ~/Library/LaunchAgents/org.ronininc.scripture-armor-cardhost.watch.plist   (RunAtLoad + KeepAlive: a polling watcher)
# The watcher installs the protection daemon agent itself the first time a verified card is mounted.
# User-level only: no root, no system security setting, nothing in /Library, the installed /Applications app and
# ~/.scripture-armor untouched. Remove everything with uninstall-card-host.sh.
emulate -L zsh
setopt err_exit no_unset
PUBSRC=${1:?usage: install-card-host.sh <card-signing public key .pem>}
grep -q 'BEGIN PUBLIC KEY' "$PUBSRC" || { print -u2 "not a public key: $PUBSRC"; exit 2 }
grep -q 'PRIVATE' "$PUBSRC" && { print -u2 "refusing: $PUBSRC contains private key material"; exit 2 }
HERE=${0:A:h}
H="$HOME/Library/Application Support/ScriptureArmorCardHost"
WLABEL=org.ronininc.scripture-armor-cardhost.watch
WPLIST="$HOME/Library/LaunchAgents/$WLABEL.plist"
mkdir -p "$H/bin" "$H/pinned" "$HOME/Library/Logs/ScriptureArmorCardHost" "$HOME/Library/LaunchAgents"
chmod 700 "$H"
install -m 755 "$HERE/card-host-watch.zsh" "$H/bin/card-host-watch.zsh"
# the firewall trigger (fired by the watcher for a firewall-opt-in card) and the scripts it calls, plus the status/
# capture tools, must live beside the watcher ($H/bin): the watcher invokes "$HERE/firewall-card-trigger.sh".
for f in firewall-card-trigger.sh firewall-pf-install.sh firewall-pf-uninstall.sh firewall-pf-verify.sh firewall-capture.sh device-protection-status.sh; do
  [ -f "$HERE/$f" ] && install -m 755 "$HERE/$f" "$H/bin/$f"
done
install -m 644 "$PUBSRC" "$H/pinned/card-signing.pub.pem"
cat > "$WPLIST.tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$WLABEL</string>
  <key>ProgramArguments</key><array><string>/bin/zsh</string><string>$H/bin/card-host-watch.zsh</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>ProcessType</key><string>Standard</string>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/ScriptureArmorCardHost/watch.launchd.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/ScriptureArmorCardHost/watch.launchd.log</string>
</dict></plist>
EOF
plutil -lint "$WPLIST.tmp" > /dev/null && mv "$WPLIST.tmp" "$WPLIST"
launchctl bootout "gui/$UID/$WLABEL" 2>/dev/null || true
for i in {1..50}; do launchctl print "gui/$UID/$WLABEL" > /dev/null 2>&1 || break; sleep 0.2; done   # bootout is asynchronous
launchctl bootstrap "gui/$UID" "$WPLIST"
print "installed: $WLABEL (pinned key sha256 $(openssl pkey -pubin -in "$H/pinned/card-signing.pub.pem" -outform DER 2>/dev/null | shasum -a 256 | cut -d' ' -f1))"
print "log: ~/Library/Logs/ScriptureArmorCardHost/watch.log"
