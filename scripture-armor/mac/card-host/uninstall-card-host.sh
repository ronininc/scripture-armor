#!/bin/zsh
# uninstall-card-host.sh [--keep-identity] — stops and removes the card-host service for this user. The host identity
# directory is moved aside (never deleted) unless --keep-identity is given, in which case it stays in place.
emulate -L zsh
setopt no_unset
H="$HOME/Library/Application Support/ScriptureArmorCardHost"
for L in org.ronininc.scripture-armor-cardhost.vaultd org.ronininc.scripture-armor-cardhost.watch; do
  launchctl bootout "gui/$UID/$L" 2>/dev/null && print "stopped $L"
  rm -f "$HOME/Library/LaunchAgents/$L.plist"
done
if [[ -d "$H/identity" && ${1:-} != --keep-identity ]]; then
  K="$HOME/Library/Application Support/ScriptureArmorCardHost-identity-$(date +%Y%m%d%H%M%S)"
  mv "$H/identity" "$K" && print "host identity moved aside to: $K (delete it yourself if you no longer need it)"
fi
[[ -d "$H/identity" ]] && { rm -rf "$H/bin" "$H/pinned" "$H/versions" "$H/current" "$H/mnt" "$H/installed-from"; print "removed the service files; kept $H/identity"; } || { rm -rf "$H"; print "removed $H"; }
