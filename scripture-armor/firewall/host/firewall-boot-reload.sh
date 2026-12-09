#!/bin/zsh
# firewall-boot-reload.sh — run by LaunchDaemon org.ronininc.scripture-armor-firewall
# (RunAtLoad + every 30 s). Re-loads the Scripture Armor anchor and re-references it
# from the live main ruleset, ensures pf is enabled, then writes the reload receipt
# the dashboard's firewall bridge reads: /Library/Application Support/ScriptureArmor/firewall/last-reload.json
# The receipt is the panel's verification evidence — the dashboard runs unprivileged
# and macOS will not answer its pfctl reads, so this root-side heartbeat (schema
# scripture-armor.pf-reload/1, fresh for 90 s) is what "verified" means on the panel.
# loaded is true only when the anchor load AND the main ruleset load both succeed;
# a failure writes loaded:false so the panel can say so instead of guessing.
# Installed by install-host.sh from the tree's canonical copy
# (scripture-armor/firewall/host/); do not edit the installed copy.
emulate -L zsh
setopt no_unset
ANCHOR=com.ronininc.scripture-armor
DIR="/Library/Application Support/ScriptureArmor/firewall"
AF="$DIR/armor-anchor.conf"
RECEIPT="$DIR/last-reload.json"
TMP=$(mktemp /tmp/armor-pf.XXXXXX) || exit 1
{ cat /etc/pf.conf; print -r -- "anchor \"$ANCHOR\""; print -r -- "load anchor \"$ANCHOR\" from \"$AF\""; } > "$TMP"
OK=1
/sbin/pfctl -a "$ANCHOR" -f "$AF" 2>/dev/null || OK=0
if (( OK )); then /sbin/pfctl -f "$TMP" 2>/dev/null || OK=0; fi
if (( OK )); then /sbin/pfctl -E >/dev/null 2>&1 || true; fi
rm -f "$TMP"
INFO=$(/sbin/pfctl -s info 2>/dev/null)
ENABLED=false
[[ "$INFO" == *"Status: Enabled"* ]] && ENABLED=true
RULES=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null | grep -c .)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
LOADED=false
(( OK )) && LOADED=true
printf '{"schema":"scripture-armor.pf-reload/1","loaded":%s,"pfEnabled":%s,"anchorRules":%s,"observedAt":"%s"}\n' "$LOADED" "$ENABLED" "${RULES:-0}" "$NOW" > "$RECEIPT.tmp" && mv "$RECEIPT.tmp" "$RECEIPT"
chmod 644 "$RECEIPT" 2>/dev/null || true
(( OK )) && exit 0 || exit 1
