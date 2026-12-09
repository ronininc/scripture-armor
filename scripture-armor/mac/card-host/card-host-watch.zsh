#!/bin/zsh
# card-host-watch.zsh — runs from the user LaunchAgent org.ronininc.scripture-armor-cardhost.watch from login on, as an
# always-on loop that polls the mount table. Whenever a volume appears or disappears it rescans; for each mounted volume that carries a Scripture Armor card (ScriptureArmor/
# manifest.json + manifest.sig) it:
#   1. verifies the manifest's Ed25519 signature against the card-signing public key PINNED ON THIS HOST
#      (pinned/card-signing.pub.pem) with OpenSSL 3 — nothing on the card is trusted to do the verifying;
#   2. takes the darwin-arm64 package named in the signed manifest (path pattern-checked) and checks its sha256 and size;
#   3. if that build is not already installed: attaches the image read-only, copies the app's armor bundle (with its
#      bundled node) to versions/<sha12>, switches `current` to it, and keeps only that version;
#   4. creates the host identity on first install, then (re)starts the protection daemon agent
#      org.ronininc.scripture-armor-cardhost.vaultd, which runs from the HOST copy and therefore keeps running after the
#      card is removed and across logins.
# It never writes to the card, never touches ~/.scripture-armor or the installed /Applications app, never runs
# /usr/bin/security. It changes no system security setting on its own; the ONLY exception is that a card which
# explicitly carries ScriptureArmor/firewall-opt-in triggers a ONE-TIME, user/admin-APPROVED macOS pf firewall
# install (firewall-card-trigger.sh -> firewall-pf-install.sh), which the user must approve at an administrator
# prompt. Ordinary cards do not, so this step never runs without an explicit opt-in card and explicit approval.
emulate -L zsh
setopt no_unset pipe_fail
H="$HOME/Library/Application Support/ScriptureArmorCardHost"
LOGD="$HOME/Library/Logs/ScriptureArmorCardHost"; mkdir -p "$LOGD"; LOG="$LOGD/watch.log"
OSSL=/opt/homebrew/opt/openssl@3/bin/openssl
PUB="$H/pinned/card-signing.pub.pem"
VLABEL=org.ronininc.scripture-armor-cardhost.vaultd
VPLIST="$HOME/Library/LaunchAgents/$VLABEL.plist"
log() { print -r -- "$(date -u +%FT%TZ) $*" >> "$LOG" }
LOCK="$H/watch.lock"
# one watcher at a time; a lock whose recorded watcher is no longer alive is taken over
if ! mkdir "$LOCK" 2>/dev/null; then
  op=$(cat "$LOCK/pid" 2>/dev/null); [[ $op == <-> ]] && kill -0 $op 2>/dev/null && exit 0
  rm -rf "$LOCK"; mkdir "$LOCK" || exit 0
fi
print $$ > "$LOCK/pid"
trap 'rm -rf "$LOCK"' EXIT

[[ -x $OSSL ]] || { log "REFUSED: OpenSSL 3 not found at $OSSL (needed to verify the card signature); nothing done"; exit 0 }
[[ -f $PUB ]] || { log "REFUSED: no pinned card-signing key at $PUB; nothing done"; exit 0 }

write_vaultd_plist() { # $1 = version dir
  local V="$1"
  cat > "$VPLIST.tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$VLABEL</string>
  <key>ProgramArguments</key><array>
    <string>$H/current/armor/runtime/node/bin/node</string>
    <string>$H/current/armor/vaultd.mjs</string>
    <string>serve</string>
    <string>--identity-dir</string><string>$H/identity</string>
  </array>
  <key>WorkingDirectory</key><string>$H/current/armor</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$LOGD/vaultd.log</string>
  <key>StandardErrorPath</key><string>$LOGD/vaultd.log</string>
</dict></plist>
EOF
  plutil -lint "$VPLIST.tmp" > /dev/null && mv "$VPLIST.tmp" "$VPLIST"
}
ensure_daemon() { # (re)load and start the protection daemon from the host copy
  launchctl bootout "gui/$UID/$VLABEL" 2>/dev/null
  launchctl bootstrap "gui/$UID" "$VPLIST" 2>> "$LOG" || launchctl kickstart -k "gui/$UID/$VLABEL" 2>> "$LOG"
  local sock="$H/identity/vaultd.sock" i
  for i in {1..50}; do [[ -S $sock ]] && break; sleep 0.2; done
  [[ -S $sock ]] && log "protection daemon running from the host copy ($(readlink "$H/current"))" || log "WARNING: protection daemon did not open its socket; see $LOGD/vaultd.log"
}
# Card-driven, ONE-TIME macOS pf firewall offer. Only fires for a card that explicitly carries
# ScriptureArmor/firewall-opt-in (so ordinary cards, and the disposable-image e2e tests, never
# trigger an admin prompt). firewall-card-trigger.sh is itself one-time (host marker) and asks the
# user for administrator approval before changing anything. Backgrounded + guarded so it can never
# stall or fail the watcher. The firewall needs root, so it is a host-resident component installed
# once from the card — not a card-resident autorun (macOS does not auto-run inserted media).
HERE=${0:A:h}
maybe_offer_firewall() { # $1 = card mountpoint, $2 = installed armor bundle dir
  [[ -f "$1/ScriptureArmor/firewall-opt-in" ]] || return 0
  [[ -f "$H/firewall-installed-from-card" ]] && return 0
  [[ -x "$HERE/firewall-card-trigger.sh" ]] || { log "firewall opt-in present but firewall-card-trigger.sh missing; skipped"; return 0; }
  log "card carries firewall-opt-in; launching one-time card-driven firewall install offer (admin approval required)"
  ( /bin/zsh "$HERE/firewall-card-trigger.sh" --card "$1" --armor "$2" --apply >> "$LOG" 2>&1 ) &!
}

scan_once() {
  found=0; fresh=
  for vol in /Volumes/*(N/); do
    C="$vol/ScriptureArmor"
    [[ -f "$C/manifest.json" && -f "$C/manifest.sig" ]] || continue
    found=1
    if ! "$OSSL" pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$C/manifest.json" -sigfile "$C/manifest.sig" > /dev/null 2>&1; then
      log "REFUSED card at $vol: manifest signature does not verify against the pinned key; nothing installed"; continue
    fi
    idx=""; for i in {0..15}; do id=$(plutil -extract "packages.$i.id" raw -o - "$C/manifest.json" 2>/dev/null) || break; [[ $id == darwin-arm64 ]] && { idx=$i; break }; done
    [[ -n $idx ]] || { log "REFUSED card at $vol: the signed manifest has no darwin-arm64 package"; continue }
    rel=$(plutil -extract "packages.$idx.path" raw -o - "$C/manifest.json"); want=$(plutil -extract "packages.$idx.sha256" raw -o - "$C/manifest.json")
    size=$(plutil -extract "packages.$idx.size" raw -o - "$C/manifest.json"); st=$(plutil -extract "packages.$idx.status" raw -o - "$C/manifest.json" 2>/dev/null)
    [[ $rel =~ '^platform/darwin-arm64/[A-Za-z0-9._-]+\.dmg$' && $want =~ '^[0-9a-f]{64}$' && $st == verified ]] || { log "REFUSED card at $vol: package entry malformed or not verified ($rel / $st)"; continue }
    P="$C/$rel"; [[ -f $P ]] || { log "REFUSED card at $vol: package $rel missing"; continue }
    [[ $(stat -f %z "$P") == $size ]] || { log "REFUSED card at $vol: package size differs from the signed manifest"; continue }
    # A package already hashed during THIS mount of this volume, unchanged since (size, mtime, inode, manifest mtime), is
  # not re-hashed on every later scan (hashing ~0.5 GB from an SD card takes ~20 s). The entry is dropped the moment the
  # volume leaves the mount table, so every insertion is fully hashed once.
  stamp="$(stat -f '%z %m %i' "$P") $(stat -f '%m' "$C/manifest.json") $want"
  if [[ ${VERIFIED[$vol]:-} == "$stamp" ]]; then got=$want; else got=$(shasum -a 256 "$P" | cut -d' ' -f1); [[ $got == $want ]] && VERIFIED[$vol]=$stamp; fi
    [[ $got == $want ]] || { log "REFUSED card at $vol: package sha256 differs from the signed manifest"; continue }
    card=$(plutil -extract cardId raw -o - "$C/manifest.json")
    V="$H/versions/${want[1,12]}"
    if [[ "$(readlink "$H/current" 2>/dev/null)" == "$V" && -x "$V/armor/runtime/node/bin/node" ]]; then
      log "card $card at $vol verified; build ${want[1,12]} already installed"
    else
      log "card $card at $vol verified (pinned key, sha256 $want); installing build ${want[1,12]} to the host"
      MNT="$H/mnt"; mkdir -p "$MNT"; rm -rf "$V.partial"
      if ! hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$MNT" "$P" > /dev/null 2>> "$LOG"; then log "REFUSED: could not attach the verified package"; continue; fi
      src="$MNT/Scripture Armor.app/Contents/Resources/armor"
      if [[ -x "$src/runtime/node/bin/node" && -f "$src/vaultd.mjs" ]] && ditto "$src" "$V.partial/armor"; then ok=1; else ok=0; fi
      hdiutil detach "$MNT" > /dev/null 2>&1 || hdiutil detach -force "$MNT" > /dev/null 2>&1
      (( ok )) || { rm -rf "$V.partial"; log "REFUSED: the verified package does not contain the expected armor bundle"; continue }
      mv "$V.partial" "$V"; ln -sfn "$V" "$H/current.new" && mv -h "$H/current.new" "$H/current"
      for old in "$H"/versions/*(N/); do [[ $old != $V ]] && rm -rf "$old"; done
      print -r -- "$card $want $(date -u +%FT%TZ)" > "$H/installed-from"
      log "installed build ${want[1,12]} from card $card"; fresh=1
    fi
    if [[ ! -f "$H/identity/identity.json" ]]; then
      mkdir -p "$H/identity"; chmod 700 "$H/identity"
      "$H/current/armor/runtime/node/bin/node" "$H/current/armor/armor.mjs" identity --label "Scripture Armor card host ($(scutil --get LocalHostName 2>/dev/null || hostname -s))" --identity-dir "$H/identity" > "$LOGD/identity-create.log" 2>&1 \
        && log "host identity created in $H/identity" || log "WARNING: host identity creation failed"
    fi
    if [[ -f $VPLIST ]] && launchctl print "gui/$UID/$VLABEL" > /dev/null 2>&1 && [[ -S "$H/identity/vaultd.sock" && "$(readlink "$H/current")" == "$V" && -z ${fresh:-} ]]; then
      log "protection daemon already running from build ${want[1,12]}; left as is"
    else
      write_vaultd_plist "$V"; ensure_daemon
    fi
    maybe_offer_firewall "$vol" "$H/current/armor"
  done
  (( found )) || log "mount event: no Scripture Armor card mounted; protection daemon state unchanged"
}
# Runs as an always-on loop (launchd KeepAlive): launchd drops mount events that arrive while a job is running, so the
# watcher polls the mount table itself (every 0.5 s) and scans whenever a volume appears or disappears. A physical card
# cannot be pulled and reinserted inside one poll interval (macOS alone takes over a second to mount it).
trap 'rm -rf "$LOCK"; exit 0' TERM INT
typeset -A VERIFIED
prev=""
while true; do
  cur=$(mount | sort)
  # record the table BEFORE scanning: a scan hashes each card package (seconds on an SD card), and a card inserted
  # meanwhile must still count as a change on the next poll
  if [[ $cur != $prev ]]; then
    prev=$cur
    for v in ${(k)VERIFIED}; do [[ $cur == *" on $v ("* ]] || unset "VERIFIED[$v]"; done
    scan_once
  fi
  sleep 0.5
done
