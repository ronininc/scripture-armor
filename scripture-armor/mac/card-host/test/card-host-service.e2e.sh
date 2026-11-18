#!/bin/zsh
# Disposable-image test of the installed card-host service. Never touches the real card (refuses its VolumeUUID).
emulate -L zsh; setopt no_unset
S=/private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad
W=/Users/robbiebrown/Documents/Codex/2026-11-16/grok-handoff/worktrees/armor-local-vault/scripture-armor
A=/Users/robbiebrown/Documents/Codex/2026-11-16/grok-handoff/artifacts/armor-card-2026-11-18
E=/Users/robbiebrown/Documents/Codex/2026-11-16/grok-handoff/proofs/card-host-2026-11-18
PKG=$A/ScriptureArmor-1.2.4-aaba8fd-UNSIGNED.dmg; PIN=$A/card-signing-TEST-key/card-signing-TEST.key.pem
LOG=$HOME/Library/Logs/ScriptureArmorCardHost/watch.log; VL=org.ronininc.scripture-armor-cardhost.vaultd
T=$S/lead/chtest; rm -rf $T; mkdir -p $T; R=$E/results.tsv; print -r -- $'case\tresult\tdetail' > $R
res() { print -r -- "$1"$'\t'"$2"$'\t'"$3" >> $R; print -r -- "[$2] $1: $3" }
node $W/card/card-manifest.mjs keygen --out $T/otherkey > /dev/null
hdiutil create -quiet -size 700m -fs "MS-DOS FAT32" -volname ARMORCH -layout MBRSPUD $T/card.dmg
mount_wait() { # attach the disposable image like an inserted card; wait for the watcher's next log lines
  local n0=$(wc -l < $LOG); local o; o=$(hdiutil attach $T/card.dmg) || return 1
  DEV=$(print -r -- "$o" | awk 'NR==1{print $1}'); MP=$(print -r -- "$o" | awk -F'\t' '/\/Volumes\//{print $NF; exit}')
  local uuid=$(diskutil info ${DEV}s1 | awk -F': *' '/Volume UUID/{print $2}')
  [[ $uuid == 9B9B3CAB-C91C-319F-8C69-F91E9D6965BC ]] && { print "REFUSING: real card"; exit 3 }
  for i in {1..90}; do tail -n +$((n0+1)) $LOG | grep -qE "(REFUSED card at|at) ${MP}[: ]" && break; sleep 1; done
  sleep 2; NEW=$(tail -n +$((n0+1)) $LOG)
}
unmount() { hdiutil detach $DEV > /dev/null 2>&1 || hdiutil detach -force $DEV > /dev/null 2>&1; sleep 1.5 }  # a physical pull-and-reinsert takes well over 1 s
pid0=$(launchctl print gui/$UID/$VL | awk '/pid =/{print $3}')
# A: forged card (signed by a different key)
mount_wait; node $W/card/card-manifest.mjs assemble --out "$MP/ScriptureArmor" --key $T/otherkey/card-signing-TEST.key.pem --package "darwin-arm64=$PKG,build=TEST forged-key card" > /dev/null 2>&1; sync; unmount
mount_wait; print -r -- "$NEW" > $E/A-forged.log
print -r -- "$NEW" | grep -q "REFUSED card at $MP: manifest signature does not verify" && res A-forged-key-refused ok "$(print -r -- "$NEW" | grep "$MP" | head -1 | cut -c1-160)" || res A-forged-key-refused FAIL "$NEW"
# B: genuine card (pinned key), same build -> left as is, daemon not restarted
node $W/card/card-manifest.mjs assemble --out "$MP/ScriptureArmor" --key $PIN --package "darwin-arm64=$PKG,build=TEST genuine disposable card" > /dev/null 2>&1; sync; unmount
mount_wait; print -r -- "$NEW" > $E/B-genuine.log
pidB=$(launchctl print gui/$UID/$VL | awk '/pid =/{print $3}')
print -r -- "$NEW" | grep -q "at $MP verified; build fb6941f92e49 already installed" && [[ $pidB == $pid0 ]] && res B-genuine-same-build-left-running ok "$(print -r -- "$NEW" | grep "at $MP" | head -1 | cut -c1-140); daemon pid $pidB unchanged" || res B-genuine-same-build-left-running FAIL "pid $pid0 -> $pidB; $NEW"
# C: tampered package (one byte flipped, same size)
f="$MP/ScriptureArmor/platform/darwin-arm64/$(basename $PKG)"; printf 'X' | dd of="$f" bs=1 seek=1000000 conv=notrunc 2>/dev/null; sync; unmount
mount_wait; print -r -- "$NEW" > $E/C-tampered.log
print -r -- "$NEW" | grep -q "REFUSED card at $MP: package sha256 differs" && res C-tampered-package-refused ok "sha256 mismatch refused" || res C-tampered-package-refused FAIL "$NEW"
unmount
# D: daemon killed -> launchd KeepAlive restarts it
kill -9 $pidB; for i in {1..30}; do p=$(launchctl print gui/$UID/$VL | awk '/pid =/{print $3}'); [[ -n $p && $p != $pidB ]] && break; sleep 1; done
[[ -n $p && $p != $pidB && -S "$HOME/Library/Application Support/ScriptureArmorCardHost/identity/vaultd.sock" ]] && res D-daemon-restarted-by-launchd ok "pid $pidB killed -> $p within ${i}s" || res D-daemon-restarted-by-launchd FAIL "no restart"
# E: daemon independent of any card (no open files under /Volumes)
p=$(launchctl print gui/$UID/$VL | awk '/pid =/{print $3}'); n=$(lsof -p $p 2>/dev/null | grep -c "/Volumes/")
(( n == 0 )) && res E-daemon-holds-nothing-on-cards ok "0 open files under /Volumes" || res E-daemon-holds-nothing-on-cards FAIL "$n open files under /Volumes"
rm -rf $T; print "done: $(grep -c $'\tok\t' $R) ok, $(grep -c $'\tFAIL\t' $R) FAIL"
