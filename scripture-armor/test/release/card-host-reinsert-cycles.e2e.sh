#!/bin/zsh
emulate -L zsh; setopt no_unset
S=/private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad
W=/Users/robbiebrown/Documents/Codex/2026-11-16/grok-handoff/worktrees/armor-local-vault/scripture-armor
A=/Users/robbiebrown/Documents/Codex/2026-11-16/grok-handoff/artifacts/armor-card-2026-11-18
E=/Users/robbiebrown/Documents/Codex/2026-11-16/grok-handoff/proofs/card-host-2026-11-18
LOG=$HOME/Library/Logs/ScriptureArmorCardHost/watch.log; T=$S/lead/chcyc; rm -rf $T; mkdir -p $T
R=$E/reinsert-cycles.tsv; print -r -- $'cycle\tkind\tresult\tseconds_to_log\tline' > $R
hdiutil create -quiet -size 700m -fs "MS-DOS FAT32" -volname ARMORCY -layout MBRSPUD $T/card.dmg
att() { local o; o=$(hdiutil attach $T/card.dmg) || return 1; DEV=$(print -r -- "$o" | awk 'NR==1{print $1}'); MP=$(print -r -- "$o" | awk -F'\t' '/\/Volumes\//{print $NF; exit}')
  [[ $(diskutil info ${DEV}s1 | awk -F': *' '/Volume UUID/{print $2}') == 9B9B3CAB-C91C-319F-8C69-F91E9D6965BC ]] && exit 3 }
det() { local t=$SECONDS; hdiutil detach $DEV > /dev/null 2>&1 || hdiutil detach -force $DEV > /dev/null 2>&1; DETS=$((SECONDS-t)); sleep 1.5; DETOK=$([[ -z $(mount | grep "/Volumes/ARMORCY") ]] && print gone || print STILL-MOUNTED) }
att; node $W/card/card-manifest.mjs assemble --out "$MP/ScriptureArmor" --key $A/card-signing-TEST-key/card-signing-TEST.key.pem --package "darwin-arm64=$A/ScriptureArmor-1.2.4-aaba8fd-UNSIGNED.dmg,build=TEST reinsert-cycle card" > $T/assemble.log 2>&1; print "assemble exit=$? manifest=$([[ -f "$MP/ScriptureArmor/manifest.json" ]] && print yes || print NO)"; cp $T/assemble.log $E/cycles-assemble.log; sync; det
cycle() { # $1 n, $2 kind, $3 expected pattern; detach immediately before (pull) then attach (reinsert)
  local n0=$(wc -l < $LOG) t0=$SECONDS; att; local ats=$((SECONDS-t0)) inm=$(mount | grep -c "on ${MP} (")
  local line=""; for i in {1..60}; do line=$(tail -n +$((n0+1)) $LOG | grep -E "at ${MP}[: ]" | head -1); [[ -n $line ]] && break; sleep 0.5; done
  local r=FAIL; [[ $line =~ $3 ]] && r=ok
  print -r -- "$1"$'\t'"$2"$'\t'"$r"$'\t'"$(( SECONDS - t0 ))"$'\t'"prev-detach ${DETS:-?}s ${DETOK:-?}; attach ${ats}s; in-mount-table ${inm}; ${line:0:120}" >> $R; print -r -- "[$r] cycle $1 $2 ($(( SECONDS - t0 ))s; prev-detach ${DETS:-?}s ${DETOK:-?}; attach ${ats}s; mounted=${inm}): ${line:0:100}"
}
sleep 8   # let the watcher finish the scans triggered while this card was being assembled
for n in 1 2 3 4 5; do cycle $n genuine 'verified; build fb6941f92e49 already installed'; det; done
att; f="$MP/ScriptureArmor/platform/darwin-arm64/ScriptureArmor-1.2.4-aaba8fd-UNSIGNED.dmg"; printf 'X' | dd of="$f" bs=1 seek=1000000 conv=notrunc 2>/dev/null; sync; det
cycle 6 tampered 'REFUSED card at .*: package sha256 differs'; det
rm -rf $T; print "done: $(grep -c $'\tok\t' $R) ok, $(grep -c $'\tFAIL\t' $R) FAIL"
