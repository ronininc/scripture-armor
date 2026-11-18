#!/bin/zsh
# firewall-pf.e2e.sh — NON-PRIVILEGED dry-run test of the macOS pf firewall install/uninstall/verify
# helpers (mac/card-host/firewall-pf-*.sh). It changes NO real firewall state: pfctl and launchctl are
# shimmed to no-op loggers, and the /Library target paths are redirected to a scratch directory via the
# documented ARMOR_PF_* test hooks. It proves, without root:
#   - the anchor compiles and passes `pfctl -nvf` (real pfctl, parse-only, non-mutating)
#   - install places the anchor file, a boot reloader that lints (zsh -n), and a plist that lints (plutil)
#   - install captures the pf reference token; uninstall releases it and removes every installed file
#   - the exact privileged pfctl command sequence (load anchor / reference ruleset / -E ; flush / reload / -X)
#   - both scripts refuse to run as non-root WITHOUT the test hook, printing the sudo command
#   - verify --render-only prints its enable-prove-revert plan
# The REAL enforcement proof (a blocked outbound packet) needs /dev/pf and is the owner's sudo run of
# firewall-pf-verify.sh — see firewall/MACOS-PF-FIREWALL-REPORT.md.
emulate -L zsh
setopt no_unset pipe_fail
W=${0:A:h:h:h}                      # scripture-armor root
S=/private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad
T=$S/pf-firewall/e2e; rm -rf "$T"; mkdir -p "$T/shim" "$T/root/Library/LaunchDaemons" "$T/root/hostdir"
CH="$W/mac/card-host"
PASS=0; FAIL=0
ok() { print -r -- "[ok]   $1"; (( PASS++ )); }
no() { print -r -- "[FAIL] $1"; (( FAIL++ )); }
chk() { if eval "$2"; then ok "$1"; else no "$1 :: $2"; fi }

# shims
cat > "$T/shim/pfctl" <<'EOF'
#!/bin/sh
echo "pfctl $*" >> "$PF_SHIM_LOG"
case "$*" in *-E*) echo "pf enabled"; echo "Token : 9988776655443322110" 1>&2 ;; esac
exit 0
EOF
cat > "$T/shim/launchctl" <<'EOF'
#!/bin/sh
echo "launchctl $*" >> "$PF_SHIM_LOG"; exit 0
EOF
chmod +x "$T/shim/pfctl" "$T/shim/launchctl"
export PF_SHIM_LOG="$T/shim.log"; : > "$PF_SHIM_LOG"

AF="$T/armor-anchor.conf"
print -r -- "=== Scripture Armor macOS pf firewall dry-run e2e ($(date -u +%FT%TZ)) ==="

# 1. compile anchor + real parse check
node "$W/firewall/adapters/pf-anchor-cli.mjs" --out "$AF" || no "anchor compile"
chk "anchor file written" "[[ -s '$AF' ]]"
chk "anchor carries TEST-NET-3 block" "grep -q 'block return out quick inet from any to <armor_block4>' '$AF'"
/sbin/pfctl -nvf "$AF" > "$T/pfctl-nvf.txt" 2>&1
chk "pfctl -nvf parse ok (non-mutating)" "[[ \$? -eq 0 ]] && grep -q 'block return out quick inet from any to <armor_block4>' '$T/pfctl-nvf.txt'"

# 2. root refusal without the test hook
out=$(zsh "$CH/firewall-pf-install.sh" "$AF" 2>&1); rc=$?
chk "install refuses non-root" "[[ $rc -ne 0 ]]"
chk "install prints the sudo command" "print -r -- \"$out\" | grep -q 'sudo /bin/zsh'"
out=$(zsh "$CH/firewall-pf-uninstall.sh" 2>&1); rc=$?
chk "uninstall refuses non-root" "[[ $rc -ne 0 ]]"

# 3. render-only (no shims, no writes)
zsh "$CH/firewall-pf-install.sh" "$AF" --render-only > "$T/install-render.txt" 2>&1
chk "install --render-only shows pfctl -E plan" "grep -q 'WOULD RUN: pfctl -E' '$T/install-render.txt'"
zsh "$CH/firewall-pf-uninstall.sh" --render-only > "$T/uninstall-render.txt" 2>&1
chk "uninstall --render-only shows token release" "grep -q 'pfctl -X <token>' '$T/uninstall-render.txt'"
zsh "$CH/firewall-pf-verify.sh" --render-only > "$T/verify-render.txt" 2>&1
chk "verify --render-only shows block-attempt plan" "grep -q '203.0.113.9 80' '$T/verify-render.txt'"
chk "verify --render-only shows revert plan" "grep -q 'reverting' '$T/verify-render.txt'"

# 4. full shimmed install -> file generation + lints
export ARMOR_PF_TEST=1 \
  ARMOR_PF_HOSTDIR="$T/root/hostdir" \
  ARMOR_PF_PLIST="$T/root/Library/LaunchDaemons/org.ronininc.scripture-armor-firewall.plist" \
  ARMOR_PF_PFCTL="$T/shim/pfctl" ARMOR_PF_LAUNCHCTL="$T/shim/launchctl"
zsh "$CH/firewall-pf-install.sh" "$AF" --source "card:e2e" > "$T/install.txt" 2>&1
chk "install placed anchor file" "[[ -f '$ARMOR_PF_HOSTDIR/armor-anchor.conf' ]]"
chk "install placed boot reloader" "[[ -x '$ARMOR_PF_HOSTDIR/firewall-boot-reload.sh' ]]"
chk "boot reloader lints (zsh -n)" "zsh -n '$ARMOR_PF_HOSTDIR/firewall-boot-reload.sh'"
chk "plist lints (plutil)" "plutil -lint '$ARMOR_PF_PLIST' > /dev/null"
chk "install recorded the source + anchor sha" "grep -q 'card:e2e' '$ARMOR_PF_HOSTDIR/installed-from'"
chk "install captured the pf reference token" "[[ \"\$(cat '$ARMOR_PF_HOSTDIR/install-token')\" == 9988776655443322110 ]]"
chk "install ran: pfctl -a anchor -f <file>" "grep -q 'pfctl -a com.ronininc.scripture-armor -f' '$PF_SHIM_LOG'"
chk "install ran: pfctl -E" "grep -q 'pfctl -E' '$PF_SHIM_LOG'"
chk "install ran: launchctl bootstrap system" "grep -q 'launchctl bootstrap system' '$PF_SHIM_LOG'"

# 5. idempotent re-install (no crash, token appended but still releasable)
zsh "$CH/firewall-pf-install.sh" "$AF" --source "card:e2e-again" > "$T/install2.txt" 2>&1
chk "re-install succeeds (idempotent)" "[[ \$? -eq 0 ]]"

# 6. uninstall -> token released, files gone, correct pfctl sequence
: > "$PF_SHIM_LOG"
zsh "$CH/firewall-pf-uninstall.sh" > "$T/uninstall.txt" 2>&1
chk "uninstall flushed the anchor" "grep -q 'pfctl -a com.ronininc.scripture-armor -F all' '$PF_SHIM_LOG'"
chk "uninstall reloaded /etc/pf.conf" "grep -q 'pfctl -f /etc/pf.conf' '$PF_SHIM_LOG'"
chk "uninstall released the token (pfctl -X)" "grep -q 'pfctl -X 9988776655443322110' '$PF_SHIM_LOG'"
chk "uninstall removed the host dir" "[[ ! -e '$ARMOR_PF_HOSTDIR' ]]"
chk "uninstall removed the plist" "[[ ! -e '$ARMOR_PF_PLIST' ]]"

# 7. card-driven one-time trigger (render-only; real --apply needs a GUI admin prompt)
CT="$T/ch"; rm -rf "$CT"; mkdir -p "$CT" "$T/card/ScriptureArmor"
print -r -- '{"cardId":"E2E-CARD-7"}' > "$T/card/ScriptureArmor/manifest.json"
ARMOR_CARDHOST_DIR="$CT" zsh "$CH/firewall-card-trigger.sh" --card "$T/card" --armor "/no/such/bundle" --render-only > "$T/trigger-render.txt" 2>&1
chk "trigger offers the one-time install" "grep -q 'CARD-DRIVEN FIREWALL OFFER (one-time)' '$T/trigger-render.txt'"
chk "trigger stages the firewall-pf-install command" "grep -q \"firewall-pf-install.sh' .* --source 'card:E2E-CARD-7'\" '$T/trigger-render.txt'"
chk "trigger writes no marker in render mode" "[[ ! -f '$CT/firewall-installed-from-card' ]]"
print -r -- 'E2E-CARD-7 abc 2026-11-18T00:00:00Z installed-from-card' > "$CT/firewall-installed-from-card"
ARMOR_CARDHOST_DIR="$CT" zsh "$CH/firewall-card-trigger.sh" --card "$T/card" --armor "/no/such/bundle" --render-only > "$T/trigger-noop.txt" 2>&1
chk "trigger is one-time (no-op once installed-from-card)" "grep -q 'no-op' '$T/trigger-noop.txt'"

print -r -- "----------------------------------------------------------------------"
print -r -- "firewall-pf dry-run e2e: $PASS passed, $FAIL failed  (evidence under $T)"
(( FAIL == 0 ))
