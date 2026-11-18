#!/bin/zsh
# Demo-ready states for a re-recording. TEST / STAGING / NOT PRODUCTION.
#   test/staging/demo-states.sh littlebrother-test-issuer <out-dir> [--owner-approves]
#   test/staging/demo-states.sh linux-firewall-container  <out-dir>
#   test/staging/demo-states.sh macos-firewall-parse-only <out-dir>
# Heavy states (Ghidra scan, Docker) run through the release pass's heavy-run.sh wrapper (HEAVY_RUN): shared heavy lock,
# hard timeout, release on any exit. Every state keeps the fake `security`
# first on PATH (FAKEBIN) with the keychain tripwire marker in <out-dir>. Nothing here uses sudo, loads pf, activates
# a Network Extension, admits a quarantined tool or touches a production key.
set -eu
STATE=${1:?state: littlebrother-test-issuer | linux-firewall-container | macos-firewall-parse-only}
OUT=${2:?out dir}; shift 2
A=${0:A:h:h:h}
SP=/private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad
HEAVY_RUN=${HEAVY_RUN:-$SP/heavy-run.sh}
FAKEBIN=${FAKEBIN:-$SP/lead/fakebin}
GHIDRA=${GHIDRA_HOME_FOR_SCAN:-/opt/homebrew/Cellar/ghidra/12.2/libexec}
JDK=${JDK_HOME_FOR_SCAN:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
mkdir -p "$OUT"; OUT=${OUT:A}
export PATH="$FAKEBIN:$PATH" HARNESS_KEYCHAIN_MARKER="$OUT/KEYCHAIN-ATTEMPT.log" GHIDRA_HEADLESS_MAXMEM=${GHIDRA_HEADLESS_MAXMEM:-2G}
banner() { print -- "\n================================================================\n  SCRIPTURE ARMOR — $1\n  TEST / STAGING / NOT PRODUCTION · synthetic data · $(date -u +%FT%TZ)\n  armor commit $(git -C "$A" rev-parse --short HEAD 2>/dev/null || echo '?')\n================================================================"; }
rc=0
case "$STATE" in
  littlebrother-test-issuer)
    banner 'littlebrother (TEST issuer, staging)'
    # 1) heavy (Ghidra): the REAL Armor scan of /usr/bin/curl through the user-supplied adapter, under the wrapper
    "$HEAVY_RUN" lb-staging-usersupplied-scan 900 node "$A/test/staging/lb-staging.mjs" --register-only --out "$OUT/lb-scan" --ghidra-home "$GHIDRA" --jdk-home "$JDK" || rc=$?
    # 2) light, foreground (so --owner-approves can prompt): entitlement, scope, runs, production refusal
    [ $rc -eq 0 ] && { node "$A/test/staging/lb-staging.mjs" --out "$OUT/lb" --user-supplied-registry "$OUT/lb-scan/user-supplied.json" "$@" || rc=$?; }
    ;;
  linux-firewall-container)
    banner 'linux-firewall (container netns) — exfil POST'
    "$HEAVY_RUN" linux-firewall-exfil-demo 600 "$A/firewall/netns/run-exfil-demo.sh" "$OUT/fw" || rc=$?
    ;;
  macos-firewall-parse-only)
    banner 'macos-firewall — NOT ENFORCED (pf anchor parse-only)'
    node "$A/test/staging/pf-parse-check.mjs" --out "$OUT/pf" || rc=$?
    ;;
  *) echo "unknown state $STATE"; exit 2 ;;
esac
[ -s "$OUT/KEYCHAIN-ATTEMPT.log" ] && { echo "KEYCHAIN TRIPWIRE FIRED: see $OUT/KEYCHAIN-ATTEMPT.log"; exit 97; }
exit $rc
