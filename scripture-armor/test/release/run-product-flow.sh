#!/bin/bash
# RELEASE GATE wrapper (TEST-ONLY). Builds the UNSIGNED candidate app from a commit into a scratch dir under the shared
# heavy lock, runs test/release/product-flow.e2e.mjs on the app's OWN bundled node, writes JSON + log evidence, then
# deletes the app and the build worktree and releases the lock. Never signs, installs, registers with launchd or
# opens anything via LaunchServices; never launches the native app binary; never runs /usr/bin/security (owner
# Keychain hold: the harness arms a tripwire before any flow).
#
#   usage: run-product-flow.sh <scratch-dir> <evidence-dir> [commit=HEAD] [--skip-ghidra]
#   env:   ARMOR_BASELINE   1.2.3 source (default ~/Documents/Codex/2026-11-16/grok-handoff/worktrees/armor-baseline-eca2f190/scripture-armor)
#          LEGACY_NODE      node used to run 1.2.3 from source (default /opt/homebrew/bin/node)
#          HEAVY_LOCK       shared heavy-job lock dir (default <scratch-dir>/heavy.lock)
#          GHIDRA_HOME / JDK_HOME / BUILD_NODE   build inputs (defaults: the Homebrew ones used by prior runs)
#          SCRIPTURE_LB_TOOLKIT  optional: an assembled Little Brother toolkit dir (lb-assemble-toolkit.mjs) to stage;
#                                the build re-verifies it against the commit's own supply-gate inventory + pinned key
set -u
S="$(cd "$1" && pwd)"; E="$2"; COMMIT="${3:-HEAD}"; EXTRA="${4:-}"
mkdir -p "$E"; E="$(cd "$E" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
SHA="$(git -C "$REPO" rev-parse "$COMMIT")" || exit 2
BASELINE="${ARMOR_BASELINE:-$HOME/Documents/Codex/2026-11-16/grok-handoff/worktrees/armor-baseline-eca2f190/scripture-armor}"
LEGACY_NODE="${LEGACY_NODE:-/opt/homebrew/bin/node}"
LOCK="${HEAVY_LOCK:-$S/heavy.lock}"
WT="$S/product-flow-wt-${SHA:0:8}"; PK="$S/product-flow-pkg-${SHA:0:8}"; L="$E/run.log"
log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$L"; }
until mkdir "$LOCK" 2>/dev/null; do sleep 20; done; echo "release-gate product-flow $$ $(date)" > "$LOCK/owner"
cleanup() {
  chmod -R u+w "$PK" 2>/dev/null; rm -rf "$PK"
  git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1; rm -rf "$WT"
  log "cleanup done; free: $(df -h / | tail -1 | awk '{print $4}')"
  rm -rf "$LOCK"
}
trap cleanup EXIT
log "lock acquired ($LOCK); commit $SHA; pressure=$(sysctl -n kern.memorystatus_vm_pressure_level) free=$(df -h / | tail -1 | awk '{print $4}')"
P=$(sysctl -n kern.memorystatus_vm_pressure_level); if [ "$P" -ge 4 ]; then log "ABORT: memory pressure $P"; exit 75; fi
FREEK=$(df -k / | tail -1 | awk '{print $4}'); if [ "$FREEK" -lt 5900000 ]; then log "ABORT: only ${FREEK} KiB free (need >= 5.9 GB before the build)"; exit 75; fi
rm -rf "$WT" "$PK"; git -C "$REPO" worktree add --detach "$WT" "$SHA" >> "$L" 2>&1 || { log "ABORT: worktree"; exit 1; }
mkdir -p "$PK"
log "building UNSIGNED candidate from $SHA (LB toolkit: ${SCRIPTURE_LB_TOOLKIT:-none staged})"
( cd "$WT/scripture-armor" && SCRIPTURE_NO_SIGN=1 SCRIPTURE_CLONE_RUNTIMES=1 \
  SCRIPTURE_GHIDRA_HOME="${GHIDRA_HOME:-/opt/homebrew/Cellar/ghidra/12.2/libexec}" \
  SCRIPTURE_JDK_HOME="${JDK_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}" \
  SCRIPTURE_NODE_BIN="${BUILD_NODE:-/opt/homebrew/bin/node}" SCRIPTURE_ALLOW_NONPORTABLE_NODE=1 \
  SCRIPTURE_LB_TOOLKIT="${SCRIPTURE_LB_TOOLKIT:-}" \
  nice -n 10 sh mac/build-native-app.sh "$PK/Scripture Armor.app" ) > "$E/build.log" 2>&1
RC=$?; log "build exit=$RC size=$(du -sh "$PK/Scripture Armor.app" 2>/dev/null | cut -f1) free=$(df -h / | tail -1 | awk '{print $4}')"
[ $RC -eq 0 ] || exit 1
APP="$PK/Scripture Armor.app"; NODE="$APP/Contents/Resources/armor/runtime/node/bin/node"
log "bundled node: $("$NODE" -v)"
# The harness runs FROM the same commit's checkout (test/ is not shipped in the app) on the app's bundled node.
"$NODE" "$WT/scripture-armor/test/release/product-flow.e2e.mjs" --app "$APP" --evidence "$E" --source-commit "$SHA" \
  --baseline "$BASELINE" --legacy-node "$LEGACY_NODE" $EXTRA 2>&1 | tail -n 3 | tee -a "$L"
RC=${PIPESTATUS[0]}
log "product-flow exit=$RC (0 = every check passed; 1 = failures recorded; 97 = Keychain tripwire abort)"
exit $RC
