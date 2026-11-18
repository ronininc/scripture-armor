#!/bin/bash
# POST-SIGNATURE PIPELINE (2026-11-18): once the owner's signed acknowledgements/admissions are applied to the supply-gate
# inventory (owner-ack.mjs apply-batch) and COMMITTED, assemble the Little Brother toolkit from the tools the gate now
# admits, build the unsigned candidate app with it, and rerun the product-flow release gate (run-product-flow.sh).
#
#   usage: stage-toolkit-and-gate.sh --payload-dir <gate payload folder> --scratch <dir> --evidence <dir> [--commit <rev>]
#
# Run it under the shared heavy lock:  scratchpad/heavy-run.sh stage-toolkit-and-gate 3600 test/release/stage-toolkit-and-gate.sh …
# (the inner run-product-flow.sh then uses a PRIVATE lock under --scratch, so it does not wait on the lock heavy-run holds).
#
# Never signs, never downloads, never touches a keychain. The assembly is made from <commit>'s gate state: the working
# tree's inventory.json and owner-ack-key.pub.pem must be byte-identical to <commit>'s, because the build (built from
# <commit>) re-verifies every staged binary against ITS inventory and pinned key and refuses on any difference.
# Deletes the assembled toolkit on exit; run-product-flow.sh deletes the build and its worktree.
set -u
PAYLOAD=""; S=""; E=""; COMMIT="HEAD"
while [ $# -gt 0 ]; do
  case "$1" in
    --payload-dir) PAYLOAD="$2"; shift 2 ;;
    --scratch) S="$2"; shift 2 ;;
    --evidence) E="$2"; shift 2 ;;
    --commit) COMMIT="$2"; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$PAYLOAD" ] && [ -n "$S" ] && [ -n "$E" ] || { echo "usage: $0 --payload-dir <dir> --scratch <dir> --evidence <dir> [--commit <rev>]" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(git -C "$HERE" rev-parse --show-toplevel)"; ARMOR="$REPO/scripture-armor"
SHA="$(git -C "$REPO" rev-parse "$COMMIT")" || exit 2
mkdir -p "$S" "$E"; S="$(cd "$S" && pwd)"; E="$(cd "$E" && pwd)"; PAYLOAD="$(cd "$PAYLOAD" && pwd)" || exit 2
L="$E/stage-toolkit.log"; TK="$S/lb-toolkit-${SHA:0:8}"
log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$L"; }
cleanup() { chmod -R u+w "$TK" 2>/dev/null; rm -rf "$TK"; }
trap cleanup EXIT

# 1. the gate state used for the assembly must be the commit's
for f in littlebrother/supply/inventory.json littlebrother/supply/owner-ack-key.pub.pem; do
  if ! git -C "$REPO" cat-file -e "$SHA:scripture-armor/$f" 2>/dev/null; then log "REFUSED: $f is not committed at $SHA (apply-batch output and the pinned owner key must be committed first)"; exit 3; fi
  if ! git -C "$REPO" show "$SHA:scripture-armor/$f" | cmp -s - "$ARMOR/$f"; then log "REFUSED: working-tree $f differs from $SHA; commit it (or check out $SHA) so assembly and build use the same gate state"; exit 3; fi
done
FREEK=$(df -k / | tail -1 | awk '{print $4}'); if [ "$FREEK" -lt 5900000 ]; then log "ABORT: only ${FREEK} KiB free (need >= 5.9 GB)"; exit 75; fi
log "commit $SHA; payload $PAYLOAD; free=$(df -h / | tail -1 | awk '{print $4}')"

# 2. assemble from admitted tools only (packagingAdmission per exact bytes)
if ! (cd "$ARMOR" && node lb-assemble-toolkit.mjs --out "$TK" --platform darwin-arm64 --payload-dir "$PAYLOAD") > "$E/ASSEMBLY.stdout.json" 2> "$E/ASSEMBLY.stderr.txt"; then
  log "assembly refused: $(tail -c 1200 "$E/ASSEMBLY.stderr.txt")"; exit 4
fi
cp "$TK/ASSEMBLY.json" "$E/ASSEMBLY.json"; cp "$TK/toolkit.json" "$E/toolkit.manifest.json"
log "assembled: $(node -e 'const a=require(process.argv[1]); console.log("included=" + a.included.map(x=>x.name).join(",") + " excluded=" + a.excluded.map(x=>x.name+":"+x.status).join(","))' "$E/ASSEMBLY.json")"

# 3. build with the toolkit and run the product-flow release gate (private inner lock; see header)
SCRIPTURE_LB_TOOLKIT="$TK" HEAVY_LOCK="${HEAVY_LOCK:-$S/product-flow-inner.lock}" bash "$ARMOR/test/release/run-product-flow.sh" "$S" "$E" "$SHA"
RC=$?
log "run-product-flow exit=$RC"
if [ -f "$E/product-flow.log" ]; then grep -E "ships a verified Little Brother toolkit|LB run against the loopback fixture|LB tool run against" "$E/product-flow.log" | cut -c1-400 | tee -a "$L"; fi
exit $RC
