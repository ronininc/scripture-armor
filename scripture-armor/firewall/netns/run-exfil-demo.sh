#!/bin/zsh
# Linux firewall exfil demo — host wrapper. TEST / STAGING / NOT PRODUCTION.
#   firewall/netns/run-exfil-demo.sh <out-dir> [<heavy-lock-dir>]
# Release pass: run it through scratchpad/heavy-run.sh (lock + hard timeout) and pass NO lock dir here.
# Copies firewall/ (runtime modules + policy only) into <out-dir>/armor, then runs exfil-demo.mjs in a disposable
# container with NO network (--network none) and the same capabilities as the 108/108 bench (NET_ADMIN, SYS_ADMIN,
# NET_RAW: only for namespaces created INSIDE the container). Local image only (--pull=never). Touches nothing on the
# Mac's own network or firewall: no pfctl, no sudo, no system setting.
set -eu
OUT=${1:?usage: run-exfil-demo.sh <out-dir> [<heavy-lock-dir>]}
LOCK=${2:-}
SRC=${0:A:h:h}
IMAGE=${EXFIL_DEMO_IMAGE:-ronin-kali-bench:latest}
mkdir -p "$OUT"; OUT=${OUT:A}
if [ -n "$LOCK" ]; then
  until mkdir "$LOCK" 2>/dev/null; do sleep 20; done
  echo "armor-lb-fw exfil-demo $$ $(date)" > "$LOCK/owner"
  trap 'rm -rf "$LOCK"' EXIT INT TERM
fi
while [ "$(sysctl -n kern.memorystatus_vm_pressure_level)" = "4" ]; do echo "memory pressure critical; waiting 60s"; sleep 60; done
free=$(df -g / | tail -1 | awk '{print $4}')
[ "$free" -lt 5 ] && { echo "STOP: disk below 5 GiB free"; exit 3; }
echo "[TEST / STAGING / NOT PRODUCTION] pressure=$(sysctl -n kern.memorystatus_vm_pressure_level) disk_free_gib=$free image=$IMAGE ($(docker image inspect --format '{{.Id}}' "$IMAGE"))"
rm -rf "$OUT/armor" "$OUT/work"; mkdir -p "$OUT/armor" "$OUT/work"
cp -R "$SRC" "$OUT/armor/firewall"
rm -rf "$OUT/armor/firewall/foundation/native-macos" "$OUT/armor/firewall/evidence"
docker run --rm --pull=never --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add NET_RAW --memory 512m \
  --label scripture-armor.exfil-demo=test -v "$OUT/armor:/armor:ro" -v "$OUT/work:/work" "$IMAGE" \
  sh -c 'timeout 300 node /armor/firewall/netns/exfil-demo.mjs --work /work; echo "container-exit=$?"'
rm -rf "$OUT/armor"
