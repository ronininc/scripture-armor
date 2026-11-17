#!/bin/zsh
# usage: run-bench.sh <phase> [keepwork]
set -e
S=<scratchpad>/netns-run
SRC=<worktree>/scripture-armor/firewall
for i in 1 2 3 4 5 6; do
  p=$(sysctl -n kern.memorystatus_vm_pressure_level)
  [ "$p" != "4" ] && break
  echo "memory pressure critical ($p); waiting 60s"; sleep 60
done
[ "$(sysctl -n kern.memorystatus_vm_pressure_level)" = "4" ] && { echo "STOP: pressure still critical"; exit 3; }
free=$(df -g / | tail -1 | awk '{print $4}')
[ "$free" -lt 6 ] && { echo "STOP: disk below 6 GiB"; exit 3; }
echo "pressure=$(sysctl -n kern.memorystatus_vm_pressure_level) disk_free_gib=$free"
rm -rf $S/armor && mkdir -p $S/armor $S/work && cp -R $SRC $S/armor/ && rm -rf $S/armor/firewall/foundation/native-macos $S/armor/firewall/evidence
[ "$1" = "main" ] && rm -rf $S/work/*
docker run --rm --pull=never --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add NET_RAW --device /dev/net/tun --memory 512m \
  -v $S/armor:/armor:ro -v $S/work:/work ronin-kali-bench:latest sh -c "timeout 500 node /armor/firewall/netns/harness.mjs --phase $1 --work /work; echo rc=\$?"
