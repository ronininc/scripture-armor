#!/bin/sh
# linux-scan-inner.sh — stage 2 of the Linux scan-engine jail.
#
# Runs INSIDE `unshare --mount --net --pid --fork --propagation private`.
# Builds a fresh pivot root that contains ONLY the runtime, the engine,
# the JDK, the scan work directory, and the system libraries those need.
# Host home, Unix-domain sockets, and every other host path are absent
# after pivot_root. Loopback is left down. A seccomp filter then refuses
# socket/bind/listen/connect so the engine cannot open a network or a
# host Unix socket even if a descriptor leaked in.
#
# argv: JAILDIR NREAD READ... NWRITE WRITE... -- CMD...
set -u
fail() { echo "linux-scan-inner: $1" >&2; exit 91; }

JAIL=${1:-}; shift
NREAD=${1:-}; shift
[ -n "$JAIL" ] && [ -n "$NREAD" ] || fail args
ORIG_PWD=$(pwd)

INNER_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SECCOMP="$INNER_DIR/linux-scan-seccomp.py"
PYTHON=/usr/bin/python3
SETPRIV=/usr/bin/setpriv
[ -x "$PYTHON" ] || fail python
[ -x "$SETPRIV" ] || fail setpriv
[ -f "$SECCOMP" ] || fail seccomp

NEW="$JAIL/.pivot"
mkdir -p "$NEW" || fail mkdir-pivot
mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$NEW" || fail tmpfs-root

place_runtime() {
  name=$1
  host="/$name"
  dest="$NEW/$name"
  if [ -L "$host" ]; then
    ln -s "$(readlink "$host")" "$dest" || fail "link-$name"
  elif [ -d "$host" ]; then
    mkdir -p "$dest"
    mount --bind "$host" "$dest" || fail "bind-$name"
    mount -o remount,ro,bind,nosuid,nodev "$dest" || fail "ro-$name"
  fi
}
place_runtime usr
place_runtime bin
place_runtime lib
place_runtime lib64
place_runtime sbin
place_runtime etc
# Keep the jail helpers visible after pivot_root.
bind_ro() {
  src=$1
  case "$src" in
    /*) ;;
    *) fail "relative-ro" ;;
  esac
  [ -e "$src" ] || [ -L "$src" ] || return 0
  dest="$NEW$src"
  # A parent bind may already expose this path.
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    return 0
  fi
  parent=$(dirname "$dest")
  mkdir -p "$parent" || fail mkdir-ro
  real=$src
  if [ -L "$src" ]; then
    real=$(readlink -f "$src") || fail resolve-ro
  fi
  if [ -d "$real" ]; then
    mkdir -p "$dest" || fail mkdir-ro-dir
    mount --bind "$real" "$dest" || fail bind-ro
    mount -o remount,ro,bind,nosuid,nodev "$dest" || fail ro-ro
  else
    : > "$dest" || fail touch-ro
    mount --bind "$real" "$dest" || fail bind-ro-file
    mount -o remount,ro,bind "$dest" || fail ro-ro-file
  fi
}
bind_ro "$INNER_DIR"

bind_rw() {
  src=$1
  case "$src" in
    /*) ;;
    *) fail "relative-rw" ;;
  esac
  [ -d "$src" ] || fail missing-rw
  dest="$NEW$src"
  mkdir -p "$dest" || fail mkdir-rw
  mount --bind "$src" "$dest" || fail bind-rw
}

# Collect bind roots first so /tmp and /dev tmpfs mounts cannot hide them.
READ_ROOTS=""
i=0
while [ "$i" -lt "$NREAD" ]; do
  READ_ROOTS="$READ_ROOTS
$1"
  shift
  i=$((i + 1))
done
NWRITE=${1:-}; shift
[ -n "$NWRITE" ] || fail write-count
WRITE_ROOTS=""
i=0
while [ "$i" -lt "$NWRITE" ]; do
  WRITE_ROOTS="$WRITE_ROOTS
$1"
  shift
  i=$((i + 1))
done
[ "${1:-}" = "--" ] && shift || fail sep

mkdir -p "$NEW/dev" "$NEW/proc" "$NEW/tmp" || fail mkdir-special
chmod 755 "$NEW" "$NEW/proc"
mount -t tmpfs -o mode=755,nosuid tmpfs "$NEW/dev" || fail tmpfs-dev
for d in null zero full random urandom; do
  touch "$NEW/dev/$d"
  mount --bind "/dev/$d" "$NEW/dev/$d" || fail "dev-$d"
done
ln -s /proc/self/fd "$NEW/dev/fd"
if ! mount -t proc -o nosuid,nodev,noexec proc "$NEW/proc"; then
  mount -t tmpfs -o mode=555,nosuid,nodev tmpfs "$NEW/proc" || fail proc
fi
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs "$NEW/tmp" || fail tmpfs-tmp

OLDIFS=$IFS
IFS='
'
# Bind shorter parent paths first so a JDK home is present before bin/java.
for src in $(printf '%s\n' $READ_ROOTS | awk 'NF { print length, $0 }' | sort -n | cut -d' ' -f2-); do
  [ -n "$src" ] && bind_ro "$src"
done
for src in $WRITE_ROOTS; do
  [ -n "$src" ] && bind_rw "$src"
done
IFS=$OLDIFS

# CPU topology is optional; Java reads it when present.
if [ -d /sys/devices/system/cpu ]; then
  mkdir -p "$NEW/sys/devices/system/cpu"
  mount --bind /sys/devices/system/cpu "$NEW/sys/devices/system/cpu" || true
  mount -o remount,ro,bind,nosuid,nodev "$NEW/sys/devices/system/cpu" || true
fi

# Empty network namespace: leave loopback down so bind/listen cannot
# succeed even before seccomp. ifconfig is the tool this image ships.
if [ -x /usr/sbin/ifconfig ]; then
  /usr/sbin/ifconfig lo down 2>/dev/null || true
elif [ -x /sbin/ifconfig ]; then
  /sbin/ifconfig lo down 2>/dev/null || true
fi

cd "$NEW" || fail cd-newroot
mkdir -p .old
/sbin/pivot_root . .old || /usr/sbin/pivot_root . .old || fail pivot
cd /
umount -l /.old || fail umount-old
rmdir /.old 2>/dev/null || true
cd "$ORIG_PWD" || fail cd-work

# Drop namespace capabilities before the engine starts. Mapped root with
# CAP_SYS_ADMIN could remount the read-only binds and rewrite host files.
exec "$SETPRIV" --no-new-privs --inh-caps=-all --bounding-set=-all -- \
  "$PYTHON" "$SECCOMP" -- "$@"
