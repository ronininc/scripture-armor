#!/bin/sh
# linux-review-inner.sh — stage 2 of the Linux review sandbox.
#
# Runs INSIDE `unshare --mount --net --pid --fork --propagation private`,
# still privileged in the new mount namespace. It builds a fresh pivot
# root that contains ONLY:
#   /usr                       host /usr, bind-mounted read-only (node + libc + coreutils)
#   /armor/scripture-armor     the Armor code root, bind-mounted read-only
#   /armor/lib, /armor/package.json   only when the caller's code root has them
#                              (the stock review-worker resolves ../lib/rea.mjs)
#   /roots/<n>                 each caller-supplied readRoot, bind-mounted read-only
#   /work/upload               the single target file, bind-mounted read-only
#   /work/scratch              the only writable directory (tmpfs-backed review dir)
#   /dev                       tmpfs with null/zero/full/random/urandom only
#   /proc                      fresh procfs for the new PID namespace
#   /tmp                       empty tmpfs
#   /etc/ld.so.cache           the host loader cache, bind-mounted read-only
# Everything else on the host filesystem — home, vaults, protected roots,
# other tenants' data — is simply not present after pivot_root; the old
# root is detached. Then privileges are dropped to an unprivileged uid
# with no capabilities and no_new_privs, rlimits are applied, and the
# requested command is exec'd.
#
# argv (review): WORKDIR CODEDIR LIBDIR|- PKGJSON|- DROP_UID DROP_GID NROOTS ROOT... -- CMD...
# argv (cell):   --cell ROOTFS IMAGE SCRATCH_MB CPU_SEC AS_BYTES NPROC EGRESS NODE_SRC DROP_UID DROP_GID -- CMD...
# The cell mode is the SOFT-cell boot: same pivot_root, detached old root,
# prlimit, and setpriv drop as the review path. It does not chroot, and it
# does not bind a user-owned interpreter directory.
set -u
fail() { echo "linux-review-inner: $1" >&2; exit 91; }

if [ "${1:-}" = "--cell" ]; then
  shift
  ROOTFS=$1; IMAGE=$2; SCRATCH_MB=$3; CPU_SEC=$4; AS_BYTES=$5; NPROC=$6; EGRESS=$7; NODE_SRC=$8; DUID=$9
  shift 9
  DGID=$1; shift
  [ "${1:-}" = "--" ] && shift || fail "cell-args"
  # The supervisor writes the uid map, then releases us. Until that map is
  # installed the process must not mount.
  read -r _HOLD || fail "cell-hold"
  NEW=$ROOTFS
  mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$NEW" || fail "cell-tmpfs-root"
  mkdir -p "$NEW/usr" "$NEW/opt/node/bin" "$NEW/opt/node/lib" "$NEW/image" "$NEW/scratch" \
           "$NEW/cell" "$NEW/dev" "$NEW/proc" "$NEW/tmp" "$NEW/etc" || fail "cell-mkdir"
  chmod 755 "$NEW" "$NEW/etc" "$NEW/opt" "$NEW/opt/node" "$NEW/cell" "$NEW/proc" "$NEW/tmp"
  mount --bind /usr "$NEW/usr" || fail "cell-bind-usr"
  mount -o remount,ro,bind,nosuid,nodev "$NEW/usr" || fail "cell-ro-usr"
  # usr-merged hosts have /bin, /lib, and /lib64 as symlinks into /usr.
  # Other hosts keep those as real directories that hold the dynamic
  # loader. Recreate a symlink when that is what the host has; otherwise
  # bind the real directory read-only so prlimit and the copied node can start.
  place_runtime() {
    name=$1
    host="/$name"
    dest="$NEW/$name"
    if [ -L "$host" ]; then
      ln -s "$(readlink "$host")" "$dest" || fail "cell-link-$name"
    elif [ -d "$host" ]; then
      mkdir -p "$dest"
      mount --bind "$host" "$dest" || fail "cell-bind-$name"
      mount -o remount,ro,bind,nosuid,nodev "$dest" || fail "cell-ro-$name"
    fi
  }
  place_runtime bin
  place_runtime lib
  place_runtime lib64
  # Interpreter: COPY onto the tmpfs. Never bind the directory it came from
  # (nvm, Homebrew, and other user-owned prefixes can be remounted writable
  # by a process that still holds CAP_SYS_ADMIN).
  cp -a "$NODE_SRC" "$NEW/opt/node/bin/node" || fail "cell-copy-node"
  chmod 755 "$NEW/opt/node/bin/node" || fail "cell-chmod-node"
  if command -v ldd >/dev/null 2>&1; then
    ldd "$NODE_SRC" 2>/dev/null | while read -r _name arrow lib _; do
      case "$lib" in
        /usr/*|/lib/*|/lib64/*) ;;
        /*) cp -a "$lib" "$NEW/opt/node/lib/" || true ;;
      esac
    done
  fi
  chmod -R a+rX "$IMAGE" || fail "cell-relax-image"
  mount --bind "$IMAGE" "$NEW/image" || fail "cell-bind-image"
  mount -o remount,ro,bind,nosuid,nodev "$NEW/image" || fail "cell-ro-image"
  mount -t tmpfs -o "size=${SCRATCH_MB}M,mode=1777,nosuid,nodev" tmpfs "$NEW/scratch" || fail "cell-scratch"
  # /tmp is a separate mount from scratch. Cap it, or a payload can fill RAM
  # here without touching the scratch quota. 16 MiB matches the previous SOFT runner.
  mount -t tmpfs -o size=16M,mode=1777,nosuid,nodev tmpfs "$NEW/tmp" || fail "cell-tmp"
  mount -t tmpfs -o mode=755,nosuid tmpfs "$NEW/dev" || fail "cell-dev"
  for d in null zero full random urandom; do
    touch "$NEW/dev/$d"
    mount --bind "/dev/$d" "$NEW/dev/$d" || fail "cell-dev-$d"
  done
  ln -s /proc/self/fd "$NEW/dev/fd"
  if ! mount -t proc -o nosuid,nodev,noexec proc "$NEW/proc"; then
    mount -t tmpfs -o mode=555,nosuid,nodev tmpfs "$NEW/proc" || fail "cell-proc"
  fi
  touch "$NEW/etc/ld.so.cache"
  if [ -f /etc/ld.so.cache ]; then
    mount --bind /etc/ld.so.cache "$NEW/etc/ld.so.cache" || fail "cell-ldcache"
    mount -o remount,ro,bind "$NEW/etc/ld.so.cache" || fail "cell-ro-ldcache"
  fi
  chmod a+rw "$EGRESS" 2>/dev/null || true
  touch "$NEW/cell/egress.sock"
  mount --bind "$EGRESS" "$NEW/cell/egress.sock" || fail "cell-egress"
  cat > "$NEW/cell/seccomp-exec.py" <<'PY'
import ctypes, os, platform, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
AUDIT = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# Block mount/namespace/ptrace/module syscalls. Numbers differ by arch.
BLOCK = {
    "x86_64": [165, 166, 155, 161, 272, 308, 101, 246, 320, 175, 313, 176, 321, 323, 304, 310, 311, 298, 163, 428, 429, 442],
    "aarch64": [40, 39, 41, 51, 97, 268, 117, 104, 294, 105, 273, 106, 280, 282, 265, 270, 271, 241, 428, 429, 442],
}
arch = platform.machine()
if arch not in AUDIT:
    sys.stderr.write("seccomp: unsupported arch %s\n" % arch)
    sys.exit(92)
BPF_LD, BPF_W, BPF_ABS, BPF_JMP, BPF_JEQ, BPF_K, BPF_RET = 0x00, 0x00, 0x20, 0x05, 0x10, 0x00, 0x06
ALLOW, ERRNO = 0x7FFF0000, 0x00050001  # EPERM
def insn(code, jt, jf, k):
    return struct.pack("=HBBI", code, jt, jf, k)
filt = [insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
        insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT[arch]),
        insn(BPF_RET | BPF_K, 0, 0, 0),
        insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0)]
for nr in BLOCK[arch]:
    filt.append(insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr))
    filt.append(insn(BPF_RET | BPF_K, 0, 0, ERRNO))
filt.append(insn(BPF_RET | BPF_K, 0, 0, ALLOW))
blob = b"".join(filt)
class Prog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(ctypes.c_char))]
buf = ctypes.create_string_buffer(blob)
prog = Prog(len(filt), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 or libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
    sys.stderr.write("seccomp: filter refused errno %s\n" % ctypes.get_errno())
    sys.exit(92)
args = sys.argv[1:]
if args and args[0] == "--":
    args = args[1:]
if not args:
    sys.exit(92)
os.execv(args[0], args)
PY
  chmod 755 "$NEW/cell/seccomp-exec.py" || fail "cell-seccomp-mode"
  cd "$NEW" || fail "cell-cd"
  mkdir -p .old
  /sbin/pivot_root . .old || /usr/sbin/pivot_root . .old || fail "cell-pivot"
  cd /
  umount -l /.old || fail "cell-umount-old"
  rmdir /.old 2>/dev/null || true
  cd /scratch || fail "cell-cd-scratch"
  FSIZE=$((SCRATCH_MB * 1024 * 1024))
  exec /usr/bin/prlimit --cpu="$CPU_SEC" --as="$AS_BYTES" --nproc="$NPROC" --fsize="$FSIZE" --nofile=256 --core=0 \
    /usr/bin/setpriv --reuid="$DUID" --regid="$DGID" --clear-groups \
      --inh-caps=-all --no-new-privs -- \
      /usr/bin/python3 /cell/seccomp-exec.py -- "$@"
fi

WORK=$1; CODE=$2; LIB=$3; PKG=$4; DUID=$5; DGID=$6; NROOTS=$7; shift 7

NEW="$WORK/.pivot"
mkdir -p "$NEW" || fail mkdir-pivot
mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$NEW" || fail tmpfs-root
mkdir -p "$NEW/usr" "$NEW/work" "$NEW/armor" "$NEW/dev" \
         "$NEW/proc" "$NEW/tmp" "$NEW/etc" "$NEW/roots"
# The caller's umask/setgid parents can leave these at 2770; the worker
# runs as uid 65534 and needs plain traverse/read on the structure.
chmod 755 "$NEW" "$NEW/etc" "$NEW/roots" "$NEW/proc" "$NEW/tmp"
mount --bind /usr "$NEW/usr" || fail bind-usr
mount -o remount,ro,bind,nosuid,nodev "$NEW/usr" || fail ro-usr
ln -s usr/bin "$NEW/bin"
ln -s usr/lib "$NEW/lib"
ln -s usr/lib64 "$NEW/lib64"

# The Armor code root is COPIED onto a fresh tmpfs and mode-relaxed
# (a+rX), not bind-mounted: on this VM the workspace overlay denies every
# non-root uid regardless of DAC bits, so a bind of the caller's tree is
# unreadable by the dropped-privilege worker. The copy is byte-identical
# (the adapter hashes the worker entry point before/after in its proof
# harness), lives only inside the sandbox, and dies with the namespace.
mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$NEW/armor" || fail tmpfs-armor
cp -a "$CODE" "$NEW/armor/scripture-armor" || fail copy-code
if [ "$LIB" != "-" ]; then
  cp -a "$LIB" "$NEW/armor/lib" || fail copy-lib
fi
if [ "$PKG" != "-" ]; then
  cp -a "$PKG" "$NEW/armor/package.json" || fail copy-pkg
fi
chmod -R a+rX "$NEW/armor" || fail relax-armor

# /work is a fresh tmpfs too: the target file is copied in read-only, and
# scratch is the sandbox's only writable directory. Nothing the worker
# writes ever touches the host filesystem.
mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$NEW/work" || fail tmpfs-work
cp -a "$WORK/upload" "$NEW/work/upload" || fail copy-upload
chmod 444 "$NEW/work/upload" || fail relax-upload
mkdir -p "$NEW/work/scratch"
chmod 777 "$NEW/work/scratch" || fail relax-scratch

i=0
while [ $i -lt $NROOTS ]; do
  mkdir -p "$NEW/roots/$i"
  mount --bind "$1" "$NEW/roots/$i" || fail bind-root
  mount -o remount,ro,bind,nosuid,nodev "$NEW/roots/$i" || fail ro-root
  shift; i=$((i + 1))
done
[ "${1:-}" = "--" ] && shift

mount -t tmpfs -o mode=755,nosuid tmpfs "$NEW/dev" || fail tmpfs-dev
# mknod(2) is refused on this VM even with CAP_MKNOD, so the five standard
# device nodes are bind-mounted from the host /dev instead — same set the
# Seatbelt profile exposes (/dev/null, /dev/random, /dev/urandom) plus
# zero/full, which node's runtime expects.
for d in null zero full random urandom; do
  touch "$NEW/dev/$d"
  mount --bind "/dev/$d" "$NEW/dev/$d" || fail bind-dev
done
ln -s /proc/self/fd "$NEW/dev/fd"
mount -t proc -o nosuid,nodev,noexec proc "$NEW/proc" || fail proc
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs "$NEW/tmp" || fail tmpfs-tmp
touch "$NEW/etc/ld.so.cache"
mount --bind /etc/ld.so.cache "$NEW/etc/ld.so.cache" || fail bind-ldcache
mount -o remount,ro,bind "$NEW/etc/ld.so.cache" || fail ro-ldcache
if [ -d /etc/ssl ]; then
  mkdir -p "$NEW/etc/ssl"
  mount --bind /etc/ssl "$NEW/etc/ssl" || fail bind-ssl
  mount -o remount,ro,bind,nosuid,nodev "$NEW/etc/ssl" || fail ro-ssl
fi

hostname armor-review 2>/dev/null || true
cd "$NEW" || fail cd-newroot
mkdir -p .old
/sbin/pivot_root . .old || fail pivot
cd /
umount -l /.old || fail umount-old
rmdir /.old
cd /work/scratch || fail cd-scratch

exec /usr/bin/prlimit --cpu=20 --fsize=16777216 --nproc=256 --nofile=256 --core=0 \
  /usr/bin/setpriv --reuid="$DUID" --regid="$DGID" --clear-groups \
    --inh-caps=-all --no-new-privs -- "$@"
