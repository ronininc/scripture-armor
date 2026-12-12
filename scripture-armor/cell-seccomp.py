#!/usr/bin/env python3
"""Install the SOFT-cell seccomp filter, then exec the command after --.

Rejects the x32 ABI (syscall number >= 0x40000000). clone with
CLONE_NEWUSER returns EPERM. clone3 returns ENOSYS so libc falls back
to clone, where the flag is visible. The rest of the block list returns
EPERM. getpid and ordinary clone (threads) stay allowed.
"""
import ctypes
import os
import platform
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
AUDIT = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
CLONE = {"x86_64": 56, "aarch64": 220}
CLONE3 = 435
BLOCK = {
    "x86_64": [165, 166, 155, 161, 272, 308, 101, 246, 320, 175, 313, 176, 321, 323, 304, 310, 311, 298, 163, 428, 429, 442],
    "aarch64": [40, 39, 41, 51, 97, 268, 117, 104, 294, 105, 273, 106, 280, 282, 265, 270, 271, 241, 428, 429, 442],
}
CLONE_NEWUSER = 0x10000000
arch = platform.machine()
if arch not in AUDIT:
    sys.stderr.write("seccomp: unsupported arch %s\n" % arch)
    sys.exit(92)

BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
BPF_JMP, BPF_JEQ, BPF_JGE, BPF_JSET, BPF_JA, BPF_K = 0x05, 0x10, 0x30, 0x40, 0x00, 0x00
BPF_RET = 0x06
ALLOW = 0x7FFF0000
ERRNO_EPERM = 0x00050001
ERRNO_ENOSYS = 0x00050000 | 38

def insn(code, jt, jf, k):
    return struct.pack("=HBBI", code, jt, jf, k)

filt = []

def add(code, jt, jf, k):
    filt.append(insn(code, jt, jf, k))
    return len(filt) - 1

add(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4)
add(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT[arch])
add(BPF_RET | BPF_K, 0, 0, 0)
add(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0)
add(BPF_JMP | BPF_JGE | BPF_K, 0, 1, 0x40000000)
add(BPF_RET | BPF_K, 0, 0, ERRNO_EPERM)
add(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, CLONE[arch])
ja_at = add(BPF_JMP | BPF_JA | BPF_K, 0, 0, 0)
add(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, CLONE3)
add(BPF_RET | BPF_K, 0, 0, ERRNO_ENOSYS)
for nr in BLOCK[arch]:
    add(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr)
    add(BPF_RET | BPF_K, 0, 0, ERRNO_EPERM)
add(BPF_RET | BPF_K, 0, 0, ALLOW)
clone_check = len(filt)
add(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16)
add(BPF_JMP | BPF_JSET | BPF_K, 0, 1, CLONE_NEWUSER)
add(BPF_RET | BPF_K, 0, 0, ERRNO_EPERM)
add(BPF_RET | BPF_K, 0, 0, ALLOW)
filt[ja_at] = insn(BPF_JMP | BPF_JA | BPF_K, 0, 0, clone_check - (ja_at + 1))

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
