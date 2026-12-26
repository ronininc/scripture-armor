#!/usr/bin/env python3
"""Install the scan-engine seccomp filter, then exec the command after --.

Blocks socket creation and every bind/listen/connect/send path so the
analysis engine cannot reach IPv4, IPv6, DNS, or Unix-domain sockets.
Ordinary file I/O, threads, and exec stay allowed.
"""
import ctypes
import os
import platform
import struct
import sys

libc = ctypes.CDLL(None, use_errno=True)
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
AUDIT = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# socket, connect, accept, sendto, recvfrom, sendmsg, recvmsg,
# bind, listen, socketpair, accept4, recvmmsg, sendmmsg.
# getsockname/getsockopt stay allowed: Node uses them to classify stdio.
BLOCK = {
    "x86_64": [41, 42, 43, 44, 45, 46, 47, 49, 50, 53, 288, 299, 307],
    "aarch64": [198, 203, 202, 206, 207, 211, 212, 200, 201, 199, 242, 243, 269],
}
arch = platform.machine()
if arch not in AUDIT:
    sys.stderr.write("scan-seccomp: unsupported arch %s\n" % arch)
    sys.exit(92)

BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
BPF_JMP, BPF_JEQ, BPF_JGE, BPF_K = 0x05, 0x10, 0x30, 0x00
BPF_RET = 0x06
ALLOW = 0x7FFF0000
ERRNO_EPERM = 0x00050001

def insn(code, jt, jf, k):
    return struct.pack("=HBBI", code, jt, jf, k)

filt = []

def add(code, jt, jf, k):
    filt.append(insn(code, jt, jf, k))

add(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4)
add(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT[arch])
add(BPF_RET | BPF_K, 0, 0, 0)
add(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0)
add(BPF_JMP | BPF_JGE | BPF_K, 0, 1, 0x40000000)
add(BPF_RET | BPF_K, 0, 0, ERRNO_EPERM)
for nr in BLOCK[arch]:
    add(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr)
    add(BPF_RET | BPF_K, 0, 0, ERRNO_EPERM)
add(BPF_RET | BPF_K, 0, 0, ALLOW)

blob = b"".join(filt)

class Prog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(ctypes.c_char))]

buf = ctypes.create_string_buffer(blob)
prog = Prog(len(filt), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 or libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0:
    sys.stderr.write("scan-seccomp: filter refused errno %s\n" % ctypes.get_errno())
    sys.exit(92)
args = sys.argv[1:]
if args and args[0] == "--":
    args = args[1:]
if not args:
    sys.exit(92)
os.execv(args[0], args)
