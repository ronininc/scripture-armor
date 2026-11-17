#!/usr/bin/env python3
# Real-packet probe tool for the Linux network-namespace test bench. Runs ONLY inside a
# disposable container (docker run --rm --network none ...). Prints one JSON object per call.
# Subcommands: server, tcp, udp, icmp, raw, rawlisten, dns, tun.
import argparse, json, os, select, socket, struct, sys, time, fcntl, random

def out(obj):
    sys.stdout.write(json.dumps(obj) + "\n"); sys.stdout.flush()

def fam(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET

def log_line(path, obj):
    with open(path, "a") as f:
        f.write(json.dumps(obj) + "\n")

# ---------------- server: TCP echo, UDP echo, DNS stub, per-address, logs every arrival -------
def dns_answer(data, peer_family):
    try:
        tid = data[:2]; qd = data[12:]
        i = 0; labels = []
        while qd[i] != 0:
            labels.append(qd[i+1:i+1+qd[i]].decode()); i += qd[i] + 1
        qtype = struct.unpack("!H", qd[i+1:i+3])[0]
        question = qd[:i+5]
        name = ".".join(labels)
        if qtype == 1: rdata = socket.inet_pton(socket.AF_INET, "198.51.100.10"); rtype = 1
        elif qtype == 28: rdata = socket.inet_pton(socket.AF_INET6, "fd00:beef::10"); rtype = 28
        else: rdata = None
        hdr = tid + struct.pack("!HHHHH", 0x8180, 1, 1 if rdata else 0, 0, 0)
        ans = b""
        if rdata: ans = b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 30, len(rdata)) + rdata
        return hdr + question + ans, name
    except Exception:
        return None, None

def cmd_server(a):
    socks = {}
    for addr in a.addrs.split(","):
        f = fam(addr)
        for kind, port in (("tcp", a.tcp), ("udp", a.udp), ("dns", a.dns)):
            if not port: continue
            s = socket.socket(f, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if f == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((addr, port))
            if kind == "tcp": s.listen(64)
            s.setblocking(False)
            socks[s] = (kind, addr, port)
    open(a.ready, "w").write("ok") if a.ready else None
    conns = {}
    while True:
        r, _, _ = select.select(list(socks) + list(conns), [], [], 1.0)
        for s in r:
            if s in conns:
                try:
                    d = s.recv(4096)
                    if d: s.sendall(d)
                    else: s.close(); conns.pop(s)
                except Exception:
                    s.close(); conns.pop(s, None)
                continue
            kind, addr, port = socks[s]
            if kind == "tcp":
                c, peer = s.accept(); c.setblocking(False); conns[c] = peer
                log_line(a.log, {"t": time.time(), "proto": "tcp", "local": addr, "port": port, "peer": peer[0]})
            else:
                d, peer = s.recvfrom(4096)
                if kind == "dns":
                    resp, name = dns_answer(d, None)
                    log_line(a.log, {"t": time.time(), "proto": "dns", "local": addr, "port": port, "peer": peer[0], "name": name})
                    if resp: s.sendto(resp, peer)
                else:
                    log_line(a.log, {"t": time.time(), "proto": "udp", "local": addr, "port": port, "peer": peer[0]})
                    s.sendto(d, peer)

# ---------------- clients ----------------
def cmd_tcp(a):
    s = socket.socket(fam(a.addr), socket.SOCK_STREAM); s.settimeout(a.timeout)
    t0 = time.time()
    try:
        s.connect((a.addr, a.port)); s.sendall(b"armor-probe"); d = s.recv(64)
        out({"ok": d == b"armor-probe", "connected": True, "echo": d.decode(errors="replace"), "ms": int((time.time()-t0)*1000)})
    except Exception as e:
        out({"ok": False, "connected": False, "error": type(e).__name__ + ":" + str(e), "ms": int((time.time()-t0)*1000)})
    finally: s.close()

def cmd_udp(a):
    s = socket.socket(fam(a.addr), socket.SOCK_DGRAM); s.settimeout(a.timeout)
    try:
        s.sendto(b"armor-probe", (a.addr, a.port))
        if a.no_reply: out({"ok": True, "sent": True}); return
        d, _ = s.recvfrom(64)
        out({"ok": d == b"armor-probe", "sent": True, "replied": True})
    except Exception as e:
        out({"ok": False, "sent": "sendto" not in str(e), "replied": False, "error": type(e).__name__ + ":" + str(e)})

def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return (~s) & 0xffff

def cmd_icmp(a):
    v6 = ":" in a.addr
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP)
    ident = random.randint(1, 65535); payload = b"armor-icmp-probe"
    if v6:
        pkt = struct.pack("!BBHHH", 128, 0, 0, ident, 1) + payload  # kernel fills ICMPv6 checksum
    else:
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1); pkt = struct.pack("!BBHHH", 8, 0, csum(hdr + payload), ident, 1) + payload
    try: s.sendto(pkt, (a.addr, 0))
    except Exception as e: out({"ok": False, "sent": False, "replied": False, "error": type(e).__name__ + ":" + str(e)}); return
    deadline = time.time() + a.timeout
    while time.time() < deadline:
        r, _, _ = select.select([s], [], [], max(0, deadline - time.time()))
        if not r: break
        d, peer = s.recvfrom(2048)
        icmp = d if v6 else d[(d[0] & 0x0f) * 4:]
        typ = icmp[0]
        rid = struct.unpack("!H", icmp[4:6])[0] if len(icmp) >= 6 else None
        if (typ == 129 if v6 else typ == 0) and rid == ident:
            out({"ok": True, "sent": True, "replied": True}); return
        if typ in ((1, 3) if v6 else (3, 11)):
            out({"ok": False, "sent": True, "replied": False, "icmpError": typ, "code": icmp[1]}); return
    out({"ok": False, "sent": True, "replied": False, "error": "timeout"})

def cmd_raw(a):
    s = socket.socket(fam(a.addr), socket.SOCK_RAW, a.proto)
    try:
        s.sendto(b"armor-raw-proto-%d" % a.proto, (a.addr, 0)); out({"ok": True, "sent": True})
    except Exception as e:
        out({"ok": False, "sent": False, "error": type(e).__name__ + ":" + str(e)})

def cmd_rawlisten(a):
    s = socket.socket(socket.AF_INET6 if a.v6 else socket.AF_INET, socket.SOCK_RAW, a.proto)
    open(a.ready, "w").write("ok")
    n = 0; deadline = time.time() + a.timeout
    while time.time() < deadline:
        r, _, _ = select.select([s], [], [], max(0, deadline - time.time()))
        if r: s.recvfrom(4096); n += 1
    res = {"received": n}
    if a.out:
        open(a.out + ".tmp", "w").write(json.dumps(res)); os.rename(a.out + ".tmp", a.out)
    out(res)

def cmd_dns(a):
    s = socket.socket(fam(a.server), socket.SOCK_DGRAM); s.settimeout(a.timeout)
    tid = random.randint(0, 65535)
    q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in a.name.split(".")) + b"\0" + struct.pack("!HH", 28 if a.aaaa else 1, 1)
    try:
        s.sendto(q, (a.server, 53)); d, _ = s.recvfrom(512)
        ok = struct.unpack("!H", d[:2])[0] == tid and struct.unpack("!H", d[6:8])[0] >= 1
        ans = d[-16:] if a.aaaa else d[-4:]
        out({"ok": ok, "answer": socket.inet_ntop(socket.AF_INET6 if a.aaaa else socket.AF_INET, ans) if ok else None})
    except Exception as e:
        out({"ok": False, "error": type(e).__name__ + ":" + str(e)})

TUNSETIFF = 0x400454ca; IFF_TUN = 0x0001; IFF_NO_PI = 0x1000
def cmd_tun(a):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", a.name.encode(), IFF_TUN | IFF_NO_PI))
    open(a.ready, "w").write("ok")
    while True:
        d = os.read(fd, 4096)
        v = d[0] >> 4
        if v == 4: proto = d[9]; dst = socket.inet_ntop(socket.AF_INET, d[16:20])
        elif v == 6: proto = d[6]; dst = socket.inet_ntop(socket.AF_INET6, d[24:40])
        else: continue
        log_line(a.log, {"t": time.time(), "v": v, "proto": proto, "dst": dst})

p = argparse.ArgumentParser(); sub = p.add_subparsers(dest="cmd", required=True)
s = sub.add_parser("server"); s.add_argument("--addrs", required=True); s.add_argument("--log", required=True); s.add_argument("--tcp", type=int, default=8080); s.add_argument("--udp", type=int, default=9090); s.add_argument("--dns", type=int, default=0); s.add_argument("--ready")
for name in ("tcp", "udp"):
    c = sub.add_parser(name); c.add_argument("--addr", required=True); c.add_argument("--port", type=int, required=True); c.add_argument("--timeout", type=float, default=1.5); c.add_argument("--no-reply", action="store_true")
c = sub.add_parser("icmp"); c.add_argument("--addr", required=True); c.add_argument("--timeout", type=float, default=1.5)
c = sub.add_parser("raw"); c.add_argument("--addr", required=True); c.add_argument("--proto", type=int, required=True)
c = sub.add_parser("rawlisten"); c.add_argument("--proto", type=int, required=True); c.add_argument("--v6", action="store_true"); c.add_argument("--timeout", type=float, default=2.5); c.add_argument("--ready", required=True); c.add_argument("--out")
c = sub.add_parser("dns"); c.add_argument("--server", required=True); c.add_argument("--name", default="www.example.test"); c.add_argument("--aaaa", action="store_true"); c.add_argument("--timeout", type=float, default=1.5)
c = sub.add_parser("tun"); c.add_argument("--name", required=True); c.add_argument("--log", required=True); c.add_argument("--ready", required=True)
a = p.parse_args()
{"server": cmd_server, "tcp": cmd_tcp, "udp": cmd_udp, "icmp": cmd_icmp, "raw": cmd_raw, "rawlisten": cmd_rawlisten, "dns": cmd_dns, "tun": cmd_tun}[a.cmd](a)
