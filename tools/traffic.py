"""Test-load generator for the isolated INT-DDoS detection testbed.

This is a research instrument for evaluating a DDoS *detection* system. It
runs ONLY inside the project's throwaway network-namespace topology built by
topo_up.sh, which has no route to any real network. Its purpose is to produce
labelled traffic so the collector + ML pipeline can be measured on known
benign and known attack windows.

    traffic.py server    --port 80
    traffic.py benign    --dst 10.0.2.2 --rate 20  --duration 30
    traffic.py synflood  --dst 10.0.2.2 --pps 3000 --duration 10 --iface h3-eth0
    traffic.py udpflood  --dst 10.0.2.2 --pps 3000 --duration 10 --iface h3-eth0

Benign traffic uses ordinary blocking sockets (real connections to --server).
The high-rate classes model volumetric floods; so a single host can sustain a
few thousand pps, each frame is pre-built once and written to an AF_PACKET
socket. Source addresses are drawn from the TEST-NET / benchmarking ranges
reserved by RFC 5737 / RFC 2544 (198.18.0.0/15, 203.0.113.0/24) so generated
traffic is self-evidently synthetic and never collides with real hosts.
"""
import argparse
import os
import random
import socket
import struct
import sys
import time


# ---- benign load: real client/server over the testbed ----------------------
def run_server(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(64)
    print(f"server: listening on :{port}", flush=True)
    while True:
        conn, _ = srv.accept()
        try:
            conn.recv(1024)
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except OSError:
            pass
        finally:
            conn.close()


def run_benign(dst, port, rate, duration):
    interval = 1.0 / rate
    end = time.time() + duration
    sent = 0
    while time.time() < end:
        t = time.time()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((dst, port))
            s.sendall(b"GET / HTTP/1.0\r\nHost: testbed\r\n\r\n")
            s.recv(256)
            s.close()
            sent += 1
        except OSError:
            pass
        slack = interval - (time.time() - t)
        if slack > 0:
            time.sleep(slack)
    print(f"benign: {sent} completed TCP sessions to {dst}:{port}", flush=True)


# ---- IPv4/TCP/UDP builders for the high-rate (flood) classes ---------------
SRC_POOL = [  # RFC 5737 / RFC 2544 reserved, non-routable test ranges
    ("198.18.0.0", 15), ("198.51.100.0", 24), ("203.0.113.0", 24),
]
DST_MAC = bytes.fromhex("000000000202")   # h2 in the testbed


def _rand_src():
    base, bits = random.choice(SRC_POOL)
    net = struct.unpack("!I", socket.inet_aton(base))[0]
    host = random.getrandbits(32 - bits)
    return socket.inet_ntoa(struct.pack("!I", net | host))


def _ipv4(src, dst, proto, payload_len):
    total = 20 + payload_len
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, random.getrandbits(16),
                      0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    s = sum(struct.unpack("!10H", hdr))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    chk = ~s & 0xFFFF
    return hdr[:10] + struct.pack("!H", chk) + hdr[12:]


def _tcp_syn(src, dst, dport):
    seg = struct.pack("!HHIIBBHHH", random.getrandbits(16), dport,
                      random.getrandbits(32), 0, 0x50, 0x02, 1024, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(seg))
    s = sum(struct.unpack("!%dH" % (len(pseudo + seg) // 2), pseudo + seg))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    seg = seg[:16] + struct.pack("!H", ~s & 0xFFFF) + seg[18:]
    return _ipv4(src, dst, 6, len(seg)) + seg


def _udp(src, dst, dport, size):
    body = b"\x00" * size
    dgram = struct.pack("!HHHH", random.getrandbits(16), dport, 8 + len(body), 0) + body
    return _ipv4(src, dst, 17, len(dgram)) + dgram


SRC_MAC = bytes.fromhex("000000000103")   # h3 (attacker) in the testbed


def _frame(payload):
    return DST_MAC + SRC_MAC + b"\x08\x00" + payload


def run_flood(kind, dst, dport, pps, duration, iface, spoof, fixed_src, udp_size=32):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    interval = 1.0 / pps
    end = time.time() + duration
    src_of = _rand_src if spoof else (lambda: fixed_src)
    build = (lambda s: _tcp_syn(s, dst, dport)) if kind == "syn" else (lambda s: _udp(s, dst, dport, udp_size))
    n = 0
    next_t = time.time()
    while time.time() < end:
        try:
            sock.send(_frame(build(src_of())))
            n += 1
        except OSError:
            pass
        next_t += interval
        slack = next_t - time.time()
        if slack > 0:
            time.sleep(slack)
    mode = "spoofed sources" if spoof else f"single source {fixed_src}"
    print(f"{kind}flood: {n} packets in {duration}s (~{n/duration:.0f} pps) to {dst}:{dport} [{mode}]", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="mode", required=True)
    sp = sub.add_parser("server");   sp.add_argument("--port", type=int, default=80)
    sp = sub.add_parser("benign")
    sp.add_argument("--dst", required=True); sp.add_argument("--port", type=int, default=80)
    sp.add_argument("--rate", type=float, default=20); sp.add_argument("--duration", type=float, default=30)
    for name in ("synflood", "udpflood"):
        sp = sub.add_parser(name)
        sp.add_argument("--dst", required=True); sp.add_argument("--dport", type=int, default=80)
        sp.add_argument("--pps", type=int, default=3000); sp.add_argument("--duration", type=float, default=10)
        sp.add_argument("--iface", required=True)
        sp.add_argument("--spoof", choices=["on", "off"], default="on")
        sp.add_argument("--src", default="10.0.1.3", help="source IP when --spoof off")
        sp.add_argument("--size", type=int, default=32, help="UDP payload bytes (udpflood)")
    a = p.parse_args()
    if a.mode == "server":
        run_server(a.port)
    elif a.mode == "benign":
        run_benign(a.dst, a.port, a.rate, a.duration)
    elif a.mode in ("synflood", "udpflood"):
        run_flood(a.mode[:3], a.dst, a.dport, a.pps, a.duration, a.iface, a.spoof == "on", a.src, getattr(a, "size", 32))


if __name__ == "__main__":
    main()
