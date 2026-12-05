"""Sniff an interface and print either frame sizes or decoded INT reports.

    python3 int_sniff.py <iface> <seconds> sizes    # on-wire frame sizes
    python3 int_sniff.py <iface> <seconds> reports  # decode int_ddos_v2 reports
"""
import logging
import socket
import struct
import sys

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import raw, sniff  # noqa: E402

IP_PROTO_INT = 253
SHIM_FMT, SHIM_LEN = "!BBBBH", 6
MD_LEN = 21


def decode_report(b):
    ip = b[14:34]
    total_len, proto = struct.unpack_from("!H", ip, 2)[0], ip[9]
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    if proto != IP_PROTO_INT:
        return f"non-INT frame proto={proto} {src}->{dst}"
    int_type, hops, next_proto, max_hops, _ = struct.unpack_from(SHIM_FMT, b, 34)
    off, md = 34 + SHIM_LEN, []
    for _ in range(hops):
        sid = struct.unpack_from("!I", b, off)[0]
        its = int.from_bytes(b[off + 4:off + 10], "big")
        ets = int.from_bytes(b[off + 10:off + 16], "big")
        qlen, qdelay = struct.unpack_from("!HH", b, off + 16)
        port = b[off + 20]
        md.append(dict(sw=sid, hop_latency_us=ets - its, qlen=qlen,
                       qdelay_us=qdelay, out_port=port))
        off += MD_LEN
    l4 = ""
    if next_proto in (6, 17) and len(b) >= off + 4:
        sport, dport = struct.unpack_from("!HH", b, off)
        l4 = f" {('TCP', 'UDP')[next_proto == 17]} {sport}->{dport}"
        if next_proto == 6 and len(b) >= off + 14:
            l4 += f" flags=0x{struct.unpack_from('!H', b, off + 12)[0] & 0x1FF:03x}"
    path = " <- ".join(f"s{m['sw']}" for m in md)
    return (f"report {src}->{dst} inner_proto={next_proto}{l4} ip.totalLen={total_len} "
            f"hops={hops} path(newest first)={path} per-hop={md}")


def main():
    iface, secs, mode = sys.argv[1], float(sys.argv[2]), sys.argv[3]
    pkts = sniff(iface=iface, timeout=secs, filter="ip")
    if mode == "sizes":
        sizes = sorted({len(p) for p in pkts if p.haslayer("IP") and p["IP"].src == "10.0.1.1"})
        print(f"   {iface}: frames from 10.0.1.1 sizes={sizes}")
    else:
        print(f"   {iface}: {len(pkts)} report(s)")
        for p in pkts[:2]:
            print("     " + decode_report(raw(p)))


if __name__ == "__main__":
    main()
