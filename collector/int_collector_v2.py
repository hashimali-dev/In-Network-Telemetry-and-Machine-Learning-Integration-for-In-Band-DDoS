"""Live INT collector for int_ddos_v2.p4.

Receives the sink switches' telemetry reports (raw mirrored frames) on one or
more interfaces, decodes the INT shim + per-hop metadata, aggregates reports
per destination IP in fixed time windows, and emits the 11 features of the
paper's Section 4.4 for every (window, destination) with enough reports.

    python3 int_collector_v2.py -i c1-s1 -i c1-s3 --window 0.5 --csv out.csv

Features (per destination, per window):
    queue_len          mean of the per-report max queue depth over all hops
    queue_delta        std of those per-report max queue depths
    hop_wait_time_ms   mean per-hop latency (egress_ts - ingress_ts)
    ts_gap_mean_ms     mean gap between consecutive reports (sink egress_ts)
    ts_gap_var         variance of those gaps (ms^2)
    pkt_rate_pps       reports towards the destination per second
    syn_ack_ratio      (pure SYNs + 1) / (segments with ACK + 1)
    ttl_var            variance of the IPv4 TTL seen at the sink
    src_ip_entropy     Shannon entropy (bits) of source IPs
    pkt_asymmetry      fwd / (fwd + rev): packets to the destination vs from it
    hop_count          mean INT hop count

If a file is given with --label-file, its content (e.g. "benign", "syn_flood")
is read at every window boundary and written as the row's label, which is how
the scenario scripts build labelled datasets.
"""
import argparse
import csv
import math
import os
import select
import signal
import socket
import statistics
import struct
import sys
import time
from collections import Counter, defaultdict

ETH_P_ALL = 0x0003
IP_PROTO_INT = 253
MD_LEN = 21

FEATURES = [
    "queue_len", "queue_delta", "hop_wait_time_ms", "ts_gap_mean_ms",
    "ts_gap_var", "pkt_rate_pps", "syn_ack_ratio", "ttl_var",
    "src_ip_entropy", "pkt_asymmetry", "hop_count",
]


def decode(frame):
    """Decode one mirrored report frame; None if it is not an INT report."""
    if len(frame) < 40 or frame[12:14] != b"\x08\x00" or frame[23] != IP_PROTO_INT:
        return None
    ttl = frame[22]
    src, dst = frame[26:30], frame[30:34]
    hops, next_proto = frame[35], frame[36]
    off, md = 40, []
    for _ in range(hops):
        if len(frame) < off + MD_LEN:
            return None
        sid = struct.unpack_from("!I", frame, off)[0]
        its = int.from_bytes(frame[off + 4:off + 10], "big")
        ets = int.from_bytes(frame[off + 10:off + 16], "big")
        qlen, qdelay = struct.unpack_from("!HH", frame, off + 16)
        md.append((sid, its, ets, qlen, qdelay))
        off += MD_LEN
    sport = dport = flags = 0
    if next_proto in (6, 17) and len(frame) >= off + 4:
        sport, dport = struct.unpack_from("!HH", frame, off)
        if next_proto == 6 and len(frame) >= off + 14:
            flags = struct.unpack_from("!H", frame, off + 12)[0] & 0x1FF
    return {
        "src": socket.inet_ntoa(src), "dst": socket.inet_ntoa(dst),
        "proto": next_proto, "sport": sport, "dport": dport, "flags": flags,
        "ttl": ttl, "md": md,  # newest hop (the sink) first
    }


def entropy(values):
    n = len(values)
    return -sum(c / n * math.log2(c / n) for c in Counter(values).values()) if n else 0.0


_label_cache = {"t": 0.0, "v": ""}


def _cur_label(args):
    """Current label from --label-file, re-read at most every 0.2 s."""
    if not args.label_file:
        return ""
    now = time.time()
    if now - _label_cache["t"] > 0.2:
        _label_cache["t"] = now
        try:
            _label_cache["v"] = open(args.label_file).read().strip()
        except OSError:
            pass
    return _label_cache["v"]


def window_features(fwd, rev_count, window_s):
    """fwd: reports towards one destination in this window."""
    qmax = [max(h[3] for h in r["md"]) for r in fwd]
    waits = [(h[2] - h[1]) / 1000.0 for r in fwd for h in r["md"] if h[2] >= h[1]]
    ts = sorted(r["md"][0][2] for r in fwd)                    # sink egress_ts, us
    gaps = [(b - a) / 1000.0 for a, b in zip(ts, ts[1:])]
    syn = sum(1 for r in fwd if r["proto"] == 6 and r["flags"] & 0x02 and not r["flags"] & 0x10)
    ack = sum(1 for r in fwd if r["proto"] == 6 and r["flags"] & 0x10)
    return {
        "queue_len": statistics.fmean(qmax),
        "queue_delta": statistics.pstdev(qmax),
        "hop_wait_time_ms": statistics.fmean(waits) if waits else 0.0,
        "ts_gap_mean_ms": statistics.fmean(gaps) if gaps else window_s * 1000.0,
        "ts_gap_var": statistics.pvariance(gaps) if len(gaps) > 1 else 0.0,
        "pkt_rate_pps": len(fwd) / window_s,
        "syn_ack_ratio": (syn + 1) / (ack + 1),
        "ttl_var": statistics.pvariance([r["ttl"] for r in fwd]),
        "src_ip_entropy": entropy([r["src"] for r in fwd]),
        "pkt_asymmetry": len(fwd) / (len(fwd) + rev_count),
        "hop_count": statistics.fmean(len(r["md"]) for r in fwd),
    }


def open_sockets(ifaces):
    socks = []
    for ifc in ifaces:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.bind((ifc, 0))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        socks.append(s)
    return socks


def run(args):
    socks = open_sockets(args.iface)
    out = open(args.csv, "w", newline="") if args.csv else None
    writer = csv.writer(out) if out else None
    if writer:
        writer.writerow(["t", "dst", "n_reports", *FEATURES, "label"])

    raw_out = open(args.raw_csv, "w", newline="") if args.raw_csv else None
    raw_w = csv.writer(raw_out) if raw_out else None
    if raw_w:
        raw_w.writerow(["t", "src", "dst", "proto", "is_syn", "is_ack", "ttl",
                        "hop_count", "mean_qlen", "mean_hopwait_ms", "label"])

    stop = False

    def _stop(*_):
        nonlocal stop
        stop = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    t0 = time.time()
    deadline = t0 + args.duration if args.duration else float("inf")
    win_end = t0 + args.window
    reports, total, bad = [], 0, 0
    while not stop and time.time() < deadline:
        ready, _, _ = select.select(socks, [], [], max(0.0, win_end - time.time()))
        for s in ready:
            frame = s.recv(2048)
            r = decode(frame)
            if r is None:
                bad += 1
                continue
            reports.append(r)
            total += 1
            if raw_w:
                now = time.time()
                qs = [h[3] for h in r["md"]]
                hw = [(h[2] - h[1]) / 1000.0 for h in r["md"] if h[2] >= h[1]]
                raw_w.writerow([round(now - t0, 6), r["src"], r["dst"], r["proto"],
                                int(bool(r["flags"] & 0x02 and not r["flags"] & 0x10)),
                                int(bool(r["flags"] & 0x10)), r["ttl"], len(r["md"]),
                                round(sum(qs) / len(qs), 3) if qs else 0,
                                round(sum(hw) / len(hw), 4) if hw else 0,
                                _cur_label(args)])
        if time.time() < win_end:
            continue

        label = ""
        if args.label_file and os.path.exists(args.label_file):
            label = open(args.label_file).read().strip()
        by_dst, from_ip = defaultdict(list), Counter()
        for r in reports:
            by_dst[r["dst"]].append(r)
            from_ip[r["src"]] += 1
        for dst, fwd in by_dst.items():
            if len(fwd) < args.min_reports:
                continue
            f = window_features(fwd, from_ip[dst], args.window)
            row = [round(win_end - t0, 3), dst, len(fwd), *(round(f[k], 4) for k in FEATURES), label]
            if writer:
                writer.writerow(row)
            if args.verbose:
                print(" ".join(str(x) for x in row), flush=True)
        reports = []
        win_end += args.window

    if out:
        out.close()
    if raw_out:
        raw_out.close()
    print(f"collector: {total} INT reports decoded, {bad} non-INT frames ignored", file=sys.stderr)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("-i", "--iface", action="append", required=True)
    p.add_argument("--window", type=float, default=0.5, help="aggregation window, seconds")
    p.add_argument("--min-reports", type=int, default=3)
    p.add_argument("--duration", type=float, default=0, help="seconds; 0 = until SIGTERM")
    p.add_argument("--csv")
    p.add_argument("--raw-csv", help="also dump one row per INT report (for sequence models)")
    p.add_argument("--label-file")
    p.add_argument("-v", "--verbose", action="store_true")
    run(p.parse_args())


if __name__ == "__main__":
    main()
