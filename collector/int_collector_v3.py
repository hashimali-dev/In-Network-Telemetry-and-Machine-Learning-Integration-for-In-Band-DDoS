"""INT collector v3: the v2 collector plus a complete per-report trace.

Feature definitions are imported unchanged from int_collector_v2 (the eleven
Stage-1 features of Table 1b), so windows written here are computed exactly as
in the deployed collector. What v3 adds, for the revised evaluation:

  * every window row carries the run id, the window index k (the window closes
    at (k+1)*W seconds after collector start) and the generator phase id;
  * the per-report trace (--raw-csv) carries the window index, the sink egress
    timestamp, the per-report maximum and mean queue depth, the sum and count of
    per-hop waits, ports, TCP flags and TTL, so that windows, flow sequences,
    non-INT (header-only) monitors and the full decision chain can be rebuilt
    offline from one capture.

The label file holds "<label> <phase_id> <setting>" (e.g. "syn_flood 7
syn:pps=2500:spoof=off"); the generator schedule is logged separately.

    python3 int_collector_v3.py -i c1-s1 -i c1-s3 --window 0.5 --run R1 \
        --csv feat.csv --raw-csv raw.csv --label-file /tmp/label --duration 180
"""
import argparse
import csv
import os
import select
import signal
import sys
import time
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(__file__))
from int_collector_v2 import FEATURES, decode, open_sockets, window_features  # noqa: E402

_lab = {"t": 0.0, "v": ("", "", "")}


def cur_label(path):
    """(label, phase_id, setting) from the label file, re-read every 0.1 s."""
    if not path:
        return ("", "", "")
    now = time.time()
    if now - _lab["t"] > 0.1:
        _lab["t"] = now
        try:
            parts = open(path).read().split()
            _lab["v"] = (parts[0] if parts else "", parts[1] if len(parts) > 1 else "",
                         parts[2] if len(parts) > 2 else "")
        except OSError:
            pass
    return _lab["v"]


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("-i", "--iface", action="append", required=True)
    p.add_argument("--window", type=float, default=0.5)
    p.add_argument("--min-reports", type=int, default=2)
    p.add_argument("--duration", type=float, default=0)
    p.add_argument("--run", default="R")
    p.add_argument("--csv", required=True)
    p.add_argument("--raw-csv", required=True)
    p.add_argument("--label-file")
    a = p.parse_args()

    socks = open_sockets(a.iface)
    fo = open(a.csv, "w", newline="")
    fw = csv.writer(fo)
    fw.writerow(["run", "win", "t", "dst", "n_reports", *FEATURES, "label", "phase"])
    ro = open(a.raw_csv, "w", newline="")
    rw = csv.writer(ro)
    rw.writerow(["run", "win", "t", "src", "dst", "proto", "sport", "dport", "flags", "ttl",
                 "hops", "qmax", "qmean", "wait_sum_ms", "wait_n", "sink_egress_us",
                 "label", "phase"])

    stop = False

    def _stop(*_):
        nonlocal stop
        stop = True
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    t0 = time.time()
    with open(a.csv + ".t0", "w") as tf:   # epoch of window 0, to align the phase log
        tf.write(f"{t0:.6f}\n")
    deadline = t0 + a.duration if a.duration else float("inf")
    k = 0
    win_end = t0 + a.window
    reports, total, bad = [], 0, 0
    while not stop and time.time() < deadline:
        ready, _, _ = select.select(socks, [], [], max(0.0, win_end - time.time()))
        for s in ready:
            r = decode(s.recv(2048))
            if r is None:
                bad += 1
                continue
            reports.append(r)
            total += 1
            now = time.time()
            md = r["md"]
            qs = [h[3] for h in md]
            ws = [(h[2] - h[1]) / 1000.0 for h in md if h[2] >= h[1]]
            lab, ph, _ = cur_label(a.label_file)
            rw.writerow([a.run, k, round(now - t0, 6), r["src"], r["dst"], r["proto"],
                         r["sport"], r["dport"], r["flags"], r["ttl"], len(md),
                         max(qs) if qs else 0, round(sum(qs) / len(qs), 3) if qs else 0,
                         round(sum(ws), 4), len(ws), md[0][2] if md else 0, lab, ph])
        if time.time() < win_end:
            continue
        lab, ph, _ = cur_label(a.label_file)
        by_dst, from_ip = defaultdict(list), Counter()
        for r in reports:
            by_dst[r["dst"]].append(r)
            from_ip[r["src"]] += 1
        for dst, fwd in by_dst.items():
            if len(fwd) < a.min_reports:
                continue
            f = window_features(fwd, from_ip[dst], a.window)
            fw.writerow([a.run, k, round(win_end - t0, 3), dst, len(fwd),
                         *(round(f[x], 4) for x in FEATURES), lab, ph])
        reports = []
        k += 1
        win_end += a.window
    fo.close()
    ro.close()
    print(f"collector-v3 {a.run}: {total} INT reports decoded, {bad} non-INT frames ignored, "
          f"{k} windows", file=sys.stderr)


if __name__ == "__main__":
    main()
