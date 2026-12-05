"""Closed-loop live collector: INT reports -> features -> RF -> P4Runtime drop.

Decodes sink telemetry, builds per-window features, classifies each window with
the stage-1 RandomForest, and on an attack verdict installs a drop rule for the
offending source(s) into s1's mitigation_table over real P4Runtime, then logs
the detection and mitigation timestamps so end-to-end latency can be measured.

    python3 int_collector_live.py -i c1-s1 -i c1-s3 \
        --model build/v2/results_live --grpc 127.0.0.1:50051 --device-id 1 \
        --p4info build/v2/int_ddos_v2.p4info.txtpb --bmv2 build/v2/int_ddos_v2.json \
        --window 0.3 --events build/v2/events.json --duration 20

Mitigation matches (src,dst) exactly, so it targets a non-spoofed attacker; with
spoofed sources this stage would instead need port/stateful mitigation (noted in
the report as a known INT+mitigation limitation).
"""
import argparse
import json
import os
import sys
import time
from collections import Counter, defaultdict

import joblib

sys.path.insert(0, os.path.dirname(__file__))
from int_collector_v2 import FEATURES, decode, open_sockets, window_features  # noqa: E402
from p4runtime_lib import P4RuntimeSwitch  # noqa: E402

import select  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-i", "--iface", action="append", required=True)
    p.add_argument("--model", required=True, help="dir with rf_fast.pkl + scaler_fast.pkl")
    p.add_argument("--grpc", required=True)
    p.add_argument("--device-id", type=int, default=1)
    p.add_argument("--p4info", required=True)
    p.add_argument("--bmv2", required=True)
    p.add_argument("--window", type=float, default=0.3)
    p.add_argument("--min-reports", type=int, default=3)
    p.add_argument("--duration", type=float, default=20)
    p.add_argument("--victim", default="10.0.2.2")
    p.add_argument("--min-block-pps", type=float, default=150,
                   help="only drop a source whose own rate exceeds this (avoids blocking benign)")
    p.add_argument("--events", required=True)
    a = p.parse_args()

    clf = joblib.load(os.path.join(a.model, "rf_fast.pkl"))
    clf.n_jobs = 1   # single-window serving: avoid per-call thread-pool overhead
    scaler = joblib.load(os.path.join(a.model, "scaler_fast.pkl"))

    sw = P4RuntimeSwitch(a.grpc, a.device_id, a.p4info, a.bmv2)
    if sw.master_arbitration() != 0:
        print("WARN: not P4Runtime master", file=sys.stderr)
    sw.install_pipeline()
    print("P4Runtime: pipeline installed on s1, ready", flush=True)
    # signal to the harness that static config can now be pushed over Thrift
    open("/tmp/p4rt_ready", "w").close()

    socks = open_sockets(a.iface)
    t0 = time.time()
    win_end = t0 + a.window
    reports = []
    blocked = set()
    events = {"start": t0, "windows": [], "mitigations": []}
    first_attack_report_t = None

    while time.time() < t0 + a.duration:
        ready, _, _ = select.select(socks, [], [], max(0.0, win_end - time.time()))
        for s in ready:
            r = decode(s.recv(2048))
            if r:
                r["t"] = time.time()
                reports.append(r)
                if r["src"] != a.victim and first_attack_report_t is None and r["dst"] == a.victim:
                    pass  # first-seen bookkeeping done per classification below
        if time.time() < win_end:
            continue

        by_dst, from_ip = defaultdict(list), Counter()
        for r in reports:
            by_dst[r["dst"]].append(r)
            if r["dst"] == a.victim:
                from_ip[r["src"]] += 1
        for dst, fwd in by_dst.items():
            if len(fwd) < a.min_reports:
                continue
            feats = window_features(fwd, sum(from_ip.values()) if dst == a.victim else len(fwd), a.window)
            x = scaler.transform([[feats[k] for k in FEATURES]])
            verdict = int(clf.predict(x)[0])
            events["windows"].append({"t": round(win_end - t0, 3), "dst": dst,
                                      "n": len(fwd), "verdict": verdict,
                                      "pkt_rate": round(feats["pkt_rate_pps"], 1)})
            if verdict == 1 and dst == a.victim:
                # In an attack window, drop only sources whose own rate is
                # attack-level; benign hosts talking to the victim are spared.
                for src, cnt in from_ip.most_common():
                    if src == a.victim or src in blocked:
                        continue
                    if cnt / a.window < a.min_block_pps:
                        continue
                    t_decide = time.time()
                    sw.add_mitigation(src, dst)
                    t_done = time.time()
                    blocked.add(src)
                    ev = {"src": src, "dst": dst, "src_pps": round(cnt / a.window, 1),
                          "t_detect_since_start": round(t_decide - t0, 3),
                          "t_detect_epoch": round(t_decide, 3),
                          "install_ms": round((t_done - t_decide) * 1000, 2)}
                    events["mitigations"].append(ev)
                    print(f"MITIGATE {src}->{dst} ({ev['src_pps']}pps) "
                          f"detect@{ev['t_detect_since_start']}s install={ev['install_ms']}ms", flush=True)
        reports = []
        win_end += a.window

    events["blocked"] = sorted(blocked)
    json.dump(events, open(a.events, "w"), indent=2)
    sw.close()
    print(f"collector-live: {len(events['windows'])} windows, "
          f"{len(events['mitigations'])} mitigations", flush=True)


if __name__ == "__main__":
    main()
