"""Closed-loop live collector v3: INT reports -> Stage 1 (RF) -> [Stage 2] -> P4Runtime.

Two policies, chosen with --policy:
  gate     (as int_collector_live.py) a Stage-1 attack verdict on the
           victim's 0.5 s window blocks every source whose own report rate to
           the victim in that window is >= --min-block-pps
  cascade  as gate, but each such source is blocked only if the Stage-2
           Bi-LSTM classifies the last 30 reports of its flow as an attack type
           with probability >= --tau (0.85); a source with fewer than 30
           reports of history, or below tau, is re-examined in the next window

Every window close, verdict, Stage-2 call and rule write is time-stamped
(epoch seconds) in --events, so onset-to-verdict delay, escalation cost and
rule-write time can be computed against the victim-side packet trace.
"""
import argparse
import json
import os
import select
import sys
import time
from collections import Counter, defaultdict, deque

import joblib
import numpy as np

sys.path.insert(0, os.path.dirname(__file__))
from int_collector_v2 import FEATURES, decode, open_sockets, window_features  # noqa: E402
from p4runtime_lib import P4RuntimeSwitch  # noqa: E402


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-i", "--iface", action="append", required=True)
    p.add_argument("--model", required=True, help="joblib dict {rf, scaler} (Stage 1)")
    p.add_argument("--policy", choices=["gate", "cascade"], default="gate")
    p.add_argument("--stage2-model")
    p.add_argument("--stage2-scaler")
    p.add_argument("--tau", type=float, default=0.85)
    p.add_argument("--grpc", required=True)
    p.add_argument("--device-id", type=int, default=1)
    p.add_argument("--p4info", required=True)
    p.add_argument("--bmv2", required=True)
    p.add_argument("--window", type=float, default=0.5)
    p.add_argument("--min-reports", type=int, default=3)
    p.add_argument("--duration", type=float, default=24)
    p.add_argument("--victim", default="10.0.2.2")
    p.add_argument("--min-block-pps", type=float, default=150)
    p.add_argument("--events", required=True)
    a = p.parse_args()

    m = joblib.load(a.model)
    clf, scaler = m["rf"], m["scaler"]
    clf.n_jobs = 1
    s2 = None
    if a.policy == "cascade":
        import tensorflow as tf
        s2 = tf.keras.models.load_model(a.stage2_model)
        sc2 = np.load(a.stage2_scaler)
        mu, sd = sc2["mu"], sc2["sd"]
        s2(np.zeros((1, 30, 5), "float32"), training=False)          # warm-up
    clf.predict(scaler.transform(np.zeros((1, len(FEATURES)))))       # warm-up

    sw = P4RuntimeSwitch(a.grpc, a.device_id, a.p4info, a.bmv2)
    if sw.master_arbitration() != 0:
        print("WARN: not P4Runtime master", file=sys.stderr)
    sw.install_pipeline()
    print("P4Runtime: pipeline installed on s1, ready", flush=True)
    open("/tmp/p4rt_ready", "w").close()

    socks = open_sockets(a.iface)
    hist = defaultdict(lambda: deque(maxlen=30))   # (src,dst,proto) -> per-report channels
    last_t = {}
    t0 = time.time()
    win_end = t0 + a.window
    reports, blocked = [], set()
    ev = {"start": t0, "policy": a.policy, "windows": [], "mitigations": [], "stage2_calls": []}
    while time.time() < t0 + a.duration:
        ready, _, _ = select.select(socks, [], [], max(0.0, win_end - time.time()))
        for s in ready:
            r = decode(s.recv(2048))
            if not r:
                continue
            now = time.time()
            r["t"] = now
            reports.append(r)
            if s2 is not None:
                key = (r["src"], r["dst"], r["proto"])
                md = r["md"]
                qs = [h[3] for h in md]
                ws = [(h[2] - h[1]) / 1000.0 for h in md if h[2] >= h[1]]
                gap = (now - last_t[key]) * 1000.0 if key in last_t else 0.0
                last_t[key] = now
                f = r["flags"]
                hist[key].append([gap, sum(qs) / len(qs) if qs else 0.0, sum(ws) / len(ws) if ws else 0.0,
                                  float(bool(f & 0x02 and not f & 0x10)), float(bool(f & 0x10))])
        if time.time() < win_end:
            continue
        t_close = time.time()
        by_dst, from_ip, flow_cnt = defaultdict(list), Counter(), Counter()
        for r in reports:
            by_dst[r["dst"]].append(r)
            if r["dst"] == a.victim:
                from_ip[r["src"]] += 1
                flow_cnt[(r["src"], r["dst"], r["proto"])] += 1
        for dst, fwd in by_dst.items():
            if len(fwd) < a.min_reports:
                continue
            feats = window_features(fwd, sum(from_ip.values()) if dst == a.victim else len(fwd), a.window)
            verdict = int(clf.predict(scaler.transform([[feats[k] for k in FEATURES]]))[0])
            t_verdict = time.time()
            ev["windows"].append({"t_close": round(t_close, 4), "t_verdict": round(t_verdict, 4),
                                  "dst": dst, "n": len(fwd), "verdict": verdict,
                                  "pkt_rate": round(feats["pkt_rate_pps"], 1)})
            if verdict != 1 or dst != a.victim:
                continue
            for src, cnt in from_ip.most_common():
                if src == a.victim or src in blocked or cnt / a.window < a.min_block_pps:
                    continue
                confirm, s2_ms, cls, prob = True, 0.0, None, None
                if s2 is not None:
                    fk = max((k for k in flow_cnt if k[0] == src), key=lambda k: flow_cnt[k])
                    h = hist[fk]
                    if len(h) < 30:
                        confirm = False
                        ev["stage2_calls"].append({"t": round(time.time(), 4), "src": src, "outcome": "short_history",
                                                   "n_hist": len(h)})
                    else:
                        x = ((np.asarray(h, "float32") - mu) / sd)[None].astype("float32")
                        ts = time.time()
                        pr = np.asarray(s2(x, training=False))[0]
                        s2_ms = (time.time() - ts) * 1000
                        cls, prob = int(pr.argmax()), float(pr.max())
                        confirm = cls != 0 and prob >= a.tau
                        ev["stage2_calls"].append({"t": round(time.time(), 4), "src": src, "cls": cls,
                                                   "p": round(prob, 4), "ms": round(s2_ms, 3),
                                                   "outcome": "confirmed" if confirm else "not_confirmed"})
                if not confirm:
                    continue
                t_decide = time.time()
                sw.add_mitigation(src, dst)
                t_done = time.time()
                blocked.add(src)
                e = {"src": src, "dst": dst, "src_pps": round(cnt / a.window, 1),
                     "t_window_close_epoch": round(t_close, 4), "t_decide_epoch": round(t_decide, 4),
                     "t_rule_done_epoch": round(t_done, 4), "install_ms": round((t_done - t_decide) * 1000, 3),
                     "stage2_ms": round(s2_ms, 3), "stage2_class": cls, "stage2_p": prob}
                ev["mitigations"].append(e)
                print(f"MITIGATE {src}->{dst} ({e['src_pps']} rps) install={e['install_ms']}ms "
                      f"stage2={e['stage2_ms']}ms", flush=True)
        reports = []
        win_end += a.window
    ev["blocked"] = sorted(blocked)
    json.dump(ev, open(a.events, "w"), indent=2)
    sw.close()
    print(f"collector-live-v3: {len(ev['windows'])} windows, {len(ev['mitigations'])} mitigations", flush=True)


if __name__ == "__main__":
    main()
