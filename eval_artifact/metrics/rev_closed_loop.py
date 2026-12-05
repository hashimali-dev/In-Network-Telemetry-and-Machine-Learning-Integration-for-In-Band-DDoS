"""Analyse the repeated closed-loop runs (build/v3/closed_loop/*).

Timing definitions (all from one clock, time.time() inside the container):
  onset              first attack packet observed at the victim (h2 sniffer)
  onset_to_decision  rule-write start (t_decide) - onset; includes the wait for
                     the 0.5 s window to close, Stage-1 (and Stage-2) inference
  close_to_decision  t_decide - close of the window that triggered it
  rule_write_ms      duration of the P4Runtime WriteRequest
  suppression_s      last attack packet at the victim - end of the rule write
Benign service is measured by a client that issues a timed request every
50 ms (1 s timeout): success rate and latency percentiles before the onset,
while the attack reaches the victim (onset .. last attack packet), and after.

    python ml/rev_closed_loop.py build/v3/closed_loop
"""
import glob
import json
import os
import sys

import numpy as np
import pandas as pd


def pct(x, q):
    return float(np.percentile(x, q)) if len(x) else float("nan")


def one(prefix):
    meta = json.load(open(prefix + "_meta.json"))
    ev = json.load(open(prefix + "_events.json"))
    vt = np.array(sorted(float(x) for x in open(prefix + "_victim.txt").read().split()))
    b = pd.read_csv(prefix + "_benign.txt", sep=" ", names=["t", "ok", "ms"])
    atk = [m for m in ev["mitigations"] if m["src"] == "10.0.1.3"]
    fps = [m for m in ev["mitigations"] if m["src"] != "10.0.1.3"]
    r = {**{k: meta[k] for k in ("run", "policy", "kind", "pps", "harness")},
         "generator": meta.get("generator", ""), "attack_pkts_at_victim": int(len(vt)),
         "false_blocks": len(fps), "blocked": bool(atk)}
    onset = vt[0] if len(vt) else np.nan
    r["onset_minus_cmd_s"] = float(onset - meta["t_attack_cmd_epoch"]) if len(vt) else None
    pre = [w for w in ev["windows"] if w["dst"] == "10.0.2.2" and len(vt) and w["t_close"] < onset]
    r["victim_windows_before_onset"] = len(pre)
    r["fp_windows_before_onset"] = sum(w["verdict"] for w in pre)
    if atk:
        m = atk[0]
        r["onset_to_decision_s"] = m["t_decide_epoch"] - onset
        r["close_to_decision_ms"] = (m["t_decide_epoch"] - m["t_window_close_epoch"]) * 1000
        r["rule_write_ms"] = m["install_ms"]
        r["stage2_ms"] = m.get("stage2_ms", 0.0)
        r["suppression_s"] = float(vt[-1] - m["t_rule_done_epoch"]) if len(vt) else None
        r["attack_pkts_after_rule"] = int((vt > m["t_rule_done_epoch"]).sum())
        end_atk = vt[-1]
    else:
        end_atk = meta["t_attack_cmd_epoch"] + 8.5
    s2 = ev.get("stage2_calls", [])
    r["stage2_calls"] = len(s2)
    r["stage2_short_history"] = sum(1 for c in s2 if c.get("outcome") == "short_history")
    r["stage2_not_confirmed"] = sum(1 for c in s2 if c.get("outcome") == "not_confirmed")
    r["stage2_call_ms_mean"] = float(np.mean([c["ms"] for c in s2 if "ms" in c])) if any("ms" in c for c in s2) else None
    for name, sel in (("before", b["t"] < onset), ("during", (b["t"] >= onset) & (b["t"] <= end_atk)),
                      ("after", b["t"] > end_atk)):
        g = b[sel]
        ok = g[g["ok"] == 1]["ms"].to_numpy()
        r[f"benign_{name}_n"] = int(len(g))
        r[f"benign_{name}_success"] = float(g["ok"].mean()) if len(g) else None
        r[f"benign_{name}_p50_ms"] = pct(ok, 50)
        r[f"benign_{name}_p95_ms"] = pct(ok, 95)
        r[f"benign_{name}_p99_ms"] = pct(ok, 99)
    r["benign_all_success"] = float(b["ok"].mean())
    r["benign_requests"] = int(len(b))
    return r


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "build/v3/closed_loop"
    rows = [one(p[:-len("_meta.json")]) for p in sorted(glob.glob(os.path.join(d, "*_meta.json")))]
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(d, "closed_loop_runs.csv"), index=False)
    cols = ["onset_to_decision_s", "close_to_decision_ms", "rule_write_ms", "stage2_ms", "suppression_s",
            "attack_pkts_after_rule", "benign_before_p95_ms", "benign_during_success", "benign_during_p50_ms",
            "benign_during_p95_ms", "benign_during_p99_ms", "benign_after_p95_ms", "benign_all_success"]
    summ = {}
    for (h, p), g in df.groupby(["harness", "policy"]):
        s = {"runs": int(len(g)), "blocked": int(g["blocked"].sum()), "false_blocks": int(g["false_blocks"].sum()),
             "fp_windows_before_onset": int(g["fp_windows_before_onset"].sum()),
             "victim_windows_before_onset": int(g["victim_windows_before_onset"].sum())}
        for c in cols:
            x = g[c].dropna().astype(float).to_numpy()
            if len(x):
                s[c] = {"median": float(np.median(x)), "q1": pct(x, 25), "q3": pct(x, 75),
                        "min": float(x.min()), "max": float(x.max()), "mean": float(x.mean()),
                        "sd": float(x.std(ddof=1)) if len(x) > 1 else 0.0}
        summ[f"{h}/{p}"] = s
    json.dump({"summary": summ, "runs": rows}, open(os.path.join(d, "closed_loop_summary.json"), "w"),
              indent=2, default=float)
    pd.set_option("display.width", 250)
    print(df[["run", "harness", "policy", "kind", "pps", "blocked", "false_blocks", "onset_to_decision_s",
              "close_to_decision_ms", "rule_write_ms", "stage2_ms", "suppression_s", "benign_during_success",
              "benign_during_p95_ms", "benign_before_p95_ms"]].round(3).to_string())
    print(json.dumps(summ, indent=1, default=float))


if __name__ == "__main__":
    main()
