"""Assemble the evaluation-only artifact (release tag v2.0-eval, directory eval_artifact/).

It lets a reader verify the run-level splits, denominators and timing claims of
the revised paper without traffic captures and without any attack tooling:

  dictionary/   feature dictionary (Table 1b) and labelling rules (Table 1a)
  splits/       capture runs, generator settings per phase, LORO fold definitions,
                per-unit run assignment of windows and sequences (address roles,
                not addresses)
  cleaning/     CICDDoS2019 duplicate/identifier record and split membership
  config/       hyper-parameters and seeds
  predictions/  per-unit predictions of every held-out fold, full-chain verdicts
  metrics/      the metric code (evaluation scripts only) and the result JSONs
  traces/       closed-loop timing traces (Table 6, Figure 4) and byte accounting
                (Table 7, Figures 6-7)

    python tools/build_eval_artifact.py
"""
import glob
import json
import os
import shutil
import sys

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ml"))
os.environ.setdefault("INT_ROOT", ROOT)
import rev_data as D  # noqa: E402

OUT = os.path.join(ROOT, "eval_artifact")
EV = os.path.join(ROOT, "build", "v3", "eval")
CLD = os.path.join(ROOT, "build", "v3", "closed_loop")
RUNS = D.STANDARD_RUNS + D.SHIFT_RUNS


def main():
    if os.path.exists(OUT):
        shutil.rmtree(OUT)
    for d in ("dictionary", "splits", "cleaning", "config", "predictions", "metrics", "traces/closed_loop", "traces/bytes"):
        os.makedirs(os.path.join(OUT, d), exist_ok=True)
    feats = [
        ("F1", "queue_len", "mean over reports of the per-report maximum queue depth across hops", "packets", "INT"),
        ("F2", "queue_delta", "population SD of the per-report maximum queue depth", "packets", "INT"),
        ("F3", "hop_wait_time_ms", "mean of (egress_ts - ingress_ts) over all hops of all reports", "ms", "INT"),
        ("F4", "ts_gap_mean_ms", "mean gap between consecutive sink egress timestamps; 500 if n<2", "ms", "INT"),
        ("F5", "ts_gap_var", "population variance of those gaps; 0 if n<3", "ms^2", "INT"),
        ("F6", "pkt_rate_pps", "reports in the window / 0.5 s", "reports/s", "header"),
        ("F7", "syn_ack_ratio", "(SYN-without-ACK + 1) / (ACK + 1), TCP reports", "ratio", "header"),
        ("F8", "ttl_var", "population variance of IPv4 TTL at the sink", "hops^2", "header"),
        ("F9", "src_ip_entropy", "Shannon entropy of source addresses", "bits", "header"),
        ("F10", "pkt_asymmetry", "n / (n + reports sent by the destination in the window)", "ratio", "header"),
        ("F11", "hop_count", "mean INT hop count per report", "hops", "INT"),
    ]
    pd.DataFrame(feats, columns=["id", "name", "definition", "unit", "source"]).to_csv(
        os.path.join(OUT, "dictionary", "features.csv"), index=False)
    open(os.path.join(OUT, "dictionary", "labels.md"), "w").write(
        "# Labelling rules\n\n"
        "* Report provenance: attack-induced if sent by an attack generator (h3 = role `attacker`, or a spoofed source,\n"
        "  role `spoofed`) or by the victim to such a source; otherwise benign.\n"
        "* Stage-1 window (0.5 s, per destination, >= 2 reports): attack if >= 50% of its reports are attack-induced;\n"
        "  its type is the majority attack type of those reports.\n"
        "* Stage-2 sequence (30 consecutive reports of one (src, dst, proto) flow, stride 30): majority class of its reports.\n"
        "* Attack types: syn_flood, udp_flood, udp_reflect (reflection-style ports/sizes); mixed phases take the type of\n"
        "  their flood.\n")
    # runs, phases, folds, unit assignment
    rows = []
    for r in RUNS:
        raw = D.load_raw(r)
        w = D.load_windows(r, raw)
        X, y, meta = D.flow_sequences(raw, 30, 30)
        w[["win", "dst_role", "n_reports", "frac_attack", "y", "y_type", "y_sched"]].assign(run=r).to_csv(
            os.path.join(OUT, "splits", f"windows_{r}.csv"), index=False)
        pd.DataFrame({"run": r, "seq": range(len(y)), "src_role": meta["src"].map(D.role),
                      "dst_role": meta["dst"].map(D.role), "proto": meta["proto"], "win_first": meta["win_first"],
                      "win_last": meta["win_last"], "label": y}).to_csv(os.path.join(OUT, "splits", f"sequences_{r}.csv"),
                                                                       index=False)
        rows.append({"run": r, "reports": len(raw), "windows": len(w), "benign_windows": int((w.y == 0).sum()),
                     "attack_windows": int(w.y.sum()), "sequences": len(y)})
        pf = os.path.join(ROOT, "build", "v3", "runs", f"{r}_phases.json")
        if os.path.exists(pf):
            ph = json.load(open(pf))
            pd.DataFrame([{"run": r, "seed": ph["seed"], "mode": ph["mode"], "phase": p["phase"], "label": p["label"],
                           "setting": p["setting"], "duration_s": round(p["t_end_epoch"] - p["t_start_epoch"], 2),
                           "generator_report": " | ".join(p["generator_reports"]).replace(D.VICTIM, "victim")
                           .replace(D.ATTACKER, "attacker")} for p in ph["phases"]]).to_csv(
                os.path.join(OUT, "splits", f"phases_{r}.csv"), index=False)
    pd.DataFrame(rows).to_csv(os.path.join(OUT, "splits", "runs.csv"), index=False)
    folds = {h: {"train": [r for r in D.STANDARD_RUNS if r != h], "test": [h]} for h in D.STANDARD_RUNS}
    folds["SHIFT"] = {"train": D.STANDARD_RUNS, "test": D.SHIFT_RUNS}
    json.dump(folds, open(os.path.join(OUT, "splits", "folds.json"), "w"), indent=2)
    # CICDDoS2019 cleaning record and split membership
    cic = json.load(open(os.path.join(EV, "cic_results.json")))
    json.dump({k: cic[k] for k in ("n_raw", "raw_counts", "dedup", "inbound_by_label")},
              open(os.path.join(OUT, "cleaning", "cicddos2019_cleaning.json"), "w"), indent=2)
    if os.path.exists(os.path.join(EV, "cic_split_membership.csv")):
        shutil.copy(os.path.join(EV, "cic_split_membership.csv"), os.path.join(OUT, "cleaning"))
    if os.path.exists(os.path.join(EV, "cic_overlap.json")):
        shutil.copy(os.path.join(EV, "cic_overlap.json"), os.path.join(OUT, "cleaning"))
    # config
    json.dump({"window_s": 0.5, "min_reports_dataset": 2, "min_reports_live": 3, "rate_guard_reports_per_s": 150,
               "stage2_confirm_threshold": 0.85, "sequence_steps": 30, "sequence_stride_eval": 30,
               "stage1": {"model": "RandomForestClassifier", "n_estimators": 100, "max_depth": 12, "random_state": 42},
               "stage2": {"model": "BiLSTM(64)-LSTM(32)-Dense(32)-softmax(4)", "epochs": 20, "batch": 32,
                          "optimizer": "Adam", "validation_split_monitor_only": 0.15, "seed": 0},
               "sflow_like_sampling": {"one_in": 16, "seed": 7},
               "cicddos2019": {"cap_per_class": 15000, "seed": 42, "rf_binary": [120, 18], "rf_multi": [120, 22]}},
              open(os.path.join(OUT, "config", "config.json"), "w"), indent=2)
    # predictions and metrics
    for f in glob.glob(os.path.join(EV, "*.csv")):
        if os.path.basename(f) != "cic_split_membership.csv":
            shutil.copy(f, os.path.join(OUT, "predictions"))
    for f in glob.glob(os.path.join(EV, "*.json")):
        shutil.copy(f, os.path.join(OUT, "metrics"))
    for f in ("rev_data.py", "rev_stage1.py", "rev_stage2.py", "rev_chain.py", "rev_cic.py", "rev_closed_loop.py"):
        shutil.copy(os.path.join(ROOT, "ml", f), os.path.join(OUT, "metrics"))
    # traces
    for f in glob.glob(os.path.join(CLD, "*")):
        shutil.copy(f, os.path.join(OUT, "traces", "closed_loop"))
    pl = [64, 128, 256, 512, 1024, 1472]
    pd.DataFrame([{"l3_payload_B": p, "hops": h, "int_bytes": 6 + 21 * h, "frame_B": 34 + p,
                   "pct_of_frame": round(100 * (6 + 21 * h) / (34 + p), 2), "pct_of_payload": round(100 * (6 + 21 * h) / p, 2),
                   "report_B": min(200, 34 + 6 + 21 * h + p)} for p in pl for h in (1, 3, 6)]).to_csv(
        os.path.join(OUT, "traces", "bytes", "int_byte_accounting.csv"), index=False)
    open(os.path.join(OUT, "traces", "bytes", "latency_int_on_off.csv"), "w").write(
        "condition,n,mean_ms,p50_ms,p95_ms\nINT_on,200,6.97,6.84,7.94\nINT_off,200,4.62,4.56,4.98\n")
    open(os.path.join(OUT, "README.md"), "w", encoding="utf8").write(README)
    print("evaluation-only artifact ->", OUT)


README = """# Evaluation-only artifact (release v2.0-eval)

Companion to the revised paper *In-Network Telemetry (INT) and Machine Learning Integration for
In-Band DDoS Detection in Software-Defined Networks* (IJIES, paper 20267621, 2nd round).
It lets a reader verify the run-level splits, denominators and timing claims **without traffic
captures and without any attack-generation tooling**. In the per-unit files (`splits/`,
`predictions/`) addresses are replaced by roles (`victim`, `benign_client`, `attacker`,
`spoofed`). The closed-loop traces and `metrics/chain_results.json` keep the private
addresses of the emulated topology, which has no route to any real network:
10.0.1.1 = benign_client, 10.0.1.3 = attacker, 10.0.2.2 = victim.

| Path | Content | Paper |
|---|---|---|
| `dictionary/features.csv` | the eleven window features: name, definition, unit, INT/header | Table 1b |
| `dictionary/labels.md` | provenance labelling rules for windows and sequences | Table 1a |
| `splits/runs.csv` | capture runs R0-R5, S1: reports, windows, sequences | Table 5a |
| `splits/phases_<run>.csv` | generator phases (setting, duration, achieved rate) of R1-R5, S1 | Section 6.1 |
| `splits/folds.json` | leave-one-run-out folds and the shift fold | Section 6.1 |
| `splits/windows_<run>.csv` | every eligible Stage-1 window: role, size, attack fraction, labels | Tables 5, 5c, 5d |
| `splits/sequences_<run>.csv` | every Stage-2 sequence (stride 30): roles, window span, label | Tables 5, 5b |
| `cleaning/cicddos2019_cleaning.json` | raw counts, exact duplicates, conflicting labels, Inbound by label | Section 6.3, Table 5e |
| `cleaning/cic_split_membership.csv` | public file + row index of every flow used, random and class-wise temporal split | Table 5e, Figure 5 |
| `config/config.json` | windows, guards, thresholds, hyper-parameters, seeds | Sections 6.1, 6.3 |
| `predictions/stage1_loro_predictions.csv` | per-window Stage-1 predictions of every held-out fold | Table 5, Figure 2 |
| `predictions/stage2_predictions_<fold>.csv` | per-sequence Stage-2 predictions of every fold | Tables 5, 5b, Figure 3 |
| `predictions/chain_window_verdicts.csv` | final verdict of every eligible window per policy | Table 5d |
| `metrics/*.json`, `metrics/rev_*.py` | result files and the metric/evaluation code | Tables 5-5e, 6 |
| `traces/closed_loop/` | per-run events, victim packet times, benign request times/latencies | Table 6, Figure 4 |
| `traces/bytes/` | byte accounting and latency inputs | Table 7, Figures 6-7 |

Recompute, for example, the pooled Stage-1 confusion matrix:

```python
import pandas as pd
p = pd.read_csv("predictions/stage1_loro_predictions.csv")
print(pd.crosstab(p.y_true, p.y_pred))
```

and the closed-loop summary: `python metrics/rev_closed_loop.py traces/closed_loop`.
"""


if __name__ == "__main__":
    main()
