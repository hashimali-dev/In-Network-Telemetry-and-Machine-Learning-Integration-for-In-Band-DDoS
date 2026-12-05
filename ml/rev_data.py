"""Data layer of the revised evaluation (response to reviewers, 2nd round).

Loads every independent capture run into one schema, assigns provenance
labels, and builds the units used by the evaluation:

  runs       R0 = the original capture (build/v2/large_*.csv, 2026-10-02),
             R1..R5 = new seeded standard runs, S1 = unseen-load-mix shift run
             (build/v3/runs/<run>_{features,raw}.csv, <run>_phases.json)
  reports    one row per INT report reaching the collector
  windows    Stage-1 units: one fixed 0.5 s window per destination with >= 2
             reports (the online collector's own feature rows)
  sequences  Stage-2 units: 30 consecutive reports of one (src, dst, proto) flow

Provenance labels (replace the generator-schedule labels of the first version):
a report is attack-induced if it was sent by an attack generator (h3 =
10.0.1.3, or a spoofed source in 198.18.0.0/15, 198.51.100.0/24,
203.0.113.0/24) or by the victim to such a source; otherwise it is benign.
A window is "attack" if at least half of its reports are attack-induced; its
attack type is the type of the generator phase those reports belong to.
"""
import json
import math
import os
import statistics
from collections import Counter

import numpy as np
import pandas as pd

ROOT = os.environ.get("INT_ROOT", "/work")
V3 = f"{ROOT}/build/v3/runs"
WIN = 0.5
VICTIM, BENIGN_CLIENT, ATTACKER = "10.0.2.2", "10.0.1.1", "10.0.1.3"
FEATURES = ["queue_len", "queue_delta", "hop_wait_time_ms", "ts_gap_mean_ms", "ts_gap_var",
            "pkt_rate_pps", "syn_ack_ratio", "ttl_var", "src_ip_entropy", "pkt_asymmetry",
            "hop_count"]
INT_ONLY = ["queue_len", "queue_delta", "hop_wait_time_ms", "ts_gap_mean_ms", "ts_gap_var",
            "hop_count"]
HDR5 = ["pkt_rate_pps", "syn_ack_ratio", "ttl_var", "src_ip_entropy", "pkt_asymmetry"]
HDR_MIRROR = HDR5 + ["arr_gap_mean_ms", "arr_gap_var"]
TYPES = ["benign", "syn_flood", "udp_flood", "udp_reflect"]
STANDARD_RUNS = ["R0", "R1", "R2", "R3", "R4", "R5"]
SHIFT_RUNS = ["S1"]


def is_attack_src(ip):
    return (ip == ATTACKER or ip.startswith("198.18.") or ip.startswith("198.19.")
            or ip.startswith("198.51.100.") or ip.startswith("203.0.113."))


def role(ip):
    if ip == VICTIM:
        return "victim"
    if ip == BENIGN_CLIENT:
        return "benign_client"
    if ip == ATTACKER:
        return "attacker"
    return "spoofed" if is_attack_src(ip) else "other"


def _phase_type(label, setting=""):
    if label == "mixed":
        return "udp_flood" if setting.startswith("mixed") and "+udp" in setting else "syn_flood"
    return label if label in TYPES else None


# ---------------------------------------------------------------- loading
def load_raw(run):
    """Reports of one run in a common schema, with provenance and attack type."""
    if run == "R0":
        r = pd.read_csv(f"{ROOT}/build/v2/large_raw.csv")
        r["run"] = "R0"
        # window k covers (k*W, (k+1)*W] of collector time (verified against n_reports)
        r["win"] = np.ceil(r["t"] / WIN).astype(int) - 1
        r["hopwait_ms"] = r["mean_hopwait_ms"]
        r["qmean"] = r["mean_qlen"]
        r["hops"] = r["hop_count"]
        # R0 has no phase ids: number contiguous label segments
        seg = (r.sort_values("t")["label"] != r.sort_values("t")["label"].shift()).cumsum()
        r["phase"] = seg.reindex(r.index)
        r["setting"] = r["label"]
        r["sink_ts_us"] = np.nan
    else:
        r = pd.read_csv(f"{V3}/{run}_raw.csv", keep_default_na=False, na_values=[])
        r["is_syn"] = ((r["flags"] & 0x02) > 0) & ((r["flags"] & 0x10) == 0)
        r["is_ack"] = (r["flags"] & 0x10) > 0
        r["is_syn"] = r["is_syn"].astype(int)
        r["is_ack"] = r["is_ack"].astype(int)
        r["hopwait_ms"] = np.where(r["wait_n"] > 0, r["wait_sum_ms"] / r["wait_n"].clip(lower=1), 0.0)
        r["sink_ts_us"] = r["sink_egress_us"]
        ph = json.load(open(f"{V3}/{run}_phases.json"))
        sett = {p["phase"]: p["setting"] for p in ph["phases"]}
        r["phase"] = pd.to_numeric(r["phase"], errors="coerce").fillna(0).astype(int)
        r["setting"] = r["phase"].map(sett).fillna("-")
    r = r.sort_values("t", kind="stable").reset_index(drop=True)
    atk = r["src"].map(is_attack_src) | ((r["src"] == VICTIM) & r["dst"].map(is_attack_src))
    r["attack_origin"] = atk.astype(int)
    # attack type of each report: type of the current phase, carried forward
    # through idle gaps (victim retransmissions after a phase ends)
    ptype = [_phase_type(l, s) for l, s in zip(r["label"], r["setting"])]
    r["phase_type"] = pd.Series(ptype, index=r.index).ffill()
    r["cls"] = np.where(r["attack_origin"] == 1, r["phase_type"].fillna("syn_flood"), "benign")
    return r


def load_windows(run, raw):
    """Online Stage-1 windows of one run, with provenance labels from the reports."""
    if run == "R0":
        f = pd.read_csv(f"{ROOT}/build/v2/large_features.csv")
        f["run"] = "R0"
        f["win"] = np.round(f["t"] / WIN).astype(int) - 1
        f["phase"] = 0
    else:
        f = pd.read_csv(f"{V3}/{run}_features.csv", keep_default_na=False, na_values=[])
    f = f.rename(columns={"label": "sched_label"})
    g = raw.groupby(["win", "dst"])
    prov = pd.DataFrame({
        "n_raw": g.size(),
        "frac_attack": g["attack_origin"].mean(),
        "type_major": g["cls"].agg(lambda s: Counter(x for x in s if x != "benign").most_common(1)[0][0]
                                   if (s != "benign").any() else "benign"),
    }).reset_index()
    f = f.merge(prov, on=["win", "dst"], how="left")
    f["y"] = (f["frac_attack"] >= 0.5).astype(int)
    f["y_type"] = np.where(f["y"] == 1, f["type_major"], "benign")
    f["dst_role"] = f["dst"].map(role)
    # schedule label of the first version (attack if the phase label was an attack)
    f["y_sched"] = f["sched_label"].isin(["syn_flood", "udp_flood", "udp_reflect", "mixed"]).astype(int)
    return f


# ---------------------------------------------------------- header-only monitors
def _entropy(vals):
    n = len(vals)
    return -sum(c / n * math.log2(c / n) for c in Counter(vals).values()) if n else 0.0


def header_features(raw, windows, sample_n=1, seed=0):
    """Header-only (non-INT) features per (win, dst) from the same report stream.

    sample_n = 1: a full header mirror without INT metadata; sample_n = N: an
    sFlow-like monitor that keeps each packet header with probability 1/N and
    scales counts by N. Arrival gaps use the collector arrival time, not INT
    timestamps. Eligible windows are those of the INT collector (same
    denominators for every monitor)."""
    r = raw
    if sample_n > 1:
        rng = np.random.default_rng(seed)
        r = raw[rng.random(len(raw)) < 1.0 / sample_n]
    rev = r.groupby(["win", "src"]).size()
    out = []
    groups = {k: g for k, g in r.groupby(["win", "dst"])}
    for k, dst in zip(windows["win"], windows["dst"]):
        g = groups.get((k, dst))
        n = 0 if g is None else len(g)
        if n == 0:
            out.append([0.0, 1.0, 0.0, 0.0, 0.5, WIN * 1000.0, 0.0])
            continue
        tt = np.sort(g["t"].to_numpy()) * 1000.0
        gaps = np.diff(tt)
        syn = int(((g["proto"] == 6) & (g["is_syn"] == 1)).sum())
        ack = int(((g["proto"] == 6) & (g["is_ack"] == 1)).sum())
        nrev = int(rev.get((k, dst), 0))
        out.append([
            n * sample_n / WIN,
            (syn + 1) / (ack + 1),
            statistics.pvariance(g["ttl"].tolist()) if n > 1 else 0.0,
            _entropy(g["src"].tolist()),
            n / (n + nrev),
            float(gaps.mean()) if len(gaps) else WIN * 1000.0,
            float(gaps.var()) if len(gaps) > 1 else 0.0,
        ])
    cols = HDR5 + ["arr_gap_mean_ms", "arr_gap_var"]
    return pd.DataFrame(out, columns=cols, index=windows.index)


# --------------------------------------------------------------- sequences
def flow_sequences(raw, steps=30, stride=30):
    """Stage-2 sequences: `steps` consecutive reports of one (src,dst,proto) flow.

    Channels: inter-report gap (ms, collector arrival time), mean queue depth,
    mean per-hop wait (ms), pure-SYN flag, ACK flag. No padding: flows with
    fewer than `steps` reports yield no sequence. Label = majority provenance
    class of the reports in the sequence."""
    X, y, meta = [], [], []
    for (src, dst, proto), g in raw.groupby(["src", "dst", "proto"], sort=False):
        n = len(g)
        if n < steps:
            continue
        t = g["t"].to_numpy()
        gap = np.diff(t, prepend=t[0]) * 1000.0
        feat = np.column_stack([gap, g["qmean"].to_numpy(float), g["hopwait_ms"].to_numpy(float),
                                g["is_syn"].to_numpy(float), g["is_ack"].to_numpy(float)])
        cls = g["cls"].to_numpy()
        wins = g["win"].to_numpy()
        for s in range(0, n - steps + 1, stride):
            X.append(feat[s:s + steps])
            y.append(Counter(cls[s:s + steps]).most_common(1)[0][0])
            meta.append((src, dst, proto, int(wins[s]), int(wins[s + steps - 1])))
    X = np.asarray(X, "float32") if X else np.zeros((0, steps, 5), "float32")
    return X, np.asarray(y), pd.DataFrame(meta, columns=["src", "dst", "proto", "win_first", "win_last"])


def seq_summary(X):
    """Single-stage, non-recurrent summary of a sequence: mean/std/min/max per channel."""
    return np.concatenate([X.mean(1), X.std(1), X.min(1), X.max(1)], axis=1)


def load_all(runs):
    data = {}
    for run in runs:
        raw = load_raw(run)
        win = load_windows(run, raw)
        data[run] = {"raw": raw, "win": win}
    return data
