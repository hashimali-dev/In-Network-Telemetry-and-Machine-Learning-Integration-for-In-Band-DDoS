"""Turn per-report rows (collector --raw-csv) into fixed-length per-flow sequences.

Each sequence is STEPS consecutive reports of one (src,dst,proto) flow, with
5 per-step features: inter-report gap (ms), mean queue length, mean hop-wait
(ms), is_syn, is_ack. Label = the flow's dominant report label mapped to
{benign:0, syn_flood:1, udp_flood:2} (mixed/idle dropped).

    python3 build_sequences.py --raw build/v2/seq_raw.csv --out build/v2/sequences.npz --steps 30
"""
import argparse

import numpy as np
import pandas as pd

CLASSES = {"benign": 0, "syn_flood": 1, "udp_flood": 2, "udp_reflect": 3}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--raw", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--steps", type=int, default=30)
    p.add_argument("--stride", type=int, default=10)
    a = p.parse_args()

    df = pd.read_csv(a.raw)
    df = df[df["label"].isin(CLASSES)].copy()
    df.sort_values("t", inplace=True)
    X, y = [], []
    for (src, dst, proto), g in df.groupby(["src", "dst", "proto"]):
        g = g.reset_index(drop=True)
        gap = g["t"].diff().fillna(0.0).to_numpy() * 1000.0
        feat = np.column_stack([gap, g["mean_qlen"], g["mean_hopwait_ms"],
                                g["is_syn"], g["is_ack"]])
        labels = g["label"].map(CLASSES).to_numpy()
        for s in range(0, len(g) - a.steps + 1, a.stride):
            win = feat[s:s + a.steps]
            lab = np.bincount(labels[s:s + a.steps]).argmax()
            X.append(win)
            y.append(lab)
    X = np.asarray(X, float)
    y = np.asarray(y, int)
    np.savez(a.out, X=X, y=y)
    counts = {k: int((y == v).sum()) for k, v in CLASSES.items()}
    print(f"sequences: {X.shape}  labels {counts}  -> {a.out}")


if __name__ == "__main__":
    main()
