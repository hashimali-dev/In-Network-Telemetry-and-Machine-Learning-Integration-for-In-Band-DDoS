"""Train the fast (stage-1) DDoS detector on live-testbed INT features.

Binary: benign vs attack (syn_flood, udp_flood, and mixed windows are attack).
Saves a RandomForest + StandardScaler and prints held-out metrics.

    python3 train_fast.py --csv build/v2/live_dataset.csv --out results_live
"""
import argparse
import json
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "queue_len", "queue_delta", "hop_wait_time_ms", "ts_gap_mean_ms",
    "ts_gap_var", "pkt_rate_pps", "syn_ack_ratio", "ttl_var",
    "src_ip_entropy", "pkt_asymmetry", "hop_count",
]
ATTACK = {"syn_flood", "udp_flood", "udp_reflect", "mixed"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--csv", required=True)
    p.add_argument("--out", default="results_live")
    a = p.parse_args()

    df = pd.read_csv(a.csv)
    df = df[df["label"].isin(ATTACK | {"benign"})].copy()
    X = df[FEATURES].to_numpy(float)
    y = df["label"].isin(ATTACK).astype(int).to_numpy()   # 1 = attack

    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
    scaler = StandardScaler().fit(Xtr)
    clf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=-1)
    clf.fit(scaler.transform(Xtr), ytr)

    pred = clf.predict(scaler.transform(Xte))
    rep = classification_report(yte, pred, target_names=["benign", "attack"], output_dict=True)
    cm = confusion_matrix(yte, pred)
    print(classification_report(yte, pred, target_names=["benign", "attack"]))
    print("confusion matrix [rows=true benign,attack]:\n", cm)
    imp = sorted(zip(FEATURES, clf.feature_importances_), key=lambda x: -x[1])
    print("top features:", [(f, round(v, 3)) for f, v in imp[:5]])

    os.makedirs(a.out, exist_ok=True)
    joblib.dump(clf, os.path.join(a.out, "rf_fast.pkl"))
    joblib.dump(scaler, os.path.join(a.out, "scaler_fast.pkl"))
    json.dump({"report": rep, "confusion_matrix": cm.tolist(),
               "feature_importance": dict(imp), "n_train": len(ytr), "n_test": len(yte)},
              open(os.path.join(a.out, "fast_metrics.json"), "w"), indent=2)
    print("saved ->", a.out)


if __name__ == "__main__":
    main()
