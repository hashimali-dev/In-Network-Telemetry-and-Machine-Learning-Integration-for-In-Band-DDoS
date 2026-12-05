"""Evaluate the detection method on the CICDDoS2019 flow benchmark (CICFlowMeter
features) used by the comparison papers. This is a flow-level evaluation,
distinct from the INT pipeline; it answers "how does the detector perform on
the same standard data as prior work."

    python3 train_cicddos2019.py --dir data/cicddos2019/5percent --out build/v2/results_cic
"""
import argparse
import glob
import json
import os
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (classification_report, confusion_matrix, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")
DROP = {"Unnamed: 0", "Unnamed: 0.1", "Flow ID", "Source IP", "Destination IP",
        "Timestamp", "Label", "SimillarHTTP", "Source Port", "Destination Port"}


def load(dirpath):
    frames = []
    for f in sorted(glob.glob(os.path.join(dirpath, "*.csv"))):
        d = pd.read_csv(f, low_memory=False)
        d.columns = [c.strip() for c in d.columns]
        frames.append(d)
    df = pd.concat(frames, ignore_index=True)
    df["Label"] = df["Label"].astype(str).str.strip().str.upper()
    return df


def features(df):
    cols = [c for c in df.columns if c not in DROP]
    X = df[cols].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    keep = X.columns[X.notna().mean() > 0.9]
    X = X[keep].fillna(0.0)
    return X.to_numpy("float32"), list(keep)


def report(y, p, names):
    rep = classification_report(y, p, target_names=names, output_dict=True, zero_division=0)
    print(classification_report(y, p, target_names=names, zero_division=0))
    return rep


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", default="build/v2/results_cic")
    ap.add_argument("--per-class-cap", type=int, default=15000, help="balance classes by capping")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    df = load(a.dir)
    print("total flows:", len(df), "| raw label counts:")
    print(df["Label"].value_counts())

    # cap each class for balance and speed
    parts = [g.sample(min(len(g), a.per_class_cap), random_state=42)
             for _, g in df.groupby("Label")]
    df = pd.concat(parts, ignore_index=True)
    X, feat = features(df)
    y_multi = df["Label"].to_numpy()
    y_bin = (df["Label"] != "BENIGN").astype(int).to_numpy()
    print(f"\nusing {X.shape[0]} flows, {X.shape[1]} features, balanced cap {a.per_class_cap}")

    # ---- binary: benign vs attack ----
    Xtr, Xte, ytr, yte = train_test_split(X, y_bin, test_size=0.3, random_state=42, stratify=y_bin)
    sc = StandardScaler().fit(Xtr)
    clf = RandomForestClassifier(n_estimators=120, max_depth=18, random_state=42, n_jobs=-1)
    clf.fit(sc.transform(Xtr), ytr)
    pb = clf.predict(sc.transform(Xte))
    proba = clf.predict_proba(sc.transform(Xte))[:, 1]
    print("=== BINARY (benign vs attack) ===")
    rb = report(yte, pb, ["benign", "attack"])
    cmb = confusion_matrix(yte, pb)
    tn, fp, fn, tp = cmb.ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    auc = roc_auc_score(yte, proba)
    print(f"FPR={fpr:.4f}  ROC-AUC={auc:.4f}\nconfusion:\n{cmb}")

    # ---- multi-class: attack types ----
    names = sorted(set(y_multi))
    idx = {n: i for i, n in enumerate(names)}
    ym = np.array([idx[v] for v in y_multi])
    Xtr, Xte, ytr, yte = train_test_split(X, ym, test_size=0.3, random_state=42, stratify=ym)
    clfm = RandomForestClassifier(n_estimators=120, max_depth=22, random_state=42, n_jobs=-1)
    clfm.fit(sc.transform(Xtr), ytr)
    pm = clfm.predict(sc.transform(Xte))
    print("=== MULTI-CLASS (attack types) ===")
    rm = report(yte, pm, names)
    cmm = confusion_matrix(yte, pm)

    joblib.dump({"clf": clf, "scaler": sc, "features": feat}, os.path.join(a.out, "rf_cic_binary.pkl"))
    json.dump({
        "n_flows": int(X.shape[0]), "n_features": int(X.shape[1]), "classes": names,
        "binary": {"accuracy": rb["accuracy"], "benign": rb["benign"], "attack": rb["attack"],
                   "fpr": float(fpr), "roc_auc": float(auc), "confusion": cmb.tolist()},
        "multiclass": {"accuracy": rm["accuracy"], "report": rm, "confusion": cmm.tolist()},
    }, open(os.path.join(a.out, "cic_metrics.json"), "w"), indent=2)
    print("\nsaved ->", a.out)


if __name__ == "__main__":
    main()
