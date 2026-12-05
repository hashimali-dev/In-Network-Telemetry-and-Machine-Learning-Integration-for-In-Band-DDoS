"""CICDDoS2019 flow benchmark, revised protocol (separate experiment, no INT).

Differences from the first version (ml/train_cicddos2019.py), each reported:
  1. identifiers and collection artifacts removed: Flow ID, Source/Destination
     IP and port, Timestamp, SimillarHTTP, the CSV index columns, and Inbound
     (a capture-direction flag: 79% of benign flows but <0.1% of attack flows
     have Inbound = 0, so it separates the classes by collection artifact);
  2. exact duplicate flows (identical feature vector and label) removed before
     sampling, and feature vectors that occur with two labels counted;
  3. one split shared by the binary and the eight-class task;
  4. a class-wise temporal split: within each class, the earliest 70% of
     flows (by Timestamp) train and the latest 30% test, so no test flow is
     captured before a training flow of its class. Time is ordered within each
     class only; whole capture intervals are not separated across classes
     (session identifiers are not in the release), so this is not a
     capture-separated evaluation. Its overlaps can be measured with
     --overlap-only (overlap(): test flows earlier than another class's latest
     training flow, and feature vectors shared by training and test with
     conflicting labels, for the eight-class and the binary task);
  5. no scaler (RandomForest is invariant to per-feature scaling).
The per-class cap (15,000 flows, seed 42) and the models (RF 120 trees, depth 18
binary / 22 multi-class, seed 42) are those of the first version.

    python3 ml/rev_cic.py --dir data/cicddos2019/5percent --out build/v3/eval
    # overlaps of the class-wise temporal split only (no model training; checks
    # that the rebuilt split equals the published one before reporting):
    python3 ml/rev_cic.py --dir data/cicddos2019/5percent --out build/v3/eval --overlap-only
"""
import argparse
import glob
import json
import os

import numpy as np
import pandas as pd
from scipy.stats import beta
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split

IDS = {"Unnamed: 0", "Unnamed: 0.1", "Flow ID", "Source IP", "Destination IP", "Timestamp",
       "Label", "SimillarHTTP", "Source Port", "Destination Port"}
CAP = 15000


def cp(k, n):
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return [float(lo), float(hi)]


def load(d):
    fr = []
    for f in sorted(glob.glob(os.path.join(d, "*.csv"))):
        x = pd.read_csv(f, low_memory=False)
        x.columns = [c.strip() for c in x.columns]
        x["source_file"] = os.path.basename(f)
        x["row_in_file"] = np.arange(len(x))
        fr.append(x)
    df = pd.concat(fr, ignore_index=True)
    df["Label"] = df["Label"].astype(str).str.strip().str.upper()
    df["ts"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    return df


def feats(df, drop_inbound):
    cols = [c for c in df.columns if c not in IDS | {"source_file", "ts", "row_in_file"}]
    if drop_inbound:
        cols = [c for c in cols if c != "Inbound"]
    X = df[cols].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    keep = X.columns[X.notna().mean() > 0.9]
    return X[keep].fillna(0.0), list(keep)


def evaluate(Xtr, Xte, ytr, yte, names):
    out = {}
    yb_tr, yb_te = (ytr != "BENIGN").astype(int), (yte != "BENIGN").astype(int)
    rb = RandomForestClassifier(n_estimators=120, max_depth=18, random_state=42, n_jobs=6).fit(Xtr, yb_tr)
    pb = rb.predict(Xte)
    tn, fp, fn, tp = confusion_matrix(yb_te, pb, labels=[0, 1]).ravel()
    out["binary"] = {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
                     "accuracy": float((tn + tp) / (tn + fp + fn + tp)),
                     "fpr": float(fp / (fp + tn)), "fpr_ci95": cp(int(fp), int(fp + tn)),
                     "attack_recall": float(tp / (tp + fn))}
    rm = RandomForestClassifier(n_estimators=120, max_depth=22, random_state=42, n_jobs=6).fit(Xtr, ytr)
    pm = rm.predict(Xte)
    p, r, f, s = precision_recall_fscore_support(yte, pm, labels=names, zero_division=0)
    out["multiclass"] = {"accuracy": float((pm == yte).mean()),
                         "macro_f1": float(f1_score(yte, pm, labels=names, average="macro", zero_division=0)),
                         "macro_recall": float(np.mean(r)),
                         "per_class": {n: {"precision": float(a), "recall": float(b), "f1": float(c), "n": int(d)}
                                       for n, a, b, c, d in zip(names, p, r, f, s)},
                         "confusion": confusion_matrix(yte, pm, labels=names).tolist()}
    imp = sorted(zip(Xtr.columns, rb.feature_importances_), key=lambda t: -t[1])[:8]
    out["binary_top_features"] = [(a, round(float(b), 4)) for a, b in imp]
    return out


def overlap(B, XB, tr_idx, te_idx):
    """Extent of the overlaps of the class-wise temporal split (Section 6.3)."""
    lab = B["Label"].to_numpy()
    ts = B["ts"]
    tr_max = {L: ts.loc[np.intersect1d(tr_idx, g.index)].max() for L, g in B.groupby("Label")}
    other_max = {L: max(v for o, v in tr_max.items() if o != L) for L in tr_max}
    te_lab, te_ts = lab[te_idx], ts.loc[te_idx].to_numpy()
    early = te_ts < np.array([other_max[L] for L in te_lab], dtype="datetime64[ns]")
    out = {"n_test": int(len(te_idx)),
           "rows_without_parsable_timestamp": int(ts.isna().sum()),
           "test_flows_before_latest_training_flow_of_another_class": int(early.sum()),
           "by_class": {L: int(early[te_lab == L].sum()) for L in sorted(tr_max)}}
    key = pd.util.hash_pandas_object(XB, index=False).to_numpy()
    for task, y in (("eight_class", lab), ("binary", np.where(lab == "BENIGN", "BENIGN", "ATTACK"))):
        tr = pd.DataFrame({"k": key[tr_idx], "l_tr": y[tr_idx]}).drop_duplicates()
        te = pd.DataFrame({"row": te_idx, "k": key[te_idx], "l": y[te_idx]})
        m = te.merge(tr, on="k")
        conf = m[m.l != m.l_tr]
        same = m[m.l == m.l_tr]
        out[task] = {"distinct_vectors_with_conflicting_labels": int(conf.k.nunique()),
                     "test_rows_with_conflicting_label_in_training": int(conf.row.nunique()),
                     "test_rows_with_same_vector_and_label_in_training": int(same.row.nunique())}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", default="build/v3/eval")
    ap.add_argument("--overlap-only", action="store_true",
                    help="only rebuild the class-wise temporal split and report its overlaps")
    ap.add_argument("--membership", default="eval_artifact/cleaning/cic_split_membership.csv",
                    help="published split membership to check the rebuilt split against")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    df = load(a.dir)
    res = {"raw_counts": df["Label"].value_counts().to_dict(), "n_raw": int(len(df)),
           "inbound_by_label": pd.crosstab(df["Label"], df["Inbound"]).to_dict()}
    names = sorted(df["Label"].unique())

    # ---- (A) first-version protocol, reproduced (Inbound kept, no dedup, cap, random split)
    parts = [g.sample(min(len(g), CAP), random_state=42) for _, g in df.groupby("Label")]
    A = pd.concat(parts, ignore_index=True)
    X, cols = feats(A, drop_inbound=False)
    y = A["Label"].to_numpy()
    i_tr, i_te = train_test_split(np.arange(len(A)), test_size=0.3, random_state=42, stratify=y)
    if not a.overlap_only:
        res["A_first_version_protocol"] = {"n": int(len(A)), "n_features": len(cols),
                                       **evaluate(X.iloc[i_tr], X.iloc[i_te], y[i_tr], y[i_te], names)}
        print("A", json.dumps(res["A_first_version_protocol"]["binary"]), res["A_first_version_protocol"]["multiclass"]["accuracy"], flush=True)

    # ---- dedup on identifier-free features (+label)
    Xall, cols = feats(df, drop_inbound=True)
    key = pd.util.hash_pandas_object(Xall, index=False)
    dup_exact = pd.Series(key.values).duplicated(keep="first").to_numpy() & \
        pd.DataFrame({"k": key.values, "l": df["Label"].values}).duplicated(keep="first").to_numpy()
    lab_per_key = pd.DataFrame({"k": key.values, "l": df["Label"].values}).groupby("k")["l"].nunique()
    res["dedup"] = {"exact_duplicates_removed": int(dup_exact.sum()),
                    "feature_vectors_with_conflicting_labels": int((lab_per_key > 1).sum()),
                    "duplicates_by_label": df.loc[dup_exact, "Label"].value_counts().to_dict()}
    dd = df.loc[~dup_exact].reset_index(drop=True)
    res["dedup"]["counts_after"] = dd["Label"].value_counts().to_dict()
    parts = [g.sample(min(len(g), CAP), random_state=42) for _, g in dd.groupby("Label")]
    B = pd.concat(parts, ignore_index=True)
    XB, colsB = feats(B, drop_inbound=True)
    yB = B["Label"].to_numpy()

    # ---- (B) revised features + dedup, random stratified split (same for both tasks)
    i_tr, i_te = train_test_split(np.arange(len(B)), test_size=0.3, random_state=42, stratify=yB)
    if not a.overlap_only:
        res["B_dedup_noInbound_random"] = {"n": int(len(B)), "n_features": len(colsB),
                                           **evaluate(XB.iloc[i_tr], XB.iloc[i_te], yB[i_tr], yB[i_te], names)}
        print("B", json.dumps(res["B_dedup_noInbound_random"]["binary"]), res["B_dedup_noInbound_random"]["multiclass"]["accuracy"], flush=True)

    # ---- (C) revised features + dedup, class-wise temporal split (not capture-separated)
    tr_idx, te_idx = [], []
    for lab, g in B.groupby("Label"):
        g = g.sort_values("ts", kind="stable")
        cut = int(round(len(g) * 0.7))
        tr_idx += g.index[:cut].tolist()
        te_idx += g.index[cut:].tolist()
    tr_idx, te_idx = np.array(tr_idx), np.array(te_idx)
    # the rebuilt split must be the published one (Table 5e; cic_split_membership.csv)
    published = {"BENIGN": 794, "LDAP": 985, "MSSQL": 4500, "NETBIOS": 480, "PORTMAP": 89,
                 "SYN": 4500, "UDP": 4500, "UDPLAG": 18}
    got = B.loc[te_idx, "Label"].value_counts().to_dict()
    if got != published:
        raise SystemExit(f"rebuilt temporal test set differs from the published one: {got}")
    if a.membership and os.path.exists(a.membership):
        pub = pd.read_csv(a.membership)
        pub = set(map(tuple, pub.loc[pub.split_temporal == "test", ["source_file", "row_in_file"]].to_numpy()))
        new = set(map(tuple, B.loc[te_idx, ["source_file", "row_in_file"]].to_numpy()))
        if pub != new:
            raise SystemExit(f"rebuilt test rows differ from {a.membership}: {len(pub ^ new)} rows")
        print("test rows match", a.membership, flush=True)
    ov = overlap(B, XB, tr_idx, te_idx)
    if ov["eight_class"]["test_rows_with_same_vector_and_label_in_training"]:
        print("WARNING: test rows share vector and label with training rows; deduplication did not hold", flush=True)
    json.dump(ov, open(os.path.join(a.out, "cic_overlap.json"), "w"), indent=2)
    print("overlap", json.dumps(ov), flush=True)
    if a.overlap_only:
        return
    res["C_dedup_noInbound_temporal"] = {"n": int(len(B)),
                                         "train_test_time_ranges": {lab: [str(B.loc[np.intersect1d(tr_idx, g.index), "ts"].max()),
                                                                          str(B.loc[np.intersect1d(te_idx, g.index), "ts"].min())]
                                                                    for lab, g in B.groupby("Label")},
                                         **evaluate(XB.loc[tr_idx], XB.loc[te_idx], yB[tr_idx], yB[te_idx], names)}
    res["C_dedup_noInbound_temporal"]["overlap"] = ov
    print("C", json.dumps(res["C_dedup_noInbound_temporal"]["binary"]), res["C_dedup_noInbound_temporal"]["multiclass"]["accuracy"], flush=True)

    # split membership for the evaluation-only artifact (row = public file + row index)
    memb = pd.DataFrame({"source_file": B["source_file"], "row_in_file": B["row_in_file"], "label": yB,
                         "split_random": np.where(np.isin(np.arange(len(B)), i_te), "test", "train"),
                         "split_temporal": np.where(np.isin(np.arange(len(B)), te_idx), "test", "train")})
    memb.to_csv(os.path.join(a.out, "cic_split_membership.csv"), index=False)
    # ---- (D) effect of the Inbound artifact alone: (B) split with Inbound kept
    XBi, _ = feats(B, drop_inbound=False)
    res["D_dedup_withInbound_random"] = evaluate(XBi.iloc[i_tr], XBi.iloc[i_te], yB[i_tr], yB[i_te], names)
    res["classes"] = names
    json.dump(res, open(os.path.join(a.out, "cic_results.json"), "w"), indent=2, default=str)
    print(json.dumps({k: (v["binary"], v["multiclass"]["accuracy"], v["multiclass"]["macro_f1"])
                      for k, v in res.items() if isinstance(v, dict) and "binary" in v}, indent=1, default=str))


if __name__ == "__main__":
    main()
