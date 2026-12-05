"""Stage-1 evaluation of the revision: grouped (leave-one-run-out) splits,
matched non-INT monitors, a threshold detector, a single-stage multi-class
model, a shift test, and feature attribution on held-out runs.

No model selection is performed: every model uses the hyper-parameters fixed
in the first version (RandomForest, 100 trees, depth 12, seed 42). The scaler
is fitted on the training runs only (it has no effect on tree models). The
threshold detector's single threshold is chosen on the training runs only.

    python3 ml/rev_stage1.py --out build/v3/eval
"""
import argparse
import json
import os

import joblib
import numpy as np
import pandas as pd
from scipy.stats import beta
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import balanced_accuracy_score, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

import rev_data as D


def cp_interval(k, n, a=0.05):
    lo = 0.0 if k == 0 else beta.ppf(a / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(1 - a / 2, k + 1, n - k)
    return float(lo), float(hi)


def binm(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    n = tn + fp + fn + tp
    return {"n": int(n), "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
            "accuracy": (tn + tp) / n if n else float("nan"),
            "benign_fpr": fp / (fp + tn) if fp + tn else float("nan"),
            "attack_recall": tp / (tp + fn) if tp + fn else float("nan"),
            "balanced_acc": balanced_accuracy_score(y, p) if len(set(y)) > 1 else float("nan"),
            "macro_f1": f1_score(y, p, average="macro", labels=[0, 1], zero_division=0)}


def rf():
    return RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=8)


def fit_predict(Xtr, ytr, Xte):
    sc = StandardScaler().fit(Xtr)
    m = rf().fit(sc.transform(Xtr), ytr)
    return m, sc, m.predict(sc.transform(Xte)), m.predict_proba(sc.transform(Xte))


def youden_threshold(x, y):
    cand = np.unique(x)
    best, thr = -1, cand[0]
    for c in cand:
        p = (x >= c).astype(int)
        tpr = p[y == 1].mean() if (y == 1).any() else 0
        fpr = p[y == 0].mean() if (y == 0).any() else 0
        if tpr - fpr > best:
            best, thr = tpr - fpr, c
    return float(thr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build/v3/eval")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    runs = D.STANDARD_RUNS + D.SHIFT_RUNS
    data = D.load_all(runs)
    res = {"runs": {}, "old_protocol": {}, "loro": {}, "shift": {}, "importance": {}}

    # -------- monitors' feature tables on identical eligible windows
    tabs = {}
    for r in runs:
        w = data[r]["win"].copy()
        raw = data[r]["raw"]
        hm = D.header_features(raw, w, 1)
        sf = D.header_features(raw, w, 16, seed=7)
        for c in hm.columns:
            w["hm_" + c] = hm[c]
            w["sf_" + c] = sf[c]
        # sanity: header features rebuilt offline must equal the online ones
        dev = {c: float(np.nanmax(np.abs(w[c] - w["hm_" + c]))) for c in D.HDR5}
        mism = int((w["n_reports"] != w["n_raw"]).sum())
        res["runs"][r] = {"windows": int(len(w)), "reports": int(len(raw)),
                          "attack_windows": int(w["y"].sum()), "benign_windows": int((w["y"] == 0).sum()),
                          "windows_by_type": w["y_type"].value_counts().to_dict(),
                          "windows_by_role": w["dst_role"].value_counts().to_dict(),
                          "label_changed_vs_schedule": int((w["y"] != w["y_sched"]).sum()),
                          "mixed_composition_windows": int(((w["frac_attack"] > 0) & (w["frac_attack"] < 1)).sum()),
                          "offline_rebuild_max_abs_dev": dev, "n_reports_mismatch": mism}
        tabs[r] = w
    monitors = {
        "INT_all11": D.FEATURES,
        "INT_only6": D.INT_ONLY,
        "header5_noINT": D.HDR5,
        "header_mirror7_noINT": ["hm_" + c for c in D.HDR_MIRROR],
        "sflow_1in16_noINT": ["sf_" + c for c in D.HDR_MIRROR],
    }

    # -------- the first version's protocol, reproduced on R0 for reference
    w0 = tabs["R0"]
    old = w0[w0["sched_label"].isin(["benign", "syn_flood", "udp_flood", "udp_reflect", "mixed"])]
    idx_tr, idx_te = train_test_split(np.arange(len(old)), test_size=0.3, random_state=42,
                                      stratify=old["y_sched"])
    for lab in ("y_sched", "y"):
        _, _, p, _ = fit_predict(old.iloc[idx_tr][D.FEATURES].to_numpy(float), old.iloc[idx_tr][lab].to_numpy(),
                                 old.iloc[idx_te][D.FEATURES].to_numpy(float))
        res["old_protocol"][lab] = binm(old.iloc[idx_te][lab].to_numpy(), p)

    # -------- leave-one-run-out over the standard runs
    preds = []
    for name, cols in monitors.items():
        per = {}
        for held in D.STANDARD_RUNS:
            tr = pd.concat([tabs[r] for r in D.STANDARD_RUNS if r != held])
            te = tabs[held]
            m, sc, p, pr = fit_predict(tr[cols].to_numpy(float), tr["y"].to_numpy(), te[cols].to_numpy(float))
            per[held] = binm(te["y"].to_numpy(), p)
            if name == "INT_all11":
                joblib.dump({"rf": m, "scaler": sc, "features": cols},
                            os.path.join(a.out, f"stage1_fold_{held}.pkl"))
                for i, (_, row) in enumerate(te.iterrows()):
                    preds.append({"run": held, "win": int(row["win"]), "dst_role": row["dst_role"],
                                  "y_true": int(row["y"]), "y_pred": int(p[i]),
                                  "p_attack": round(float(pr[i, 1]), 4)})
        res["loro"][name] = summarise(per)
    # threshold detector on the packet (report) rate
    per = {}
    for held in D.STANDARD_RUNS:
        tr = pd.concat([tabs[r] for r in D.STANDARD_RUNS if r != held])
        thr = youden_threshold(tr["pkt_rate_pps"].to_numpy(), tr["y"].to_numpy())
        te = tabs[held]
        per[held] = binm(te["y"].to_numpy(), (te["pkt_rate_pps"].to_numpy() >= thr).astype(int))
        per[held]["threshold_rps"] = thr
    res["loro"]["threshold_rate"] = summarise(per)
    pd.DataFrame(preds).to_csv(os.path.join(a.out, "stage1_loro_predictions.csv"), index=False)

    # -------- single-stage multi-class window model (type), leave-one-run-out
    per = {}
    for held in D.STANDARD_RUNS:
        tr = pd.concat([tabs[r] for r in D.STANDARD_RUNS if r != held])
        te = tabs[held]
        m = rf().fit(tr[D.FEATURES].to_numpy(float), tr["y_type"].to_numpy())
        joblib.dump(m, os.path.join(a.out, f"single_stage_fold_{held}.pkl"))
        p = m.predict(te[D.FEATURES].to_numpy(float))
        yt = te["y_type"].to_numpy()
        per[held] = {"n": int(len(yt)), "accuracy": float((p == yt).mean()),
                     "macro_f1": f1_score(yt, p, average="macro", labels=D.TYPES, zero_division=0),
                     "binary_from_type": binm((yt != "benign").astype(int), (p != "benign").astype(int))}
    res["loro"]["single_stage_type_RF"] = {
        "per_run": per,
        "accuracy_mean": float(np.mean([v["accuracy"] for v in per.values()])),
        "accuracy_sd": float(np.std([v["accuracy"] for v in per.values()], ddof=1)),
        "macro_f1_mean": float(np.mean([v["macro_f1"] for v in per.values()])),
        "macro_f1_sd": float(np.std([v["macro_f1"] for v in per.values()], ddof=1))}

    # -------- shift test: train on all standard runs, test on the unseen load mix
    tr = pd.concat([tabs[r] for r in D.STANDARD_RUNS])
    for s in D.SHIFT_RUNS:
        te = tabs[s]
        out = {}
        for name, cols in monitors.items():
            m, sc, p, _ = fit_predict(tr[cols].to_numpy(float), tr["y"].to_numpy(), te[cols].to_numpy(float))
            out[name] = binm(te["y"].to_numpy(), p)
            if name == "INT_all11":
                joblib.dump({"rf": m, "scaler": sc, "features": cols}, os.path.join(a.out, "stage1_all_standard.pkl"))
                by = te.assign(p=p).groupby("dst_role")
                out["INT_all11_by_role"] = {k: binm(g["y"].to_numpy(), g["p"].to_numpy()) for k, g in by}
        thr = youden_threshold(tr["pkt_rate_pps"].to_numpy(), tr["y"].to_numpy())
        out["threshold_rate"] = binm(te["y"].to_numpy(), (te["pkt_rate_pps"].to_numpy() >= thr).astype(int))
        out["threshold_rate"]["threshold_rps"] = thr
        # ablation of INT feature groups under the shift (which INT features carry the robustness)
        abl = {"header5+ts_gaps": D.HDR5 + ["ts_gap_mean_ms", "ts_gap_var"],
               "header5+hop_wait": D.HDR5 + ["hop_wait_time_ms"],
               "header5+queue": D.HDR5 + ["queue_len", "queue_delta"],
               "all-minus-ts_gaps": [x for x in D.FEATURES if x not in ("ts_gap_mean_ms", "ts_gap_var")],
               "all-minus-hop_wait": [x for x in D.FEATURES if x != "hop_wait_time_ms"]}
        out["ablation"] = {}
        for name, cols in abl.items():
            _, _, p, _ = fit_predict(tr[cols].to_numpy(float), tr["y"].to_numpy(), te[cols].to_numpy(float))
            out["ablation"][name] = binm(te["y"].to_numpy(), p)
        b = te[te["y"] == 0]
        out["benign_rate_range_S1"] = [float(b["pkt_rate_pps"].min()), float(b["pkt_rate_pps"].max())]
        out["benign_rate_max_train_victim"] = float(tr[(tr["y"] == 0) & (tr["dst_role"] == "victim")]["pkt_rate_pps"].max())
        res["shift"][s] = out

    # -------- attribution on held-out runs: Gini, permutation, SHAP ranks
    imp = {"gini": {}, "permutation": {}, "shap": {}}
    try:
        import shap
    except ImportError:
        shap = None
    for held in D.STANDARD_RUNS:
        f = joblib.load(os.path.join(a.out, f"stage1_fold_{held}.pkl"))
        m, sc = f["rf"], f["scaler"]
        te = tabs[held]
        Xte = sc.transform(te[D.FEATURES].to_numpy(float))
        imp["gini"][held] = dict(zip(D.FEATURES, map(float, m.feature_importances_)))
        pi = permutation_importance(m, Xte, te["y"].to_numpy(), scoring="balanced_accuracy",
                                    n_repeats=20, random_state=0, n_jobs=8)
        imp["permutation"][held] = dict(zip(D.FEATURES, map(float, pi.importances_mean)))
        if shap is not None:
            trw = pd.concat([tabs[r] for r in D.STANDARD_RUNS if r != held])
            bg = sc.transform(trw[D.FEATURES].sample(min(200, len(trw)), random_state=0).to_numpy(float))
            ex = shap.TreeExplainer(m, data=bg, feature_perturbation="interventional")
            sv = ex.shap_values(Xte, check_additivity=False)
            sv = sv[1] if isinstance(sv, list) else (sv[..., 1] if sv.ndim == 3 else sv)
            imp["shap"][held] = dict(zip(D.FEATURES, map(float, np.abs(sv).mean(0))))
    res["importance"] = imp
    res["importance_ranks"] = {k: {h: rank(v) for h, v in d.items()} for k, d in imp.items()}

    json.dump(res, open(os.path.join(a.out, "stage1_results.json"), "w"), indent=2, default=float)
    print(json.dumps({"old_protocol": res["old_protocol"],
                      "loro": {k: {kk: vv for kk, vv in v.items() if kk != "per_run"} for k, v in res["loro"].items()},
                      "shift": res["shift"]}, indent=1, default=float))


def rank(d):
    order = sorted(d, key=lambda k: -d[k])
    return {f: order.index(f) + 1 for f in d}


def summarise(per):
    keys = ["accuracy", "benign_fpr", "attack_recall", "balanced_acc", "macro_f1"]
    pooled = {k: sum(v[k] for v in per.values()) for k in ("tn", "fp", "fn", "tp")}
    n = sum(pooled.values())
    pooled["accuracy"] = (pooled["tn"] + pooled["tp"]) / n
    pooled["benign_fpr"] = pooled["fp"] / (pooled["fp"] + pooled["tn"])
    pooled["benign_fpr_ci95"] = cp_interval(pooled["fp"], pooled["fp"] + pooled["tn"])
    pooled["attack_recall"] = pooled["tp"] / (pooled["tp"] + pooled["fn"])
    out = {"per_run": per, "pooled": pooled}
    for k in keys:
        vals = [v[k] for v in per.values()]
        out[k + "_mean"] = float(np.nanmean(vals))
        out[k + "_sd"] = float(np.nanstd(vals, ddof=1))
        out[k + "_min"] = float(np.nanmin(vals))
    return out


if __name__ == "__main__":
    main()
