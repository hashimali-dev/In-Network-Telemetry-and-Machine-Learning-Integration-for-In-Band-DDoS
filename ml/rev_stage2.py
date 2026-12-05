"""Stage-2 evaluation of the revision: leave-one-run-out Bi-LSTM attack-type
classification on non-overlapping flow sequences, a non-recurrent single-stage
baseline (RandomForest on per-sequence summary statistics), and a shift test.

Fixed protocol (no model selection): Bi-LSTM(64) -> LSTM(32) -> Dense(32) ->
softmax, Adam, batch 32, 20 epochs, final-epoch weights (no checkpoint
selection, no early stopping), 15% of the training runs' sequences held aside
only to monitor the loss. Per-channel standardisation is fitted on the
training runs only. Training and test sequences use stride 30 (no report is
shared by two sequences); test sequences come only from the held-out run.

    python3 ml/rev_stage2.py --out build/v3/eval
"""
import argparse
import json
import os
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score

import rev_data as D


def build_model(n_cls):
    import tensorflow as tf
    from tensorflow.keras import layers, models
    m = models.Sequential([
        layers.Input(shape=(30, 5)),
        layers.Bidirectional(layers.LSTM(64, return_sequences=True)),
        layers.LSTM(32),
        layers.Dense(32, activation="relu"),
        layers.Dense(n_cls, activation="softmax"),
    ])
    m.compile(optimizer=tf.keras.optimizers.Adam(), loss="sparse_categorical_crossentropy",
              metrics=["accuracy"])
    return m


def metrics(y, p):
    cm = confusion_matrix(y, p, labels=list(range(len(D.TYPES))))
    rec = {D.TYPES[i]: (cm[i, i] / cm[i].sum() if cm[i].sum() else float("nan")) for i in range(len(D.TYPES))}
    return {"n": int(len(y)), "accuracy": float((y == p).mean()),
            "macro_f1": float(f1_score(y, p, average="macro", labels=list(range(len(D.TYPES))), zero_division=0)),
            "recall": rec, "confusion": cm.tolist(),
            "support": {D.TYPES[i]: int(cm[i].sum()) for i in range(len(D.TYPES))}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build/v3/eval")
    ap.add_argument("--epochs", type=int, default=20)
    ap.add_argument("--folds", default=",".join(D.STANDARD_RUNS + ["SHIFT"]))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    import tensorflow as tf
    runs = D.STANDARD_RUNS + D.SHIFT_RUNS
    seqs = {}
    for r in runs:
        raw = D.load_raw(r)
        X, y, meta = D.flow_sequences(raw, 30, 30)
        seqs[r] = (X, np.array([D.TYPES.index(c) for c in y], int), meta)
        print(r, "sequences", X.shape, np.bincount(seqs[r][1], minlength=4), flush=True)
    path = os.path.join(a.out, "stage2_results.json")
    res = json.load(open(path)) if os.path.exists(path) else {"folds": {}, "baseline_rf": {}}
    res["counts"] = {r: {D.TYPES[i]: int((seqs[r][1] == i).sum()) for i in range(4)} for r in runs}
    for fold in a.folds.split(","):
        held = D.SHIFT_RUNS if fold == "SHIFT" else [fold]
        train_runs = [r for r in D.STANDARD_RUNS if r not in held]
        Xtr = np.concatenate([seqs[r][0] for r in train_runs])
        ytr = np.concatenate([seqs[r][1] for r in train_runs])
        Xte = np.concatenate([seqs[r][0] for r in held])
        yte = np.concatenate([seqs[r][1] for r in held])
        mu = Xtr.reshape(-1, 5).mean(0)
        sd = Xtr.reshape(-1, 5).std(0) + 1e-6
        rng = np.random.default_rng(0)
        perm = rng.permutation(len(Xtr))
        Xtr_s, ytr_s = (Xtr[perm] - mu) / sd, ytr[perm]
        tf.keras.utils.set_random_seed(0)
        m = build_model(4)
        t0 = time.time()
        h = m.fit(Xtr_s, ytr_s, validation_split=0.15, epochs=a.epochs, batch_size=32, verbose=0)
        train_s = time.time() - t0
        pr = m.predict((Xte - mu) / sd, verbose=0)
        p = pr.argmax(1)
        # inference cost: one sequence per call (as escalated in the loop) and batched
        x1 = ((Xte[:1] - mu) / sd).astype("float32")
        m(x1)
        t1 = time.perf_counter()
        for _ in range(200):
            m(x1, training=False)
        per_call_ms = (time.perf_counter() - t1) / 200 * 1000
        t1 = time.perf_counter()
        m.predict((Xte - mu) / sd, batch_size=256, verbose=0)
        batched_us = (time.perf_counter() - t1) / max(1, len(Xte)) * 1e6
        key = "SHIFT" if fold == "SHIFT" else fold
        meta = pd.concat([seqs[r][2].assign(run=r) for r in held], ignore_index=True)
        pd.DataFrame({"run": meta["run"], "src_role": meta["src"].map(D.role), "dst_role": meta["dst"].map(D.role),
                      "proto": meta["proto"], "win_first": meta["win_first"], "win_last": meta["win_last"],
                      "y_true": [D.TYPES[i] for i in yte], "y_pred": [D.TYPES[i] for i in p],
                      "p_max": pr.max(1).round(4)}).to_csv(os.path.join(a.out, f"stage2_predictions_{key}.csv"), index=False)
        res["folds"][key] = {**metrics(yte, p), "train_runs": train_runs, "n_train": int(len(Xtr)),
                             "n_train_by_class": {D.TYPES[i]: int((ytr == i).sum()) for i in range(4)},
                             "train_seconds": round(train_s, 1),
                             "final_train_loss": float(h.history["loss"][-1]),
                             "final_val_loss": float(h.history["val_loss"][-1]),
                             "per_call_ms_single_sequence": round(per_call_ms, 3),
                             "batched_us_per_sequence_bs256": round(batched_us, 2)}
        m.save(os.path.join(a.out, f"stage2_fold_{key}.keras"))
        np.savez(os.path.join(a.out, f"stage2_scaler_{key}.npz"), mu=mu, sd=sd)
        # non-recurrent baseline on the same sequences
        rf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=8)
        rf.fit(D.seq_summary(Xtr), ytr)
        pb = rf.predict(D.seq_summary(Xte))
        res["baseline_rf"][key] = metrics(yte, pb)
        joblib.dump(rf, os.path.join(a.out, f"stage2_rfbase_{key}.pkl"))
        print(key, "BiLSTM acc %.4f mF1 %.4f | RF-summary acc %.4f mF1 %.4f | train %.0fs" % (
            res["folds"][key]["accuracy"], res["folds"][key]["macro_f1"],
            res["baseline_rf"][key]["accuracy"], res["baseline_rf"][key]["macro_f1"], train_s), flush=True)
        json.dump(res, open(path, "w"), indent=2)
    std = [k for k in res["folds"] if k != "SHIFT"]
    for name, src in (("bilstm", res["folds"]), ("baseline_rf", res["baseline_rf"])):
        acc = [src[k]["accuracy"] for k in std]
        f1 = [src[k]["macro_f1"] for k in std]
        res.setdefault("summary", {})[name] = {
            "accuracy_mean": float(np.mean(acc)), "accuracy_sd": float(np.std(acc, ddof=1)) if len(acc) > 1 else 0.0,
            "macro_f1_mean": float(np.mean(f1)), "macro_f1_sd": float(np.std(f1, ddof=1)) if len(f1) > 1 else 0.0,
            "pooled_confusion": np.sum([src[k]["confusion"] for k in std], axis=0).tolist()}
    json.dump(res, open(path, "w"), indent=2)
    print(json.dumps(res["summary"], indent=1))


if __name__ == "__main__":
    main()
