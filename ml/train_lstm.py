"""Stage-2 Bidirectional-LSTM: classify attack TYPE from live INT sequences.

    python3 train_lstm.py --data build/v2/sequences.npz --out build/v2/results_live
"""
import argparse
import json
import os

import numpy as np


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--epochs", type=int, default=25)
    a = p.parse_args()

    import tensorflow as tf
    from tensorflow.keras import layers, models
    tf.random.set_seed(0)
    np.random.seed(0)

    d = np.load(a.data)
    X, y = d["X"].astype("float32"), d["y"].astype("int32")
    # per-feature standardisation over all steps
    mu = X.reshape(-1, X.shape[-1]).mean(0)
    sd = X.reshape(-1, X.shape[-1]).std(0) + 1e-6
    X = (X - mu) / sd

    idx = np.random.permutation(len(X))
    X, y = X[idx], y[idx]
    cut = int(len(X) * 0.7)
    Xtr, Xte, ytr, yte = X[:cut], X[cut:], y[:cut], y[cut:]
    n_classes = int(y.max()) + 1

    model = models.Sequential([
        layers.Input(shape=X.shape[1:]),
        layers.Bidirectional(layers.LSTM(64, return_sequences=True)),
        layers.LSTM(32),
        layers.Dense(32, activation="relu"),
        layers.Dense(n_classes, activation="softmax"),
    ])
    model.compile(optimizer="adam", loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    model.fit(Xtr, ytr, validation_split=0.15, epochs=a.epochs, batch_size=32, verbose=2)

    loss, acc = model.evaluate(Xte, yte, verbose=0)
    pred = model.predict(Xte, verbose=0).argmax(1)
    names = ["benign", "syn_flood", "udp_flood", "udp_reflect"][:n_classes]
    cm = np.zeros((n_classes, n_classes), int)
    for t, pr in zip(yte, pred):
        cm[t, pr] += 1
    print(f"\ntest accuracy: {acc:.4f}")
    print("confusion matrix [rows=true]:", names)
    print(cm)

    os.makedirs(a.out, exist_ok=True)
    model.save(os.path.join(a.out, "lstm_stage2.keras"))
    np.savez(os.path.join(a.out, "lstm_scaler.npz"), mu=mu, sd=sd)
    json.dump({"test_accuracy": float(acc), "confusion_matrix": cm.tolist(),
               "classes": names, "n_train": int(cut), "n_test": int(len(X) - cut),
               "input_shape": list(X.shape[1:])},
              open(os.path.join(a.out, "lstm_metrics.json"), "w"), indent=2)
    print("saved ->", a.out)


if __name__ == "__main__":
    main()
