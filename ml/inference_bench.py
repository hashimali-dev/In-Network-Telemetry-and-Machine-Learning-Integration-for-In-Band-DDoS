"""Measure stage-1 inference cost: per-sample latency and model footprint."""
import json
import os
import time

import joblib
import numpy as np

FEATURES = 11


def main():
    d = os.environ.get("MODEL", "build/v2/results_live")
    clf = joblib.load(os.path.join(d, "rf_fast.pkl"))
    clf.n_jobs = 1   # single-sample serving: avoid thread-pool overhead per call
    scaler = joblib.load(os.path.join(d, "scaler_fast.pkl"))
    rng = np.random.default_rng(0)
    X = rng.random((2000, FEATURES)).astype(float)
    Xs = scaler.transform(X)

    clf.predict(Xs[:10])                       # warm up
    # single-sample latency (as served in the live loop: one window at a time)
    t = time.perf_counter()
    for i in range(2000):
        clf.predict(Xs[i:i + 1])
    per = (time.perf_counter() - t) / 2000 * 1e6

    t = time.perf_counter()
    clf.predict(Xs)                            # batched
    batch = (time.perf_counter() - t) / 2000 * 1e6

    size_kb = os.path.getsize(os.path.join(d, "rf_fast.pkl")) / 1024
    out = {"single_sample_us": round(per, 2), "batched_us_per_sample": round(batch, 2),
           "model_kb": round(size_kb, 1), "n_estimators": clf.n_estimators,
           "max_depth": clf.max_depth}
    print(json.dumps(out, indent=2))
    json.dump(out, open(os.path.join(d, "inference_bench.json"), "w"), indent=2)


if __name__ == "__main__":
    main()
