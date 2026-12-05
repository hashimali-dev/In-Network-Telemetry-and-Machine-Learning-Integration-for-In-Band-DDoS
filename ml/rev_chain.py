"""Full-decision-chain (policy-level) evaluation of the revision.

Replays every held-out run window by window through four mitigation policies
that share the same eligible windows, the same 0.5 s timing and the same
per-source rate guard used by the deployed collector (--min-block-pps 150; a
source is a block candidate only if it sent >= 150 reports/s to the protected
victim in the window):

  rate_only   block every candidate (no learning: the simple detector)
  gate        Stage-1 RF attack verdict on the victim's window, then block
              candidates (this is what the live collector runs)
  cascade     as gate, but each candidate is blocked only if Stage 2 (Bi-LSTM)
              classifies the last 30 reports of its flow as an attack type
              with probability >= 0.85; a candidate with < 30 reports of
              history, or below the threshold, is not blocked in this window
              and is re-examined in the next one
  single      single-stage multi-class RF on the window features; block the
              candidates if the window class is not benign

Window-level final verdicts are scored for all eligible windows (every
destination). Event-level metrics use attack events = bursts of attack-
generator reports (>= 100) to the victim separated by >= 0.7 s; a block list is reset
at the start of every event (equivalent to a rule timeout between events).

    python3 ml/rev_chain.py --eval build/v3/eval
"""
import argparse
import json
import os
import time
from collections import Counter, defaultdict

import joblib
import numpy as np
import pandas as pd

import rev_data as D

MIN_BLOCK_RPS = 150.0
TAU = 0.85


def events_of(raw):
    g = raw[(raw["dst"] == D.VICTIM) & raw["src"].map(D.is_attack_src)].sort_values("t")
    if g.empty:
        return []
    brk = np.r_[True, np.diff(g["t"].to_numpy()) >= 0.7]
    eid = np.cumsum(brk)
    ev = []
    for i, e in g.groupby(eid):
        if len(e) < 100:   # stray packets (e.g. the attacker host's kernel RSTs), not a flood
            continue
        att = e[e["src"] == D.ATTACKER]
        ev.append({"t_on": float(e["t"].iloc[0]), "t_off": float(e["t"].iloc[-1]),
                   "t_on_attacker": float(att["t"].iloc[0]) if len(att) else None,
                   "spoofed": bool((e["src"] != D.ATTACKER).mean() > 0.5),
                   "type": Counter(e["cls"]).most_common(1)[0][0],
                   "n_reports": int(len(e))})
    return ev


def replay(run, w, raw, s1, s2, s2_scaler, single, per_call_ms):
    import tensorflow as tf  # noqa: F401
    feats = w[D.FEATURES].to_numpy(float)
    w = w.copy()
    w["s1"] = s1["rf"].predict(s1["scaler"].transform(feats))
    w["single"] = single.predict(feats)
    mu, sd = s2_scaler["mu"], s2_scaler["sd"]
    raw = raw.sort_values("t", kind="stable")
    flows = {k: g for k, g in raw.groupby(["src", "dst", "proto"], sort=False)}
    fl_t = {k: g["t"].to_numpy() for k, g in flows.items()}
    fl_x = {}
    for k, g in flows.items():
        t = g["t"].to_numpy()
        fl_x[k] = np.column_stack([np.diff(t, prepend=t[0]) * 1000.0, g["qmean"].to_numpy(float),
                                   g["hopwait_ms"].to_numpy(float), g["is_syn"].to_numpy(float),
                                   g["is_ack"].to_numpy(float)])
    cache = {}
    calls = {"n": 0}
    by_pair = defaultdict(list)
    for f in flows:
        by_pair[(f[0], f[1])].append(f)

    def stage2(src, dst, k):
        """Class and probability for the dominant flow src->dst at the close of window k."""
        cand = [(f, int(np.searchsorted(fl_t[f], (k + 1) * D.WIN, side="right"))) for f in by_pair[(src, dst)]]
        if not cand:
            return None
        f, n = max(cand, key=lambda x: x[1])
        if n < 30:
            return None
        key = (f, n)
        if key not in cache:
            x = ((fl_x[f][n - 30:n] - mu) / sd)[None].astype("float32")
            pr = np.asarray(s2(x, training=False))[0]
            calls["n"] += 1
            cache[key] = (int(pr.argmax()), float(pr.max()))
        return cache[key]

    per_src = raw[raw["dst"] == D.VICTIM].groupby(["win", "src"]).size()
    evs = events_of(raw)
    ev_starts = sorted(e["t_on"] for e in evs)
    pol = ["rate_only", "gate", "cascade", "single"]
    blocked = {p: set() for p in pol}
    log = {p: [] for p in pol}
    final = []
    nxt = 0
    for k in sorted(w["win"].unique()):
        t_close = (k + 1) * D.WIN
        while nxt < len(ev_starts) and ev_starts[nxt] <= t_close:
            for p in pol:
                blocked[p] = set()
            nxt += 1
        rows = w[w["win"] == k]
        for _, r in rows.iterrows():
            dom = raw[(raw["win"] == k) & (raw["dst"] == r["dst"])]["src"].value_counts()
            v_cas, unconf = 0, False
            if r["s1"] == 1:
                out = stage2(dom.index[0], r["dst"], k) if len(dom) else None
                if out is None or out[1] < TAU:
                    unconf = True
                else:
                    v_cas = int(out[0] != 0)
            final.append({"run": run, "win": int(k), "dst_role": r["dst_role"], "y": int(r["y"]),
                          "y_type": r["y_type"], "gate": int(r["s1"]), "cascade": v_cas,
                          "cascade_unconfirmed": int(unconf), "single": r["single"]})
            if r["dst"] != D.VICTIM:
                continue
            cands = []
            if k in per_src.index.get_level_values(0):
                for src, c in per_src.loc[k].items():
                    if src != D.VICTIM and c / D.WIN >= MIN_BLOCK_RPS:
                        cands.append(src)
            for src in cands:
                dec = {"rate_only": True, "gate": r["s1"] == 1, "single": r["single"] != "benign"}
                if r["s1"] == 1:
                    out = stage2(src, D.VICTIM, k)
                    dec["cascade"] = out is not None and out[0] != 0 and out[1] >= TAU
                else:
                    dec["cascade"] = False
                for p in pol:
                    if dec[p] and src not in blocked[p]:
                        blocked[p].add(src)
                        log[p].append({"win": int(k), "t": t_close, "src": src, "role": D.role(src)})
    fin = pd.DataFrame(final)
    out = {"events": len(evs), "stage2_calls": calls["n"],
           "stage2_compute_ms": calls["n"] * per_call_ms, "policies": {}}
    for p in pol:
        L = pd.DataFrame(log[p]) if log[p] else pd.DataFrame(columns=["win", "t", "src", "role"])
        false_blocks = L[L["role"].isin(["benign_client", "victim", "other"])]
        ev_res = []
        for e in evs:
            in_ev = L[(L["t"] >= e["t_on"]) & (L["t"] <= e["t_off"] + 1.0)]
            att = in_ev[in_ev["role"] == "attacker"]
            ev_res.append({**e, "blocked_attacker": bool(len(att)),
                           "t_block": float(att["t"].min() - (e["t_on_attacker"] or e["t_on"])) if len(att) else None,
                           "spoofed_sources_blocked": int((in_ev["role"] == "spoofed").sum())})
        E = pd.DataFrame(ev_res)
        ns = E[~E["spoofed"]] if len(E) else E
        out["policies"][p] = {
            "blocks_total": int(len(L)),
            "false_blocks": int(len(false_blocks)),
            "false_block_sources": false_blocks["src"].tolist(),
            "nonspoofed_events": int(len(ns)),
            "nonspoofed_events_mitigated": int(ns["blocked_attacker"].sum()) if len(ns) else 0,
            "time_to_block_s_median": float(ns["t_block"].dropna().median()) if len(ns) and ns["t_block"].notna().any() else None,
            "time_to_block_s_max": float(ns["t_block"].dropna().max()) if len(ns) and ns["t_block"].notna().any() else None,
            "spoofed_events": int(E["spoofed"].sum()) if len(E) else 0,
            "spoofed_source_blocks": int(E["spoofed_sources_blocked"].sum()) if len(E) else 0,
        }
    # window-level verdicts of the whole chain, every eligible window
    for p in ("gate", "cascade"):
        y, v = fin["y"].to_numpy(), fin[p].to_numpy()
        out["policies"][p]["window_level"] = {
            "n": int(len(y)), "tp": int(((y == 1) & (v == 1)).sum()), "fn": int(((y == 1) & (v == 0)).sum()),
            "fp": int(((y == 0) & (v == 1)).sum()), "tn": int(((y == 0) & (v == 0)).sum())}
    out["policies"]["cascade"]["window_level"]["unconfirmed"] = int(fin["cascade_unconfirmed"].sum())
    out["policies"]["cascade"]["window_level"]["unconfirmed_attack"] = int(
        ((fin["cascade_unconfirmed"] == 1) & (fin["y"] == 1)).sum())
    ys, vs = fin["y"].to_numpy(), (fin["single"] != "benign").astype(int).to_numpy()
    out["policies"]["single"]["window_level"] = {
        "n": int(len(ys)), "tp": int(((ys == 1) & (vs == 1)).sum()), "fn": int(((ys == 1) & (vs == 0)).sum()),
        "fp": int(((ys == 0) & (vs == 1)).sum()), "tn": int(((ys == 0) & (vs == 0)).sum()),
        "type_accuracy_on_attack_windows": float((fin.loc[fin["y"] == 1, "single"] == fin.loc[fin["y"] == 1, "y_type"]).mean())}
    return out, fin


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval", default="build/v3/eval")
    a = ap.parse_args()
    import tensorflow as tf
    s2res = json.load(open(os.path.join(a.eval, "stage2_results.json")))
    res, allfin = {}, []
    for held in D.STANDARD_RUNS + D.SHIFT_RUNS:
        raw = D.load_raw(held)
        w = D.load_windows(held, raw)
        if held in D.SHIFT_RUNS:
            s1 = joblib.load(os.path.join(a.eval, "stage1_all_standard.pkl"))
            key = "SHIFT"
            tr = pd.concat([D.load_windows(r, D.load_raw(r)) for r in D.STANDARD_RUNS])
            from sklearn.ensemble import RandomForestClassifier
            single = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=8)
            single.fit(tr[D.FEATURES].to_numpy(float), tr["y_type"].to_numpy())
        else:
            s1 = joblib.load(os.path.join(a.eval, f"stage1_fold_{held}.pkl"))
            key = held
            single = joblib.load(os.path.join(a.eval, f"single_stage_fold_{held}.pkl"))
        s2 = tf.keras.models.load_model(os.path.join(a.eval, f"stage2_fold_{key}.keras"))
        sc = np.load(os.path.join(a.eval, f"stage2_scaler_{key}.npz"))
        t0 = time.time()
        out, fin = replay(held, w, raw, s1, s2, sc, single, s2res["folds"][key]["per_call_ms_single_sequence"])
        out["replay_seconds"] = round(time.time() - t0, 1)
        res[held] = out
        allfin.append(fin)
        print(held, json.dumps({p: {k: v for k, v in d.items() if k not in ("false_block_sources",)}
                                for p, d in out["policies"].items()}), flush=True)
        json.dump(res, open(os.path.join(a.eval, "chain_results.json"), "w"), indent=2, default=float)
    pd.concat(allfin).to_csv(os.path.join(a.eval, "chain_window_verdicts.csv"), index=False)


if __name__ == "__main__":
    main()
