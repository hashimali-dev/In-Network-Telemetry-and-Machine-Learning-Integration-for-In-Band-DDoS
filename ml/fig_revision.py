"""Figures of the revised manuscript, drawn at their printed size (one IJIES
column = 8.2 cm) so that every label is at least 7 pt when printed.

Confusion matrices: the number in each cell is the raw count; the cell colour
is the row-normalised fraction (recall of the true class), shown by the colour
bar. Run from the project root:  python ml/fig_revision.py
"""
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

OUT = "build/v3/figures"
EV = "build/v3/eval"
CL = "build/v3/closed_loop"
CM = 1 / 2.54
COL = 8.2 * CM
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7.5, "axes.titlesize": 8,
                     "axes.labelsize": 7.5, "xtick.labelsize": 7, "ytick.labelsize": 7,
                     "legend.fontsize": 6.8, "axes.spines.top": False, "axes.spines.right": False,
                     "savefig.dpi": 400})
BLUE, ORANGE, GREEN, RED, GREY = "#2b6cb0", "#dd6b20", "#2f855a", "#c53030", "#718096"


def confusion(ax, cm, labels, title, fs=7.5, comma=True):
    cm = np.asarray(cm, float)
    rown = cm / np.clip(cm.sum(1, keepdims=True), 1, None)
    im = ax.imshow(rown, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels)), labels, rotation=30 if len(labels) > 2 else 0,
                  ha="right" if len(labels) > 2 else "center")
    ax.set_yticks(range(len(labels)), labels)
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{int(cm[i, j]):,}" if comma else f"{int(cm[i, j])}", ha="center", va="center", fontsize=fs,
                    color="white" if rown[i, j] > 0.55 else "black")
    ax.set_xlabel("Predicted class")
    ax.set_ylabel("True class")
    ax.set_title(title)
    for s in ("top", "right", "left", "bottom"):
        ax.spines[s].set_visible(False)
    return im


def cbar(fig, im, ax):
    c = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.03)
    c.set_label("row-normalised fraction (recall)", fontsize=6.5)
    c.ax.tick_params(labelsize=6.5)


def fig2_fig3():
    s1 = json.load(open(f"{EV}/stage1_results.json"))
    p = s1["loro"]["INT_all11"]["pooled"]
    cm = [[p["tn"], p["fp"]], [p["fn"], p["tp"]]]
    fig, ax = plt.subplots(figsize=(COL, 6.0 * CM))
    im = confusion(ax, cm, ["benign", "attack"], "Stage 1 RF, held-out runs (n = 2,749 windows)", fs=8.5)
    cbar(fig, im, ax)
    fig.tight_layout()
    fig.savefig(f"{OUT}/fig2_stage1_loro.png")
    plt.close(fig)

    s2 = json.load(open(f"{EV}/stage2_results.json"))
    cm2 = np.sum([s2["folds"][k]["confusion"] for k in s2["folds"] if k != "SHIFT"], axis=0)
    fig, ax = plt.subplots(figsize=(COL, 7.0 * CM))
    im = confusion(ax, cm2, ["benign", "SYN flood", "UDP flood", "UDP refl."],
                   f"Stage 2 Bi-LSTM, held-out runs (n = {int(cm2.sum()):,})")
    cbar(fig, im, ax)
    fig.tight_layout()
    fig.savefig(f"{OUT}/fig3_stage2_loro.png")
    plt.close(fig)


def fig4():
    runs = pd.read_csv(f"{CL}/closed_loop_runs.csv")
    fig, axs = plt.subplots(2, 1, figsize=(COL, 11.5 * CM), gridspec_kw={"height_ratios": [1, 1.05]})
    # (a) attack packets at the victim around the rule write, two typical runs
    ax = axs[0]
    for pol, c in (("gate", BLUE), ("cascade", ORANGE)):
        sel = runs[(runs.harness == "namespaces") & (runs.policy == pol) & (runs.kind == "syn") & (runs.pps == 2500)]
        if sel.empty:
            continue
        rid = sel.iloc[0]["run"]
        ev = json.load(open(f"{CL}/{rid}_events.json"))
        m = [x for x in ev["mitigations"] if x["src"] == "10.0.1.3"][0]
        vt = np.array([float(x) for x in open(f"{CL}/{rid}_victim.txt").read().split()])
        onset = vt.min()
        rel = vt - onset
        bins = np.arange(0, 1.0001, 0.025)
        h, _ = np.histogram(rel, bins)
        ax.step(bins[:-1], h / 0.025, where="post", color=c, lw=1.0, label=f"{pol} (run {rid})")
        ax.axvline(m["t_rule_done_epoch"] - onset, color=c, ls="--", lw=0.9)
    ax.set_xlim(0, 1.0)
    ax.set_xlabel("time since the first attack packet at the victim (s)")
    ax.set_ylabel("attack packets/s\nat the victim")
    ax.plot([], [], color="black", ls="--", lw=0.9, label="end of rule write")
    ax.set_title("(a) SYN flood, 2,500 pps (25 ms bins)", fontsize=7.3)
    ax.legend(frameon=False, loc="center left", bbox_to_anchor=(0.5, 0.6))
    # (b) per-run onset-to-decision and suppression, by harness and policy
    ax = axs[1]
    groups = [("namespaces", "gate"), ("namespaces", "cascade"), ("mininet", "gate"), ("mininet", "cascade")]
    rng = np.random.default_rng(0)
    for gi, (h_, p_) in enumerate(groups):
        g = runs[(runs.harness == h_) & (runs.policy == p_)]
        for col, off, mk, c in (("onset_to_decision_s", -0.17, "o", BLUE), ("suppression_s", 0.17, "s", RED)):
            y = g[col].dropna().to_numpy()
            x = gi + off + rng.uniform(-0.06, 0.06, len(y))
            ax.scatter(x, y, s=9, marker=mk, color=c, alpha=0.8, lw=0,
                       label=({"onset_to_decision_s": "first attack packet → start of rule write",
                               "suppression_s": "end of rule write → last attack packet"}[col] if gi == 0 else None))
            if len(y):
                ax.hlines(np.median(y), gi + off - 0.13, gi + off + 0.13, color="black", lw=1.1)
    ax.set_xticks(range(4), ["NS\ngate", "NS\ncascade", "MN\ngate", "MN\ncascade"])
    ax.set_ylabel("seconds")
    ax.set_title("(b) all runs; bar = median", fontsize=7.3, pad=26)
    ax.legend(frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=1, fontsize=6.4,
              handletextpad=0.2, columnspacing=1.0, borderaxespad=0.1)
    fig.tight_layout()
    fig.savefig(f"{OUT}/fig4_closed_loop.png")
    plt.close(fig)


def fig5():
    r = json.load(open(f"{EV}/cic_results.json"))
    c = r["C_dedup_noInbound_temporal"]["multiclass"]["confusion"]
    names = [n.replace("NETBIOS", "NetBIOS").replace("PORTMAP", "Portmap").replace("UDPLAG", "UDPLag")
             .replace("BENIGN", "benign") for n in r["classes"]]
    fig, ax = plt.subplots(figsize=(COL, 7.4 * CM))
    im = confusion(ax, c, names, "CICDDoS2019, deduplicated, class-wise temporal split", fs=5.6, comma=False)
    cbar(fig, im, ax)
    fig.tight_layout()
    fig.savefig(f"{OUT}/fig5_cic_confusion.png")
    plt.close(fig)


def fig6_fig7():
    fig, ax = plt.subplots(figsize=(COL, 5.8 * CM))
    pl = np.array([64, 128, 256, 512, 1024, 1472])
    for hops, c in ((1, BLUE), (3, ORANGE), (6, RED)):
        add = 6 + 21 * hops
        ax.plot(pl, 100 * add / (34 + pl), "o-", color=c, ms=3, lw=1.1, label=f"{hops} hop{'s' if hops > 1 else ''} ({add} B)")
        ax.plot(pl, 100 * add / pl, ":", color=c, lw=1.1)
    ax.set_xlabel("L3 payload size (bytes)")
    ax.set_ylabel("INT bytes added (%)")
    ax.set_yscale("log")
    ax.set_title("solid: % of frame (payload + 34 B); dotted: % of payload", fontsize=6.6)
    ax.legend(frameon=False, loc="upper right")
    ax.grid(alpha=0.3, which="both")
    fig.tight_layout()
    fig.savefig(f"{OUT}/fig6_overhead.png")
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(COL, 5.0 * CM))
    mean, p95 = [4.62, 6.97], [4.98, 7.94]
    x = np.arange(2)
    ax.bar(x - 0.18, mean, 0.36, label="mean", color=BLUE)
    ax.bar(x + 0.18, p95, 0.36, label="p95", color=GREY)
    for i in range(2):
        ax.text(i - 0.18, mean[i] + 0.12, f"{mean[i]:.2f}", ha="center", fontsize=7)
        ax.text(i + 0.18, p95[i] + 0.12, f"{p95[i]:.2f}", ha="center", fontsize=7)
    ax.set_xticks(x, ["INT off", "INT on"])
    ax.set_ylabel("request latency (ms)")
    ax.set_ylim(0, 9.2)
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(f"{OUT}/fig7_latency.png")
    plt.close(fig)


def appendix():
    # A1: cascade on the synthetic hold-out; the matrix is fully determined by
    # the stored per-class precision/recall/support (15 SYN->UDP, 2 slow->benign)
    cm = [[3000, 0, 0, 0], [0, 735, 15, 0], [0, 0, 750, 0], [2, 0, 0, 748]]
    fig, ax = plt.subplots(figsize=(COL, 6.8 * CM))
    im = confusion(ax, cm, ["benign", "SYN flood", "UDP flood", "slow rate"],
                   "Synthetic data: RF + MLP cascade, n = 5,250")
    cbar(fig, im, ax)
    fig.tight_layout()
    fig.savefig(f"{OUT}/figA1_cascade_synthetic.png")
    plt.close(fig)
    # A5: RF on the CICDDoS2019 subset (binary), from the stored per-class rates
    cm = [[990, 10], [110, 3890]]
    fig, ax = plt.subplots(figsize=(COL, 5.6 * CM))
    im = confusion(ax, cm, ["benign", "attack"], "CICDDoS2019 subset (RF, binary), n = 5,000", fs=8.5)
    cbar(fig, im, ax)
    fig.tight_layout()
    fig.savefig(f"{OUT}/figA5_cic_subset.png")
    plt.close(fig)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    import sys
    which = sys.argv[1:] or ["2", "4", "5", "6", "A"]
    if "2" in which:
        fig2_fig3()
    if "4" in which:
        fig4()
    if "5" in which:
        fig5()
    if "6" in which:
        fig6_fig7()
    if "A" in which:
        appendix()
    print("figures ->", OUT, sorted(os.listdir(OUT)))
