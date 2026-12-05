"""Publication-quality figures from the live-testbed results."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUT = "build/v2/figures"
os.makedirs(OUT, exist_ok=True)
plt.rcParams.update({"font.size": 11, "font.family": "DejaVu Sans",
                     "axes.spic" if False else "axes.spines.top": False,
                     "axes.spines.right": False, "figure.dpi": 150})
BLUE, RED, GREY = "#2b6cb0", "#c0392b", "#7f8c8d"


def confusion(path, cm, labels, title):
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(labels)), labels, rotation=20, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    thr = np.max(cm) / 2
    for i in range(len(labels)):
        for j in range(len(labels)):
            ax.text(j, i, f"{cm[i][j]}", ha="center", va="center",
                    color="white" if cm[i][j] > thr else "black", fontsize=11)
    ax.set_xlabel("Predicted"); ax.set_ylabel("True"); ax.set_title(title)
    fig.tight_layout(); fig.savefig(path, bbox_inches="tight"); plt.close(fig)


# 1. stage-1 RF confusion
fm = json.load(open("build/v2/results_large/fast_metrics.json"))
confusion(f"{OUT}/fig_rf_confusion.png", fm["confusion_matrix"], ["benign", "attack"],
          f"Stage-1 RandomForest (acc {fm['report']['accuracy']:.2f})")

# 2. stage-2 Bi-LSTM confusion
lm = json.load(open("build/v2/results_large/lstm_metrics.json"))
confusion(f"{OUT}/fig_lstm_confusion.png", lm["confusion_matrix"], lm["classes"],
          f"Stage-2 Bi-LSTM (acc {lm['test_accuracy']:.3f})")

# 3. INT byte overhead vs payload, per hop count
fig, ax = plt.subplots(figsize=(5.2, 3.6))
payloads = np.array([64, 128, 256, 512, 1024, 1472])
for hops, c in [(1, BLUE), (3, "#e67e22"), (6, RED)]:
    base = 14 + 20 + payloads
    ov = 100 * (6 + 21 * hops) / base
    ax.plot(payloads, ov, "o-", color=c, label=f"{hops} hop(s)")
ax.set_xlabel("L3 payload size (bytes)"); ax.set_ylabel("INT overhead (%)")
ax.set_title("INT header overhead (6 B + 21 B/hop)"); ax.legend(); ax.grid(alpha=0.3)
fig.tight_layout(); fig.savefig(f"{OUT}/fig_int_overhead.png", bbox_inches="tight"); plt.close(fig)

# 4. request latency INT ON vs OFF
fig, ax = plt.subplots(figsize=(4.6, 3.6))
groups = ["INT OFF", "INT ON"]
mean = [4.62, 6.97]; p95 = [4.98, 7.94]
x = np.arange(2)
ax.bar(x - 0.18, mean, 0.36, label="mean", color=BLUE)
ax.bar(x + 0.18, p95, 0.36, label="p95", color=GREY)
for i, (m, p) in enumerate(zip(mean, p95)):
    ax.text(i - 0.18, m + 0.1, f"{m}", ha="center", fontsize=9)
    ax.text(i + 0.18, p + 0.1, f"{p}", ha="center", fontsize=9)
ax.set_xticks(x, groups); ax.set_ylabel("request latency (ms)")
ax.set_title("End-to-end latency, 3 software hops"); ax.legend()
fig.tight_layout(); fig.savefig(f"{OUT}/fig_latency.png", bbox_inches="tight"); plt.close(fig)

# 5. closed-loop timeline: attack packets reaching the victim, around the block
ev = json.load(open("build/v2/events.json"))
atk = [m for m in ev["mitigations"] if m["src"] == "10.0.1.3"]
vt = sorted(float(x) for x in open("build/v2/victim_trace.txt").read().split())
fig, ax = plt.subplots(figsize=(5.6, 3.4))
if atk and vt:
    tb = atk[0]["t_detect_epoch"]
    rel = [t - tb for t in vt]
    bins = np.arange(min(rel) - 0.25, max(rel) + 0.5, 0.25)
    ax.hist(rel, bins=bins, color=RED, alpha=0.85)
    ax.axvline(0, color="black", lw=1.5)
    ax.text(0.05, ax.get_ylim()[1] * 0.9, "P4Runtime drop rule installed", fontsize=9)
    ax.set_xlabel("time relative to mitigation (s)")
    ax.set_ylabel("attack packets reaching victim")
    ax.set_title(f"Closed loop: detect {atk[0]['t_detect_since_start']-5.0:.2f}s, "
                 f"install {atk[0]['install_ms']}ms")
fig.tight_layout(); fig.savefig(f"{OUT}/fig_closed_loop.png", bbox_inches="tight"); plt.close(fig)

print("figures written to", OUT)
for f in sorted(os.listdir(OUT)):
    print("  ", f)
