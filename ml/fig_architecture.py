"""Figure 1 (revised): the implemented INT -> ML -> P4Runtime loop, drawn to be
legible at full text width (17 cm) in the two-column IJIES layout."""
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

OUT = "build/v3/figures/fig1_architecture.png"
CM = 1 / 2.54
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8})
fig = plt.figure(figsize=(17 * CM, 10.2 * CM), dpi=300)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, 170)
ax.set_ylim(0, 102)
ax.axis("off")

C = {"dp": ("#e8f1fb", "#2b6cb0"), "col": ("#e9f6ec", "#2f855a"), "ctl": ("#fdf0e6", "#c05621")}


def band(y, h, kind, title):
    f, e = C[kind]
    ax.add_patch(FancyBboxPatch((2, y), 164, h, boxstyle="round,pad=0,rounding_size=2.5",
                                fc=f, ec=e, lw=1.2))
    ax.text(5, y + h - 3.2, title, fontsize=9, fontweight="bold", color=e, va="center", zorder=5,
            bbox=dict(fc=f, ec="none", pad=0.6))


def box(x, y, w, h, text, kind, fs=7.4):
    f, e = C[kind]
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.5",
                                fc="white", ec=e, lw=1.0))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, linespacing=1.2)


def arrow(x1, y1, x2, y2, color="#333333", ls="-", lw=1.1):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=9,
                                 color=color, lw=lw, linestyle=ls, zorder=2))


# ---- Layer 1: data plane
band(2, 30, "dp", "Layer 1 — P4 data plane (BMv2 v1model, int_ddos_v2.p4)")
box(5, 11, 22, 11, "h1 benign client\nh3 attacker", "dp")
box(32, 9, 33, 15, "s1: INT source\n+6 B shim, +21 B record,\nmitigation_table (drop)", "dp")
box(70, 11, 26, 11, "s2: INT transit\n+21 B record", "dp")
box(101, 9, 33, 15, "s3: INT sink\nstrip stack, restore IPv4,\nclone report to c1", "dp")
box(139, 11, 24, 11, "h2 victim\nserver", "dp")
arrow(27, 16.5, 32, 16.5); arrow(65, 16.5, 70, 16.5); arrow(96, 16.5, 101, 16.5); arrow(134, 16.5, 139, 16.5)
ax.text(84, 4.6, "21 B per hop: switch ID · ingress/egress timestamps · queue depth · "
        "queueing delay · hop latency", ha="center", fontsize=7.2, color="#2b6cb0")

# ---- Layer 2: collector
band(38, 25, "col", "Layer 2 — Telemetry collector (c1)")
box(5, 41, 50, 13, "Fixed 0.5 s window per destination\n(≥ 3 reports in the live loop)\n→ 11 window features (Table 1b)", "col")
box(62, 41, 44, 13, "Decode sink reports\n(shim + per-hop stack,\n5-tuple, TCP flags, TTL)", "col")
box(113, 41, 50, 13, "Per-flow history (src, dst, proto):\nlast 30 reports × 5 channels\n(gap, queue, hop wait, SYN, ACK)", "col")
arrow(62, 47.5, 55, 47.5); arrow(106, 47.5, 113, 47.5)
arrow(117.5, 24, 90, 41, color="#2f855a")
ax.text(121, 28.6, "telemetry reports (out of band)", fontsize=7.0, color="#2f855a", ha="left", va="center")

# ---- Layer 3: decision and mitigation
band(67, 33, "ctl", "Layer 3 — Decision and mitigation (P4Runtime controller)")
box(5, 74, 34, 15, "Stage 1: Random Forest\n(100 trees, depth 12):\nbenign / attack per window", "ctl")
box(46, 74, 36, 15, "Rate guard: source sends\n≥ 150 reports/s to the\nvictim in this window", "ctl")
box(89, 74, 38, 15, "Stage 2 (cascade policy):\nBi-LSTM on the flow's last\n30 reports; confirm if p ≥ 0.85", "ctl")
box(134, 74, 29, 15, "P4Runtime\nWriteRequest: insert\ndrop (src, dst) on s1", "ctl")
arrow(39, 81.5, 46, 81.5); arrow(82, 81.5, 89, 81.5); arrow(127, 81.5, 134, 81.5)
ax.text(29, 70.4, "benign → no action", fontsize=6.8, ha="center", color="#555555", zorder=5, bbox=dict(fc="#fdf0e6", ec="none", pad=0.3))
ax.text(128, 70.4, "gate policy: Stage 2 skipped", fontsize=6.8, ha="center", color="#555555", zorder=5, bbox=dict(fc="#fdf0e6", ec="none", pad=0.3))
arrow(12, 54, 12, 74, color="#2f855a")
arrow(126, 54, 100, 74, color="#2f855a")
# drop rule: down the right margin, along the gap between layers 1 and 2, into s1
ax.plot([163, 168, 168, 48.5, 48.5], [81.5, 81.5, 35, 35, 26.5], color="#c05621", lw=1.2, ls="--", zorder=2)
arrow(48.5, 27, 48.5, 24, color="#c05621")
ax.text(70, 35, "drop rule (P4Runtime)", fontsize=7.0, color="#c05621", ha="left", va="center", zorder=5, bbox=dict(fc="white", ec="none", pad=0.4))
fig.savefig(OUT, dpi=300)
print("wrote", OUT)
