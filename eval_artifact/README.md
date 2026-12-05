# Evaluation-only artifact (release v2.0-eval)

Companion to the revised paper *In-Network Telemetry (INT) and Machine Learning Integration for
In-Band DDoS Detection in Software-Defined Networks* (IJIES, paper 20267621, 2nd round).
It lets a reader verify the run-level splits, denominators and timing claims **without traffic
captures and without any attack-generation tooling**. In the per-unit files (`splits/`,
`predictions/`) addresses are replaced by roles (`victim`, `benign_client`, `attacker`,
`spoofed`). The closed-loop traces and `metrics/chain_results.json` keep the private
addresses of the emulated topology, which has no route to any real network:
10.0.1.1 = benign_client, 10.0.1.3 = attacker, 10.0.2.2 = victim.

| Path | Content | Paper |
|---|---|---|
| `dictionary/features.csv` | the eleven window features: name, definition, unit, INT/header | Table 1b |
| `dictionary/labels.md` | provenance labelling rules for windows and sequences | Table 1a |
| `splits/runs.csv` | capture runs R0-R5, S1: reports, windows, sequences | Table 5a |
| `splits/phases_<run>.csv` | generator phases (setting, duration, achieved rate) of R1-R5, S1 | Section 6.1 |
| `splits/folds.json` | leave-one-run-out folds and the shift fold | Section 6.1 |
| `splits/windows_<run>.csv` | every eligible Stage-1 window: role, size, attack fraction, labels | Tables 5, 5c, 5d |
| `splits/sequences_<run>.csv` | every Stage-2 sequence (stride 30): roles, window span, label | Tables 5, 5b |
| `cleaning/cicddos2019_cleaning.json` | raw counts, exact duplicates, conflicting labels, Inbound by label | Section 6.3, Table 5e |
| `cleaning/cic_split_membership.csv` | public file + row index of every flow used, random and class-wise temporal split | Table 5e, Figure 5 |
| `config/config.json` | windows, guards, thresholds, hyper-parameters, seeds | Sections 6.1, 6.3 |
| `predictions/stage1_loro_predictions.csv` | per-window Stage-1 predictions of every held-out fold | Table 5, Figure 2 |
| `predictions/stage2_predictions_<fold>.csv` | per-sequence Stage-2 predictions of every fold | Tables 5, 5b, Figure 3 |
| `predictions/chain_window_verdicts.csv` | final verdict of every eligible window per policy | Table 5d |
| `metrics/*.json`, `metrics/rev_*.py` | result files and the metric/evaluation code | Tables 5-5e, 6 |
| `traces/closed_loop/` | per-run events, victim packet times, benign request times/latencies | Table 6, Figure 4 |
| `traces/bytes/` | byte accounting and latency inputs | Table 7, Figures 6-7 |

Recompute, for example, the pooled Stage-1 confusion matrix:

```python
import pandas as pd
p = pd.read_csv("predictions/stage1_loro_predictions.csv")
print(pd.crosstab(p.y_true, p.y_pred))
```

and the closed-loop summary: `python metrics/rev_closed_loop.py traces/closed_loop`.
