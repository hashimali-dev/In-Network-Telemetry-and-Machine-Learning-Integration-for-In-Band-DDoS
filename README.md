# INT + ML in-band DDoS detection: live BMv2 testbed and revised evaluation

Code for the paper *In-Network Telemetry (INT) and Machine Learning Integration for In-Band
DDoS Detection in Software-Defined Networks* (IJIES, paper 20267621).

| Release | Content |
|---|---|
| **`v2.0-eval`** | everything below: the P4 testbed, the collectors, the capture-run and closed-loop scripts, the revised evaluation, the pretrained models of every fold and the evaluation-only artifact (`eval_artifact/`) |

Direct, versioned links:
- release: https://github.com/hashimali-dev/In-Network-Telemetry-and-Machine-Learning-Integration-for-In-Band-DDoS/releases/tag/v2.0-eval
- evaluation-only artifact at that release: https://github.com/hashimali-dev/In-Network-Telemetry-and-Machine-Learning-Integration-for-In-Band-DDoS/tree/v2.0-eval/eval_artifact

The traffic generator (`tools/traffic.py`) is a test-load instrument. It runs only inside the
throwaway network-namespace / Mininet topology built by the scripts, which has no route to any
real network.

## Layout

| Path | What it is |
|---|---|
| `p4/int_ddos_v2.p4` | P4_16 (v1model) program: INT source (s1, 6 B shim), transit (+21 B per hop, at most 6 hops), sink (s3: strips the stack, restores IPv4, clones a 200 B report to the collector), `mitigation_table` drop on s1 |
| `build/v2/int_ddos_v2.json`, `.p4info.txtpb` | p4c output of the program above (used by every script) |
| `collector/int_collector_v2.py` | report decoder and the eleven window features of Table 1b (capture run R0) |
| `collector/int_collector_v3.py` | v2 features (imported unchanged) plus a per-report trace and run/window/phase ids (capture runs R1–R5, S1) |
| `collector/int_collector_live_v3.py` | closed-loop collector: Stage 1 → rate guard → (cascade: Stage 2, p ≥ 0.85) → P4Runtime drop rule; time-stamps every step |
| `collector/p4runtime_lib.py` | minimal P4Runtime client (arbitration, pipeline push, mitigation-table writes) |
| `tools/topo_up.sh` | namespace harness: h1/h3 – s1 – s2 – s3 – h2 plus collector c1, three BMv2 switches |
| `mininet/int_mininet.py`, `mininet/int_mininet_v3.py` | Mininet harness of the same topology (`P4Switch` class); v3 = one repeated closed-loop run |
| `tools/traffic.py` | benign client/server and test floods (SYN, UDP, reflection-style ports and sizes) |
| `tools/run_schedule.py`, `tools/collect_run.sh` | one seeded, independent capture run (standard or shift load mix) |
| `tools/closed_loop_v3.sh` | one repeated closed-loop run in the namespace harness |
| `tools/metrics.sh`, `ml/inference_bench.py` | byte overhead, latency with INT on/off, collector CPU/RSS, inference cost |
| `tools/int_sniff.py`, `tools/nooffload.py`, `tools/smoke_test.sh`, `tools/testbed_linear.sh` | report decoder/sniffer, veth offload switch-off, data-plane sanity tests |
| `ml/rev_data.py` | data layer of the revised evaluation: runs, provenance labels, windows, flow sequences, non-INT monitors |
| `ml/rev_stage1.py`, `ml/rev_stage2.py`, `ml/rev_chain.py`, `ml/rev_closed_loop.py`, `ml/rev_cic.py` | the revised evaluation (see the map below) |
| `ml/fig_architecture.py`, `ml/fig_revision.py` | Figure 1; Figures 2–7, A1 and A5 |
| `build/v3/eval/` | pretrained models of every fold, scalers and the result files |
| `build/v3/figures/` | the figures as printed in the paper |
| `eval_artifact/` | evaluation-only artifact (its own README): dictionary, splits, cleaning record, configuration, per-unit predictions, metric code, timing and byte traces; no captures, no attack tooling |
| `docker/` | the four container images (below) |
| earlier live-testbed scripts | `collector/int_collector_live.py`, `tools/closed_loop.sh`, `tools/collect_dataset.sh`, `tools/collect_sequences.sh`, `tools/scenario_test.sh`, `ml/train_fast.py`, `ml/train_lstm.py`, `ml/build_sequences.py`, `ml/make_figures.py`, `ml/fig_cic.py`, `ml/train_cicddos2019.py`: the first live-testbed round, superseded by the scripts above and kept so that the "first version" rows of the paper can be traced. `tools/collect_large.sh` recorded capture run R0 and is still used |

## Map: script → paper

| Paper | Produced by | Output |
|---|---|---|
| Section 4.3, Table 1b | `p4/int_ddos_v2.p4`, `collector/int_collector_v2.py` | – |
| Figure 1 | `ml/fig_architecture.py` | `build/v3/figures/fig1_architecture.png` |
| Table 5a (capture runs) | `tools/collect_large.sh` (R0), `tools/collect_run.sh` + `tools/run_schedule.py` (R1–R5, S1) | `build/v2/large_*.csv`, `build/v3/runs/*` (not released, see below) |
| Table 1a, Tables 5, 5b, 5c, Figure 2, shift test, feature attribution | `ml/rev_stage1.py` | `stage1_results.json`, `stage1_fold_*.pkl`, `stage1_all_standard.pkl`, `single_stage_fold_*.pkl`, `stage1_loro_predictions.csv` |
| Tables 5, 5b (Stage 2), Figure 3 | `ml/rev_stage2.py` | `stage2_results.json`, `stage2_fold_*.keras`, `stage2_scaler_*.npz`, `stage2_predictions_*.csv` |
| Table 5d (full decision chain) | `ml/rev_chain.py` | `chain_results.json`, `chain_window_verdicts.csv` |
| Table 6, Figure 4 (36 closed-loop runs) | `tools/closed_loop_v3.sh` (N01–N24), `mininet/int_mininet_v3.py` (M01–M12), `ml/rev_closed_loop.py` | `build/v3/closed_loop/*` (= `eval_artifact/traces/closed_loop/`) |
| Table 5e, Figure 5, Table 8 rows of this work | `ml/rev_cic.py` | `cic_results.json`, `cic_split_membership.csv` |
| Table 7, Figures 6 and 7, collector cost | `tools/metrics.sh`, `ml/inference_bench.py` | printed to the console; the values are in `eval_artifact/traces/bytes/` |
| Figures 2–7, A1, A5 | `ml/fig_revision.py` | `build/v3/figures/` |
| Appendix A (synthetic offline check) | `int_ddos_project/ml/*` (first upload) | `int_ddos_project/results/` |
| evaluation-only artifact | `tools/build_eval_artifact.py` | `eval_artifact/` |

## Environment

All runs use Docker images built from `docker/`, in this order:

```bash
docker build -t int-ddos-lab     -f docker/Dockerfile      docker   # p4lang/p4c: p4c, BMv2 1.15.7, Scapy, gRPC + numpy/pandas/scikit-learn
docker build -t int-ddos-lab-tf  -f docker/Dockerfile.tf   docker   # + tensorflow-cpu 2.20
docker build -t int-ddos-mn      -f docker/Dockerfile.mn   docker   # + Mininet
docker build -t int-ddos-eval    -f docker/Dockerfile.eval docker   # + shap 0.48, matplotlib
```

The released models were saved with scikit-learn 1.9.1 and Keras 3.15.1 (TensorFlow 2.20);
`requirements.txt` lists the Python packages for running the evaluation scripts outside Docker.
Every script expects the repository mounted at `/work`:

```bash
RUN="docker run --rm --privileged -v $PWD:/work -w /work"
PY=/root/p4-python-venv/bin/python3
```

## Reproduce

```bash
# 0. compile the data plane (output already in build/v2/)
$RUN --entrypoint p4c-bm2-ss p4lang/p4c:latest --arch v1model -o build/v2/int_ddos_v2.json \
     --p4runtime-files build/v2/int_ddos_v2.p4info.txtpb p4/int_ddos_v2.p4

# 1. independent capture runs (seeds as in eval_artifact/splits/phases_*.csv)
$RUN --entrypoint bash int-ddos-mn tools/collect_large.sh                       # R0
for r in "R1 101" "R2 202" "R3 303" "R4 404" "R5 505"; do set -- $r
  $RUN --entrypoint bash int-ddos-mn tools/collect_run.sh $1 $2 standard 185; done
$RUN --entrypoint bash int-ddos-mn tools/collect_run.sh S1 909 shift 130       # unseen load mix

# 2. revised evaluation (leave-one-run-out; no model selection; fixed seeds)
$RUN --entrypoint $PY int-ddos-eval ml/rev_stage1.py --out build/v3/eval
$RUN --entrypoint $PY int-ddos-eval ml/rev_stage2.py --out build/v3/eval
$RUN --entrypoint $PY int-ddos-eval ml/rev_chain.py  --eval build/v3/eval

# 3. repeated closed loop: policy x flood x rate, twice in namespaces, once in Mininet
i=0; for rep in 1 2; do for kind in syn udp; do for pps in 1500 2500 3500; do for pol in gate cascade; do
  i=$((i+1)); $RUN --entrypoint bash int-ddos-mn tools/closed_loop_v3.sh $(printf N%02d $i) $pol $kind $pps
done; done; done; done
i=0; for kind in syn udp; do for pps in 1500 2500 3500; do for pol in gate cascade; do
  i=$((i+1)); $RUN --entrypoint $PY int-ddos-mn mininet/int_mininet_v3.py --run $(printf M%02d $i) \
     --policy $pol --kind $kind --pps $pps
done; done; done
$RUN --entrypoint $PY int-ddos-eval ml/rev_closed_loop.py build/v3/closed_loop

# 4. CICDDoS2019 flow benchmark (separate experiment, no INT)
$RUN --entrypoint $PY int-ddos-eval ml/rev_cic.py --dir data/cicddos2019/5percent --out build/v3/eval

# 5. overhead and cost, figures, artifact
$RUN --entrypoint bash int-ddos-mn tools/metrics.sh
$RUN --entrypoint $PY int-ddos-eval ml/fig_architecture.py
cp -r eval_artifact/traces/closed_loop build/v3/   # only if step 3 was not re-run (Figure 4 input)
$RUN --entrypoint $PY int-ddos-eval ml/fig_revision.py
$RUN --entrypoint $PY int-ddos-eval tools/build_eval_artifact.py
```

The closed loop uses `build/v3/eval/stage1_all_standard.pkl` (Stage 1 trained on R0–R5) and, for the
cascade policy, `stage2_fold_SHIFT.keras` with `stage2_scaler_SHIFT.npz` (Stage 2 trained on R0–R5).

## Pretrained models (`build/v3/eval/`)

| File | Model |
|---|---|
| `stage1_fold_<R>.pkl` | Stage-1 Random Forest (100 trees, depth 12, seed 42) trained without run `<R>`; joblib dict `{rf, scaler, features}` |
| `stage1_all_standard.pkl` | the same, trained on all six standard runs (used live) |
| `single_stage_fold_<R>.pkl` | single-stage four-class Random Forest baseline (Table 5d) |
| `stage2_fold_<R>.keras`, `stage2_scaler_<R>.npz` | Stage-2 Bi-LSTM(64) → LSTM(32) → Dense(32) → softmax(4) trained without run `<R>`, and its per-channel scaler (`mu`, `sd`), fitted on the training runs only |
| `stage2_fold_SHIFT.keras`, `stage2_scaler_SHIFT.npz` | the same, trained on R0–R5 (shift test and closed loop) |

The Random Forest baseline on per-sequence summaries (`stage2_rfbase_*.pkl`, about 10 MB each)
is not included; `ml/rev_stage2.py` re-creates it.

## Not included

* **Traffic captures** (`build/v2/large_raw.csv`, `build/v3/runs/`): per-report traces of the
  capture runs. Step 1 re-records them; `eval_artifact/` holds everything needed to verify the
  splits, denominators and timing claims without them.
* **CICDDoS2019 files**: the seven `5percent_*.csv` files of the public 5% subset of
  CICDDoS2019 (Section 6.3 of the paper) go in `data/cicddos2019/5percent/`.
