#!/bin/bash
# End-to-end scenario on the live testbed: start server + collector, then run
# one benign window and one window of each flood, and print the per-window
# features the collector derived from real INT reports. This is what feeds the
# ML stage.
set -u
export JSON=${1:-/work/build/v2/int_ddos_v2.json} BMV2_LOG=0
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3
T=/work/tools/traffic.py
C=/work/collector/int_collector_v2.py
OUT=/work/build/v2

ip netns exec h2 $PY $T server --port 80 >/tmp/server.out 2>&1 &
sleep 1
echo "server up: $(cat /tmp/server.out)"

# collector listens on both sink->collector links for the whole run
$PY $C -i c1-s1 -i c1-s3 --window 0.5 --min-reports 2 \
    --csv $OUT/scenario_features.csv --label-file /tmp/label --duration 26 >/tmp/coll.out 2>&1 &
COLL=$!
sleep 1

run_phase() {  # label command...
    echo "$1" > /tmp/label
    echo "== phase: $1"
    shift
    "$@"
    sleep 1
}

echo benign  > /tmp/label; sleep 1
run_phase benign   ip netns exec h1 $PY $T benign  --dst 10.0.2.2 --rate 25 --duration 6
run_phase syn_flood  ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 2500 --duration 6 --iface h3-eth0
run_phase udp_flood  ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --pps 2500 --duration 6 --iface h3-eth0
echo idle > /tmp/label

wait $COLL
echo "--- collector ---"; cat /tmp/coll.out
echo "--- per-window features (label, n, pkt_rate, syn_ack_ratio, src_ip_entropy, pkt_asymmetry) ---"
$PY - <<'EOF'
import csv
rows = list(csv.DictReader(open("/work/build/v2/scenario_features.csv")))
hdr = ("label", "n", "pkt_rate_pps", "syn_ack_ratio", "src_ip_entropy", "pkt_asymmetry", "queue_len")
print("  " + "  ".join(f"{h:>14}" for h in hdr))
agg = {}
for r in rows:
    agg.setdefault(r["label"], []).append(r)
for label, rs in agg.items():
    import statistics as st
    def m(k): return st.fmean(float(x[k]) for x in rs)
    print("  " + "  ".join(f"{v:>14}" for v in (
        label, len(rs), f"{m('pkt_rate_pps'):.1f}", f"{m('syn_ack_ratio'):.2f}",
        f"{m('src_ip_entropy'):.2f}", f"{m('pkt_asymmetry'):.3f}", f"{m('queue_len'):.2f}")))
print(f"\n  total windows: {len(rows)}  ->  /work/build/v2/scenario_features.csv")
EOF
pkill -x simple_switch 2>/dev/null; true
