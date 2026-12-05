#!/bin/bash
# Collect a labelled feature dataset from the live testbed: several benign and
# attack phases at varied rates, all decoded from real INT reports by the
# collector and appended to one CSV (build/v2/live_dataset.csv).
set -u
export JSON=/work/build/v2/int_ddos_v2.json BMV2_LOG=0
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3
T=/work/tools/traffic.py
C=/work/collector/int_collector_v2.py
OUT=/work/build/v2/live_dataset.csv

ip netns exec h2 $PY $T server --port 80 >/tmp/server.out 2>&1 &
sleep 1

# total run budget covers every phase below; collector writes the whole time
TOTAL=92
$PY $C -i c1-s1 -i c1-s3 --window 0.5 --min-reports 2 \
    --csv $OUT --label-file /tmp/label --duration $TOTAL >/tmp/coll.out 2>&1 &
COLL=$!
sleep 1

phase() {  # label seconds command...
    echo "$1" > /tmp/label
    echo "  phase $1 (${2}s)"
    local secs=$2; shift 2
    "$@" >/dev/null 2>&1
    sleep 1
}

echo "collecting labelled dataset -> $OUT"
phase benign    8 ip netns exec h1 $PY $T benign --dst 10.0.2.2 --rate 15 --duration 8
phase benign    8 ip netns exec h1 $PY $T benign --dst 10.0.2.2 --rate 35 --duration 8
phase syn_flood 7 ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 1200 --duration 7 --iface h3-eth0
phase syn_flood 7 ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 3000 --duration 7 --iface h3-eth0
phase udp_flood 7 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --pps 1200 --duration 7 --iface h3-eth0
phase udp_flood 7 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --pps 3000 --duration 7 --iface h3-eth0
# non-spoofed single-source floods (src_ip_entropy ~ 0): the closed-loop case
phase syn_flood 7 ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 2500 --duration 7 --iface h3-eth0 --spoof off
phase udp_flood 7 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --pps 2500 --duration 7 --iface h3-eth0 --spoof off
# a benign + attack overlap window (realistic: attack amid legitimate traffic)
echo mixed > /tmp/label
ip netns exec h1 $PY $T benign --dst 10.0.2.2 --rate 25 --duration 10 >/dev/null 2>&1 &
ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 2000 --duration 8 --iface h3-eth0 >/dev/null 2>&1
wait %2 2>/dev/null
echo idle > /tmp/label

wait $COLL
echo "--- $(cat /tmp/coll.out) ---"
$PY - <<'EOF'
import csv, collections
rows = list(csv.DictReader(open("/work/build/v2/live_dataset.csv")))
c = collections.Counter(r["label"] for r in rows)
print("labelled windows:", dict(c), " total", len(rows))
EOF
pkill -x simple_switch 2>/dev/null; true
