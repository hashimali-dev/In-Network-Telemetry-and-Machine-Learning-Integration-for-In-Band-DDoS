#!/bin/bash
# Collect per-report rows for the stage-2 sequence model: sustained benign,
# then non-spoofed SYN and UDP floods (each a single clean flow), dumped by the
# collector's --raw-csv into build/v2/seq_raw.csv.
set -u
export JSON=/work/build/v2/int_ddos_v2.json BMV2_LOG=0
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3
T=/work/tools/traffic.py
OUT=/work/build/v2/seq_raw.csv

ip netns exec h2 $PY $T server --port 80 >/tmp/server.out 2>&1 &
sleep 1
TOTAL=66
$PY /work/collector/int_collector_v2.py -i c1-s1 -i c1-s3 --window 0.5 --min-reports 2 \
    --raw-csv $OUT --label-file /tmp/label --duration $TOTAL >/tmp/coll.out 2>&1 &
COLL=$!
sleep 1

run() { echo "$1" > /tmp/label; echo "  $1"; shift; "$@" >/dev/null 2>&1; sleep 1; }
echo benign > /tmp/label; sleep 0.5
run benign    ip netns exec h1 $PY $T benign  --dst 10.0.2.2 --rate 30 --duration 22
run syn_flood ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 2500 --duration 18 --iface h3-eth0 --spoof off
run udp_flood ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --pps 2500 --duration 18 --iface h3-eth0 --spoof off
echo idle > /tmp/label
wait $COLL
echo "$(cat /tmp/coll.out)"
$PY - <<'EOF'
import csv, collections
c=collections.Counter(r["label"] for r in csv.DictReader(open("/work/build/v2/seq_raw.csv")))
print("raw report rows by label:", dict(c))
EOF
pkill -x simple_switch 2>/dev/null; true
