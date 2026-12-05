#!/bin/bash
# Large labelled dataset from the live testbed: many benign rates and several
# attack variants (SYN; UDP floods; UDP reflection-style at NTP/LDAP/DNS/MSSQL
# ports and payload sizes, as in CICDDoS2019), spoofed and non-spoofed, so both
# stage-1 (benign vs attack) and stage-2 (attack type) get thousands of windows.
set -u
export JSON=/work/build/v2/int_ddos_v2.json BMV2_LOG=0
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3
T=/work/tools/traffic.py
WIN=/work/collector/int_collector_v2.py
FEAT=/work/build/v2/large_features.csv
RAW=/work/build/v2/large_raw.csv

ip netns exec h2 $PY $T server --port 80 >/tmp/server.out 2>&1 &
sleep 1
TOTAL=300
$PY $WIN -i c1-s1 -i c1-s3 --window 0.5 --min-reports 2 \
    --csv $FEAT --raw-csv $RAW --label-file /tmp/label --duration $TOTAL >/tmp/coll.out 2>&1 &
COLL=$!
sleep 1

ph() { echo "$1" > /tmp/label; echo "  $1 ($2s): ${*:3}"; local d=$2; shift 2; "$@" >/dev/null 2>&1; sleep 1; }
echo idle > /tmp/label; sleep 0.5
echo "collecting large dataset..."

for r in 12 20 30 45 60; do
  ph benign 6 ip netns exec h1 $PY $T benign --dst 10.0.2.2 --rate $r --duration 6
done
# SYN floods: spoofed + non-spoofed, varied rate
for pps in 800 1500 2500 3500; do
  ph syn_flood 6 ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps $pps --duration 6 --iface h3-eth0
done
ph syn_flood 6 ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 2500 --duration 6 --iface h3-eth0 --spoof off
ph syn_flood 6 ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 1500 --duration 6 --iface h3-eth0 --spoof off
# UDP floods (small payload), varied rate, spoofed + non-spoofed
for pps in 800 1500 2500 3500; do
  ph udp_flood 6 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --dport 80 --size 32 --pps $pps --duration 6 --iface h3-eth0
done
ph udp_flood 6 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --dport 80 --size 32 --pps 2500 --duration 6 --iface h3-eth0 --spoof off
# UDP reflection-style variants (CICDDoS2019 classes differ mainly by port/size)
ph udp_reflect 6 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --dport 123  --size 440 --pps 2000 --duration 6 --iface h3-eth0   # NTP
ph udp_reflect 6 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --dport 389  --size 180 --pps 2000 --duration 6 --iface h3-eth0   # LDAP
ph udp_reflect 6 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --dport 53   --size 512 --pps 2000 --duration 6 --iface h3-eth0   # DNS
ph udp_reflect 6 ip netns exec h3 $PY $T udpflood --dst 10.0.2.2 --dport 1434 --size 1000 --pps 1500 --duration 6 --iface h3-eth0  # MSSQL
# a few mixed (attack amid benign)
for pps in 1500 2500; do
  echo mixed > /tmp/label
  ip netns exec h1 $PY $T benign --dst 10.0.2.2 --rate 25 --duration 8 >/dev/null 2>&1 &
  ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps $pps --duration 6 --iface h3-eth0 --spoof off >/dev/null 2>&1
  wait %2 2>/dev/null; sleep 1
done
echo idle > /tmp/label
wait $COLL
echo "$(cat /tmp/coll.out)"
$PY - <<'EOF'
import csv, collections
w=collections.Counter(r["label"] for r in csv.DictReader(open("/work/build/v2/large_features.csv")))
print("stage-1 windows by label:", dict(w), "total", sum(w.values()))
EOF
pkill -x simple_switch 2>/dev/null; true
