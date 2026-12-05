#!/bin/bash
# One repeated closed-loop run (namespace harness) for the revised evaluation.
#   closed_loop_v3.sh <RUN_ID> <gate|cascade> <syn|udp> <PPS>
# A benign client (20 req/s, every request timed) runs for 22 s; a non-spoofed
# flood from h3 starts ~6 s in and lasts 8 s; a victim-side sniffer time-stamps
# every attack packet reaching h2. Models were trained on the capture runs only.
set -u
RUN=$1; POLICY=$2; KIND=$3; PPS=$4
export JSON=/work/build/v2/int_ddos_v2.json BMV2_LOG=0 S1_GRPC=1 SKIP_CONFIG=1
export PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python   # P4Runtime stubs predate the protobuf in the TF image
EV=/work/build/v3/eval
OUT=/work/build/v3/closed_loop
mkdir -p $OUT
rm -f /tmp/p4rt_ready
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3

ip netns exec h2 $PY /work/tools/traffic.py server --port 80 >/tmp/server.out 2>&1 &
ip netns exec h2 $PY - > $OUT/${RUN}_victim.txt 2>/dev/null <<'EOF' &
import logging; logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import sniff, IP
import time
def cb(p):
    if p.haslayer(IP) and p[IP].src == "10.0.1.3":
        print(f"{time.time():.6f}", flush=True)
sniff(iface="h2-eth0", timeout=30, prn=cb, store=False)
EOF
sleep 2

S2=""
[ "$POLICY" = cascade ] && S2="--stage2-model $EV/stage2_fold_SHIFT.keras --stage2-scaler $EV/stage2_scaler_SHIFT.npz"
$PY /work/collector/int_collector_live_v3.py -i c1-s1 -i c1-s3 --policy $POLICY $S2 \
    --model $EV/stage1_all_standard.pkl --grpc 127.0.0.1:50051 --device-id 1 \
    --p4info /work/build/v2/int_ddos_v2.p4info.txtpb --bmv2 $JSON \
    --window 0.5 --duration 26 --events $OUT/${RUN}_events.json >$OUT/${RUN}_collector.log 2>&1 &
COLL=$!
for i in $(seq 1 150); do [ -f /tmp/p4rt_ready ] && break; sleep 0.2; done
apply_static_config

ip netns exec h1 $PY - > $OUT/${RUN}_benign.txt 2>/dev/null <<'EOF' &
import socket, time
t_end = time.time() + 22
while time.time() < t_end:
    t = time.time()
    try:
        c = socket.socket(); c.settimeout(1.0); c.connect(("10.0.2.2", 80))
        c.sendall(b"GET / HTTP/1.0\r\n\r\n"); c.recv(64); c.close()
        print(f"{t:.6f} 1 {(time.time()-t)*1000:.3f}", flush=True)
    except OSError:
        print(f"{t:.6f} 0 {(time.time()-t)*1000:.3f}", flush=True)
    time.sleep(max(0.0, 0.05 - (time.time() - t)))
EOF
BEN=$!
sleep 6
T_CMD=$(date +%s.%N)
if [ "$KIND" = syn ]; then
  ip netns exec h3 $PY /work/tools/traffic.py synflood --dst 10.0.2.2 --pps $PPS --duration 8 --iface h3-eth0 --spoof off >/tmp/atk.out 2>&1
else
  ip netns exec h3 $PY /work/tools/traffic.py udpflood --dst 10.0.2.2 --dport 80 --size 32 --pps $PPS --duration 8 --iface h3-eth0 --spoof off >/tmp/atk.out 2>&1
fi
echo "{\"run\":\"$RUN\",\"policy\":\"$POLICY\",\"kind\":\"$KIND\",\"pps\":$PPS,\"harness\":\"namespaces\",\"t_attack_cmd_epoch\":$T_CMD,\"generator\":\"$(cat /tmp/atk.out)\"}" > $OUT/${RUN}_meta.json
wait $COLL $BEN 2>/dev/null
sleep 1
pkill -x simple_switch 2>/dev/null; pkill -f simple_switch_grpc 2>/dev/null; true
echo "$RUN $(tail -1 $OUT/${RUN}_collector.log)"
