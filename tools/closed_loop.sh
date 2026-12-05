#!/bin/bash
# Closed-loop demo: benign traffic runs throughout; a non-spoofed flood starts
# mid-run; the live collector detects it from INT telemetry and installs a drop
# rule on s1 via real P4Runtime. We measure detection/mitigation latency, that
# the attack stops reaching the victim, and that benign traffic survives.
set -u
export JSON=/work/build/v2/int_ddos_v2.json BMV2_LOG=0 S1_GRPC=1 SKIP_CONFIG=1
rm -f /tmp/p4rt_ready
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3
T=/work/tools/traffic.py
OUT=/work/build/v2

ip netns exec h2 $PY $T server --port 80 >/tmp/server.out 2>&1 &
# victim-side sniffer: timestamp every attack packet (src 10.0.1.3) reaching h2
ip netns exec h2 $PY - > $OUT/victim_trace.txt 2>/dev/null <<'EOF' &
import logging; logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import sniff, IP
import time
def cb(p):
    if p.haslayer(IP) and p[IP].src=="10.0.1.3":
        print(round(time.time(),3), flush=True)   # absolute epoch, aligned with collector
sniff(iface="h2-eth0", timeout=22, prn=cb, store=False)
EOF
VT=$!
sleep 1

# live collector: installs pipeline over P4Runtime, then auto-mitigates
$PY /work/collector/int_collector_live.py -i c1-s1 -i c1-s3 \
    --model $OUT/results_live --grpc 127.0.0.1:50051 --device-id 1 \
    --p4info $OUT/int_ddos_v2.p4info.txtpb --bmv2 $JSON \
    --window 0.5 --duration 20 --events $OUT/events.json >/tmp/coll.out 2>&1 &
COLL=$!

for i in $(seq 1 50); do [ -f /tmp/p4rt_ready ] && break; sleep 0.2; done
apply_static_config
echo "static config applied after P4Runtime pipeline install"

# benign client runs for the whole window and reports per-second success
ip netns exec h1 $PY - > $OUT/benign_trace.txt 2>/dev/null <<'EOF' &
import socket, time
# paced ~20 connections/s, matching the benign training distribution
t0=time.time()
while time.time()-t0 < 18:
    s0=time.time(); ok=0; tries=0
    while time.time()-s0 < 1.0:
        tries+=1
        try:
            c=socket.socket(); c.settimeout(0.5); c.connect(("10.0.2.2",80))
            c.sendall(b"GET / HTTP/1.0\r\n\r\n"); c.recv(64); c.close(); ok+=1
        except OSError: pass
        time.sleep(0.05)
    print(round(time.time()-t0,1), ok, tries, flush=True)
EOF
BEN=$!

sleep 5
echo ">>> t~5s: starting non-spoofed SYN flood from h3 (10.0.1.3)"
ip netns exec h3 $PY $T synflood --dst 10.0.2.2 --pps 2500 --duration 8 --iface h3-eth0 --spoof off >/tmp/atk.out 2>&1
echo "    $(cat /tmp/atk.out)"

wait $COLL $BEN $VT 2>/dev/null
pkill -x simple_switch 2>/dev/null; pkill -f simple_switch_grpc 2>/dev/null

echo "=== collector ==="; cat /tmp/coll.out
$PY - <<'EOF'
import json
e=json.load(open("/work/build/v2/events.json"))
ATTACK_START=5.0
m=e["mitigations"]
atk=[x for x in m if x["src"]=="10.0.1.3"]
fp=[x for x in m if x["src"]!="10.0.1.3"]
print("\n=== closed-loop result ===")
if atk:
    a=atk[0]
    print(f"attacker blocked: {a['src']} -> {a['dst']}")
    print(f"detection latency (attack@{ATTACK_START}s -> detect): {a['t_detect_since_start']-ATTACK_START:.2f} s")
    print(f"P4Runtime rule install time: {a['install_ms']} ms")
else:
    print("attacker 10.0.1.3 NOT blocked")
print(f"false-positive blocks (benign sources wrongly dropped): {len(fp)} {[x['src'] for x in fp]}")
# victim trace: attack packets per 1s bucket relative to the block (epoch-aligned)
vt=sorted(float(x) for x in open("/work/build/v2/victim_trace.txt").read().split())
if vt and atk:
    tb=atk[0]["t_detect_epoch"]
    import collections
    buckets=collections.Counter(int(t-tb) for t in vt)   # 0 = the second the rule went in
    after=sum(1 for t in vt if t>tb+0.3)
    print(f"attack pkts at victim: {len(vt)} total, {after} arrived >300ms after rule install")
    print("  attack pkts/sec relative to block:",
          " ".join(f"{k:+d}s:{buckets[k]}" for k in sorted(buckets)))
# benign survival (completed sessions / attempted per second)
bt=[l.split() for l in open("/work/build/v2/benign_trace.txt").read().splitlines() if l.strip()]
print("benign ok/attempts per sec:", " ".join(f"{t}:{ok}/{tr}" for t,ok,tr in bt))
EOF
