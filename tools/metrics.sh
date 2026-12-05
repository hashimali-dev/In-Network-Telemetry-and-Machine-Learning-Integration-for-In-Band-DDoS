#!/bin/bash
# Overhead & cost metrics on the live testbed:
#   1. INT byte overhead on the wire vs payload size and hop count
#   2. end-to-end request latency with INT ON vs INT OFF
#   3. collector CPU / RSS under a flood
#   4. stage-1 inference latency and model footprint
set -u
export JSON=/work/build/v2/int_ddos_v2.json BMV2_LOG=0
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3
OUT=/work/build/v2
ip netns exec h2 $PY /work/tools/traffic.py server --port 80 >/tmp/server.out 2>&1 &
sleep 1

echo "== 1. INT byte overhead (frame size h1->h2 at each hop) =="
ip netns exec c1 true 2>/dev/null
$PY - <<'EOF'
# Analytical overhead: shim 6B once + 21B per INT hop, over the base frame.
base_eth = 14
for payload in (64, 128, 256, 512, 1024):
    base = base_eth + 20 + payload          # eth+ip+payload (L4 inside payload)
    for hops in (1, 2, 3, 6):
        add = 6 + 21*hops
        print(f"  payload={payload:4d}B hops={hops}: base={base:4d}B "
              f"+{add:3d}B INT = {base+add:4d}B  (+{100*add/base:4.1f}%)")
    print()
EOF

echo "== 2. request latency INT ON vs OFF (mean of 200 TCP requests) =="
lat() {  # prints mean/p50/p95 ms
ip netns exec h1 $PY - <<'EOF'
import socket, time
xs=[]
for _ in range(200):
    t=time.perf_counter()
    try:
        c=socket.socket(); c.settimeout(1); c.connect(("10.0.2.2",80))
        c.sendall(b"GET / HTTP/1.0\r\n\r\n"); c.recv(64); c.close()
        xs.append((time.perf_counter()-t)*1000)
    except OSError: pass
    time.sleep(0.005)
xs.sort(); n=len(xs)
print(f"     n={n} mean={sum(xs)/n:.3f}ms p50={xs[n//2]:.3f} p95={xs[int(n*0.95)]:.3f}")
EOF
}
echo "   INT ON:"; lat
# turn INT off: remove the edge-source/sink marks on s1 and s3
for p in 9090 9092; do
  printf 'table_clear int_edge_ingress\ntable_clear int_edge_egress\n' | simple_switch_CLI --thrift-port $p >/dev/null 2>&1
done
echo "   INT OFF (forwarding only):"; lat

echo "== 3. collector CPU/RSS under flood =="
# restore INT edge roles on s1 (source for attacker port 4, sink for ports 1/4) and s3
printf 'table_add int_edge_ingress mark_int_edge 1 =>\ntable_add int_edge_ingress mark_int_edge 4 =>\ntable_add int_edge_egress mark_int_edge 1 =>\ntable_add int_edge_egress mark_int_edge 4 =>\n' | simple_switch_CLI --thrift-port 9090 >/dev/null 2>&1
printf 'table_add int_edge_ingress mark_int_edge 2 =>\ntable_add int_edge_egress mark_int_edge 2 =>\n' | simple_switch_CLI --thrift-port 9092 >/dev/null 2>&1
$PY /work/collector/int_collector_v2.py -i c1-s1 -i c1-s3 \
    --window 0.5 --duration 10 --csv $OUT/_m.csv >/tmp/coll.out 2>&1 &
CPID=$!
sleep 1
ip netns exec h3 $PY /work/tools/traffic.py synflood --dst 10.0.2.2 --pps 2500 --duration 7 --iface h3-eth0 --spoof off >/dev/null 2>&1 &
# sample the collector's own RSS/CPU via /proc while it runs
$PY - "$CPID" <<'EOF'
import sys, time, os
pid=int(sys.argv[1]); clk=os.sysconf("SC_CLK_TCK"); page=os.sysconf("SC_PAGE_SIZE")
def read():
    with open(f"/proc/{pid}/stat") as f: p=f.read().split()
    utime,stime=int(p[13]),int(p[14]); rss=int(p[23])*page
    return utime+stime, rss
try:
    c0,_=read(); t0=time.time(); peak=0
    for _ in range(12):
        time.sleep(0.5)
        c1,rss=read(); peak=max(peak,rss)
    cpu=100*(c1-c0)/clk/(time.time()-t0)
    print(f"     collector CPU~{cpu:.1f}% of one core, peak RSS={peak/1e6:.1f} MB")
except (FileNotFoundError, ProcessLookupError):
    print("     collector exited before sampling finished")
EOF
wait $CPID 2>/dev/null; echo "     $(cat /tmp/coll.out)"

echo "== 4. stage-1 inference latency & model size =="
MODEL=$OUT/results_live $PY /work/ml/inference_bench.py | sed 's/^/     /'

pkill -x simple_switch 2>/dev/null; true
