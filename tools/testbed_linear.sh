#!/bin/bash
# Live 3-switch INT testbed with plain network namespaces + BMv2 simple_switch.
#
# Topology: see topo_up.sh (h1/h3 - s1 - s2 - s3 - h2, collector c1 on s1 and s3).
# Run inside a privileged p4lang/p4c container with the project at /work.
set -u
JSON=${1:-/work/build/v2/int_ddos_v2.json} BMV2_LOG=1 source /work/tools/topo_up.sh
SNIFF="$PY /work/tools/int_sniff.py"

h1py() { ip netns exec h1 $PY - ; }
ping5() {
h1py <<'EOF'
import logging; logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import IP, ICMP, sr1, conf
conf.verb = 0
ok = sum(sr1(IP(dst="10.0.2.2")/ICMP(seq=i), iface="h1-eth0", timeout=1) is not None for i in range(5))
print(f"   ICMP echo h1->h2: {ok}/5 replies")
EOF
}

echo "== T1: end-to-end ICMP through 3 INT hops (sink must strip INT)"
ping5

echo "== T2: L4 integrity after strip: TCP SYN and UDP to h2"
h1py <<'EOF'
import logging; logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import IP, TCP, UDP, ICMP, sr1, conf
conf.verb = 0
r = sr1(IP(dst="10.0.2.2")/TCP(sport=40000, dport=80, flags="S"), iface="h1-eth0", timeout=2)
print("   TCP SYN -> h2:80 :", r.sprintf("reply TCP flags=%TCP.flags%") if r is not None and r.haslayer(TCP) else "no reply")
r = sr1(IP(dst="10.0.2.2")/UDP(sport=40001, dport=9999)/b"x"*32, iface="h1-eth0", timeout=2)
print("   UDP -> h2:9999   :", r.sprintf("reply ICMP type=%ICMP.type% code=%ICMP.code%") if r is not None and r.haslayer(ICMP) else "no reply")
EOF

echo "== T3: on-wire size of a 42-byte ICMP frame at each INT hop"
$SNIFF s2-eth1 4 sizes > /tmp/sz1 & a=$!; $SNIFF s3-eth1 4 sizes > /tmp/sz2 & b=$!
sleep 1; ping5 >/dev/null; wait $a $b; cat /tmp/sz1 /tmp/sz2

echo "== T4: telemetry reports received by the collector"
ip netns exec c1 $SNIFF c1-s3 4 reports > /tmp/r3 & a=$!; ip netns exec c1 $SNIFF c1-s1 4 reports > /tmp/r1 & b=$!
sleep 1
h1py <<'EOF'
import logging; logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import IP, TCP, send, conf
conf.verb = 0
send(IP(dst="10.0.2.2")/TCP(sport=40002, dport=80, flags="S"), iface="h1-eth0")
EOF
wait $a $b
echo "   at s3 (sink for h1->h2):"; cat /tmp/r3
echo "   at s1 (sink for h2->h1, i.e. h2's reply):"; cat /tmp/r1

echo "== T5: mitigation rule on s1 (as the ML pipeline would push it)"
cli 9090 "table_add mitigation_table mitigate_drop 10.0.1.1 10.0.2.2 =>"
ping5
cli 9090 "table_delete mitigation_table 0"
echo "   rule removed:"; ping5

pkill -x simple_switch
