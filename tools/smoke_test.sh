#!/bin/bash
# Smoke test: h1 <-> s1 (BMv2 simple_switch running int_ddos.p4) <-> h2,
# built with plain network namespaces (no Mininet needed).
# Run inside a privileged p4lang/p4c container with the project mounted at /work.
#   T1  plain L3 forwarding                (expect replies)
#   T2  mitigation_table drop entry        (expect no replies)
#   T3  INT source enabled on s1           (inspect what reaches h2)
set -u
JSON=${1:-/work/build/original/int_ddos.json}
PY=/root/p4-python-venv/bin/python3

ip netns add h1; ip netns add h2
ip link add h1-eth0 type veth peer name s1-eth1
ip link add h2-eth0 type veth peer name s1-eth2
ip link set h1-eth0 netns h1; ip link set h2-eth0 netns h2
ip netns exec h1 ip link set h1-eth0 address 00:00:00:00:01:01
ip netns exec h2 ip link set h2-eth0 address 00:00:00:00:02:02
ip netns exec h1 ip addr add 10.0.1.1/24 dev h1-eth0
ip netns exec h2 ip addr add 10.0.2.2/24 dev h2-eth0
for h in h1 h2; do
    ip netns exec $h ip link set lo up
    ip netns exec $h ip link set $h-eth0 up
    ip netns exec $h ip route add default dev $h-eth0
done
ip netns exec h1 ip neigh add 10.0.2.2 lladdr 00:00:00:00:02:02 dev h1-eth0
ip netns exec h2 ip neigh add 10.0.1.1 lladdr 00:00:00:00:01:01 dev h2-eth0
ip link set s1-eth1 up; ip link set s1-eth2 up

simple_switch -i 1@s1-eth1 -i 2@s1-eth2 --thrift-port 9090 \
    --log-file /tmp/s1 --log-flush "$JSON" >/tmp/s1.out 2>&1 &
sleep 3
pgrep -x simple_switch >/dev/null || { echo "BMv2 FAILED TO START"; cat /tmp/s1.out; exit 1; }
echo "BMv2 $(simple_switch --version) started with $(basename "$JSON")"

cli() { echo "$1" | simple_switch_CLI --thrift-port 9090 | grep -E "Error|Invalid|entry handle" ; }

ping5() {  # ICMP echo x5 from h1 to h2 via scapy; prints replies received
    ip netns exec h1 $PY - <<'EOF'
from scapy.all import IP, ICMP, sr1, conf
conf.verb = 0
ok = sum(sr1(IP(dst="10.0.2.2")/ICMP(seq=i), iface="h1-eth0", timeout=1) is not None for i in range(5))
print(f"replies: {ok}/5")
EOF
}

cli "table_add ipv4_lpm ipv4_forward 10.0.2.2/32 => 00:00:00:00:02:02 2"
cli "table_add ipv4_lpm ipv4_forward 10.0.1.1/32 => 00:00:00:00:01:01 1"

echo "== T1: plain forwarding (INT off)"
ping5

echo "== T2: mitigation_table drop 10.0.1.1 -> 10.0.2.2"
cli "table_add mitigation_table mitigate_drop 10.0.1.1 10.0.2.2 =>"
ping5
cli "table_delete mitigation_table 0"
echo "   after removing the rule:"
ping5

echo "== T3: INT source enabled on s1 (switch_id=1)"
cli "table_add switch_config set_switch_role 0&&&0 => 1 1 0 1"
ip netns exec h2 $PY - <<'EOF' &
from scapy.all import sniff, Ether, IP, ICMP, conf, raw
conf.verb = 0
pkts = sniff(iface="h2-eth0", timeout=5, filter="ip src 10.0.1.1")
for p in pkts[:2]:
    ip = p[IP]
    print(f"   at h2: frame={len(p)}B ip.totalLen={ip.len} ip.proto={ip.proto} "
          f"bytes_after_ip_hdr={len(raw(ip.payload))} icmp_parsed={p.haslayer(ICMP) and p[ICMP].type == 8}")
print(f"   packets seen at h2: {len(pkts)}")
EOF
sleep 1
ping5
wait
pkill -x simple_switch
