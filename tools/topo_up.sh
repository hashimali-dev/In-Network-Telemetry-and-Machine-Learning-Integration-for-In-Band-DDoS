#!/bin/bash
# Builds the 3-switch INT topology and starts BMv2. Meant to be sourced.
#
#   h1 --1[s1]2-- 1[s2]2 --1[s3]2-- h2        s1, s3: INT edge (source/sink)
#   h3 --4/  3 |                 | 3           s2:     INT transit
#              +------- c1 ------+             c1:     telemetry collector
#
# h1 10.0.1.1 (benign client), h3 10.0.1.3 (attacker), h2 10.0.2.2 (victim server)
# Env: JSON (compiled program), BMV2_LOG=1 to enable per-packet switch logs.
JSON=${JSON:-/work/build/v2/int_ddos_v2.json}
PY=/root/p4-python-venv/bin/python3

veth() { ip link add "$1" type veth peer name "$2"; }
ns_if() {  # ns iface mac [ip/len]
    ip link set "$2" netns "$1"
    ip netns exec "$1" ip link set "$2" address "$3"
    [ -n "${4:-}" ] && ip netns exec "$1" ip addr add "$4" dev "$2"
    ip netns exec "$1" ip link set "$2" up
}

# The collector interfaces (c1-s1, c1-s3) stay in the ROOT namespace so the
# collector can both sniff the sink reports and reach s1's P4Runtime gRPC on
# 127.0.0.1. h1/h2/h3 are in their own namespaces.
for n in h1 h2 h3; do ip netns add $n; ip netns exec $n ip link set lo up; done
veth h1-eth0 s1-eth1; veth s1-eth2 s2-eth1; veth s2-eth2 s3-eth1; veth s3-eth2 h2-eth0
veth c1-s1 s1-eth3;   veth c1-s3 s3-eth3;   veth h3-eth0 s1-eth4
ns_if h1 h1-eth0 00:00:00:00:01:01 10.0.1.1/24
ns_if h3 h3-eth0 00:00:00:00:01:03 10.0.1.3/24
ns_if h2 h2-eth0 00:00:00:00:02:02 10.0.2.2/24
ip link set c1-s1 address 00:00:00:00:0c:01; ip link set c1-s1 up
ip link set c1-s3 address 00:00:00:00:0c:03; ip link set c1-s3 up
for h in h1 h3; do
    ip netns exec $h ip route add default dev $h-eth0
    ip netns exec $h ip neigh add 10.0.2.2 lladdr 00:00:00:00:02:02 dev $h-eth0
done
ip netns exec h2 ip route add default dev h2-eth0
ip netns exec h2 ip neigh add 10.0.1.1 lladdr 00:00:00:00:01:01 dev h2-eth0
ip netns exec h2 ip neigh add 10.0.1.3 lladdr 00:00:00:00:01:03 dev h2-eth0
for i in s1-eth1 s1-eth2 s1-eth3 s1-eth4 s2-eth1 s2-eth2 s3-eth1 s3-eth2 s3-eth3; do
    ip link set $i up
done

# Software switches don't fill offloaded checksums, so disable NIC offloads on
# every host-facing endpoint (both namespace side and switch side of the veth).
for spec in "h1 h1-eth0" "h2 h2-eth0" "h3 h3-eth0"; do
    set -- $spec
    ip netns exec "$1" $PY /work/tools/nooffload.py "$2" >/dev/null
done
$PY /work/tools/nooffload.py c1-s1 >/dev/null; $PY /work/tools/nooffload.py c1-s3 >/dev/null
for i in s1-eth1 s1-eth2 s1-eth3 s1-eth4 s2-eth1 s2-eth2 s3-eth1 s3-eth2 s3-eth3; do
    $PY /work/tools/nooffload.py "$i" >/dev/null
done

start_sw() {  # name device_id thrift_port ifaces...
    local name=$1 dev=$2 port=$3; shift 3
    local args=() p=1 log=()
    for i in "$@"; do args+=(-i "$p@$i"); p=$((p+1)); done
    [ "${BMV2_LOG:-0}" = 1 ] && log=(--log-file /tmp/$name --log-flush)
    simple_switch --device-id "$dev" --thrift-port "$port" "${args[@]}" "${log[@]}" \
        "$JSON" >/tmp/$name.out 2>&1 &
}
# S1_GRPC=1 starts s1 as simple_switch_grpc (P4Runtime on :50051); its static
# config is then applied by calling apply_static_config after a P4Runtime client
# has installed the pipeline (SetForwardingPipelineConfig re-inits the tables).
if [ "${S1_GRPC:-0}" = 1 ]; then
    log=(); [ "${BMV2_LOG:-0}" = 1 ] && log=(--log-file /tmp/s1 --log-flush)
    simple_switch_grpc --device-id 1 --thrift-port 9090 \
        -i 1@s1-eth1 -i 2@s1-eth2 -i 3@s1-eth3 -i 4@s1-eth4 "${log[@]}" \
        "$JSON" -- --grpc-server-addr 0.0.0.0:50051 >/tmp/s1.out 2>&1 &
else
    start_sw s1 1 9090 s1-eth1 s1-eth2 s1-eth3 s1-eth4
fi
start_sw s2 2 9091 s2-eth1 s2-eth2
start_sw s3 3 9092 s3-eth1 s3-eth2 s3-eth3
sleep 4
[ "$(pgrep -fc simple_switch)" -ge 3 ] || { echo "BMv2 FAILED"; cat /tmp/s*.out; exit 1; }
echo "3 x BMv2 $(simple_switch --version) running $(basename "$JSON") (logging=${BMV2_LOG:-0}, s1_grpc=${S1_GRPC:-0})"

cli() {  # thrift_port commands...
    local port=$1; shift
    printf '%s\n' "$@" | simple_switch_CLI --thrift-port "$port" | grep -iE "error|invalid" && echo "   ^ CLI error on port $port"
    true
}
apply_static_config() {
cli 9090 "table_set_default switch_id_cfg set_switch_id 1" \
         "table_add ipv4_lpm ipv4_forward 10.0.2.2/32 => 00:00:00:00:00:02 2" \
         "table_add ipv4_lpm ipv4_forward 10.0.1.1/32 => 00:00:00:00:01:01 1" \
         "table_add ipv4_lpm ipv4_forward 10.0.1.3/32 => 00:00:00:00:01:03 4" \
         "table_add int_edge_ingress mark_int_edge 1 =>" \
         "table_add int_edge_ingress mark_int_edge 4 =>" \
         "table_add int_edge_egress mark_int_edge 1 =>" \
         "table_add int_edge_egress mark_int_edge 4 =>" \
         "mirroring_add 500 3"
cli 9091 "table_set_default switch_id_cfg set_switch_id 2" \
         "table_add ipv4_lpm ipv4_forward 10.0.2.2/32 => 00:00:00:00:00:03 2" \
         "table_add ipv4_lpm ipv4_forward 10.0.1.0/24 => 00:00:00:00:00:01 1"
cli 9092 "table_set_default switch_id_cfg set_switch_id 3" \
         "table_add ipv4_lpm ipv4_forward 10.0.2.2/32 => 00:00:00:00:02:02 2" \
         "table_add ipv4_lpm ipv4_forward 10.0.1.0/24 => 00:00:00:00:00:02 1" \
         "table_add int_edge_ingress mark_int_edge 2 =>" \
         "table_add int_edge_egress mark_int_edge 2 =>" \
         "mirroring_add 500 3"
}
# Apply immediately unless the caller wants to sequence it after pipeline install.
[ "${SKIP_CONFIG:-0}" = 1 ] || apply_static_config
