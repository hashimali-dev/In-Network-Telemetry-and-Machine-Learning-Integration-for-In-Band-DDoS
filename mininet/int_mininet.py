#!/usr/bin/env python3
"""Real Mininet topology for the INT-DDoS testbed on BMv2 1.15.7.

Builds the same h1/h3 - s1 - s2 - s3 - h2 (+ collector c1) network through the
Mininet orchestrator, with a P4Switch class that launches simple_switch /
simple_switch_grpc on Mininet-created veth ports. Replaces the hand-built
namespace version so the experiments run "in Mininet" as the paper requires.

    python3 int_mininet.py --mode connectivity   # pingall + INT report check
    python3 int_mininet.py --mode closed-loop     # P4Runtime auto-mitigation

s1 is started with simple_switch_grpc (P4Runtime :50051); s2/s3 use simple_switch.
"""
import argparse
import os
import sys
import time

from mininet.net import Mininet
from mininet.node import Host, Switch
from mininet.link import TCLink
from mininet.topo import Topo
from mininet.log import setLogLevel

BUILD = "/work/build/v2"
JSON = f"{BUILD}/int_ddos_v2.json"
PY = "/root/p4-python-venv/bin/python3"
NOOFFLOAD = "/work/tools/nooffload.py"


class P4Host(Host):
    def config(self, **kw):
        r = super().config(**kw)
        # BMv2 does not fill offloaded checksums; disable offloads so real
        # kernel TCP/UDP works across the software switch.
        self.cmd(f"{PY} {NOOFFLOAD} {self.defaultIntf().name}")
        return r


class P4Switch(Switch):
    """BMv2 simple_switch(_grpc) as a Mininet switch."""
    def __init__(self, name, device_id, grpc=False, thrift_port=9090,
                 grpc_port=50051, json_path=JSON, **kw):
        super().__init__(name, **kw)
        self.device_id = device_id
        self.grpc = grpc
        self.thrift_port = thrift_port
        self.grpc_port = grpc_port
        self.json_path = json_path

    def start(self, controllers):
        args = ["simple_switch_grpc" if self.grpc else "simple_switch",
                "--device-id", str(self.device_id), "--thrift-port", str(self.thrift_port)]
        for port, intf in self.intfs.items():
            if port == 0:   # skip loopback
                continue
            args += ["-i", f"{port}@{intf.name}"]
        args += [self.json_path]
        if self.grpc:
            args += ["--", "--grpc-server-addr", f"0.0.0.0:{self.grpc_port}"]
        args += [">", f"/tmp/{self.name}.log", "2>&1", "&"]
        self.cmd(" ".join(args))
        time.sleep(1)

    def stop(self, deleteIntfs=True):
        self.cmd("kill %simple_switch 2>/dev/null; kill %simple_switch_grpc 2>/dev/null")
        super().stop(deleteIntfs)


class INTTopo(Topo):
    def build(self, grpc_s1=False):
        h1 = self.addHost("h1", cls=P4Host, ip="10.0.1.1/24", mac="00:00:00:00:01:01")
        h3 = self.addHost("h3", cls=P4Host, ip="10.0.1.3/24", mac="00:00:00:00:01:03")
        h2 = self.addHost("h2", cls=P4Host, ip="10.0.2.2/24", mac="00:00:00:00:02:02")
        c1 = self.addHost("c1", cls=P4Host, ip="10.0.9.1/24", mac="00:00:00:00:0c:01")
        s1 = self.addSwitch("s1", cls=P4Switch, device_id=1, grpc=grpc_s1, thrift_port=9090)
        s2 = self.addSwitch("s2", cls=P4Switch, device_id=2, thrift_port=9091)
        s3 = self.addSwitch("s3", cls=P4Switch, device_id=3, thrift_port=9092)
        # explicit ports so the control-plane config matches
        self.addLink(h1, s1, port2=1); self.addLink(s1, s2, port1=2, port2=1)
        self.addLink(s2, s3, port1=2, port2=1); self.addLink(s3, h2, port1=2)
        self.addLink(c1, s1, port2=3); self.addLink(c1, s3, port2=3)
        self.addLink(h3, s1, port2=4)


def thrift(sw, *cmds):
    pipe = "\n".join(cmds)
    sw.cmd(f"echo '{pipe}' | simple_switch_CLI --thrift-port {sw.thrift_port} >/dev/null 2>&1")


def static_config(net):
    s1, s2, s3 = net.get("s1", "s2", "s3")
    thrift(s1,
           "table_set_default switch_id_cfg set_switch_id 1",
           "table_add ipv4_lpm ipv4_forward 10.0.2.2/32 => 00:00:00:00:00:02 2",
           "table_add ipv4_lpm ipv4_forward 10.0.1.1/32 => 00:00:00:00:01:01 1",
           "table_add ipv4_lpm ipv4_forward 10.0.1.3/32 => 00:00:00:00:01:03 4",
           "table_add int_edge_ingress mark_int_edge 1 =>",
           "table_add int_edge_ingress mark_int_edge 4 =>",
           "table_add int_edge_egress mark_int_edge 1 =>",
           "table_add int_edge_egress mark_int_edge 4 =>",
           "mirroring_add 500 3")
    thrift(s2,
           "table_set_default switch_id_cfg set_switch_id 2",
           "table_add ipv4_lpm ipv4_forward 10.0.2.2/32 => 00:00:00:00:00:03 2",
           "table_add ipv4_lpm ipv4_forward 10.0.1.0/24 => 00:00:00:00:00:01 1")
    thrift(s3,
           "table_set_default switch_id_cfg set_switch_id 3",
           "table_add ipv4_lpm ipv4_forward 10.0.2.2/32 => 00:00:00:00:02:02 2",
           "table_add ipv4_lpm ipv4_forward 10.0.1.0/24 => 00:00:00:00:00:02 1",
           "table_add int_edge_ingress mark_int_edge 2 =>",
           "table_add int_edge_egress mark_int_edge 2 =>",
           "mirroring_add 500 3")


def arp(net):
    h1, h2, h3 = net.get("h1", "h2", "h3")
    for h in (h1, h3):
        h.cmd("ip neigh add 10.0.2.2 lladdr 00:00:00:00:02:02 dev " + h.defaultIntf().name)
        h.cmd("ip route add default dev " + h.defaultIntf().name)
    h2.cmd("ip neigh add 10.0.1.1 lladdr 00:00:00:00:01:01 dev " + h2.defaultIntf().name)
    h2.cmd("ip neigh add 10.0.1.3 lladdr 00:00:00:00:01:03 dev " + h2.defaultIntf().name)
    h2.cmd("ip route add default dev " + h2.defaultIntf().name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["connectivity", "closed-loop"], default="connectivity")
    a = ap.parse_args()
    setLogLevel("warning")
    grpc = a.mode == "closed-loop"
    net = Mininet(topo=INTTopo(grpc_s1=grpc), controller=None, link=TCLink)
    net.start()
    h1, h2, h3, c1 = net.get("h1", "h2", "h3", "c1")
    for name in ("c1",):
        pass
    arp(net)

    if a.mode == "connectivity":
        static_config(net)
        time.sleep(1)
        print("== Mininet connectivity on the data paths (c1 is a passive collector) ==")
        for src, dst in (("h1", "h2"), ("h3", "h2")):
            loss = net.ping([net.get(src), net.get(dst)], timeout="1")
            print(f"  {src} <-> {dst}: {loss:.0f}% loss")
        print("== INT reports captured at collector c1 (TCP SYN h1->h2) ==")
        c1.cmd(f"{PY} /work/tools/int_sniff.py {c1.defaultIntf().name} 4 reports > /tmp/rep.txt 2>/dev/null &")
        time.sleep(1)
        h1.cmd("python3 -c \"import socket; s=socket.socket(); s.settimeout(2); "
               "s.connect(('10.0.2.2',80))\" 2>/dev/null")
        h1.cmd(f"{PY} /work/tools/traffic.py benign --dst 10.0.2.2 --rate 10 --duration 3 >/dev/null 2>&1")
        time.sleep(3)
        print(open("/tmp/rep.txt").read() if os.path.exists("/tmp/rep.txt") else "(no capture)")
    else:
        run_closed_loop(net)
    net.stop()


def run_closed_loop(net):
    import subprocess
    h1, h2, h3, s1 = net.get("h1", "h2", "h3", "s1")
    h2.cmd(f"{PY} /work/tools/traffic.py server --port 80 >/tmp/server.out 2>&1 &")
    time.sleep(1)
    # The collector/controller runs in the ROOT namespace (as a real SDN
    # controller does): it reaches s1's P4Runtime on localhost, and the mirror
    # egress ports s1-eth3 / s3-eth3 live in root too (Mininet switches are not
    # namespaced), so it sniffs the telemetry there.
    if os.path.exists("/tmp/p4rt_ready"):
        os.remove("/tmp/p4rt_ready")
    env = dict(os.environ, PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION="python")
    coll = subprocess.Popen(
        [PY, "/work/collector/int_collector_live.py", "-i", "s1-eth3", "-i", "s3-eth3",
         "--model", f"{BUILD}/results_live", "--grpc", "127.0.0.1:50051", "--device-id", "1",
         "--p4info", f"{BUILD}/int_ddos_v2.p4info.txtpb", "--bmv2", JSON,
         "--window", "0.5", "--duration", "18", "--events", f"{BUILD}/events_mn.json"],
        stdout=open("/tmp/coll.out", "w"), stderr=subprocess.STDOUT, env=env)
    for _ in range(60):
        if os.path.exists("/tmp/p4rt_ready"):
            break
        time.sleep(0.2)
    static_config(net)
    print("P4Runtime pipeline installed; static config applied (Mininet)")
    h1.cmd(f"{PY} /work/tools/traffic.py benign --dst 10.0.2.2 --rate 20 --duration 16 >/tmp/ben.out 2>&1 &")
    time.sleep(5)
    print(">>> starting non-spoofed SYN flood from h3")
    h3.cmd(f"{PY} /work/tools/traffic.py synflood --dst 10.0.2.2 --pps 2500 "
           f"--duration 8 --iface {h3.defaultIntf().name} --spoof off >/tmp/atk.out 2>&1")
    time.sleep(6)
    print("=== collector ==="); print(open("/tmp/coll.out").read())
    import json
    if os.path.exists(f"{BUILD}/events_mn.json"):
        e = json.load(open(f"{BUILD}/events_mn.json"))
        atk = [m for m in e["mitigations"] if m["src"] == "10.0.1.3"]
        print("mitigations:", e["mitigations"])
        if atk:
            print(f"\nATTACKER BLOCKED in Mininet: detect {atk[0]['t_detect_since_start']-5.0:.2f}s, "
                  f"P4Runtime install {atk[0]['install_ms']}ms")


if __name__ == "__main__":
    main()
