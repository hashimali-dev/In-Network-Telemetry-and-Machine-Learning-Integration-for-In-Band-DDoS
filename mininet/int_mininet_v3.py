#!/usr/bin/env python3
"""Repeated closed-loop run through the Mininet orchestrator (revised evaluation).

Same procedure and outputs as tools/closed_loop_v3.sh (namespace harness):
a timed benign client, a victim-side attack-packet sniffer, the live v3
collector (gate or cascade policy) and a non-spoofed flood from h3.

    python3 int_mininet_v3.py --run M01 --policy gate --kind syn --pps 2500
"""
import argparse
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from int_mininet import INTTopo, JSON, PY, arp, static_config  # noqa: E402
from mininet.link import TCLink  # noqa: E402
from mininet.log import setLogLevel  # noqa: E402
from mininet.net import Mininet  # noqa: E402

EV = "/work/build/v3/eval"
OUT = "/work/build/v3/closed_loop"

SNIFF = """import logging; logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
from scapy.all import sniff, IP
import time, sys
def cb(p):
    if p.haslayer(IP) and p[IP].src == "10.0.1.3":
        print(f"{time.time():.6f}", flush=True)
sniff(iface=sys.argv[1], timeout=30, prn=cb, store=False)
"""
BENIGN = """import socket, time
t_end = time.time() + 22
while time.time() < t_end:
    t = time.time()
    try:
        c = socket.socket(); c.settimeout(1.0); c.connect(("10.0.2.2", 80))
        c.sendall(b"GET / HTTP/1.0\\r\\n\\r\\n"); c.recv(64); c.close()
        print(f"{t:.6f} 1 {(time.time()-t)*1000:.3f}", flush=True)
    except OSError:
        print(f"{t:.6f} 0 {(time.time()-t)*1000:.3f}", flush=True)
    time.sleep(max(0.0, 0.05 - (time.time() - t)))
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--policy", choices=["gate", "cascade"], default="gate")
    ap.add_argument("--kind", choices=["syn", "udp"], default="syn")
    ap.add_argument("--pps", type=int, default=2500)
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    open("/tmp/sniff.py", "w").write(SNIFF)
    open("/tmp/benign.py", "w").write(BENIGN)
    setLogLevel("warning")
    net = Mininet(topo=INTTopo(grpc_s1=True), controller=None, link=TCLink)
    net.start()
    h1, h2, h3 = net.get("h1", "h2", "h3")
    arp(net)
    h2.cmd(f"{PY} /work/tools/traffic.py server --port 80 >/tmp/server.out 2>&1 &")
    h2.cmd(f"{PY} /tmp/sniff.py {h2.defaultIntf().name} > {OUT}/{a.run}_victim.txt 2>/dev/null &")
    time.sleep(2)
    if os.path.exists("/tmp/p4rt_ready"):
        os.remove("/tmp/p4rt_ready")
    cmd = [PY, "/work/collector/int_collector_live_v3.py", "-i", "s1-eth3", "-i", "s3-eth3",
           "--policy", a.policy, "--model", f"{EV}/stage1_all_standard.pkl",
           "--grpc", "127.0.0.1:50051", "--device-id", "1",
           "--p4info", "/work/build/v2/int_ddos_v2.p4info.txtpb", "--bmv2", JSON,
           "--window", "0.5", "--duration", "26", "--events", f"{OUT}/{a.run}_events.json"]
    if a.policy == "cascade":
        cmd += ["--stage2-model", f"{EV}/stage2_fold_SHIFT.keras",
                "--stage2-scaler", f"{EV}/stage2_scaler_SHIFT.npz"]
    env = dict(os.environ, PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION="python")
    coll = subprocess.Popen(cmd, stdout=open(f"{OUT}/{a.run}_collector.log", "w"),
                            stderr=subprocess.STDOUT, env=env)
    for _ in range(150):
        if os.path.exists("/tmp/p4rt_ready"):
            break
        time.sleep(0.2)
    static_config(net)
    h1.cmd(f"{PY} /tmp/benign.py > {OUT}/{a.run}_benign.txt 2>/dev/null &")
    time.sleep(6)
    t_cmd = time.time()
    fl = "synflood" if a.kind == "syn" else "udpflood --dport 80 --size 32"
    gen = h3.cmd(f"{PY} /work/tools/traffic.py {fl} --dst 10.0.2.2 --pps {a.pps} --duration 8 "
                 f"--iface {h3.defaultIntf().name} --spoof off 2>&1").strip()
    json.dump({"run": a.run, "policy": a.policy, "kind": a.kind, "pps": a.pps, "harness": "mininet",
               "t_attack_cmd_epoch": t_cmd, "generator": gen}, open(f"{OUT}/{a.run}_meta.json", "w"))
    coll.wait(timeout=60)
    time.sleep(1)
    net.stop()
    print(a.run, open(f"{OUT}/{a.run}_collector.log").read().strip().splitlines()[-1])


if __name__ == "__main__":
    main()
