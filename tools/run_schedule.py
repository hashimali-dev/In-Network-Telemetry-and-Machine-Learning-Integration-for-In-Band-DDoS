"""Drive one seeded capture run on the namespace testbed (revised evaluation).

Each run is an independent capture session: a fresh BMv2 topology, a fresh
collector, and a phase schedule drawn from SEED. Phases are separated by 1 s
idle gaps (label "idle"), and the order of all phases is shuffled per run, so
runs differ in order, rates and spoofing as well as in timing noise.

  standard  the settings family of the original capture (benign 12-60 req/s;
            SYN and UDP floods 800-3500 pps, spoofed and non-spoofed; UDP
            reflection-style floods at NTP/LDAP/DNS/MSSQL ports and sizes;
            SYN-amid-benign "mixed" phases)
  shift     settings never seen in the standard runs: benign 80-100 req/s,
            floods at 500 and 5000 pps, unseen UDP sizes, unseen reflection
            ports/sizes (SSDP, CHARGEN, SNMP), and UDP-amid-benign mixes

The schedule and the generators' own achieved-rate reports are written to
<out>/<run>_phases.json. Runs only inside the isolated namespace topology.

    python3 run_schedule.py --run R1 --seed 101 --mode standard --out /work/build/v3/runs
"""
import argparse
import json
import random
import subprocess
import time

PY = "/root/p4-python-venv/bin/python3"
T = "/work/tools/traffic.py"
VICTIM = "10.0.2.2"


def benign(rate, dur):
    return ["ip", "netns", "exec", "h1", PY, T, "benign", "--dst", VICTIM,
            "--rate", str(rate), "--duration", str(dur)]


def flood(kind, pps, dur, spoof, dport=80, size=32):
    c = ["ip", "netns", "exec", "h3", PY, T, f"{kind}flood", "--dst", VICTIM, "--pps", str(pps),
         "--duration", str(dur), "--iface", "h3-eth0", "--spoof", "on" if spoof else "off"]
    if kind == "udp":
        c += ["--dport", str(dport), "--size", str(size)]
    return c


def standard(rng):
    ph = []
    for _ in range(5):
        r = rng.randint(12, 60)
        ph.append(("benign", f"benign:rate={r}", [benign(r, 6)]))
    for spoof in (True, True, True, True, False, False):
        p = rng.randint(800, 3500)
        ph.append(("syn_flood", f"syn:pps={p}:spoof={'on' if spoof else 'off'}",
                   [flood("syn", p, 6, spoof)]))
    for spoof in (True, True, True, True, False):
        p = rng.randint(800, 3500)
        ph.append(("udp_flood", f"udp:pps={p}:size=32:spoof={'on' if spoof else 'off'}",
                   [flood("udp", p, 6, spoof, 80, 32)]))
    for port, size in ((123, 440), (389, 180), (53, 512), (1434, 1000)):
        p = rng.randint(1500, 2500)
        ph.append(("udp_reflect", f"reflect:port={port}:size={size}:pps={p}",
                   [flood("udp", p, 6, True, port, size)]))
    for _ in range(2):
        p = rng.randint(1500, 2500)
        ph.append(("mixed", f"mixed:benign=25+syn:pps={p}:spoof=off",
                   [benign(25, 8), flood("syn", p, 6, False)]))
    return ph


def shift(rng):
    ph = []
    for r in (80, 100):
        ph.append(("benign", f"benign:rate={r}", [benign(r, 6)]))
    for p, spoof in ((500, True), (5000, True), (500, False), (5000, False)):
        ph.append(("syn_flood", f"syn:pps={p}:spoof={'on' if spoof else 'off'}",
                   [flood("syn", p, 6, spoof)]))
    for p, size, spoof in ((500, 64, True), (5000, 128, True), (5000, 64, False)):
        ph.append(("udp_flood", f"udp:pps={p}:size={size}:spoof={'on' if spoof else 'off'}",
                   [flood("udp", p, 6, spoof, 80, size)]))
    for port, size in ((1900, 300), (19, 700), (161, 250)):
        ph.append(("udp_reflect", f"reflect:port={port}:size={size}:pps=3000",
                   [flood("udp", 3000, 6, True, port, size)]))
    ph.append(("mixed", "mixed:benign=60+udp:pps=2500:size=32:spoof=off",
               [benign(60, 8), flood("udp", 2500, 6, False, 80, 32)]))
    ph.append(("mixed", "mixed:benign=80+syn:pps=3500:spoof=on",
               [benign(80, 8), flood("syn", 3500, 6, True)]))
    return ph


def setlabel(lab, pid, setting):
    with open("/tmp/label", "w") as f:
        f.write(f"{lab} {pid} {setting}\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--mode", choices=["standard", "shift"], default="standard")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    phases = standard(rng) if a.mode == "standard" else shift(rng)
    rng.shuffle(phases)

    log = []
    setlabel("idle", 0, "-")
    time.sleep(1.0)
    for i, (lab, setting, cmds) in enumerate(phases, start=1):
        setlabel(lab, i, setting)
        t_start = time.time()
        procs = [subprocess.Popen(c, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                 for c in cmds]
        outs = [pr.communicate()[0].strip() for pr in procs]
        t_end = time.time()
        setlabel("idle", 0, "-")
        log.append({"phase": i, "label": lab, "setting": setting, "t_start_epoch": t_start,
                    "t_end_epoch": t_end, "generator_reports": outs})
        print(f"  {a.run} phase {i:2d} {lab:11s} {setting:45s} {t_end - t_start:4.1f}s | "
              + " | ".join(outs), flush=True)
        time.sleep(1.0)
    json.dump({"run": a.run, "seed": a.seed, "mode": a.mode, "phases": log},
              open(f"{a.out}/{a.run}_phases.json", "w"), indent=2)


if __name__ == "__main__":
    main()
