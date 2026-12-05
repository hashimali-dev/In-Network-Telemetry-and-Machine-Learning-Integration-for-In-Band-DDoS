#!/bin/bash
# One independent capture run for the revised evaluation (namespace harness).
#   collect_run.sh <RUN_ID> <SEED> <standard|shift> <DURATION_S>
# Fresh topology + fresh collector per run; schedule from tools/run_schedule.py.
set -u
RUN=$1; SEED=$2; MODE=$3; DUR=$4
export JSON=/work/build/v2/int_ddos_v2.json BMV2_LOG=0
OUTD=/work/build/v3/runs
mkdir -p $OUTD
source /work/tools/topo_up.sh
PY=/root/p4-python-venv/bin/python3

ip netns exec h2 $PY /work/tools/traffic.py server --port 80 >/tmp/server.out 2>&1 &
sleep 1
echo "idle 0 -" > /tmp/label
$PY /work/collector/int_collector_v3.py -i c1-s1 -i c1-s3 --window 0.5 --min-reports 2 \
    --run $RUN --csv $OUTD/${RUN}_features.csv --raw-csv $OUTD/${RUN}_raw.csv \
    --label-file /tmp/label --duration $DUR >/tmp/coll.out 2>&1 &
COLL=$!
sleep 1
echo "run $RUN seed $SEED mode $MODE"
$PY /work/tools/run_schedule.py --run $RUN --seed $SEED --mode $MODE --out $OUTD
echo "idle 0 -" > /tmp/label
wait $COLL
cat /tmp/coll.out
pkill -x simple_switch 2>/dev/null; true
