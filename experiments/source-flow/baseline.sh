#!/usr/bin/env bash
# Timing adapter for the existing Python API. All experimental representations,
# queries and summary construction live in the native tools.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="$PWD/../../python" PYTHONDONTWRITEBYTECODE=1 LC_ALL=C
for dir in "$@"; do
    echo "$dir"
    /usr/bin/time -o "$dir/xair.time" -f '%e %M %x' python3 -u -c '
import gc,signal,sys,time,xair
def limit(*args):
    raise TimeoutError
signal.signal(signal.SIGALRM,limit)
for path in sys.argv[1:]:
    start=time.perf_counter()
    with open(path) as fh: g=xair.Graph.load(fh)
    loaded=time.perf_counter()
    for fn in g.select("function"):
        signal.setitimer(signal.ITIMER_REAL,0.5)
        try:
            a=xair.trace_inputs(g,fn["id"])
        except TimeoutError:
            print(fn["id"],fn["name"],"-","-","-","-","timeout",sep="\t")
            continue
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
        print(fn["id"],fn["name"],len(a["parameters"]),sum(1<<k for k in a["returns"]),"-","-",int(a["status"]!="complete"),sep="\t")
    print(path, len(g.nodes), len(g.edges), loaded-start, time.perf_counter()-loaded, file=sys.stderr)
    del g
    gc.collect()
' "$dir"/input/*.json > "$dir/xair.tsv" 2>"$dir/xair.log"
done
