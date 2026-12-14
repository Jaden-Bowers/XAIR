#!/usr/bin/env bash
# Separate value checks using the existing source solver. No target compilation.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="$PWD/../../../python" PYTHONDONTWRITEBYTECODE=1
solver=${2:-$HOME/.cache/xair-expansion-merge/xair_scalar_check}
python3 -c '
import xair,sys
with open(sys.argv[1]) as file: g=xair.Graph.load(file)
for name,buf,expected in [("cancellation",None,0),("bytes",[1,0,7],1),("bytes",[1,0,6],0)]:
    fn=next(g.select("function",name=name))["id"]
    for value in [0,1]:
        res=xair.check_return(g,fn,value,tool=sys.argv[2],memory={0:buf} if buf else None)
        print(name,buf,value,res["status"])
        if res["status"]!=("sat" if value==expected else "unsat"): sys.exit(1)
' "$1" "$solver"
