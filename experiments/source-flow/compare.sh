#!/usr/bin/env bash
# Each timed pass uses a new process. The builder parses its input once,
# so the per-option timer excludes the common source import.
set -euo pipefail
bin=${1:?build directory}
shift
export LC_ALL=C
for d in "$@"; do
    echo "$d"
    /usr/bin/time -f '%e %M %x' -o "$d/build.time" "$bin/flow-build" all "$d" "$d"/input/*.json > "$d/build.csv"
    echo 'mode,functions,rounds,open_ms,first_ms,median_ms,peak_KiB,max_read_bytes,checksum' > "$d/scan.csv"
    cp "$d/scan.csv" "$d/bench.csv"
    for mode in csr gsa rvsdg dyck poly hybrid compact; do
        idx="$d/$mode.xflow"
        "$bin/flow-query" "$idx" verify
        "$bin/flow-query" "$idx" dump > "$d/$mode.tsv"
        "$bin/flow-query" "$idx" scan 6 >> "$d/scan.csv"
        if [[ $mode == dyck || $mode == hybrid || $mode == compact ]]; then
            "$bin/flow-query" "$idx" bench 6 >> "$d/bench.csv"
            [[ $(tail -1 "$d/scan.csv" | cut -d, -f9) == "$(tail -1 "$d/bench.csv" | cut -d, -f9)" ]]
        else
            tail -1 "$d/scan.csv" >> "$d/bench.csv"
        fi
    done
    cmp "$d/gsa.tsv" "$d/rvsdg.tsv"
    # Compact has additional memory and call semantics beyond hybrid.
    /usr/bin/time -f '%e %M %x' -o "$d/compact.time" "$bin/flow-build" compact "$d/only" "$d"/input/*.json > "$d/only.csv"
    cmp "$d/compact.xflow" "$d/only/compact.xflow"
done
