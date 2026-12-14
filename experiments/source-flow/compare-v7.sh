#!/usr/bin/env bash
# BIN, source benchmark root, result directory, saved v6 tools, v4 primary baseline.
set -euo pipefail
cd "$(dirname "$0")"
bin=$1
src=$2
root=$3
previous=$4
original=$5
headers="$src/v3/headers"
for variant in unprofiled allocators extended; do
    unset XAIR_FLOW_ALLOCATORS XAIR_FLOW_CALLBACKS XAIR_FLOW_NO_PERCENT_N XAIR_FLOW_VIRTUALS
    state=open
    if [[ $variant != unprofiled ]]; then
        export XAIR_FLOW_ALLOCATORS="$PWD/tests/allocator-contracts.tsv"
        state=allocators
    fi
    if [[ $variant == extended ]]; then
        export XAIR_FLOW_CALLBACKS="$PWD/tests/callback-contracts.tsv"
        export XAIR_FLOW_NO_PERCENT_N=1
        export XAIR_FLOW_VIRTUALS="$PWD/tests/dispatch-v7-virtuals.tsv"
    fi
    out="$root/$variant"
    bash compact-bench.sh "$bin" "$src" "$out" "$previous" "$headers" "$headers" compact-v6
    # v6 sees only the allocator setting. Verify the old runs replay exactly.
    ref=verified
    if [[ $variant == unprofiled ]]; then ref=unprofiled; fi
    for p in small tinyxml2 zlib lcms libxml2; do
        cmp "$out/compact-v6/$p/compact.xflow" "$src/v6/$ref/compact/$p/compact.xflow"
    done
    bash tests/check-original.sh "$original" "$out/compact" 50 | tee "$out/original.txt" ||
        [[ $? == 2 && $variant != extended ]]
    bash tests/score-projects.sh "$out" compact-v6
    ORACLE=tests/project-union.tsv bash tests/score-projects.sh "$out" compact-v6
    bash tests/check-project-state.sh "$bin" "$out" compact-v6 "$state"
    bash tests/check-project-outputs.sh "$bin" "$out" original
done
bash tests/check-allocators.sh "$root/unprofiled" "$root/allocators" mixed
bash tests/check-project-v7.sh "$src" "$root/extended"
