#!/usr/bin/env bash
# Additional retrospective checks for libxml2 2.12.7. Check actual graph
# paths because zero-parameter getters have identical empty formal masks.
set -euo pipefail
bin=$1
run=$2
for version in "${3:-compact-v3}" compact; do
    db="$run/$version/libxml2/compact.xflow"
    query() { "$bin/flow-query" "$db" "$@"; }
    global_path() {
        local fn=$1 name=$2 row
        row=$(query list "$fn" | awk -F '\t' -v name="object global $name" '$3==name {print $1}')
        [[ -n $row ]] && [[ $(query trace "$fn" "$row") == 'candidate data '* ]]
    }
    hits=0
    for pair in 'xmlGetBufferAllocationScheme xmlBufferAllocScheme' \
                'xmlGetCompressMode xmlCompressMode' \
                'xmlGetExternalEntityLoader xmlCurrentExternalEntityLoader' \
                'xmlThrDefDefaultBufferSize xmlDefaultBufferSizeThrDef'; do
        read -r fn name <<< "$pair"
        if global_path "$fn" "$name"; then hits=$((hits+1)); fi
    done
    if query dump | awk -F '\t' '$2=="xmlXPathNextChildElement" && $4==3 && $5==3 {ok++}
        END {exit ok!=1}'; then hits=$((hits+1)); fi
    echo "$version $hits of 5 matched"
    if [[ $version == compact ]]; then
        [[ $hits == 5 ]]
        # A default initializer and a configurable setter must coexist.
        awk -F '\t' '$1=="xmlFree" && $3=="initial" && $5=="free" {init++}
            $1=="xmlFree" && $3=="assignment" && $4=="parameter" {setter++}
            END{exit !(init && setter)}' "$db.callbacks"
        if [[ ${4:-open} == allocators ]]; then
            grep -q $'\t0\tmodel:allocator:xmlFree:free$' "$db.calls"
        else
            grep -q $'\t0\t<global:xmlFree>$' "$db.calls"
        fi
    fi
done
