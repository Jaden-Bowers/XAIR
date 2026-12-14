#!/usr/bin/env bash
# Retrospective checks against Little CMS 2.16 cmspack.c and cmsalpha.c.
# Run check-coverage.sh first to prepare the paired rows and port counts.
set -euo pipefail
bin=$1
run=$2
db="$run/compact/lcms/compact.xflow"
for fn in Pack4Bytes Pack4Words Unroll4Bytes from8to16; do
    "$bin/flow-query" "$db" outputs "$fn" | awk -F '\t' -v fn="$fn" -v mode="${3:-v5}" '
        BEGIN {
            unpack=(fn=="Unroll4Bytes")
            single=(fn=="from8to16")
            step=(fn=="Pack4Words" ? 2 : 1)
            width=(fn=="Pack4Bytes" ? 1 : 2)
        }
        {
            name=(unpack ? "wIn" : "output")
            label="output store " name "[" (NR-1)*step "] bytes=" width
            if(single)label="output store BitCast[0]"
            data=(unpack ? 4 : 2)
            addr=(single ? 1 : NR>1 ? 6 : unpack ? 2 : 4)
            issues=(mode=="original" && single ? 64 : 0)
            if(NF!=7 || $3!=label || $4!=data || $5!=0 || $6!=addr || $7!=issues)bad++
        }
        END{exit (bad || NR!=(single ? 1 : 4))}'
done
echo "13 store rows matched"
if [[ ${3:-v5} == original ]]; then
    # The original rule keeps a warning on both void functions even
    # when the selected input to the store is now tracked.
    for pair in 'lcms cmsSetProfileVersion' 'libxml2 xmlValidateNotationCallback'; do
        read -r project fn <<< "$pair"
        awk -F '\t' -v fn="$fn" '$2==fn && int($7/64)%2 {n++} END{exit n!=1}' \
            "$run/compact/$project/compact.tsv"
    done
    exit 0
fi
# Both stores consume a callee result that carries a memory warning.
for pair in 'lcms cmsSetProfileVersion' 'libxml2 xmlValidateNotationCallback'; do
    read -r project fn <<< "$pair"
    awk -F '\t' -v fn="$fn" '$2==fn && int($7/2)%2 {n++} END{exit n!=1}' \
        "$run/compact/$project/compact.tsv"
done
for p in tinyxml2 zlib lcms libxml2; do
    d="$run/compact/$p"
    awk -F '\t' 'NR==FNR{ports[$1]=$3+$4;next}
        !$14 && ports[$1]{print $1,ports[$1],int($7/64)%2}' "$d/ports.tsv" "$d/paired.tsv" |
    while read -r id count gained; do
        "$bin/flow-query" "$d/compact.xflow" outputs "$id" |
            awk -F '\t' -v count="$count" 'NF!=7 || $7{bad++} END{exit (bad || NR!=count)}'
        "$bin/flow-query" "$d/compact.xflow" effects "$id" |
            awk -F '\t' -v id="$id" -v gained="$gained" '
                NF!=8 {bad++}
                $8 {issues++}
                $4~/^output store / {stores++}
                END{if(bad || !NR)exit 1; print id,gained,issues+0,stores+0}'
    done > "$d/effect-audit.txt"
done
awk '{n++; issues+=($3!=0); gained+=$2; extra+=($2 && $3); store+=($2 && $4)}
    END{print n,"clear summaries with outputs,",issues,"with warnings on expanded effects"
        print gained,"newly covered void functions,",extra,"with expanded warnings,",store,"with reachable stores"
        if(!n || !gained)exit 1}' "$run/compact"/{tinyxml2,zlib,lcms,libxml2}/effect-audit.txt
