#!/usr/bin/env bash
# Compare exactly the same source exports, label masks and query orders.
set -euo pipefail
export LC_ALL=C
bin=$1
src=$2
out=$3
previous=${4:-}
headers=${5:-}
previous_headers=${6:-}
baseline=compact-v1
if [[ -n $previous ]]; then
    baseline=compact-v2
    if [[ -n $previous_headers ]]; then baseline=${7:-compact-v3}; fi
    [[ -x "$previous/flow-build" && -x "$previous/flow-query" ]]
fi
mkdir -p "$out"
echo 'project,version,functions,build_s,build_KiB,index_bytes,scan_ms,scan_KiB,unflagged,memory,unresolved,local_memory,local_unresolved,bound,modeled,unknown,baseline_finished,same_data' > "$out/results.csv"
for p in small tinyxml2 zlib lcms libxml2; do
    for m in "$baseline" compact; do
        d="$out/$m/$p"
        mkdir -p "$d"
        idx="$d/compact.xflow"
        tools=$bin
        mode=$m
        args=("$src/$p/input/"*.json)
        workload=(6)
        scope=$headers
        if [[ $m == "$baseline" && -n $previous ]]; then
            tools=$previous
            mode=compact
            scope=$previous_headers
        fi
        if [[ $mode == compact && -n $scope && -f $scope/$p/header.json ]]; then
            args+=(--headers "$scope/$p/header.json")
            workload+=("$(wc -l < "$src/$p/compact.tsv")")
        fi
        /usr/bin/time -o "$d/build.time" -f '%e %M' "$tools/flow-build" "$mode" "$d" "${args[@]}" > "$d/build.csv"
        if [[ $m == compact-v1 ]]; then cmp "$idx" "$src/$p/compact.xflow"; fi
        "$tools/flow-query" "$idx" verify
        "$tools/flow-query" "$idx" dump > "$d/full.tsv"
        "$tools/flow-query" "$idx" evidence > "$d/full-evidence.tsv"
        base="$src/$p/compact.tsv"
        cmp <(cut -f1 "$base") <(head -n "$(wc -l < "$base")" "$d/full.tsv" | cut -f1)
        primary() { awk -F '\t' 'NR==FNR {ids[$1]=1;next} $1 in ids' "$base" "$1"; }
        primary "$d/full.tsv" > "$d/compact.tsv"
        primary "$d/full-evidence.tsv" > "$d/evidence.tsv"
        primary "$idx.flags" > "$d/flags.tsv"
        primary "$idx.calls" > "$d/calls.tsv"
        "$tools/flow-query" "$idx" scan "${workload[@]}" > "$d/scan.csv"
        "$tools/flow-query" "$idx" bench "${workload[@]}" > "$d/bench.csv"
        [[ $(cut -d, -f9 "$d/scan.csv") == "$(cut -d, -f9 "$d/bench.csv")" ]]
        awk -v p="$p" -v m="$m" -F '\t' '
            FILENAME==ARGV[1] {split($0,t," ")}
            FILENAME==ARGV[2] && FNR==2 {split($0,b,",")}
            FILENAME==ARGV[3] {split($0,s,",")}
            FILENAME==ARGV[4] {lm+=int($2/2)%2;lu+=int($2/8)%2;mem+=int($3/2)%2;un+=int($3/8)%2;clean+=$3==0}
            FILENAME==ARGV[5] {if($2)bound++;else if($3~/^model:/)model++;else unknown++}
            FILENAME==ARGV[6] {base[$1]=$4}
            FILENAME==ARGV[7] {if(!($1 in base))exit 1; if(base[$1]!="-"){n++;agree+=base[$1]==$4}}
            END {OFS=",";print p,m,s[2],t[1],t[2],b[10],s[6],s[7],clean,mem,un,lm,lu,bound+0,model+0,unknown+0,n,agree}
        ' "$d/build.time" "$d/build.csv" "$d/scan.csv" "$d/flags.tsv" "$d/calls.tsv" "$src/$p/xair.tsv" "$d/compact.tsv" |tee -a "$out/results.csv"
    done
done
