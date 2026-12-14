#!/usr/bin/env bash
set -euo pipefail
echo "mode,scored,data,all_roles,flagged"
for file in "$@"; do
    awk -F '\t' -v mode="$(basename "$file" .tsv)" '
    NR==FNR {d[$1]=$2; c[$1]=$3; a[$1]=$4; size++; next}
    $2 in d {
        if (seen[$2]++) exit 2
        count++
        if ($7!=0) flags++
        if ($4==d[$2]) {
            hits++
            if ($5==c[$2] && $6==a[$2]) full++
        }
    }
    END {
        if(count!=size) exit 1
        printf "%s,%d,%d,%s,%d\n",mode,count,hits,(mode=="xair"?"-":full+0),flags
    }' "${ORACLE:-$(dirname "$0")/known.tsv}" "$file"
done
