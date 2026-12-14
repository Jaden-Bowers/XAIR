#!/usr/bin/env bash
set -euo pipefail
oracle=${ORACLE:-$(dirname "$0")/project-data.tsv}
for m in "${2:-compact-v1}" compact; do
    awk -F '\t' -v m="$m" '
    NR==FNR{expected[$1,$2]=$3;total++;next}
    {n=split(FILENAME,path,"/");project=path[n-1];k=project SUBSEP $2}
    k in expected{
        if (seen[k]++) exit 2
        checked++
        partial+=($7!=0)
        correct+=($4==expected[k])
        if($4!=expected[k])print m,project,$2,"expected",expected[k],"got",$4
    }
    END{if(checked!=total)exit 1;print m,correct,"of",total,"matched,",partial,"flagged"}' \
    "$oracle" "$1/$m"/{tinyxml2,zlib,lcms,libxml2}/compact.tsv
done
awk -F '\t' '
    NR==FNR{expected[$1,$2]=$3;total++;next}
    {n=split(FILENAME,path,"/"); k=path[n-1] SUBSEP $2}
    k in expected {checked++; correct+=($3==expected[k]); changed+=($4!=0)}
    END {if(checked!=total)exit 1;print "Excluding speculative writes:",correct,"of",total,"matched,",changed,"changed"}
' "$oracle" "$1"/compact/{tinyxml2,zlib,lcms,libxml2}/evidence.tsv
