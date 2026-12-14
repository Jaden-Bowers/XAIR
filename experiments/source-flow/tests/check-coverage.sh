#!/usr/bin/env bash
# Compare the fixed v4 cohort and require a queryable output for every
# previously missing result. Keep the historical return-only count visible.
set -euo pipefail
bin=$1
run=$2
for p in tinyxml2 zlib lcms libxml2; do
    d="$run/compact/$p"
    "$bin/flow-query" "$d/compact.xflow" ports > "$d/ports.tsv"
    paste "$run/compact-v4/$p/compact.tsv" "$d/compact.tsv" > "$d/paired.tsv"
done
awk -F '\t' '
    FILENAME~/ports.tsv$/ {stores[$1]=$3;calls[$1]=$4;matched[$1]=$5;next}
    {
        if(NF!=14 || $1!=$8 || seen[$1]++ || !($1 in stores))exit 1
        total++
        before+=($7!=0)
        after+=($14!=0)
        regained+=($7!=0 && $14==0)
        lost+=($7==0 && $14!=0)
        data+=($4!=$11); guard+=($5!=$12); address+=($6!=$13)
        oldMissing=int($7/64)%2
        newMissing=int($14/64)%2
        if(oldMissing && !newMissing && !stores[$1] && !calls[$1])exit 2
        if(oldMissing && !$14){
            if(stores[$1]) direct++
            else if(matched[$1]) forward++
            else model++
        }
        legacy+=(oldMissing || $14)
    }
    END{
        if(total!=3065 || before!=2840)exit 3
        print "functions",total,"previous",before,"current",after,"percent",100*after/total
        print "cleared",regained,"newly flagged",lost
        print "cleared with previously missing value",direct+0,"store",forward+0,"call only",model+0,"model only"
        print "holding old no-value bit fixed",legacy,100*legacy/total
        print "changed masks",data,"data",guard,"guard",address,"address"
        if(5*after>=4*total)exit 4
    }' "$run/compact"/{tinyxml2,zlib,lcms,libxml2}/ports.tsv \
       "$run/compact"/{tinyxml2,zlib,lcms,libxml2}/paired.tsv
