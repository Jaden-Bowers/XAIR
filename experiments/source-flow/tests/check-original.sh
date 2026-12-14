#!/usr/bin/env bash
# Each row must match an original ID. A missing return must still warn,
# regardless of store and call ports. Count every bit, including new flags.
set -euo pipefail
old=$1
new=$2
target=${3:-70}
paths=()
evidence=()
for p in tinyxml2 zlib lcms libxml2; do
    f="$new/$p/original.tsv"
    paste "$old/$p/compact.tsv" "$new/$p/compact.tsv" > "$f"
    paths+=("$f")
    evidence+=("$new/$p/evidence.tsv")
done
awk -F '\t' -v target="$target" '
    FILENAME~/evidence.tsv$/ {
        if(NF!=9 || ($1 in speculative))bad++
        speculative[$1]=($4||$6||$8)
        issues[$1]=$9
        next
    }
    NF!=14 || !$1 || $1!=$8 || $2!=$9 || $3!=$10 || seen[$1]++ ||
    $7!~/^[0-9]+$/ || $14!~/^[0-9]+$/ {bad++;next}
    {
        if(!($1 in speculative) || issues[$1]!=$14)bad++
        n++; baseline+=($7!=0); warned+=($14!=0)
        extra+=(!$14 && speculative[$1])
        absent+=int($7/64)%2
        if(int($7/64)%2 && !(int($14/64)%2)) missing++
        gained+=($7!=0 && !$14);lost+=(!$7 && $14!=0)
        data+=($4!=$11);guards+=($5!=$12);address+=($6!=$13)
        for(i=1;i<=128;i*=2) bits[i]+=int($14/i)%2
    }
    END{
        if(bad || missing || n!=3065 || baseline!=2840 || absent!=855)exit 1
        printf "Flagged %d/%d (%.4f%%), clear %d, gained %d, lost %d\n",warned,n,100*warned/n,n-warned,gained,lost
        printf "Also counting %d clear summaries sensitive to possible writes yields %d/%d (%.4f%%)\n",extra,warned+extra,n,100*(warned+extra)/n
        print "Changed masks against v4",data+0,guards+0,address+0
        for(i=1;i<=128;i*=2)print "Bit",i,bits[i]
        if(warned*100>=n*target)exit 2
    }' "${evidence[@]}" "${paths[@]}"
