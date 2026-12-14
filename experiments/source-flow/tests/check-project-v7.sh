#!/usr/bin/env bash
# Compare the v6 allocator run and v7 extended run on the same function IDs.
set -euo pipefail
src=$1
run=$2
for p in tinyxml2 zlib lcms libxml2; do
    new="$run/compact/$p"
    old="$run/compact-v6/$p"
    paste "$old/compact.tsv" "$new/compact.tsv" | awk -F '\t' -v p="$p" '
        NF!=14 || $1!=$8 || $2!=$9 || $3!=$10 {exit 1}
        {gain+=($7&&!$14);lost+=(!$7&&$14);d+=($4!=$11);g+=($5!=$12);a+=($6!=$13)}
        END{print p,"v6 to extended, gained", gain,"lost",lost,"changed masks",d,g,a}'
    for m in compact-v6 compact; do
        awk -F '\t' -v m="$m" '
            NR==FNR{if($4!="-")py[$1]=$4;next}
            ($1 in py){n++; agree+=py[$1]==$3}
            END{print m,"without possible writes",agree,"of",n,"match Python"}' \
            "$src/$p/xair.tsv" "$run/$m/$p/evidence.tsv"
    done
done
awk -F '\t' '$2~/^(__xmlRaiseError|xmlReportError|xmlParserPrintFileContextInternal|cmsSignalError)$/ && $7==64 {a++}
    $2~/^(deflateInit2_|inflateInit2_|xmlParserInputBufferGrow|_cmsLockMutex)$/ && !$7 {b++}
    END{exit !(a==4 && b==4)}' "$run/compact/"{zlib,lcms,libxml2}/compact.tsv
awk -F '\t' '$3~/^model:callback:/ {if($2)exit 1; n++}
    END{print n,"callback sites with explicit models";if(n!=367)exit 1}' \
    "$run/compact/"{tinyxml2,zlib,lcms,libxml2}/calls.tsv
