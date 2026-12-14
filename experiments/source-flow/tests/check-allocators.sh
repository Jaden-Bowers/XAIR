#!/usr/bin/env bash
# Check that the opt-in profile changes only classified allocator sites.
# The two inputs are paired benchmark result directories.
set -euo pipefail
open=$1
profiled=$2
for p in tinyxml2 zlib lcms libxml2; do
    a="$open/compact/$p"
    b="$profiled/compact/$p"
    cmp "$a/compact.xflow.callbacks" "$b/compact.xflow.callbacks"
    if [[ $p == zlib && ${3:-} == mixed ]]; then
        # A configured allocator and a source-defined fallback become
        # distinct arms. Compare multisets within each function, since
        # those new blocks can change call row order.
        awk -F '\t' '
            NR==FNR{old[$0]++;next}
            $2 && ($3=="zcalloc" || $3=="zcfree"){
                bound[$1,$3]++; total++;next
            }
            !$2 && $3~/^model:allocator:z(alloc:calloc|free:free)$/{
                model[$1,($3~/zalloc/ ? "zcalloc" : "zcfree")]++
                old[$1 FS "0" FS "<indirect>"]--; sites++;next
            }
            {old[$0]--}
            END{
                for(k in old)if(old[k])exit 1
                for(k in bound)if(bound[k]!=model[k])exit 1
                print "zlib",sites,"allocator sites modeled,",total,"source alternatives"
                if(total!=8 || sites!=26)exit 1
            }' "$a/calls.tsv" "$b/calls.tsv"
        continue
    fi
    paste "$a/calls.tsv" "$b/calls.tsv" | awk -F '\t' -v p="$p" '
        NF!=6 || $1!=$4 || $2!=$5 {bad++;next}
        $3!=$6 {
            split($6,t,":")
            if($2 || $5 || t[1]!="model" || t[2]!="allocator" ||
               ($3!="<indirect>" && $3!="<global:" t[3] ">"))bad++
            models++
        }
        END{
            print p,models+0,"allocator sites modeled"
            if(bad || (p!="tinyxml2" && !models) || (p=="tinyxml2" && models))exit 1
        }'
done
# A configurable global must still have a setter and a default even when
# the pointed-to operation has a model.
awk -F '\t' '$1=="xmlFree" && $3=="initial" && $5=="free"{def++}
    $1=="xmlFree" && $3=="assignment" && $4=="parameter"{setter++}
    END{exit !(def && setter)}' "$profiled/compact/libxml2/compact.xflow.callbacks"
