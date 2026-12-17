#!/usr/bin/env bash
# Source-only checks for ordered library events and conservative fallbacks.
set -euo pipefail
cd "$(dirname "$0")"
bin=$1
d=$2
mkdir -p "$d"
export PYTHONPATH="$PWD/../../../python" PYTHONDONTWRITEBYTECODE=1
python3 -m xair --clang "${CLANG:-clang-21}" library-v7.c -o "$d/cases.json"
unset XAIR_FLOW_NO_PERCENT_N
for profile in default no-percent-n; do
    # An explicit contract permits an unknown narrow output format to be
    # treated as writing only its normal destinations and stream state.
    # Visible %n and unsupported literals must remain open in both runs.
    if [[ $profile == no-percent-n ]]; then export XAIR_FLOW_NO_PERCENT_N=1; fi
    idx="$d/$profile/compact.xflow"
    "$bin/flow-build" compact "$d/$profile" "$d/cases.json"
    "$bin/flow-query" "$idx" verify
    "$bin/flow-query" "$idx" dump > "$d/$profile.tsv"
    awk -F '\t' -v profile="$profile" '
        BEGIN {
            data["print_number"]=data["print_escape"]=data["print_list"]=data["print_argument"]=1
            data["read_byte"]=data["read_file"]=data["read_pointer"]=1
            data["print_separate"]=2
            data["position"]=data["modulo"]=data["read_number"]=3
            data["print_width"]=7
            data["print_dynamic"]=data["print_unknown_list"]=3
            data["print_count"]=data["print_positional"]=data["read_count"]=1
            issues["print_count"]=issues["print_positional"]=issues["read_count"]=10
            if (profile=="default") issues["print_dynamic"]=issues["print_unknown_list"]=10
        }
        {
            if (!($2 in data) || seen[$2]++ || $4!=data[$2] || $7!=issues[$2]+0) {
                print "unexpected library result",profile,$0 > "/dev/stderr"
                bad=1
            }
        }
        END {exit (bad || NR!=length(data))}' "$d/$profile.tsv"
    awk -F '\t' -v profile="$profile" '
        $3=="model:snprintf" {formatted++}
        $3=="model:vsnprintf" {cursor++}
        $3=="model:scan-number" {scalar++}
        END {
            opt=(profile=="no-percent-n")
            exit !(formatted==4+opt && cursor==1+opt && scalar==2)
        }' "$idx.calls"
done
