#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bin=$1
d=$2
mkdir -p "$d"
export PYTHONPATH="$PWD/../../../python" PYTHONDONTWRITEBYTECODE=1
python3 -m xair --clang "${CLANG:-clang-21}" dispatch-v7.c -o "$d/source.json"
"$bin/flow-build" compact "$d" "$d/source.json"
idx="$d/compact.xflow"
"$bin/flow-query" "$idx" verify
"$bin/flow-query" "$idx" dump > "$d/cases.tsv"
# Mutating alternatives must be exclusive. Both writes in two_dispatches
# overwrite the first result, while optional_store can preserve the old one.
awk -F '\t' '
    $2=="fixed_rule" && $4==2 && !$5 && !$6 && !$7 {a++}
    $2~/^(dynamic_rule|copied_rule|choose_rule|deref_rule|copied_simple)$/ &&
        $4==3 && $5==4 && !$6 && !$7 {b++}
    $2~/^(open_rule|incomplete_rule|ambiguous_rule|open_select)$/ && $7==10 {c++}
    $2~/^(selected_store|selected_branch)$/ && $4==6 && $5==8 && !$6 && !$7 {d++}
    $2=="two_dispatches" && $4==24 && $5==64 && !$6 && !$7 {e++}
    $2=="optional_store" && $4==3 && $5==8 && !$6 && !$7 {f++}
    $2=="branch_after" && $4==24 && $5==7 && !$6 && !$7 {g++}
    $2~/^(set_a|set_b|set_sum|skip)$/ && $7==64 {h++}
    $2=="four_choices" && $4==7 && $5==8 && !$6 && !$7 {i++}
    $2=="guarded_choice" && $4==1 && $5==4 && !$6 && !$7 {j++}
    $2~/^(unguarded_choice|partial_check|changed_after_check)$/ && $7==10 {k++}
    $2=="cast_through_slot" && $4==2 && $5==4 && !$6 && !$7 {m++}
    END {exit !(a==1 && b==5 && c==4 && d==2 && e==1 && f==1 && g==1 && h==4 && i==1 && j==1 && k==3 && m==1)}
' "$d/cases.tsv"
awk -F '\t' '$2==1 {bound++} $2==0 && $3=="<indirect>" {open++}
    END {exit !(bound==29 && open==7)}' "$idx.calls"
"$bin/flow-query" "$idx" explain four_choices > "$d/four.txt"
grep -q 'target in .*:set_a, .*:set_b' "$d/four.txt"
grep -q 'write via .*:set_sum to old' "$d/four.txt"

python3 -m xair --clang "${CLANG:-clang-21}" dispatch-v7.cpp -o "$d/virtual.json"
echo '_ZN4Base6asLeafEv _ZN4Leaf6asLeafEv' > "$d/closed.tsv"
echo '_ZN4Base6asLeafEv _ZN4Leaf6asLeafEv _ZN7Unknown6asLeafEv' > "$d/missing.tsv"
echo '_ZN4Base6asLeafEv _ZN5Other9unrelatedEv' > "$d/mismatch.tsv"
for test in default missing mismatch closed; do
    unset XAIR_FLOW_VIRTUALS
    if [[ $test != default ]]; then
        export XAIR_FLOW_VIRTUALS="$d/$test.tsv"
    fi
    "$bin/flow-build" compact "$d/$test" "$d/virtual.json"
    idx="$d/$test/compact.xflow"
    "$bin/flow-query" "$idx" verify
    "$bin/flow-query" "$idx" dump > "$d/$test/cases.tsv"
    if [[ $test == closed ]]; then
        awk -F '\t' '
            $2=="virtual_result" && $4==1 && $5==1 && !$6 && !$7 {a++}
            $2=="virtual_branch" && $4==6 && $5==1 && !$6 && !$7 {b++}
            $2=="virtual_unlisted" && $7==10 {c++}
            END {exit !(a==1 && b==1 && c==1)}' "$d/$test/cases.tsv"
        awk -F '\t' '$2==1 && $3=="_ZN4Base6asLeafEv" {base++}
            $2==1 && $3=="_ZN4Leaf6asLeafEv" {leaf++}
            END {exit !(base==2 && leaf==2)}' "$idx.calls"
    else
        awk -F '\t' '$2~/^virtual_/ && $7==10 {open++}
            END {exit open!=3}' "$d/$test/cases.tsv"
    fi
done
