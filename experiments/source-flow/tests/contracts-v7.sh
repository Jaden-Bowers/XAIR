#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bin=$1
d=$2
mkdir -p "$d"
export PYTHONPATH="$PWD/../../../python" PYTHONDONTWRITEBYTECODE=1
python3 -m xair --clang "${CLANG:-clang-21}" contracts-v7.c -o "$d/source.json"
echo 'register_stream field next Reader stream 3 3 struct Stream *|int (*)(void *, int *, int)' > "$d/reader.tsv"
echo 'register_stream alloc Alloc malloc 1 void *(*)(unsigned int)' > "$d/allocator.tsv"
sed s/register_stream/not_registered/ "$d/reader.tsv" > "$d/missing.tsv"
for test in default missing reader; do
    unset XAIR_FLOW_CALLBACKS XAIR_FLOW_ALLOCATORS
    if [[ $test != default ]]; then export XAIR_FLOW_CALLBACKS="$d/$test.tsv"; fi
    if [[ $test == reader ]]; then export XAIR_FLOW_ALLOCATORS="$d/allocator.tsv"; fi
    "$bin/flow-build" compact "$d/$test" "$d/source.json"
    idx="$d/$test/compact.xflow"
    "$bin/flow-query" "$idx" verify
    "$bin/flow-query" "$idx" dump > "$d/$test.tsv.out"
done
cmp "$d/default/compact.xflow" "$d/missing/compact.xflow"
awk -F '\t' '$2~/^(with_default|read_and_clear|two_calls)$/ && $7==10 {ok++}
    END{exit ok!=3}' "$d/default.tsv.out"
awk -F '\t' '
    $2=="read_and_clear" && $4==14 && $5==1 && !$7 {a++}
    $2~/^(other_record|wrong_typedef|open_loop|unknown_rebind|unknown_default)$/ && $7==10 {b++}
    $2=="with_default" && $4==2 && $5==1 && !$7 {c++}
    $2=="two_calls" && $4==14 && !$7 {d++}
    $2=="reordered" && !$4 && !$5 && !$6 && !$7 {e++}
    $2=="matching" && $4==1 && !$7 {f++}
    $2=="direct_pointer" && $4==2 && $6==1 && !$7 {g++}
    END {exit !(a==1 && b==5 && c==1 && d==1 && e==1 && f==1 && g==1)}
' "$d/reader.tsv.out"
awk -F '\t' '$2 && $3~/:fallback$/ {a++}
    !$2 && $3=="model:allocator:alloc:malloc" {b++}
    !$2 && $3=="model:callback:stream:next" {c++}
    END{exit !(a==1 && b==1 && c==3)}' "$idx.calls"
"$bin/flow-query" "$idx" explain read_and_clear > "$d/read.txt"
grep -q 'incoming stream state for next' "$d/read.txt"
cat "$d/reader.tsv" "$d/reader.tsv" > "$d/duplicate.tsv"
if XAIR_FLOW_CALLBACKS="$d/duplicate.tsv" "$bin/flow-build" compact "$d/bad" "$d/source.json" 2>"$d/bad.log"; then
    exit 1
fi
grep -q 'duplicate callback contract' "$d/bad.log"
