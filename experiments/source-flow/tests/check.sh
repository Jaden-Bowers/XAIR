#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bin=$1
d=$2
mkdir -p "$d/input"
export PYTHONPATH="$PWD/../../../python" PYTHONDONTWRITEBYTECODE=1
lift() { python3 -m xair --clang "${CLANG:-clang-21}" "$@"; }
lift small.c other.cpp -o "$d/input/small.json"
"$bin/flow-build" all "$d" "$d/input/small.json" > "$d/build.csv"
modes=(csr gsa rvsdg dyck poly hybrid compact)
for m in "${modes[@]}"; do
    "$bin/flow-query" "$d/$m.xflow" verify
    "$bin/flow-query" "$d/$m.xflow" dump > "$d/$m.tsv"
    awk -F '\t' '$2=="unknown_call" && $7==8 {u++}
        $2=="cancellation" && $4==1 {c++}
        END {exit !(u==1 && c==1 && NR==25)}' "$d/$m.tsv"
done
cmp "$d/gsa.tsv" "$d/rvsdg.tsv"
cmp <(cut -f1-6 "$d/compact.tsv") <(cut -f1-6 "$d/hybrid.tsv")
awk -F '\t' '$2=="indexed" && !$7{ok++}END{exit ok!=1}' "$d/compact.tsv"
bash score.sh "$d"/{csr,gsa,rvsdg,dyck,poly,hybrid,compact}.tsv | tee "$d/scores.csv"
grep -q '^compact,23,23,23,0$' "$d/scores.csv"
grep -q '^csr,23,11,4,10$' "$d/scores.csv"
grep -q '^gsa,23,14,14,10$' "$d/scores.csv"
grep -q '^dyck,23,18,18,6$' "$d/scores.csv"
grep -q '^poly,23,19,19,5$' "$d/scores.csv"
for m in gsa dyck rvsdg; do
    awk -F '\t' '$2=="even" && $4==3 && $7!=0 {ok=1} END {exit !ok}' "$d/$m.tsv"
done
query() { "$bin/flow-query" "$d/hybrid.xflow" "$@"; }
query explain bytes > "$d/bytes.txt"
grep -q 'constant 7 ' "$d/bytes.txt"
grep -q 'gamma.result' "$d/bytes.txt"
query explain fold > "$d/fold.txt"
grep -q 'theta.argument' "$d/fold.txt"
for i in 0 1 2; do
    row=$(query list bytes | awk -F '\t' -v name="load[$i]" '$3==name {print $1}')
    role=data
    if [[ $i == 2 ]]; then role=guard; fi
    [[ $(query trace bytes "$row") == "candidate $role issues=0" ]]
done
[[ $(query trace replace 1) == "no-structural-path issues=0" ]]
[[ $(query trace replace 2) == "candidate data issues=0" ]]
# Same external declaration, this time split across separate source exports.
lift small.c -o "$d/first.json"
lift other.cpp -o "$d/second.json"
"$bin/flow-build" compact "$d/split" "$d/first.json" "$d/second.json"
"$bin/flow-query" "$d/split/compact.xflow" dump | awk -F '\t' '$2=="cross_file" && $4==2 && !$7 {ok=1} END {exit !ok}'
lift --project ../../../python/examples/mixed/project.json -o "$d/mixed.json"
"$bin/flow-build" compact "$d/mixed" "$d/mixed.json"
"$bin/flow-query" "$d/mixed/compact.xflow" dump | awk -F '\t' '$2=="score" && $4==3 && $7==0 {ok=1} END {exit !ok}'
printf '%s\n' '{"version":1,"nodes":[],"edges":[],"metadata":{"frontend":"binary"}}' > "$d/bad.json"
if "$bin/flow-build" gsa "$d/reject" "$d/bad.json"; then exit 1; fi
head -c 100 "$d/compact.xflow" > "$d/short.xflow"
if "$bin/flow-query" "$d/short.xflow" verify; then exit 1; fi
lift memory.cpp -o "$d/memory.json"
lift put.c -o "$d/put.json"
for m in compact-v1 compact; do
    "$bin/flow-build" "$m" "$d/$m" "$d/memory.json" "$d/put.json"
    "$bin/flow-query" "$d/$m/compact.xflow" verify
    "$bin/flow-query" "$d/$m/compact.xflow" dump > "$d/$m-memory.tsv"
done
ORACLE=memory.tsv bash score.sh "$d"/{compact-v1,compact}-memory.tsv | tee "$d/memory-scores.csv"
grep -q '^compact-memory,20,20,20,0$' "$d/memory-scores.csv"
awk -F '\t' '$2=="uncertain" && $4==3 && $5==4 && $7==0 {a++}
    $2=="missing" && $7==8 {b++}
    $2=="byte_copy" && $4==3 && !$7 {c++}
    $2=="var_call" && $4==3 && !$7 {d++}
    $2=="maybe_alias" && $4==6 && $6==1 && !$7 {e++}
    $2=="rebound" && $4==9 && $7==0 {f++}
    END {exit !(a && b && c && d && e && f)}' "$d/compact-memory.tsv"
"$bin/flow-query" "$d/compact/compact.xflow" evidence | awk -F '\t' '
    $2=="maybe_alias" && $3==2 && $4==4 {ok++}
    $2=="setter" && $3==2 && $4==0 {ok++}
    END{exit ok!=2}'
lift inline.cpp -o "$d/main.json"
lift inline.hpp -o "$d/header.json" -- -x c++ -std=c++17
scoped() { "$bin/flow-build" compact "$d/scoped" "$d/main.json" --headers "$d/header.json"; }
idx="$d/scoped/compact.xflow"
: > "$d/header.json.units"
if scoped; then exit 1; fi
echo other_unit > "$d/header.json.units"
scoped
"$bin/flow-query" "$idx" dump | awk -F '\t' '$2=="via_header" && $4==3 && $7==8 {ok++} END {exit ok!=1}'
jq -r '.metadata.units|keys[]' "$d/main.json" > "$d/header.json.units"
scoped
"$bin/flow-query" "$idx" verify
"$bin/flow-query" "$idx" dump > "$d/inline.tsv"
ORACLE=inline.tsv bash score.sh "$d/inline.tsv" | tee "$d/inline-scores.csv"
# Preserve the v5 oracle for comparison. The new guards are the null
# tests on item in Table::query and Table::direct.
grep -q '^inline,9,9,7,0$' "$d/inline-scores.csv"
awk -F '\t' '$2=="from_table" && $4==5 && $5==3 && !$6 {a++}
             $2=="supplied" && $4==3 && $5==1 && !$6 {b++}
             END{exit !(a==1 && b==1)}' "$d/inline.tsv"
awk -F '\t' '
    $2=="conditional" && $4==3 && $5==4 && !$7 {a++}
    $2=="alias_rebind" && $4==9 && $6==7 && !$7 {b++}
    $2=="mutable_choice" && $4==3 && $7==10 {c++}
    $2=="nested_changed" && $7==10 {d++}
    END{exit !(a && b && c && d)}' "$d/inline.tsv"
grep -q '<global:global_choice>$' "$idx.calls"
"$bin/flow-query" "$idx" scan 1 19 | grep -q '^compact,19,1,'
if "$bin/flow-query" "$idx" scan 1 23; then exit 1; fi
lift overlay.c -o "$d/overlay.json"
"$bin/flow-build" compact "$d/overlay" "$d/overlay.json"
"$bin/flow-query" "$d/overlay/compact.xflow" verify
"$bin/flow-query" "$d/overlay/compact.xflow" dump > "$d/overlay.tsv"
ORACLE=overlay.tsv bash score.sh "$d/overlay.tsv" | tee "$d/overlay-scores.csv"
grep -q '^overlay,4,4,4,2$' "$d/overlay-scores.csv"
"$bin/flow-query" "$d/overlay/compact.xflow" evidence | awk -F '\t' '
    $2=="partial_word" && $3==1 && $4==2 && $9==2 {weak++}
    $2=="first_byte" && $3==1 && !$4 && !$9 {exact++}
    END {exit !(weak && exact)}'
lift callbacks.c -o "$d/callbacks.json"
lift relay.c -o "$d/relay.json"
idx="$d/state/compact.xflow"
"$bin/flow-build" compact "$d/state" "$d/relay.json" "$d/callbacks.json"
"$bin/flow-query" "$idx" verify
"$bin/flow-query" "$idx" dump > "$d/state.tsv"
ORACLE=state.tsv bash score.sh "$d/state.tsv" | tee "$d/state-scores.csv"
grep -q '^state,20,20,20,4$' "$d/state-scores.csv"
awk -F '\t' '$2~/^(store_global|overwrite_global|branch_global)$/ && !$7 {ok++} END{exit ok!=3}' "$d/state.tsv"
awk -F '\t' '
    $2=="fixed_call" && !$7 {fixed++}
    $2=="reassigned" && $7==0 {direct++}
    $2~/^(configured|open_call|conditional_choice|interrupted)$/ && $7==10 {unknown++}
    $2=="weak_set" && !$7 {weak++}
    END {exit !(fixed && direct && unknown==4 && weak)}' "$d/state.tsv"
awk -F '\t' '
    $1=="choice" && $3=="initial" && $5=="first_value" {init++}
    $1=="choice" && $3=="assignment" && $5=="last_value" {direct++}
    $1=="choice" && $4=="parameter" && $5=="f" {param++}
    END {exit !(init && direct && param)}' "$idx.callbacks"
lift fields.c -o "$d/fields.json"
idx="$d/fields/compact.xflow"
"$bin/flow-build" compact "$d/fields" "$d/fields.json"
"$bin/flow-query" "$idx" verify
"$bin/flow-query" "$idx" dump > "$d/fields.tsv"
ORACLE=fields.tsv bash score.sh "$d/fields.tsv" | tee "$d/fields-scores.csv"
grep -q '^fields,11,11,11,0$' "$d/fields-scores.csv"
awk -F '\t' '$2=="unrelated" && !$7 {ok++} END{exit ok!=1}' "$d/fields.tsv"
"$bin/flow-query" "$idx" evidence | awk -F '\t' '
    $2~/^overlap_(call|field)$/ && $3==2 && $4==4 {ok++}
    END {exit ok!=2}'
lift outputs.c -o "$d/outputs.json"
idx="$d/outputs/compact.xflow"
"$bin/flow-build" compact "$d/outputs" "$d/outputs.json"
"$bin/flow-query" "$idx" verify
"$bin/flow-query" "$idx" dump > "$d/outputs.tsv"
awk -F '\t' '
    $2=="through_global" && $4==2 && !$7 {ok++}
    $2=="maybe_global" && $4==3 && $5==4 && !$7 {ok++}
    $2=="pack" && $4==1 && !$7 {ok++}
    $2=="unpack" && $4==2 && !$7 {ok++}
    $2=="stream_overlap" && $4==6 && $6==3 && !$7 {ok++}
    $2=="multiple_exits" && $4==7 && $5==7 && !$7 {ok++}
    $2=="observe" && $4==6 && $6==1 && !$7 {ok++}
    $2=="escaped_state" && $7==10 {ok++}
    $2~/^(no_writes|local_only)$/ && $7==64 {ok++}
    END {exit ok!=10}' "$d/outputs.tsv"
"$bin/flow-query" "$idx" outputs assign_field | awk -F '\t' '
    $3=="output store y" && $4==2 && $5==4 && $6==1 && $7==64 {ok++} END {exit ok!=1}'
"$bin/flow-query" "$idx" effects nested_send | awk -F '\t' '
    $2=="send_value" && $5==1 && $6==8 && $7==4 && $8==64 {ok++} END {exit ok!=1}'
"$bin/flow-query" "$idx" effects recursive_send | awk -F '\t' '
    $4~/output store/ && $5==1 && $6==4 && $7==2 {ok++} END {exit ok!=1}'
"$bin/flow-query" "$idx" explain stream_overlap > "$d/stream.txt"
grep -Fq 'byte if &src[1]+0 == &dst[0]+0' "$d/stream.txt"
"$bin/flow-query" "$idx" ports | awk -F '\t' '
    $2=="pack" && $3==2 {ok++}
    $2=="nested_send" && $4==1 && $5==1 {ok++}
    $2=="no_writes" && !$3 && !$4 {ok++}
    $2=="local_only" && !$3 && !$4 {ok++}
    END{exit ok!=4}'
lift dispatch.c -o "$d/dispatch.json"
idx="$d/dispatch/compact.xflow"
"$bin/flow-build" compact "$d/dispatch" "$d/dispatch.json"
"$bin/flow-query" "$idx" verify
"$bin/flow-query" "$idx" dump > "$d/dispatch.tsv"
ORACLE=dispatch.tsv bash score.sh "$d/dispatch.tsv" | tee "$d/dispatch-scores.csv"
grep -q '^dispatch,18,18,18,3$' "$d/dispatch-scores.csv"
awk -F '\t' '$2=="open_arm" && $7==10 {a++}
    $2=="volatile_alias" && $7==2 {b++}
    $2=="table_open" && $7==10 {c++} END{exit !(a==1 && b==1 && c==1)}' "$d/dispatch.tsv"
"$bin/flow-query" "$idx" explain two_writes > "$d/overlap.txt"
grep -Fq 'overlap read[0] bytes=4 write[0] bytes=4' "$d/overlap.txt"
bash dispatch-v7.sh "$bin" "$d/dispatch-v7"
lift alias-v7.c -o "$d/alias-v7.json"
idx="$d/alias-v7/compact.xflow"
"$bin/flow-build" compact "$d/alias-v7" "$d/alias-v7.json"
"$bin/flow-query" "$idx" verify
"$bin/flow-query" "$idx" dump > "$d/alias-v7.tsv"
ORACLE=alias-v7.tsv bash score.sh "$d/alias-v7.tsv" | tee "$d/alias-v7-scores.csv"
grep -q '^alias-v7,14,14,14,0$' "$d/alias-v7-scores.csv"
"$bin/flow-query" "$idx" evidence | awk -F '\t' '
    $2=="possible_global" && $4==2 && $8==1 {a++}
    $2=="direct_global" && $4==2 && $8==1 {c++}
    $2=="branch_overlap" && $4==4 && $6==8 && $8==1 {b++}
    END{exit !(a==1 && b==1 && c==1)}'
bash library-v7.sh "$bin" "$d/library-v7"
bash contracts-v7.sh "$bin" "$d/contracts-v7"
