#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?provide a scratch directory}
mkdir -p "$out"
"${CXX:-c++}" -std=c++17 -O2 -Wall -Wextra "$here/oracle.cpp" -o "$out/oracle"
"$out/oracle" > "$out/expected.txt"
"${Z3:-z3}" -T:10 "$here/loop.smt2" > "$out/answers.txt"
diff -u "$out/expected.txt" "$out/answers.txt"
"${Z3:-z3}" -T:10 "$here/invariant.smt2" > "$out/checks.txt"
printf 'unsat\nunsat\nunsat\nsat\n' | diff -u - "$out/checks.txt"
echo 'Three reachability answers and four invariant checks passed.'
