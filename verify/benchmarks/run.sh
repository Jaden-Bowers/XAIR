#!/usr/bin/env bash
# Run from a Linux build configured with XAIR_BUILD_ACCURACY=ON.
set -euo pipefail
build=$(realpath "${1:?expected build directory}")
q=$(realpath "${2:?expected XAIR-source-qualification directory}")
out=${3:?expected new output directory}
src=$(cd "$(dirname "$0")" && pwd)
bin="$build/verify"
drivers="$bin/benchmarks"
xml="$q/group-a/libxml2-2.12.7"
archive="$q/group-c/lcms2.16.tar.gz"
mkdir -p "$(dirname "$out")"
mkdir "$out"
out=$(realpath "$out")
cd "$out"
printf 'benchmark\tseconds\tpeak_process_KiB\n' > resources.tsv
measure() {
    local suite=$1
    shift
    /usr/bin/time -a -o resources.tsv -f "$suite\t%e\t%M" "$@" > "$suite.tsv" 2> "$suite.log" ||
        { tail -10 "$suite.log" >&2; return 1; }
}
"$drivers/xair_accuracy_score" --self-test
flags=(-std=gnu11 "-I$q/group-a/generated/libxml2" "-I$xml" "-I$xml/include")
for cc in gcc clang-21; do
    "$cc" --version >> toolchain.txt
    "$cc" -O2 "${flags[@]}" "$xml/chvalid.c" "$src/xml_oracle.c" -o "$cc-oracle"
    "./$cc-oracle" > "$cc-answers.tsv"
done
cmp gcc-answers.tsv clang-21-answers.tsv
# Pin both the complete native output and the original 640 query keys/labels.
echo '6e3095ae94e555ad59ea13e0fe72408fbd9acf87d96d7488d7e3d2c08d34e1a7  gcc-answers.tsv' | sha256sum -c -
"$bin/xair_graph" lift "$xml/chvalid.c" "$out/chvalid.xvi" --partial "${flags[@]}"
for suite in bounded native; do
    measure "$suite" "$drivers/xair_xml_accuracy" "$suite" "$out/chvalid.xvi" gcc-answers.tsv
done
tail -n +2 bounded.tsv | cut -f1-3 > bounded-labels.tsv
echo 'ccfe07819ce7c2debcb658744d394ec18cf1f623091d31c98813282c78d982e3  bounded-labels.tsv' | sha256sum -c -
measure upstream env CC=gcc bash "$src/upstream/run.sh" "$bin" "$archive"
measure upstream-clang env CC=clang-21 bash "$src/upstream/run.sh" "$bin" "$archive"
cmp upstream.tsv upstream-clang.tsv
measure cross "$drivers/cross/xair_cross_accuracy" "$src/cross/scalars.c"
sha256sum "$xml/chvalid.c" "$xml/include/libxml/chvalid.h" "$archive" \
    "$bin/xair_graph" "$bin/xair_check" "$drivers/xair_xml_accuracy" \
    "$drivers/cross/xair_cross_accuracy" "$drivers/xair_accuracy_score" > hashes.txt
"$drivers/xair_accuracy_score" . | tee summary.tsv
