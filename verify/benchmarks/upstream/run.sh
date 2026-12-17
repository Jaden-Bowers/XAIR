#!/usr/bin/env bash
# Usage: bash run.sh /path/to/build/verify /path/to/lcms2.16.tar.gz >upstream.tsv
set -euo pipefail
bin=$(realpath "${1:?expected directory containing xair_graph and xair_check}")
archive=$(realpath "${2:?expected Little CMS 2.16 source archive}")
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
cp "$here/fixture.c" .
sha=cb4bf968aa66e3d5d16d1f094a99595966d4330cbd6be46c66129f2747ad2b0d
printf '%s  %s\n' "$sha" "$archive" | sha256sum --check --status
src=Little-CMS-lcms2.16
tar xzf "$archive" "$src"/{testbed/testcms2.c,src/cmsplugin.c,src/lcms2_internal.h,include}
testbed="$src/testbed/testcms2.c"
# Extract the actual upstream assertions and both tolerance definitions.
sed -n '/^#define FIXED_PRECISION_[18]/p;893,901p;920,928p' "$testbed" >fixed_checks.inc
sed -nE 's/^ +if \(!((TestSingleFixed(15_16|8_8))\([^)]+\))\) return 0;/\1/p' "$testbed" |
    awk '{print "CASE(" NR ", " $0 ")"}' >operands.inc
[[ $(grep -c TestSingleFixed15_16 operands.inc) == 11 ]]
[[ $(grep -c TestSingleFixed8_8 operands.inc) == 6 ]]
flags=(-std=c11 -I"$PWD/$src/include" -I"$PWD/$src/src")
"${CC:-cc}" "${flags[@]}" -DNATIVE_REFERENCE -O2 -ffunction-sections -fdata-sections \
    fixture.c -Wl,--gc-sections -lm -o reference
./reference
"$bin/xair_graph" lift "$PWD/fixture.c" "$PWD/fixed.xvi" --partial "${flags[@]}" >&2
printf 'benchmark\tcase_id\ttruth\tverdict\twitness\n'
for n in {1..17}; do
    for expected in 1 0; do
        status=0
        output=$("$bin/xair_check" "$PWD/fixed.xvi" upstream_fixed '$return' '$result' eq "$expected" \
            --graph --input n "$n" "$n" --cases 1 --timeout 1000) || status=$?
        # The CLI uses status 2 for a structured unknown and for a CLI error.
        # Fail on malformed requests rather than turning them into abstentions.
        if (( status != 0 )) && [[ $status != 2 || $output != "unknown proposal="* ]]; then
            printf 'Verifier failed on fixture %d, target %d\n' "$n" "$expected" >&2
            exit "$status"
        fi
        witness=-
        case "${output%% *}" in
            reachable)
                verdict=yes
                witness=invalid
                # The native loop above established a result of one at every index.
                if [[ $expected == 1 && $(grep '^inputs ' <<<"$output") == "inputs $n" ]]; then
                    witness=valid
                fi ;;
            unreachable) verdict=no ;;
            unknown) verdict=unknown; printf '%s\n' "$output" >&2 ;;
            *) printf 'Unexpected verifier output: %s\n' "$output" >&2; exit 1 ;;
        esac
        printf 'upstream\tlcms-fixed-%02d-%d\t%d\t%s\t%s\n' "$n" "$expected" "$expected" "$verdict" "$witness"
    done
done
