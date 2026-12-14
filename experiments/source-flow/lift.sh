#!/usr/bin/env bash
# Lift only the clean release trees in the local source qualification suite.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="$PWD/../../python" PYTHONDONTWRITEBYTECODE=1
out=${1:?destination}
q=${2:-/mnt/d/Datasets/XAIR-source-qualification}
export LC_ALL=C
lift() {
    local project=$1 unit=$2
    shift 2
    local d="$out/$project"
    mkdir -p "$d/input"
    local path="$d/input/$unit.json"
    echo "$project $unit"
    /usr/bin/time -a -o "$d/lift.tsv" -f "$unit %e %M %x" python3 -m xair --clang clang-21 -o "$path.part" "$@"
    mv "$path.part" "$path"
}
for project in tinyxml2 zlib; do
    lift "$project" project --commands "$q/whole/$project-commands.json"
done
for project in lcms libxml2; do
    if [[ $project == lcms ]]; then
        group=group-c
    else
        group=group-a
    fi
    spec=$(jq -c --arg p "$project" '[.[]|select(.project==$p)][0]' "$q/$group/units.json")
    mapfile -t flags < <(jq -r '.flags[]' <<< "$spec")
    dir=$(dirname "$(jq -r .source <<< "$spec")")
    for src in "$dir"/*.c; do
        unit=$(basename "$src" .c)
        case "$unit" in test*|run*|xmlcatalog|xmllint|trio|triostr|trionan) continue;; esac
        lift "$project" "$unit" "$src" -- "${flags[@]}"
    done
done
