#!/usr/bin/env bash
# Supplement existing exports using their actual language flags. Only units
# whose compiler dependencies contain the header get scope entries.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="$PWD/../../python" PYTHONDONTWRITEBYTECODE=1
out=${1:?output}
src=${2:?existing exports}
q=${3:-/mnt/d/Datasets/XAIR-source-qualification}
generate(){
    local project=$1 lang=$2 header=$3
    local dir="$out/$project" first="" db unit file root
    mkdir -p "$dir"
    local target="$dir/header.json"
    : > "$target.units"
    for db in "$src/$project/input/"*.json; do
        while read -r unit; do
            local spec
            spec=$(jq -c --arg id "$unit" '.metadata.units[$id]' "$db")
            root=$(jq -r .directory <<< "$spec")
            file=$(jq -r .file <<< "$spec")
            mapfile -t flags < <(jq -r '.flags[]' <<< "$spec")
            (cd "$root" && clang-21 -MM -MF "$target.dep" "${flags[@]}" "$file")
            if grep -Fwq "$header" "$target.dep"; then
                current=$(jq -c .flags <<< "$spec")
                if [[ -n $first && $first != "$current" ]]; then echo 'mixed flags, split header by configuration' >&2; exit 1; fi
                first=$current
                echo "$unit" >> "$target.units"
            fi
        done < <(jq -r '.metadata.units | keys[]' "$db")
    done
    [[ -s "$target.units" ]]
    mapfile -t flags < <(jq -r '.[]' <<< "$first")
    python3 -m xair --clang clang-21 "$header" -o "$target" -- -x "$lang" "${flags[@]}"
    wc -l "$target.units"
}
generate tinyxml2 c++ "$q/whole/tinyxml2-11.0.0/tinyxml2.h"
generate lcms c "$q/group-c/Little-CMS-lcms2.16/src/lcms2_internal.h"
