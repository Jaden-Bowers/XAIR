#!/usr/bin/env bash
# Join by function ID, never by source order or overloaded C++ names.
set -euo pipefail
export LC_ALL=C
echo 'project,mode,functions,index_bytes,build_s,open_ms,scan_ms,scan_peak_KiB,largest_read_bytes,unflagged,data,control,address,baseline_finished,same_data'
for d in "$@"; do
    for mode in csr gsa rvsdg dyck poly hybrid compact; do
        awk -F, -v m="$mode" -v project="$(basename "$d")" '
            FILENAME==ARGV[1] && $1==m {bytes=$10; build=$11}
            FILENAME==ARGV[2] && $1==m {open_ms=$4; ms=$6; rss=$7; largest=$8}
            FILENAME==ARGV[3] {split($0,row,"\t"); taint[row[1]]=row[4]; baseline++}
            FILENAME==ARGV[4] {
                split($0,row,"\t")
                if(!(row[1] in taint) || seen[row[1]]++) exit 1
                count++
                unflagged+=row[7]==0
                data+=row[4]!=0
                control+=row[5]!=0
                addr+=row[6]!=0
                if(taint[row[1]]!="-") {
                    finished++
                    same+=taint[row[1]]==row[4]
                }
            }
            END {
                if(count!=baseline || !bytes || !rss) exit 1
                OFS=","
                print project,m,count,bytes,build,open_ms,ms,rss,largest,unflagged,data,control,addr,finished,same
            }' "$d/build.csv" "$d/scan.csv" "$d/xair.tsv" "$d/$mode.tsv"
    done
done
