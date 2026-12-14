# Compact v6 · Aliasing and indirect calls

**The original warning count reaches 2,002 of 3,065 functions (65.32%) with the optional allocator contracts. The default run flags 2,227 (72.66%).** The difference is 225 functions. The default needs another 82 to get below 70%.

The [comparison check](tests/check-original.sh) verifies each original ID, name and parameter count against the replay of [v4](STATE.md). It counts every nonzero issue mask. All 855 functions that lacked a value return in v4 still carry bit 64, including void functions with queryable stores. The check exits with status 2 when the run misses the threshold. Both runs use the same 86 Clang source translation units and 183 supplemental header definitions. Only the 3,065 primary functions enter the denominator.

| Project | Functions | v4 flagged | v6 default | v6 with allocator contracts |
|---|---:|---:|---:|---:|
| TinyXML-2 | 202 | 202 | 169 | 169 |
| zlib | 152 | 126 | 88 | 79 |
| Little CMS | 1,178 | 1,062 | 775 | 682 |
| libxml2 | 1,533 | 1,450 | 1,195 | 1,072 |
| **Total** | **3,065** | **2,840** | **2,227** | **2,002** |

The comparable v5 result was 2,578 (84.11%) with the old missing-return bit retained. The profiled run clears 576 more functions than that comparison. No previously clear v4 function gained a warning.

## What the optional contracts assume

The [profile](tests/allocator-contracts.tsv) describes the allocation APIs declared in libxml2's `include/libxml/xmlmemory.h`, Little CMS's `include/lcms2_plugin.h` and zlib's `zlib.h`. It assumes custom implementations honor the documented allocation, copy, resize and release operations. Extra plugin side effects, callbacks that retain or mutate unrelated objects, and behavior after a lifetime ends are outside these models. Leave the profile unset when those assumptions do not hold.

Matching requires a project symbol, slot name, declared typedef, canonical function type and arity. A model preserves input dependencies and the dispatch selector. It does not choose the default initializer as the target. The [paired audit](tests/check-allocators.sh) compared every call record and callback assignment. Exactly 1,037 open sites gained a contract, consisting of 1,013 in libxml2, 18 in zlib and six in Little CMS. The 691 calls to `xmlFree` remain configurable. The default initializer and setter evidence are present in both runs.

| Primary call records | v4 | v6 default | v6 with contracts |
|---|---:|---:|---:|
| Bound to source | 11,531 | 11,557 | 11,557 |
| Modeled operations | 995 | 1,059 | 2,096 |
| Unresolved | 1,995 | 1,905 | 868 |

## Memory and dispatch changes

- The ordered memory representation threads a memory version through stores, call effects and CFG joins. Loads can inspect the prior state, a matching write, its address and the conditions that selected it. Identical pointer versions and equal-width accesses can discard an older value. Separate named objects and disjoint fields can skip unrelated writes. Dynamic overlap remains a candidate until the address condition is decided.
- The index keeps return dependencies and write dependencies separately. A bound call can affect memory even when its result is ignored. Output events that only reach a terminating assertion remain queryable locally. Only effects that can reach a normal exit feed a subsequent caller read.
- A backwards CFG search follows function pointer copies and reassignments at the point of dispatch. It joins known read-only alternatives, including immutable function tables. An unknown arm, an escaping slot or an intervening call that can change a global keeps the dispatch open. Method receiver dependencies are separate from explicit parameter bits. Header functions can resolve references within their own export.
- Additional models cover standard allocation, mutex operations and a limited set of single numeric scan conversions. Extra actuals at variadic calls remain conservative. Unsupported storage, incomplete operands and open effects can prevent ordered lowering. The implementation assumes ordinary, single-threaded library semantics.

## Warning and accuracy checks

Counts overlap. The stronger propagation of write dependencies exposes limitations in more callees, including opaque operations and incomplete source graphs.

| Issue | v4 | v6 default | v6 with contracts |
|---|---:|---:|---:|
| Approximate memory | 2,746 | 1,787 | 1,466 |
| Unresolved call in summary | 1,540 | 1,785 | 1,463 |
| Missing return | 855 | 855 | 855 |
| Unsupported control or method semantics | 1,655 | 0 | 0 |
| Incomplete | 13 | 84 | 96 |
| Opaque | 17 | 88 | 100 |

**Sensitivity to possible writes.** Removing candidate write edges changes at least one data, guard or address bit in 136 otherwise clear profiled summaries. Counting those as additional warnings gives **2,138 of 3,065 (69.76%)**. The corresponding default result is 2,312 (75.43%). This extra check measures mask sensitivity. It cannot prove path feasibility.

- All 87 previous synthetic data masks matched. The full three-role comparison matched 85 of 87. The two changed guard masks are `from_table` and `supplied`. Both test a returned pointer for null before writing. The new checks require the additional receiver or input guard while retaining the historical oracle.
- All 18 [new cases](tests/dispatch.tsv), the 31 previous project checks and 13 Little CMS store rows matched. The new cases include negative controls for mutable tables, an unknown dispatch arm and volatile aliases.
- The earlier Python pass completed 2,563 comparisons. Agreement fell from 2,012 in v4 to 1,987 by default and 1,961 with contracts. The profiled run changed 286 data masks, 251 guard masks and 360 address masks from v4. These are structural dependencies. The earlier pass is also approximate, and the targeted checks cannot establish a project-wide accuracy rate.
- Reviewing disagreements exposed a false dependency in `xmlBufShrink`. Taking `&buf->content[len]` had marked the local index variable as address-taken. The fix keeps that index separate. The return data mask is again 2. Separate-object filtering also restored the empty return data masks of `xmlRegisterInputCallbacks` and `xmlRegisterOutputCallbacks`.

## Cost

Each column uses the sum of the four project times and file sizes, and the largest measured process RSS. Scans force shuffled reads of one function at a time and report the median of five passes after a warm-up. The saved source exports keep frontend lifting outside the measurement. Header functions remain in the indexes and build costs. File caches, audit files and on-demand effect expansion are separate.

| Measure | v4 paired replay | v6 default | v6 with contracts |
|---|---:|---:|---:|
| Build time | 5.03 s | 5.80 s | 5.96 s |
| Peak build RSS | 90.95 MiB | 92.95 MiB | 93.42 MiB |
| Index size | 17.14 MiB | 27.42 MiB | 29.96 MiB |
| Forced scan time | 584 ms | 606 ms | 639 ms |
| Peak scan RSS | 4.98 MiB | 5.63 MiB | 5.70 MiB |

Release and ASan/UBSan CTest passed. Catalog verification replayed the indexed return and memory summaries. Cached and forced scan checksums agreed. The archived v4 indexes, the six other representations and Compact v1 all reproduced byte for byte on the small fixture and four projects.

## Replay from Ubuntu WSL

The measured files are in `D:\Datasets\XAIR-test-rep\v6\verified` and `D:\Datasets\XAIR-test-rep\v6\unprofiled`. From this experiment directory, use a fresh output path.

```sh
set -euo pipefail
r=/mnt/d/Datasets/XAIR-test-rep
b="$r/build"
h="$r/v3/headers"
out="$r/v6-repeat"
unset XAIR_FLOW_ALLOCATORS
cmake --build "$b" -j4
ctest --test-dir "$b" --output-on-failure
for run in unprofiled verified; do
    dir="$out/$run"
    mode=open
    if [[ $run == verified ]]; then
        export XAIR_FLOW_ALLOCATORS="$PWD/tests/allocator-contracts.tsv"
        mode=allocators
    fi
    bash compact-bench.sh "$b" "$r" "$dir" "$r/v5/before" "$h" "$h" compact-v4
    unset XAIR_FLOW_ALLOCATORS
    bash tests/score-projects.sh "$dir" compact-v4
    ORACLE=tests/project-union.tsv bash tests/score-projects.sh "$dir" compact-v4
    bash tests/check-project-state.sh "$b" "$dir" compact-v4 "$mode"
    bash tests/check-project-outputs.sh "$b" "$dir" original
    bash tests/check-original.sh "$dir/compact-v4" "$dir/compact" ||
        [[ $? == 2 && $run == unprofiled ]]
done
bash tests/check-allocators.sh "$out/unprofiled" "$out/verified"
```
