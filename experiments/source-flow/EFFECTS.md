# Compact v5 · Store and call outputs

These are historical results. [Compact v6](ALIAS.md) restores the original warning for every missing value return and reports allocator models separately.

**2,415 of 3,065 functions have a summary warning (78.79%).** Only the output-aware summary count is under 80%. A second check follows calls into their implementations. A third keeps the previous missing-return warning on every function where it was present in v4.

| Measurement on the same primary functions | Flagged | Share |
|---|---:|---:|
| [v4](STATE.md) | 2,840 | 92.66% |
| v5 with v4's missing-return bit retained | 2,578 | 84.11% |
| v5 with warnings from expanded effects included | 2,517 | 82.12% |
| v5 function summaries | 2,415 | 78.79% |

The last two rows use the same definition of an output. The comparison with the old bit retained is a separate sensitivity check. With a strict threshold of 2,451, the previous criterion needs 127 more functions to clear. The expanded check needs 66.

## Accounting for the change

All 225 previously clear summaries stayed clear. Of 425 newly clear summaries, 262 cleared independently of the new interpretation of bit 64. Another 163 belong to explicitly void functions that now expose a result. Of these, 71 have a direct store and 92 have only outgoing calls with at least one matched callee. Empty functions and functions with solely local writes still have a missing-result warning in the negative controls.

A call row represents argument transfer. Its presence alone cannot establish that the target writes anything. Of those 163 void functions, 119 reach a modeled store when following bound calls, and 96 encounter warnings during that traversal. Across all 650 clear summaries, 302 have output events and 102 encounter additional warnings during expansion. All 302 passed a separate check that every local output row is free of warnings. These distinctions matter for tracing a value through a call chain.

| Project | Functions | v4 flagged | v5 flagged | Newly clear with void outputs |
|---|---:|---:|---:|---:|
| TinyXML-2 | 202 | 202 | 200 | 2 |
| zlib | 152 | 126 | 118 | 1 |
| Little CMS | 1,178 | 1,062 | 829 | 94 |
| libxml2 | 1,533 | 1,450 | 1,268 | 66 |

## What Compact tracks

- Row zero still holds the explicit return dependencies. Each local store or outgoing call event gets its own row with data, guard and address masks. A store records a write at a program point. Later writes can overwrite it. The summary now includes warnings from dependencies of those rows, even if the value never reaches a return.
- `effects` follows bound outgoing calls to a fixed point, maps formals to actuals and preserves caller guards. Multiple invocations of the same function can merge. A callback without a binding stops expansion. The result describes candidate dependencies and cannot prove that a particular path executes.
- Forward and backward CFG passes include loop edges when checking if an indirect write can affect a later read. Compact models terminal stores, read-only fields, some non-escaping global cells, full-width local union views and overlapping branch regions. Partial writes and unknown aliases remain limited.
- For straight-line pointer streams of at most 32 memory operations with supported widths and offsets, byte guards select a previous write on an address match. The model assumes conventional scalar widths and leaves address equalities symbolic. It does not solve satisfiability.

## Remaining warnings

Counts overlap. Local flags precede propagation through summaries. The summary columns include dependencies of local outputs in v5.

| Warning | v4 local | v5 local | v4 summary | v5 summary |
|---|---:|---:|---:|---:|
| Any | 2,811 | 2,196 | 2,840 | 2,415 |
| Approximate memory | 2,719 | 2,152 | 2,746 | 2,378 |
| Unresolved calls | 803 | 798 | 1,540 | 1,632 |
| Unsupported control or method semantics | 1,051 | 284 | 1,655 | 466 |
| Missing result | 855 | 37 | 855 | 37 |
| Incomplete | 2 | 2 | 13 | 21 |
| Opaque | 5 | 5 | 17 | 25 |

Both builds bound 11,531 call sites to source. Library models covered 995 sites in v4 and 1,002 in v5. The remaining 1,988 unresolved sites include 1,145 global callbacks, 512 other indirect calls and 331 named targets. More summaries inherit unresolved calls because the output rows expose additional dependencies.

## Validation and cost

The paired replay used the same 86 Clang source translation units and 183 supplemental header definitions. The same primary IDs appeared in the same order. Header definitions contribute to file size and process memory. The table excludes the small fixture and the preexisting source lifting step. Times sum the four projects. Each forced scan uses the median of five shuffled passes after the initial pass. RSS is the largest individual process peak. These scans query return summaries. Expanded effects are a separate workload.

| Four projects | v4 | v5 |
|---|---:|---:|
| Build | 5.14 s | 5.29 s |
| Peak build RSS | 90.96 MiB | 90.79 MiB |
| Index files | 17.14 MiB | 20.90 MiB |
| Forced scan | 592 ms | 610 ms |
| Peak scan RSS | 5.04 MiB | 5.28 MiB |

Release and ASan/UBSan CTest passed. All 87 prior synthetic mask checks and 31 targeted project checks matched. New controls exercise conditional writes, overlapping streams, recursion, escaping globals and missing outputs. [Project checks](tests/check-project-outputs.sh) cover 13 store rows in four Little CMS functions. For example, `Pack4Bytes` returns the advanced output pointer while the values written come from `wOut`. Two regression checks require the warnings on `cmsSetProfileVersion` and `xmlValidateNotationCallback` to propagate from local stores.

Across all primary functions 28 data, 9 guard and 19 address masks changed. Of the data changes, 25 are Little CMS packers. The remaining three are `satob`, `xmlCopyChar` and `xmlCopyCharMultiByte`, which retain memory warnings. Agreement with the earlier Python pass rose from 2,012 to 2,013 of 2,563 completed comparisons. The checks are targeted and the Python pass is another approximation. Neither provides a project-wide accuracy estimate.

All v4 indexes matched their archives. The six other representations and Compact v1 reproduced byte-identical indexes on the small example and all four projects. Cached and forced checksums matched for each build.

## Replay in Ubuntu WSL

Recorded results are under `D:\Datasets\XAIR-test-rep\v5\verified`. Use a fresh output directory and the preserved v4 executables.

```sh
r=/mnt/d/Datasets/XAIR-test-rep
b="$r/build"
h="$r/v3/headers"
out="$r/v5-repeat"
cmake --build "$b" -j3
ctest --test-dir "$b" --output-on-failure
bash compact-bench.sh "$b" "$r" "$out" "$r/v5/before" "$h" "$h" compact-v4
bash tests/score-projects.sh "$out" compact-v4
ORACLE=tests/project-union.tsv bash tests/score-projects.sh "$out" compact-v4
bash tests/check-project-state.sh "$b" "$out" compact-v4
bash tests/check-coverage.sh "$b" "$out"
bash tests/check-project-outputs.sh "$b" "$out"
"$b/flow-query" "$out/compact/lcms/compact.xflow" outputs Pack4Bytes
```
