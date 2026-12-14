# Compact v7 · Memory aliasing and indirect calls

**The extended profile flags 1,287 of 3,065 functions (41.99%).** The same allocator profile used in v6 flags 1,923 (62.74%). Without profiles, 2,192 (71.52%) are flagged. Only the extended run meets the 50% goal. It requires assumptions about the code calling these libraries.

The [original check](tests/check-original.sh) pairs every primary function with the v4 replay, checks names and parameter counts and counts every nonzero issue mask. All 855 original missing-return bits remain set. In the extended run, 721 functions have only that warning. No previously clear v4 or v6 function gained a warning. The same Clang source exports and header definitions were used throughout. The 183 supplemental header functions and the small fixture are excluded from the 3,065.

| Project | Functions | v6 allocators | v7 default | v7 allocators | v7 extended |
|---|---:|---:|---:|---:|---:|
| TinyXML-2 | 202 | 169 | 168 | 168 | 139 |
| zlib | 152 | 79 | 75 | 32 | 29 |
| Little CMS | 1,178 | 682 | 767 | 672 | 500 |
| libxml2 | 1,533 | 1,072 | 1,182 | 1,051 | 619 |
| **Flagged** | **3,065** | **2,002** | **2,192** | **1,923** | **1,287** |
| **Rate** | | **65.32%** | **71.52%** | **62.74%** | **41.99%** |

The default improved by 35 functions from v6's 2,227. The same allocator profile improved by 79. The extra profiles account for the other 636 functions in the 715-function reduction from v6 with allocators.

## What changed

- [Write footprints](writes.hpp) track direct writes by formal argument and named global. A fixed point maps them through callers, including reordered arguments and recursive wrappers. Unknown destinations remain open. [Memory projection](lower.cpp) skips disjoint prior stores on individual read paths, including branches. Its work budget and back-edge fallback preserve the original state when filtering cannot finish. A single pointer parameter can still alias a named global.
- [Dispatch](dispatch.cpp) uses exclusive CFG arms for candidate source functions, joining their return values and effects. Local copies, compatible casts, guarded null alternatives and immutable table columns can resolve. Unknown arms stay open. A local default allocator can coexist with the incoming callback. Eight zlib sites now have a concrete source alternative alongside their allocator contract.
- [Library models](library.cpp) cover more C and POSIX operations, including stream state, formatted output, variadic cursors and single-output numeric or pointer scans. Source definitions take priority. Unrecognized signatures and rejected formats stay open.
- The three libxml2 diagnostic functions `__xmlRaiseError`, `xmlReportError` and `xmlParserPrintFileContextInternal` now retain only the missing-return warning in the extended run. Overlapping call chains let one unresolved callback affect hundreds of callers. Little CMS interpolation and stage plugin callbacks, XML parser callbacks and TinyXML-2 virtual operations remain important gaps.

| Measure | v6 allocators | v7 default | v7 allocators | v7 extended |
|---|---:|---:|---:|---:|
| Functions with a memory warning | 1,466 | 1,723 | 1,356 | 566 |
| Functions with an unresolved-call warning | 1,463 | 1,719 | 1,351 | 543 |
| Call records bound to source | 11,557 | 11,566 | 11,574 | 11,622 |
| Modeled call records | 2,096 | 1,274 | 2,319 | 2,710 |
| Open call records | 868 | 1,686 | 641 | 226 |

Warning categories overlap. Call counts include a record per dispatch alternative. The 226 remaining open records comprise 189 indirect calls, two global callbacks and 35 other named calls.

## Which profile applies

All settings are opt-in at build time. Keep the resulting indexes in separate directories.

| Setting | Assumption |
|---|---|
| `XAIR_FLOW_ALLOCATORS` | The [v6 allocator contracts](tests/allocator-contracts.tsv) describe all custom implementations of the matching slots. |
| `XAIR_FLOW_CALLBACKS` | The [callback contracts](tests/callback-contracts.tsv) restrict the effects of 367 calls to the listed writable arguments and modeled external state. They cover reporting, streams, codecs, mutexes and notifications. Arbitrary side effects through unrelated globals, retained pointers and reentrant calls fall outside the contract. |
| `XAIR_FLOW_NO_PERCENT_N=1` | Supported dynamic narrow output formats use valid arguments and cannot write through a variadic argument using `%n`. Explicitly rejected literals stay open. |
| `XAIR_FLOW_VIRTUALS` | Only the [listed TinyXML-2 overrides](tests/dispatch-v7-virtuals.tsv) are available for those cast methods. All alternatives must be visible with matching signatures. |

The extended profile uses all four. Disabling just the dynamic format assumption raises the rate to 1,725/3,065 (56.28%). Using only allocators and the dynamic format assumption flags 1,914 (62.45%). The interactions matter because either open operation can keep the same caller flagged.

A callback row specifies anchor symbol, storage, slot, typedef (`-` for raw signatures), operation, fixed arity, decimal writable-argument mask, and owner type separated from the canonical signature by `|`. Bit zero means the first argument. A matching callback retains its selector, arguments and outgoing event. Stream, codec and mutex models also have an external input and prior-state dependency. The audit marks these calls `model:callback:` and leaves the source binding column zero.

## Accuracy and uncertainty

**457 otherwise-clear extended summaries change a data, guard or address mask when possible writes are excluded.** Counting them as additional warnings would give 1,744/3,065 (56.90%). That sensitivity check is separate from the original criterion. Under the same stricter check, default reaches 74.45% and allocators reach 67.96%.

- All 31 targeted project checks and 13 Little CMS store rows passed in all three runs. The prior synthetic data masks matched 87/87 and full roles matched 85/87, retaining the two extra null-check guards documented in [v6](ALIAS.md). All 18 later dispatch examples and 14 new alias cases matched. Additional source tests cover callback profiles, open alternatives, library effects and virtual dispatch.
- Of 2,563 completed Python comparisons, data masks agreed on 1,961 in v6 with allocators, 1,975 by default in v7, 1,949 with allocators and 1,925 with all profiles. Excluding possible writes in both allocator-baseline and extended indexes changes agreement from 2,033 to 2,035 respectively. For example, `compress2` gains a possible data path from each argument. Neither analyzer establishes path feasibility. These agreement counts cannot establish whole-project accuracy.
- Release and ASan/UBSan CTest passed. Catalog verification and forced versus cached scan checksums passed. All v6 baseline indexes reproduced exactly. The six other representations and Compact v1 were byte-identical on the small fixture and four projects.

## Cost and replay

| Measure | v6 allocator replay paired with extended | v7 default | v7 allocators | v7 extended |
|---|---:|---:|---:|---:|
| Peak build RSS | 93.42 MiB | 93.14 MiB | 94.34 MiB | 93.44 MiB |
| Peak scan RSS | 5.69 MiB | 5.94 MiB | 5.81 MiB | 5.81 MiB |
| Index size | 29.96 MiB | 30.18 MiB | 34.53 MiB | 37.43 MiB |
| Build time | 6.01 s | 6.49 s | 6.83 s | 6.10 s |
| Forced scan time | 653 ms | 620 ms | 719 ms | 644 ms |

RSS is the largest measured process value across projects. File sizes and timings are sums. Each scan uses a shuffled workload and the median of five passes after warm-up. Timings are indicative because other validation ran concurrently. Source lifting, sidecar audit files, OS file cache and on-demand expansion of effects are outside these measurements.

Run from this directory in Ubuntu WSL. The measured folders under `D:\Datasets\XAIR-test-rep\v7` are `unprofiled`, `allocators` and `extended`. The replay script expects the saved v6 binaries and v4 baseline on this machine. Each results directory contains `results.csv`, `original.txt` and the per-project indexes and audits.

```sh
r=/mnt/d/Datasets/XAIR-test-rep
cmake --build "$r/build" -j4
ctest --test-dir "$r/build" --output-on-failure
bash compare-v7.sh "$r/build" "$r" "$r/v7/replay" "$r/v7/before" "$r/v6/verified/compact-v4"
```

The [replay script](compare-v7.sh) passes 50 to the original comparison. It checks the two controls even when they miss the target and requires the extended run to pass.
