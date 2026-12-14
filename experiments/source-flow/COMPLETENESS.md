# Compact completeness · 2026-12-13

This report records Compact v3. The [v4 results](STATE.md) cover subsequent improvements to field reads, global state and callbacks.

Compact cleared all warnings on 57 more functions, reduced unresolved call sites by 411 and recovered the three TinyXML-2 data masks missed in the [previous run](COMPACT.md). Most functions still carry warnings. **Use the default candidate flow for coverage.** Filtering weak writes removes real union dependencies in Little CMS.

## Same primary functions, more available definitions

Both builds used the same 86 saved XAIR Clang source exports by translation unit. The new run also indexed 172 TinyXML-2 header definitions and 11 Little CMS header definitions. All function counts, site counts and shuffled scan orders below refer to the original 3,065 functions. The benchmark checks primary IDs and order, loads the full catalog, and includes all supplemental records in build cost and index size. Neither lifting nor testing uses target binaries.

| Four projects | Original v1 | Previous v2 | Current |
|---|---:|---:|---:|
| Any warning | 2,989 | 2,925 | 2,868 |
| Approximate memory | 2,913 | 2,852 | 2,798 |
| Unresolved call anywhere in the summary | 1,923 | 1,726 | 1,557 |
| Calls bound to source | 11,211 | 11,264 | 11,531 |
| Calls with library models | 0 | 730 | 874 |
| Unresolved sites | 3,310 | 2,527 | 2,116 |

| Project | Primary functions | Flagged v2 → current | Unresolved sites v2 → current | Peak scan KiB v2 → current |
|---|---:|---:|---:|---:|
| TinyXML-2 | 202 | 202 → 202 | 268 → 121 | 4,396 → 4,244 |
| zlib | 152 | 141 → 141 | 103 → 103 | 5,076 → 5,088 |
| Little CMS | 1,178 | 1,101 → 1,065 | 582 → 318 | 4,644 → 4,708 |
| libxml2 | 1,533 | 1,481 → 1,460 | 1,574 → 1,574 | 5,092 → 5,092 |

Categories overlap. Local memory warnings fell from 2,830 to 2,771 and local unresolved-call warnings from 1,023 to 823. Totals include propagated warnings. No previously clean function gained a warning. Memory is the only issue for 377 functions. Other common overlapping flags include unsupported constructs or methods (1,698) and missing value returns including void (858). A warning can concern an operation outside the queried dependency.

## What changed in Compact

- **Scoped header calls.** `--headers` accepts additional source exports, each with a `.units` suffix file containing the primary translation unit IDs allowed to see it. The preparation script checks compiler dependencies and rejects mixed flag lists for the chosen header. Primary definitions take precedence. Conflicting header entries stay unresolved. Standalone header lifting can miss includer-specific macros, template instantiations or differing private state. A shared header summary does not model separate per-unit static data.
- **Selection and output writes.** For a wrapper that forwards an output to a method on a selected object, Compact inspects the selector's pointer-return dependencies. An input used solely to choose that object can become a guard on a possible write. The explicit receiver can contribute data. In `IntAttribute`, the name controls selection and the default supplies data. The implicit receiver remains outside the formal parameter masks. These inferences retain uncertainty flags. Single unconditional setters also support integer constants and simple arithmetic over by-value parameters.
- **Memory.** Unchanged copies of pointer parameters reuse the same pointee. Conditional copies keep candidate writes. Read-only nested field paths can pass through a local copy or pointer bitcast. Direct members of recognized local unions share ordered weak writes, including array views. Without byte layout, a partial write keeps previous sources. Escapes, more complex alias chains and arbitrary overlapping ranges remain incomplete.
- **Call accounting.** TinyXML-2 gained 147 source bindings and Little CMS gained 120. Another 144 calls use a model for glibc's `__assert_fail` that assumes no returning write to the arguments. It does not prune the failing branch. This accounts for all 411 newly covered sites.
- **Remaining calls.** Of the 2,116 unresolved sites, 1,145 are calls through global libxml2 callbacks in 440 functions, 512 are other indirect calls and 459 have unmatched names. The `.calls` file now identifies global slots such as `<global:xmlFree>` (691 sites). The targets can change at runtime. A useful next step is to track possible assignments to callback slots while retaining an unknown alternative for externally configurable targets.

## Accuracy checks

| Diagnostic sample | Previous | Current |
|---|---:|---:|
| Existing 23 synthetic and 20 memory cases, all roles | 43/43 | 43/43 |
| [Header, receiver and pointer tests](tests/inline.tsv), all roles | 3/9 | 9/9 |
| [Union tests](tests/overlay.tsv), all roles | 0/4 | 4/4 |
| [Original project checks](tests/project-data.tsv), explicit data | 15/18 | 18/18 |
| [Additional Little CMS checks](tests/project-union.tsv), explicit data | 7/8 | 8/8 |

The tests cover data, guard and address masks where indicated. The project samples were selected during development and cannot estimate overall accuracy. Five of the original 18 and all eight additional checks still carry warnings. The additional checks caught a regression during development. Once header definitions were available, seven callers lost their input through the union in `_cmsQuickFloor`. The overlap fix restored all seven and recovered the missing input in `_cmsFloat2Half`. Excluding speculative edges in `evidence` drops all eight of these dependencies. Across the four projects, 44 data masks depend on speculative writes.

Compared with v2, only eight primary explicit data masks changed. Seven TinyXML-2 getters moved the attribute name to guard and `_cmsFloat2Half` gained its input. Agreement with the earlier Python analysis moved from 2,006 to 2,012 of 2,563 finished results. Those results are a comparison point with their own limitations.

## Paired measurements

| Metric | Previous | Current |
|---|---:|---:|
| Build including JSON import | 4.76 s | 4.90 s |
| Peak build RSS | 89.65 MiB | 90.79 MiB |
| Total index size | 16.97 MiB | 17.02 MiB |
| Shuffled scans | 587 ms | 585 ms |
| Peak scan RSS | 4.97 MiB | 4.97 MiB |

Ubuntu WSL release builds. Scan time sums the median of five timed passes per project after a first pass. The small difference is within ordinary run variation. Peaks are maxima across projects. Source lifting, audit files on disk, OS file caches and optional evidence replay are outside these measurements. All scan and cached-query checksums agreed. Both release and ASan/UBSan CTest passed. The six other indexes and v1 matched their original bytes on the small fixture and four projects. All archived v2 indexes also matched fresh rebuilds with the saved v2 tools.

## Reproduce on this machine

Use Ubuntu WSL with the D drive mounted. The measured CSV and per-project files are under `D:\Datasets\XAIR-test-rep\v3\measured`. The saved v2 executables live in `v3`. The current build lives in `build`. The benchmark's fourth argument selects the saved baseline and the fifth supplies header exports. Choose a fresh output path.

```sh
r=/mnt/d/Datasets/XAIR-test-rep
out="$r/v3-repeat"
cmake --build "$r/build" -j3
ctest --test-dir "$r/build" --output-on-failure
bash lift-headers.sh "$out/headers" "$r"
bash compact-bench.sh "$r/build" "$r" "$out/measured" "$r/v3" "$out/headers"
bash tests/score-projects.sh "$out/measured" compact-v2
ORACLE=tests/project-union.tsv bash tests/score-projects.sh "$out/measured" compact-v2
"$r/build/flow-query" "$out/measured/compact/tinyxml2/compact.xflow" explain IntAttribute
```

For a single application use `flow-build compact OUT SOURCE.json --headers HEADER.json` with `HEADER.json.units` beside the header export. Omitting `--headers` keeps the original source-only invocation. `scan 6 N` and `bench 6 N` restrict the shuffled workload to the first N catalog entries. `verify` always checks the whole file.
