# Compact memory and calls · 2026-12-13

This report records the second iteration. See [the current results](COMPLETENESS.md) for header binding, union tracking and the latest reproduction commands. The current `compact` executable has moved on from the version measured below.

**Use `compact` for candidate data flow and `evidence` to inspect uncertain writes.** The new version handled all 20 targeted cases. The broader project results are mixed. Peak scan RAM was unchanged and 64 more functions cleared all flags. Most functions still have limitations.

The old implementation remains selectable as `compact-v1`. Both variants write `compact.xflow`, so give them separate directories. The [initial results](RESULTS.md) use v1.

## Why so many flags?

We rebuilt from the same 86 XAIR source translation units used for the previous benchmark. The old files matched byte for byte. Flags are counted by function, including void functions. One unresolved call or approximate memory access can flag an entire function. A called function's flags can also propagate along return dependencies. Local counts are taken before return summaries. Totals include inherited flags. Categories overlap.

| Reason | Original local | Original total | New local | New total |
|---|---:|---:|---:|---:|
| Approximate memory | 2,907 | 2,913 | 2,830 | 2,852 |
| Unresolved call | 1,228 | 1,923 | 1,023 | 1,726 |
| Unsupported constructs or argument shape | 1,021 | 1,634 | 1,092 | 1,698 |
| No modeled return value, including void | 858 | 858 | 858 | 858 |
| Opaque operation | 5 | 17 | 5 | 17 |
| Incomplete lowering | 2 | 13 | 2 | 13 |
| **Any flag** | **2,976** | **2,989** | **2,901** | **2,925** |

The original rules flagged 2,315 functions for passing a pointer or array to a call and 2,122 for fields, address-taking, reference types or nonlocal storage. Only six memory flags were exclusively inherited. The original 3,310 unresolved sites included 1,745 with no direct target key. The rest were mostly absent definitions, including library and header functions. In contrast to memory, 695 functions inherited an unresolved-call flag without having one locally.

## What changed

- **Storage.** Stable fields and singleton local pointers or references now use distinct versioned values. Strong updates replace the previous source. The lowering tracks a single stable parameter pointee at offset zero separately from pointer identity. It preserves candidate writes to other directly read same-type parameters and some conditionally rebound locals. Unknown or overlapping targets keep conservative dependencies and warnings.
- **Calls.** A first pass records signatures and computes read-only effects through call chains. Simple unconditional pointer or reference writes, including supported compound updates, now update the appropriate caller cell. Compact can bind a unique function reference through immutable local bindings. Reassigned callbacks and ambiguous targets stay unresolved. Extra variadic arguments are retained as candidates and unsupported argument shapes are flagged. That check contributes to the rise in unsupported flags.
- **Library coverage.** Of 14,521 call sites, source bindings rose from 11,211 to 11,264. The additional 53 were in TinyXML-2. Another 730 use explicit C library models, including scalar math, comparisons and weak byte-transfer effects. The resulting 2,527 unresolved sites represent a 23.7% decrease. Models assume standard library behavior, do not reproduce all effects and never override linked project definitions.
- **Limits.** Missing header bodies, virtual dispatch, mutable callback tables, global state, overlapping objects, pointer arithmetic, complex write summaries and byte ranges remain incomplete. Broad warnings can include operations unrelated to the requested return. A clear flag mask does not certify a result.

## Accuracy and uncertainty

| Exact match test | Original | Current |
|---|---:|---:|
| Original synthetic data, guard and address masks | 23/23 | 23/23 |
| New memory and call fixtures, same three masks | 5/20 | 20/20 |
| Hand-reviewed project functions, explicit data only | 16/18 | 15/18 |
| Project checks excluding speculative write edges | — | 18/18 |

The [20 focused fixtures](tests/memory.tsv) include ordered overwrites, field separation, pointer chains, callbacks and C/C++ calls across separately lifted files. Six additional controls cover uncertain aliases, missing definitions, variadic inputs and partial byte copies.

The [18 project checks](tests/project-data.tsv) were chosen during development, including observed disagreements. They are diagnostic examples, not a representative accuracy estimate. The new model correctly retains the previous field value in `cmsPipelineSetSaveAs8bitsFlag` and `xmlDictSetLimit`. It also conservatively adds `name` to three TinyXML-2 attribute getters. Their inline lookup bodies are missing in the saved exports. In the source, the name selects which attribute to read while the default is the only explicit data input among the formal parameters. The implicit receiver is outside these masks.

`evidence` reruns the summary fixed point without speculative additional inputs from weak writes. It retains all warnings. The three getters then match the reviewed masks. Across all 3,065 functions this affected 43 explicit data masks. Filtering can discard real dependencies, so the default still includes the candidates. Neither view proves semantic influence. Agreement with the previously recorded XAIR taint pass fell from 2,029 to 2,006 of its 2,563 finished queries. Those results include partial analyses and are not ground truth.

## Paired resource measurements

| Source | Flagged before → after | Unresolved calls before → after | Scan peak KiB before → after |
|---|---:|---:|---:|
| TinyXML-2 | 202 → 202 | 333 → 268 | 4,300 → 4,260 |
| zlib | 141 → 141 | 151 → 103 | 4,904 → 5,028 |
| Little CMS | 1,139 → 1,101 | 1,001 → 582 | 4,772 → 4,708 |
| libxml2 | 1,507 → 1,481 | 1,825 → 1,574 | 5,080 → 5,080 |

| Four projects | Original | Current |
|---|---:|---:|
| Index build with JSON import | 3.34 s | 4.83 s |
| Peak build RSS | 86.32 MiB | 89.75 MiB |
| Total query index size | 16.51 MiB | 16.97 MiB |
| Scan of all return masks | 571 ms | 592 ms |
| Peak scan RSS | 4.96 MiB | 4.96 MiB |

Release build on Ubuntu WSL. Both implementations ran from the same executable over identical saved Clang source graphs. The builder reads each export twice for the new option, holding one document at a time. Build times include diagnostic output. Index sizes exclude optional audit files. Each scan reads individual functions in shuffled order with precomputed callee summaries. Times sum each project's median of five passes after one initial pass. Peaks are maxima across projects. Timing variation on this machine can exceed small differences. These measurements exclude source lifting, the OS file cache, optional evidence replay and the old Python baseline. The [initial run](RESULTS.md) measured source lifting separately.

## Inspect and reproduce

From this directory under Ubuntu WSL with the [native tools built](README.md), use the existing outputs under `D:\Datasets\XAIR-test-rep\v2\measured`.

```sh
r=/mnt/d/Datasets/XAIR-test-rep
b="$r/build"
d="$r/v2/measured"
idx="$d/compact/tinyxml2/compact.xflow"
"$b/flow-query" "$idx" explain IntAttribute
"$b/flow-query" "$idx" evidence | grep -w IntAttribute
bash tests/score-projects.sh "$d"
```

In the evidence TSV, the first two fields identify the function. The next three pairs are data, guard and address masks. Each pair gives the remaining mask and the inputs seen only through speculative writes. The last field retains the original issue mask. `explain` labels those edges `possible-write`. Other uncertainty, including unresolved return values, can remain in the first mask. The `.flags` sidecar records function ID, local flags and cumulative flags. The `.calls` file records caller ID, a source-binding indicator, and the target key or `model:` name.

```sh
ctest --test-dir "$b" --output-on-failure
bash compact-bench.sh "$b" "$r" "$r/v2/rerun"
bash tests/score-projects.sh "$r/v2/rerun"
```

The comparison script expects the original `small`, `tinyxml2`, `zlib`, `lcms` and `libxml2` directories with their original `compact.xflow`, source exports and baseline `xair.tsv` files. For fresh inputs, generate the v1 reference index in each input project directory with `flow-build compact-v1` before comparing. All new algorithms live in the standalone C++ experiment.
