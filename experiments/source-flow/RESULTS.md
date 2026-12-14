# Source flow comparison · 2026-12-13

This run used the original Compact implementation, now available as `compact-v1`. See the [follow-up measurements](COMPACT.md) for the current option.

**Use `compact` to shortlist structural dependencies.** Its matched calls helped most across projects. Array selection improved five targeted cases. The region ports made dependencies easier to inspect but increased disk usage from 16.51 to 58.61 MiB without changing any return masks in this run.

**Keep the existing analyses for validation.** Of 3,065 real functions, 2,989 received at least one limitation flag from `compact`. Its small working set is useful evidence about storage. Accuracy on these projects remains unmeasured.

## Controlled checks

The [23 hand-written expectations](tests/known.tsv) specify which parameters contribute as data, guards and indexes. Each score counts exact sets per function, including the absence of extra parameters. One case with a dynamic index retains a memory warning even when its masks match. These are development fixtures, not a held-out accuracy study.

| Option | Explicit data / 23 | All three roles / 23 | Flagged / 23 |
|---|---:|---:|---:|
| Existing XAIR `trace_inputs` | 19 | — | 1 |
| CSR | 11 | 4 | 10 |
| Gated SSA | 14 | 14 | 10 |
| Regional ports | 14 | 14 | 10 |
| Matched calls | 18 | 18 | 6 |
| Array relations | 19 | 19 | 5 |
| Hybrid | 23 | 23 | 1 |
| Compact | 23 | 23 | 1 |

Gated SSA removed three stale definitions. Matched calls distinguished four cases involving repeated calls, recursion, composition and cross-file argument order. Array selection isolated two constant writes and three loop results. The byte test distinguished `b[2]` as a guard from `b[0]` and `b[1]` as data. A separate test confirmed that a C++ update through a reference preserves both possible sources and flags the approximate write.

Two additional controls are excluded from scoring. An external declaration with no implementation must remain unresolved. For `a ^ a` every structural option sees `a` but the existing source solver accepts 0 and rules out 1. Changing the third input byte from 7 to 6 for the buffer `[1,0,7]` changed the solver's only accepted result among {0,1} from 1 to 0. All six targeted solver checks passed. Scalar feasibility and dependency queries answer different questions.

## Four source projects

The XAIR Clang AST source frontend produced 355,206 nodes and 1,075,719 edges across 86 translation units. TinyXML-2 and zlib used their project compilation databases. Little CMS and libxml2 were lifted one file at a time using the configured release flags. Of 44 libxml2 files, 24 contributed functions under this configuration. The other 20 were inactive or had no lifted functions. Target libraries were neither built nor run.

| Source release | Units | Functions | Compact index | Compact build¹ | Compact scan² | Peak scan RSS | Existing taint timeouts |
|---|---:|---:|---:|---:|---:|---:|---:|
| TinyXML-2 11.0.0 | 1 | 202 | 0.28 MiB | 0.10 s | 30.6 ms | 4.19 MiB | 0 |
| zlib 1.3.1 | 15 | 152 | 1.92 MiB | 0.27 s | 29.6 ms | 4.82 MiB | 35 |
| Little CMS 2.16 | 26 | 1,178 | 4.34 MiB | 0.94 s | 194.3 ms | 4.54 MiB | 108 |
| libxml2 2.12.7 | 44 | 1,533 | 9.96 MiB | 1.87 s | 275.6 ms | 4.97 MiB | 359 |

¹ Standalone `compact` build from existing JSON, including import. Each produced a byte-identical index to `all`. Combined time was 3.18 s and maximum process RSS was 86.0 MiB. **Source lifting itself** took 48.51 s and peaked at 510.3 MiB across the invocations. Large translation units remain a separate bottleneck.

² One forced read and backward query per function in shuffled order. Each value is the median of five passes after one initial pass. Each project ran in a separate process. Times exclude opening the directory, pretty printing and preprocessing. No filesystem caches were flushed. The existing source exports remain available separately on disk.

## Native comparison

Aggregate size sums four independent indexes per mode. Scan time sums the four project medians. Peak RSS is the maximum across those processes. The last column counts explicit data masks equal to XAIR's returned masks among the 2,563 functions where its timed pass finished. Agreement does not establish correctness.

| Option | Total index | Scan | Peak RSS | Same explicit mask / 2,563 |
|---|---:|---:|---:|---:|
| CSR | 12.14 MiB | 509 ms | 4.66 MiB | 1,764 |
| Gated SSA | 16.51 MiB | 534 ms | 4.97 MiB | 1,775 |
| Regional ports | 58.61 MiB | 671 ms | 14.95 MiB | 1,775 |
| Matched calls | 16.51 MiB | 534 ms | 4.97 MiB | 2,029 |
| Array relations | 16.51 MiB | 526 ms | 4.93 MiB | 1,775 |
| Hybrid | 58.61 MiB | 650 ms | 14.82 MiB | 2,029 |
| Compact | 16.51 MiB | 530 ms | 4.97 MiB | 2,029 |

- The `dyck`, `hybrid` and `compact` modes precompute per-function return masks. The table forces traversal of the function rows even for those modes. They still use callee summaries. The cached fast path opens the compact directories in roughly 1.4–6.0 ms per project and can then read masks directly. Cached checksum timings exclude resolving human names and producing explanations.
- The largest compact function read was 554,436 bytes. Regional routing increased the largest read to 10,671,768 bytes on zlib. On that project the hybrid index was 9.7 times the size of compact. These costs are specific to this implementation.
- The affine and constant-element rules refined eight loads in Little CMS and none elsewhere. On these releases they changed no final parameter masks. The loop rule is specialized and its utility outside the fixtures still needs evidence.
- The existing Python taint baseline loaded the same exported graphs and invoked its normal `trace_inputs` API per function. It took 363.16 s including load, process startup and output, with peak process RSS of 484 MiB. An initial uncapped run stalled on a Little CMS query. With a 500 ms wall limit per function and the normal 4,096-block budget, 502 timed out, 2,058 returned partial results and 505 returned without issues. This API also computes operation labels and memory state. Native scans perform less work, use prebuilt indexes and can bind unique external definitions across exports. Their timings should not be treated as an equivalent-work speedup.
- Compact flagged memory handling in 2,913 functions, unresolved calls in 1,923, unsupported constructs in 1,634 and a missing modeled value return in 858. Counts overlap and include propagated flags. Among 73 functions where both analyzers were unflagged, data masks agreed on 70. In the other three, a returned pointer was itself an input. Compact tracks the pointer expression and the existing baseline labels pointee contents. Treat the distinction explicitly in future comparisons.

## Reproduction and evidence

See the [build and run instructions](README.md). The local output root is `D:\Datasets\XAIR-test-rep`. The project folders hold the source exports, indexes, per-function TSVs, `build.csv`, `scan.csv`, `bench.csv`, `compact.time`, `lift.tsv` and `xair.time`. The root `comparison.csv` consolidates all 28 project and option combinations. `small/scores.csv` and `small/solver.log` hold the controlled checks.

Measured in Ubuntu WSL on the Windows D: mount with GCC 15.2 Release and Clang 21.1.8 source lifting. The small CTest suite and zlib build and verification also passed with Clang AddressSanitizer and UndefinedBehaviorSanitizer using the prepared RapidJSON headers. Linux process RSS excludes the OS file cache and does not measure total host RAM. This is a source-only implementation experiment with a single machine and no claim of production qualification.
