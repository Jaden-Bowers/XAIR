# Source path and buffer coverage, 14 December 2026

## What changed

The [usage guide](README.md) describes the flags and the [previous run](types.md) gives the baseline. Strict import still requires complete lowering. In the optional partial mode, an unavailable statement or callee stops the affected execution. The verifier can check another path through the same function. An unsupported path cannot supply a witness or be counted as a completed exclusion. The importer rejects an entry if a failure would silently shift the benchmark past its first value return.

Heap inputs now support scalar buffers, identity queries, null tests, and conditional writes. Guarded memory partitions retain their branch predicates in the solver. Unresolved partitions block a proof. The source importer handles switches, pointer increments and selected void-pointer recoveries. The memory models cover bounded uses of memset, memmove, memcpy and strlen. Pointer equality with a listed object ID denotes backing storage identity. Input selectors remain local to a type. Heap mode now permits 512 input words.

## Matched benchmark

The population stayed at 1,533 libxml2 and 1,178 Little CMS functions from the same 70 translation units. The question targets zero at the first value return. For pointers, zero means null. The budget stayed at one second and 256 concrete cases per entry. All modes use two objects per supported type. Columns count functions, including failed and skipped entries.

| Source mode | Reachable | Excluded | Unknown | No value target | Import failed | Definite | Coverage | Peak worker RSS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Previous heap | 56 | 23 | 50 | 37 | 2545 | 79 | 2.91% | 219.4 MiB |
| Strict | 92 | 35 | 44 | 38 | 2502 | 127 | 4.68% | 427.4 MiB |
| Partial | 598 | 44 | 502 | 684 | 883 | 642 | 23.68% | 427.3 MiB |
| Partial, saved | 598 | 44 | 502 | 684 | 883 | 642 | 23.68% | 414.0 MiB |
| Partial, saved, four elements | 599 | 44 | 501 | 684 | 883 | 643 | 23.72% | 411.8 MiB |

All 79 previously definite queries kept their target and verdict in both new direct modes. All 127 strict answers also matched partial mode. Direct partial import and saved one-element snapshots agreed on all 2,711 targets and statuses. The four-element sweep added one witness for libxml2's xoroshiro64ss. Each row uses a single input domain. Counts are never combined across rows.

Total worker times were 19.56 seconds for strict, 72.59 for partial, 84.03 for saved and 114.64 for buffers. Lifting took 15.06 worker seconds and produced about 71 MiB of SQLite files. Measurements use GNU time on WSL. Multiple workers ran concurrently, so sums do not measure elapsed batch time. Peak RSS is the maximum for one worker. Timeout-sensitive results can vary.

## Correctness checks and limits

Of the 598 reachable results, 340 returned null pointers and 258 returned scalar zero. Boundary inputs supplied 480 of the witnesses. I reopened the typed snapshots and resubmitted each witness with its exact outer-frame trace and automatic search disabled. All 598 were accepted. This checks repeatability within the model. Independent compiled C checks cover a smaller sample.

- A switch with byte stores, fallthrough and wraparound matched compiled C for all 1,024 combinations of four keys and 256 initial bytes. The verifier rejected each altered result.
- Using the original libxml2 dict.c, the saved four-element model accepted 4,096 compiled xoroshiro64ss results and rejected all 4,096 one-bit changes. This function reads and updates both s[0] and s[1].
- All 35 integrated tests passed. The verifier API suite passed Clang AddressSanitizer and UndefinedBehaviorSanitizer. The previous switch-rejection fixture now checks its emitted branch and control-flow edges. Tests also cover symbolic writes, alias identity, overlap, bounds, unsupported calls, and conditional void expressions.

The benchmark measures answer coverage for one question per function. Many answers exercise early exits. It does not establish whole-function correctness or an accuracy rate for arbitrary states. A nonnull witness depends on the selected pool domain. A void handle with a unique direct recovery is bound conditionally to the listed type. Opaque identities provide no readable contents. An exclusion is scoped to the listed assumptions. No assumptions about successful external calls are made.

The remaining 2,069 entries in direct partial mode include 684 without a queryable value return, 883 failed imports and 502 unknowns. Leading blockers include nonlocal array decay (81 first returns), unsupported pointer views (65), unmodeled xmlMalloc references (42), incomplete heap partitions (61) and time budgets (40). For functions returning void, a separate benchmark targeting post-call field or buffer contents would measure a different capability.

## Reproduction

Use the same per-project compilation flags as the earlier sweep. Run `xair_graph source-heap file.c` with and without `--partial`. Save with `xair_graph lift file.c file.xvi --partial` and run `bench-heap` and `bench-buffer` on the snapshot. The four-element mode uses two objects per type. Rebuild C clients for the extended configuration.

The directory `D:\Datasets\XAIR-verify-flow` holds summary.tsv, the saved entries, timing files, row comparisons, checked inputs in each project's replay.tsv, and the standalone C and C++ validation sources. The column named heap uses direct partial import. The indexed and buffer columns refer to partial snapshots. The previous benchmark directory is unchanged.
