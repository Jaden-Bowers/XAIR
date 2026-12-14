# External calls, allocation and caller memory effects

14 December 2026. The [usage guide](README.md) describes the query contract. The [prior sweep](paths.md) is the baseline. All implementation changes are in the C/C++ source verifier. The binary lifter and existing graph formats are unchanged.

## Return coverage

The driver used the same 70 source units and 2,711 entries (1,533 libxml2 and 1,178 Little CMS). It tested zero or null at the first value return, with 256 concrete cases and a one-second query budget. Heap modes use two objects per supported type. The default scalar extent is one element.

| Mode | Reachable | Excluded | Definite | Share | Unknown | No value | Import failed | Peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Prior partial | 598 | 44 | 642 | 23.68% | 502 | 684 | 883 | 437596 |
| Current strict | 98 | 35 | 133 | 4.91% | 44 | 40 | 2494 | 398124 |
| Partial with standard models | 605 | 44 | 649 | 23.94% | 535 | 684 | 843 | 402028 |
| Partial with default library allocators | 670 | 44 | 714 | 26.34% | 565 | 684 | 748 | 399188 |
| Saved, default library allocators | 670 | 44 | 714 | 26.34% | 565 | 684 | 748 | 421572 |
| Saved, default library allocators, four elements | 671 | 45 | 716 | 26.41% | 563 | 684 | 748 | 383876 |

The explicit library allocator assumption accounts for 65 additional answers relative to standard models. Use it only for configurations where these hooks implement the documented contracts. On the matched partial sweep, one prior exclusion (xmlTextReaderGetParserProp) timed out. Three previously definite entries moved instruction indices with the new lowering and retained their first-return verdicts. No opposite verdict was observed. Giving the 47 timed-out one-element queries five seconds each on the snapshots recovered that exclusion and four others, yielding 719 definite results (26.52%) under that retry policy. All 670 reachable targets were checked again with concrete inputs and trace evidence, including 409 null returns. Direct and saved results agreed on all 2,711 entries at one second. Coverage reflects only the specified query and model.

## Three effect questions

For each question the driver selected the exact 684 prior skip IDs and checked for at least one normal return satisfying that effect. The four-element snapshots used both partial mode and the library allocator contracts. Only the release query additionally assumes independently freeable input roots. The driver resubmitted each positive witness and trace with automatic search disabled.

| Effect | Reachable | Excluded | Unknown | Definite | Peak KiB |
|---|---:|---:|---:|---:|---:|
| Final caller storage differs | 66 | 11 | 607 | 77 | 208872 |
| A caller location was written | 74 | 11 | 599 | 85 | 408700 |
| A caller allocation was freed | 70 | 17 | 597 | 87 | 504052 |

At least one effect was decided for 154 distinct entries (22.51%). Eight functions had a proven write witness and an unresolved final change. The 30 entries without modeled caller storage remain unknown. Returning normally after a local-only write does not demonstrate an external effect. The effect cohorts overlap and the release model has different ownership assumptions. Keep them separate from the return benchmark.

The five-second retries for all 106 timed-out effect questions yielded no further decisions. More time alone did little for this group. The final-change diagnostics included 86 invalid pointer executions, 57 attempts to free storage without an allocation contract, 45 unsupported qualifier conversions and 36 unmodeled error-reporting calls. These diagnostics describe the checker’s stopping point. They are not findings about the source projects.

## Validation and scope

All 35 integrated tests passed. The verifier API suite passed Clang AddressSanitizer and UndefinedBehaviorSanitizer. New tests cover nested writes, write-then-restore, scratch memory, conditional effects, repeated releases, array bounds and table lookup, string comparisons, allocation failure, zero initialization, realloc preservation, expired storage, dynamically allocated records and typed snapshots.

A separate C harness compiled Little CMS 2.16's original from8to16 function. Across all 256 input bytes and 16 initial destination values per input, the verifier matched 3,840 final changes and 256 unchanged values. It accepted the write in all 4,096 cases and rejected every inverted change claim. The test checks one conversion independently. It does not provide a corpus-wide accuracy estimate.

Remaining limits include mutable globals and external array definitions, arbitrary callbacks, project-specific error and context functions, mixtures of raw and field access on allocated records, and allocation-sensitive paths requiring stronger symbolic models. Concrete replay models bounded allocation decisions. Unsupported solver paths remain inconclusive. A comparison against an external string or memory comparison function is modeled only when its sign relative to zero suffices.

## Reproduction and artifacts

The benchmark folder is `D:\Datasets\XAIR-verify-effects-final`. Each project has per-unit measurements, snapshots, comparison files, return replay inputs and rows for each effect. `summary.tsv` contains the original one-second measurements. Retry rows are separate in `retries.tsv` and `release-retries.tsv`. The independent C harness and result are in `check_alpha.c` and `check_alpha.txt`.

Use the same project compilation flags as before. Run `xair_graph source-heap` without extra flags for strict, with `--partial` for standard, and with `--partial --allocators` for the heap column. Lift with both flags into a fresh .xvi file. Run bench-heap or bench-buffer on it. For effect queries use the matching project's prior heap.tsv as the last argument.

```sh
g=build/verify/xair_graph
old=/mnt/d/Datasets/XAIR-verify-flow/libxml2/heap.tsv
file=/mnt/d/Datasets/XAIR-verify-effects-final/libxml2/dict.xvi
"$g" bench-changed "$file" "$old"
"$g" bench-written "$file" "$old"
"$g" bench-released "$file" "$old"
```

Worker times summed to 89.31 seconds for standard partial, 90.03 seconds with library allocation, 101.48 seconds for indexed and 137.02 seconds for four elements. Lifting used 18.87 worker seconds and about 85 MiB of snapshot files. Changed, written and released took 65.40, 62.95 and 68.21 worker seconds. Timings include startup. Several workers ran concurrently under WSL, so time sums differ from batch duration and peak worker RSS does not measure aggregate memory.
