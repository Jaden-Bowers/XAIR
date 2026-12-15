# Source verification coverage after the memory model changes

This run uses the [previous benchmark](effects.md) as the baseline at commit `0656b41`. The matched cohorts contain 1,533 libxml2 and 1,178 Little CMS entries. The effect driver reuses the exact 394 and 290 original IDs without a scalar return. All lifts are from C source. The .xvi files are typed source snapshots.

## First scalar return

The question is whether the first lowered scalar return can equal zero or null. This is a coverage measure for one predicate per function. No ground-truth accuracy rate follows from these counts. Each query has a one-second budget, two objects per type and one scalar element per object unless specified. Peak memory is maximum resident set size for a single invocation across both projects, in KiB. The runs overlapped. Timing and peak memory can vary.

| Mode | Reachable | Excluded | Definite | Unknown | No scalar return | Import failure | Peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Strict | 99 | 34 | 133 | 45 | 44 | 2,489 | 441,288 |
| Partial | 606 | 43 | 649 | 566 | 684 | 812 | 440,372 |
| Partial with default allocators | 671 | 43 | 714 | 596 | 684 | 717 | 437,112 |
| Same via saved snapshots | 671 | 43 | 714 | 596 | 684 | 717 | 422,572 |
| Saved with four elements | 672 | 44 | 716 | 594 | 684 | 717 | 418,860 |
| Partial with default allocators and initial globals | 671 | 43 | 714 | 598 | 684 | 715 | 441,020 |

The matched allocator run stayed at 714 of 2,711 (26.34%). The new witness for `_cmsVEC3dot` offset the timeout on `xmlBufIsEmpty`. No definite answer flipped. The direct run peaked at 426.9 MiB, up from 389.8 MiB. Source and saved rows agreed on every ID, instruction and verdict. Replay with the recorded input and trace accepted all 671 positive answers, including 409 null returns.

Import failures fell from 748 to 717. All 30 entries previously reporting an unsupported allocated record layout remained unresolved. Fourteen now stop at assignment order, five at the global callback registration flag, five at incomplete heap partitions and six at other gaps. Initial globals alone added no definite returns. No callback bindings or named ownership were inferred for either library. Those contracts were tested on controlled examples.

Retrying the 53 allocator timeouts at five seconds recovered six exclusions and one positive answer, bringing the total to 721 (26.60%) compared with 719 under the previous retry policy. The recovered exclusions include `xmlBufIsEmpty`. The new witness for `compute_n` also passed input and trace replay with solving disabled.

## Normal return effects

Each query uses four elements per scalar object, default allocator hooks and partial lifting. Only the release question assumes individually freeable caller roots. The driver checks each positive witness with its trace and search disabled.

| Question | Previous definite | Reachable | Excluded | Unknown | Definite | Peak KiB |
|---|---:|---:|---:|---:|---:|---:|
| Final contents differ | 77 | 70 | 11 | 603 | 81 | 208,388 |
| Caller storage written | 85 | 78 | 11 | 595 | 89 | 363,840 |
| Caller allocation released | 87 | 70 | 17 | 597 | 87 | 344,888 |

At least one question was decided for 158 of 684 functions (23.10%), up from 154 (22.51%). The four gains in both write and change queries were `_cmsVEC3cross`, `_cmsVEC3init`, `_cmsVEC3minus` and `GetPointOfLine`. The release peak fell from 492.2 to 336.8 MiB in this run. The three cohorts overlap.

Five-second retries of the 37 change, 34 write and 39 release timeouts produced no additional definite results.

## Validation

All 35 CTest tests passed. The verifier test executable also passed with AddressSanitizer and UndefinedBehaviorSanitizer. Source and snapshot tests cover global state across calls, write followed by restoration, fixed array fields, full and partial zero fills, callback dispatch, typed pointer recovery, aliases and realloc success and failure. Separate replay checks stopped on expired field pointers, stale aliases and misaligned typed recovery.

## Remaining limits

Array fields consume the existing heap input budget. Dynamic and mixed record layouts, nonzero byte images of records, arbitrary external callbacks, conversion between incompatible pointees and ownership of nested allocations remain incomplete. The new ownership option selects one caller root through one parameter. Mutable globals use an explicit initial-state contract. See the [model options](README.md#arrays-library-calls-and-allocation) for scope.

Raw TSV files, per-unit timings, typed snapshots and replay records are stored under `D:\Datasets\XAIR-verify-dec15-final`. The rerun uses the same translation unit flags and benchmark commands as the baseline. The globals comparison adds `--initial-globals` to the source allocator run.
