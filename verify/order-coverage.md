# Evaluation order, external state and heap verification

The baseline is [the previous memory model run](model-coverage.md) at `2e49d6d`. All runs use the Clang source lifter on 70 units from libxml2 and Little CMS. The return query compares the first lowered scalar return with zero or null. Each effect question uses the original 684 IDs without scalar returns. These are measures of how often the verifier decides a specific question. No labeled accuracy estimate is available.

## Matched comparison at one second

| Query | Previous definite | Reachable | Excluded | Definite | Unknown | Peak RSS in KiB |
|---|---:|---:|---:|---:|---:|---:|
| Direct return | 714 | 677 | 43 | 720 | 629 | 387,632 |
| Saved return | 714 | 677 | 43 | 720 | 629 | 366,380 |
| Final caller contents differ | 81 | 75 | 11 | 86 | 598 | 281,928 |
| Caller storage written | 89 | 83 | 11 | 94 | 590 | 345,452 |
| Caller storage released | 87 | 71 | 17 | 88 | 596 | 334,496 |

The return denominator is 2,711 including 678 import failures and 684 skips. The matched configuration uses partial lifting, default allocator contracts, two objects per type and one scalar per object. Effects use four elements. Only release assumes independently freeable roots. Peak RSS measures a single process. The overlapping runs took 88.94 aggregate process wall seconds for direct returns and 108.04 for snapshot queries, excluding lift time. Direct peak RSS decreased from 426.9 to 378.5 MiB. The change query peak rose from 203.5 to 275.3 MiB. Memory varies with which solver paths run.

The six new return witnesses were `cmsPipelineCat`, `PreOptimize`, `Prelin16dup`, `Type_Data_Dup`, `Type_UcrBg_Dup` and `xmlXPathNodeCollectAndTest`. Two previously decided entries changed instruction numbers and retained their verdicts. Source and snapshot results agreed on all 2,711 IDs, target indices and statuses. At least one effect was definite for 164 of 684 entries (23.98%), up from 158. The sole lost one-second effect verdict was a timeout on `xmlXPathOptimizeExpression`.

## Retries and independent checks

Five-second retries of the 48 timed-out return queries recovered six exclusions and one witness. This yields 727 of 2,711 (26.82%), compared with 721 (26.60%) under the same previous policy. Retrying 64 effect timeouts recovered the write in `xmlXPathOptimizeExpression`. That brings the write count to 95 and the union to 165 of 684 (24.12%). No previously definite matched answer flipped. These totals exclude the alternative contracts below.

All 677 positive one-second return answers were resubmitted with the recorded inputs and trace. They include 412 null and 265 scalar returns. The effect driver resubmitted each positive result. Both new positive retries also passed independent replay. All 35 CTest tests passed, and the verifier tests passed under AddressSanitizer and UndefinedBehaviorSanitizer.

## Alternative domains at one second

| Mode | Reachable | Excluded | Definite |
|---|---:|---:|---:|
| Strict | 99 | 34 | 133 |
| Partial with standard models | 608 | 43 | 651 |
| Default library allocators and initialized globals | 683 | 46 | 729 |
| Four elements per object | 678 | 43 | 721 |
| Four elements with typed byte buffers | 678 | 43 | 721 |
| Eight elements with typed byte buffers and non-null direct pointer inputs | 365 | 107 | 472 |

The initialized-global run assumes the visible initializers at entry. No external state values were guessed for either library. The last row excludes many previously valid null witnesses. Within Little CMS `cmspack.c`, the eight-element non-null control run without typed recovery yielded 14 exclusions. Typed recovery yielded 42. These 28 additional exclusions apply only to callers satisfying the stronger contract. The control was run before the final scheduling change and is saved as `pack-control.tsv` in the preceding pass.

## Iterations

1. Lower calls with stable sibling expressions and destinations. In C the verifier checks for address-taking throughout the function. It also handles selected private post-increment cursors. Assignment-order diagnostics fell from 69 to 38 across the two common failure categories. Unresolved or potentially interfering accesses still block execution.
2. Split nullness before identity, defer pointer selection through copies, compare constant offsets within an object and probe nullable links. Add explicit external integer initializers, initialized scalar globals and optional aligned typed buffers. See [usage and assumptions](README.md#arrays-library-calls-and-allocation).
3. Preserve read-only restrictions when recovering a stored typed pointer from const void storage. When call expansion fails, search for paths through the entry that avoid unresolved calls. This fallback can only produce replayed witnesses. It restored two XPath writes lost when the expanded closure grew from five to eighteen functions.
4. Give each exploratory heap probe a short first pass. Long candidates restart from fresh state after the other probes. Both attempts consume the query's case and step budgets. This recovered `PreOptimize` and the release in `xmlFreeElementContent` without increasing the default one-million-step ceiling. The earlier unrestricted probe ordering needed a ten-million-step retry to find these two witnesses.

## Remaining priorities

The matched run reports 108 null pointer accesses, 86 incomplete heap partitions and 52 incompatible pointer recoveries. These diagnostics describe where a search stopped. An invalid sample says nothing about other inputs. The next priority is to distinguish infeasible branch prefixes from genuinely unsupported memory accesses before expanding more partitions. Any prefix pruned from an exclusion proof needs a checked contradiction. Keep nullable inputs as the default.

External integer values and global initialization require explicit contracts. General external calls, mutex state, conflicting type recoveries, arbitrary aliasing, and unsequenced mutations remain unresolved. The report covers the modeled C and C++ subset.

The raw results, source snapshots and witness records are in `D:\Datasets\XAIR-verify-order-scheduled`. Earlier passes used `XAIR-verify-order-first`, `XAIR-verify-order-final` and `XAIR-verify-order-complete` under the same parent.
