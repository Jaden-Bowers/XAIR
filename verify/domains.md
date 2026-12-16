# Joint candidate states and heap coverage

The source-only run repeated the 70 libxml2 and Little CMS units from [286485e](heap-recursion.md) with two objects per type, four elements for buffer-effect queries, symbolic integer globals, the default modeled allocators and a one-second query budget. Each memory figure is the highest individual process RSS in MiB.

| Query | Prior decisions | New decisions | Prior peak | New peak |
| --- | ---: | ---: | ---: | ---: |
| Direct returns | 1,388 / 2,711 | 1,404 / 2,711 | 201.9 | 201.6 |
| Saved returns | 1,388 / 2,711 | 1,404 / 2,711 | 140.4 | 141.5 |
| Changed | 109 / 684 | 110 / 684 | 228.5 | 230.7 |
| Written | 123 / 684 | 124 / 684 | 203.7 | 202.9 |
| Released | 123 / 684 | 126 / 684 | 200.2 | 195.9 |

Return coverage reached 51.79%. Direct and saved results agreed on all sites and statuses. All 878 reachable return results replayed and 526 queries were excluded. The remainder included 377 unknown results, 696 skipped entries and 234 import failures. Eleven explicit timeout retries stayed unknown at five seconds. No previously decided verdict was lost or reversed. The effect benchmark replayed positive results and decided at least one effect for 224 distinct functions (32.75%). These figures measure coverage within the selected semantics. They do not establish independent accuracy.

## What changed

The checker now follows failed null reads back to input selectors, proposes terminating chains and separates nullable callback identities from storage. It follows pointer views through copies and direct calls. The listing records the inferred backing type. Additional view information can change the modeled domain for previously opaque handles. The default heap size for the benchmark stayed fixed.

On the change queries, null access diagnostics fell from 124 to 115, incompatible pointer recoveries fell from 28 to 21, and the 34 unsupported constant array diagnostics disappeared. Missing ownership rose from 74 to 79, unresolved calls to `__xmlRaiseError` rose from 36 to 70 and incomplete partitions stayed at 23. These are final diagnostics for unresolved queries. Successfully modeling an earlier operation can expose a later limitation.

## Conditional experiments

* Replay suggested candidate owners for all 79 missing-ownership cases. Rerunning with the suggested parameters individually marked as owned excluded a change for nine functions across 80 configurations. A pointer passed to a deallocator establishes a possible ownership precondition. It does not establish that the caller meets it.
* An independent run lifted ten libxml2 units with `--observer=__xmlRaiseError`. This assumes normal return with no modeled state changes, including through callbacks. Among 250 functions, 39 additional change queries, 39 write queries and one release query became reachable. Replacing those ten units in the baseline would yield 263 / 684 functions with a decided effect (38.45%). This assumption can omit real library behavior and is disabled by default.

Neither experiment contributes to the main coverage figures.

## Focused tests and limits

The C and C++ tests exercise simultaneous predicates, witness rejection, null-only domains, a 150-node traversal, a cyclic input, unsigned recursive memory updates through 4,294,967,295 iterations, forwarded pointer views, constant arrays, callbacks, explicit observer contracts and scalar C++ initialization. The recurrence matcher only accepts a fixed pointer, unsigned unit descent and one constant increment or decrement per step. It preserves the zero-count path. Other recursive heap functions may still reach a solver or replay limit.

The public C layouts changed. Rebuild clients and zero-initialize requests. Additional predicates must hold at the same instruction visit. Input pools still have a maximum of 255 objects per type and 512 input words. The C++ frontend remains a subset, particularly for lifetimes, exceptions and dynamic dispatch. Caller ownership, mutable external state and arbitrary external effects still require evidence or explicit models.

Raw results and replay data are under `D:\Datasets\XAIR-verify-domains-final`. The separate observer experiment is under `D:\Datasets\XAIR-verify-domains-observer`.
