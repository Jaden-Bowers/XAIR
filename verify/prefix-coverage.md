# Heap partitions and return coverage

Source-only benchmark on 70 C translation units. The [baseline](order-coverage.md) is commit `326b3fa`. The question is whether the first scalar return site can yield zero or null. All 1,533 libxml2 and 1,178 Little CMS IDs remain in the denominator. Coverage counts definitive answers. No independent labels are available to measure accuracy.

## Return results at one second per query

| Input | Replayed | Excluded | Decided | Coverage | Peak process RSS (KiB) |
|---|---:|---:|---:|---:|---:|
| Prior single file | 677 | 43 | 720 | 26.56% | 387,632 |
| Updated single file | 708 | 523 | 1,231 | 45.41% | 382,612 |
| Linked helpers | 802 | 523 | 1,325 | 48.87% | 426,572 |
| Linked helpers and integer state inputs | 852 | 523 | 1,375 | 50.72% | 434,016 |
| Saved graph with the same inputs | 852 | 523 | 1,375 | 50.72% | 373,260 |

All configurations use partial lowering, allocator contracts, two objects per type and one element per scalar object. The linked state run decided 839 libxml2 and 536 Little CMS queries. It left 398 unknown, skipped 696 without a scalar result and failed to import 242. The peak is the largest process measured by GNU time across both projects. Direct source checks took 129.24 aggregate process seconds. Snapshot checks took 96.06 seconds after 140.55 seconds of lifting. Jobs ran concurrently.

The main gain comes from return expressions. Clang integer constants contradicted 401 predicates. Defined C pointer arithmetic or a mandatory cursor update ruled out null in 119 more. Three other exclusions came from the solver and finite partitions. The expression checks apply even if a predecessor could not be lowered. They say nothing about reaching the return, the validity of every access or outcomes at other sites. A matching expression needs separate evidence. A trapped summary cannot produce a witness.

Direct and saved checks agreed on all IDs, target indices and verdicts. A second direct run after tightening the unique-return check also matched. All 852 positives passed trace and input replay on snapshots, including 497 null and 355 scalar results. Replay checks the same lowered model. Mutable integer globals can start at arbitrary input values. Selected callback inputs can supply matching side-effect-free zero-returning functions. These choices may be unavailable to a specific application.

## Heap limitations

The verifier checks the path prefix before splitting further or abandoning a blocked memory operation. Only a proof that the prefix is infeasible permits discarding it. An executed null access, an incompatible recovery or an unresolved branch cannot establish exclusion. The prefix check preserves input constraints and distinguishes bypass edges from the path under test.

| Prior reason | Prior count | Those IDs now decided | Current count across all IDs |
|---|---:|---:|---:|
| Null pointer access | 108 | 65 | 54 |
| Incompatible pointer recovery | 52 | 41 | 27 |
| Incomplete heap partition | 86 | 74 | 12 |

The current counts include newly imported functions. A return contradiction can settle a question without resolving the memory operation itself. The next priority is the 80 matching summary expressions that still lack a feasible path, followed by better modeling of the 54 remaining null-access cases.

## Memory effects

The same 684 IDs from the previous effect benchmark use four-element buffers. Release queries assume independently freeable roots. These results are separate from return coverage.

| Effect | Prior decided | Replayed | Excluded | Decided | Peak process RSS (KiB) |
|---|---:|---:|---:|---:|---:|
| Contents changed | 86 | 89 | 11 | 100 | 407,632 |
| Storage written | 94 | 103 | 11 | 114 | 433,624 |
| Storage released | 88 | 101 | 17 | 118 | 438,328 |

At least one effect was decided for 209 of 684 entries, up from 164.

## Five-second retries

Retrying the 254 timeouts on snapshots added three return witnesses and one checked Spacer exclusion. That brings return coverage to 1,379 of 2,711 (50.87%). One additional change and one write brought the effect union to 210. All five new positive results passed replay. The two previously decided XPath comparisons and the change to `xmlBufEmpty` recovered on retry. The linked model still reports a null access for `xmlParseElementChildrenContentDeclPriv`, which the single-file control decides as reachable. No previous positive became an exclusion or vice versa.

## Reproduction

The raw tables, timings, snapshots, replay inputs and retry outputs are under `D:\Datasets\XAIR-verify-prefix-final`. Run `xair_graph source-heap` with `--partial --allocators` and the project flags. Add each available helper except the primary unit with `--unit=PATH`, then add `--global-inputs` for the state run. Use the same options for `lift` and run `bench-heap` on the snapshot.

- libxml2 helpers are xmlstring, list, buf, hash, threads, xmlIO, encoding, entities, parserInternals, dict, chvalid and uri.
- Little CMS helpers are cmsplugin, cmspcs, cmsnamed, cmsio0, cmslut, cmsgamma, cmsintrp, cmsmtrx, cmsio1, cmswtpnt and cmsvirt.
