# Branch and recursion benchmark

Compared with [the previous integration run](integrated-coverage.md) at `515aac4`. The Clang source benchmark uses the same 70 libxml2 and Little CMS units, helper files, allocator contracts, symbolic integer globals and two heap objects per type. The first scalar return is compared with zero or null. Memory effects use the separate 684 IDs and four-element buffers. The release query assumes independently freeable input roots.

## One second per query

| Query | Prior decisions | New reachable | New excluded | New decisions | Prior peak MiB | New peak MiB |
|---|---:|---:|---:|---:|---:|---:|
| Source return | 1,384 | 862 | 524 | 1,386 | 463.4 | 205.0 |
| Snapshot return | 1,384 | 862 | 524 | 1,386 | 408.6 | 140.8 |
| Changed | 105 | 97 | 11 | 108 | 420.1 | 228.5 |
| Written | 120 | 112 | 11 | 123 | 375.6 | 202.5 |
| Released | 123 | 106 | 17 | 123 | 456.6 | 197.0 |

All prior definite one-second verdicts were preserved. Both source and saved graphs decided 848 of 1,533 libxml2 and 538 of 1,178 Little CMS queries. They agreed on all IDs, sites and verdicts. The combined 51.13% includes 387 unknowns, 696 skips and 242 import failures in the denominator. All ten explicit return timeouts stayed unknown on five-second retry. The previous run also reached 51.13% after retries. The two decisions recovered at one second were a replayed input for `compute_n` and a checked exclusion for `_cmsReasonableGridpointsByColorspace`.

At least one effect was decided for 222 of 684 entries (32.46%), up from 219. The three new change and write witnesses came from `fromDBLto16SE`, `fromFLTto16SE` and `cmsXYZ2Lab`. No new release decisions were counted. Aggregate process wall time was 97.67 seconds for direct checks and 69.72 seconds for snapshot checks, plus 122.57 seconds for lifting. Jobs overlapped. Peak RSS is the highest process measurement for each row.

## Where the memory went

The largest previous direct process was Little CMS cmspcs. The full-run increase from 423.8 to 463.4 MiB did not reproduce consistently. Three isolated runs of the same cmspcs snapshot with the two archived executables gave median peaks of 432,440 and 432,148 KiB respectively. This comparison provides no evidence of a persistent increase from the SYM cloning change. Timing and concurrent load vary across runs.

The individual color-space query used 404,712 KiB at one second with the previous checker. Its first return depends on a masked flag, while the other branch invokes a large switch. Expanding the helper calls created solver work across this larger control-flow graph. Compiling the acyclic helpers into guarded relations brought the isolated query to 130,260 KiB and a checked answer. The median for the whole cmspcs snapshot fell to 151,448 KiB in the branch-summary experiment, before adding the scalar lower-bound probe.

A separate source of peak memory was symbolic floating division. Raw integer patterns such as 1 correspond to subnormal numbers in binary64. Replay now probes actual unit values and distinct zero-valued input records. This can supply a witness before constructing a floating-point formula. A failed sample proves nothing. For release queries lacking any modeled release operation, an unresolved partition now ends the futile search with unknown. No exclusion follows from this shortcut.

An intermediate run still peaked at 270,960 KiB on cmstypes. For its integer `uipow` helper the first input vector already witnessed the query. Trying the first enumeration case early on branching integer functions saved a solver invocation. The final direct peak moved to cmspack. Peak memory varies with inputs and solver behavior.

## Correctness checks and limits

The expanded native tests cover a four-bit branch merge for every input, unsigned affine recursion, arithmetic valid on only one arm, multiple returns, nested switches, argument swaps and direct and mutual tail calls. Compiled C provided the expected outputs for both alias patterns in the memory fixture, with solver checks across results 0 through 17. The benchmark separately replayed all 862 positive return queries with inputs and traces (503 null, 359 scalar). Replay checks consistency with the lowered model. It is not an independent accuracy measurement. Of the exclusions, 401 came from constants and 119 from pointer-position contradictions.

Scalar tail-call conversion requires the callee's result to be returned directly. It preserves the outer query site and does not claim termination. The affine recursion shortcut requires a checked base case, a single decreasing recursive argument and constant unsigned coefficients. Recursive heap updates and general non-tail cycles remain open. The corpus does not establish a separate coverage gain attributable to recursion. The largest remaining return diagnostics include 80 partial summaries without a feasible path, 54 null accesses and 27 incompatible pointer recoveries.

## Second review of the reference projects

- [CBMC's merge logic](https://github.com/diffblue/cbmc/blob/231236a902/src/goto-symex/symex_goto.cpp#L705) and [ESILSolve's conditional merges](https://github.com/radareorg/esilsolve/blob/b232e06/esilsolve/esilstate.py#L579) informed the live-value merges in integer summaries. XAIR keeps each operation's validity conditional on reaching its branch.
- [SeaHorn's exit rules](https://github.com/seahorn/seahorn/blob/89278017/lib/seahorn/HornifyFunction.cc#L454) suggest carrying changed memory regions through relations. XAIR still specializes ordered memory effects at the caller. [Infer's alias specialization](https://github.com/meta/infer/blob/2fb6404fb9/infer/src/pulse/PulseInterproc.ml#L485) suggests caching separate effects for caller alias patterns. These are the next priorities for functions that update records across branches.
- [IKOS refinement after widening](https://github.com/NASA-SW-VnV/ikos/blob/ac7f7c1/core/include/ikos/core/fixpoint/fwd_fixpoint_iterator.hpp#L223) could recover tighter loop proposals before independent induction checks. [VeriFast's decreasing measures](https://github.com/verifast/verifast/blob/0a83dba4/src/verify_expr.ml#L2343) are relevant for future recursive heap contracts where a numeric decrement is insufficient.

Raw tables, graphs and replay inputs are under `D:\Datasets\XAIR-verify-relations-final`. The controlled profiles and archived checker are under `D:\Datasets\XAIR-verify-relations-profile`.
