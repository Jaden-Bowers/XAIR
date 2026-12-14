# XAIR Symbolic

XAIR Symbolic is a C library for symbolic execution, taint tracking, and
constraint solving over frozen XAIR modules and XAIR control-flow graphs. It
uses Z3 through its C API.

## Build

Build the full project from the XAIR root or run these commands inside `sym/` for this component and its dependencies.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Set `XAIR_Z3_SOURCE_ROOT` when the Z3 source tree is not available in an
automatically detected sibling location.

## How it works

The engine translates XAIR values into interned fixed-width symbolic
expressions. Execution states carry path constraints, registers, memory
objects, symbolic bytes, taint, and provenance. Conditional transfers fork
states after bounded solver checks, while API models describe common external
calls. Schedulers explore the resulting states under explicit resource limits
and return concrete witnesses or source-to-sink flow explanations.

## Checking a complete path

Use `xair_sym_check_full` when the caller needs a decision about every
assumption in a state together with an optional one-bit target. The target
is temporary. Pass `XAIR_SYM_INVALID_ID` to check the assumptions alone.
The existing `xair_sym_check` and `xair_sym_check_ex` can filter constraints
when given an extra condition. A filtered SAT result can miss a contradiction
in an independent part of the path.

```c
xair_sym_expr_id terms[2] = {x, y};
uint64_t lo[2], hi[2];
xair_sym_sat decision;
xair_sym_status status = xair_sym_check_full(
    state, target, &decision, terms, 2, lo, hi);
if (status == XAIR_SYM_OK && decision == XAIR_SYM_SAT) {
    /* Both values come from the same satisfying assignment.
       Each hi[i] contains bits 64 through 127, zero-filled as needed. */
}
```

For a decision alone pass `NULL, 0, NULL, NULL` after the decision pointer.
For a model, supply disjoint input and output buffers. Consume values only
on successful SAT. Errors leave the decision unknown and clear valid model
buffers. An UNSAT answer excludes this path with this target. Other paths
can still reach the same target. The caller is responsible for validating
the path against the source program.

Full checks bypass the filtered result cache. One solver per context keeps
the common path prefix and uses up to 128 nested scopes for recent
assumptions. Long paths rebuild the older prefix as a conjunction. Switching
to a sibling path pops differing scopes or rebuilds the base. A legacy solve
can replace the assertion set. Solver errors invalidate reuse. Context
ownership, cancellation, limits and process-wide solver locking still apply.
The scope bound does not cap total AST or solver memory.

`xair_sym_context_incremental_stats` reports full preparations, reused
path constraints, newly submitted path constraints and full-session resets
(including cold starts). These counters exclude the temporary target.
Run `xair_sym_full_benchmark legacy` and `xair_sym_full_benchmark full`
separately to compare 256 distinct target checks against the same 192
assumptions. This synthetic workload favors prefix reuse. The smoke test
checks answers and reuse without imposing a timing threshold.

In the initial Ubuntu WSL run with Z3 5.0.0, the median of three separate
process runs per mode gave these results. CPU time covers the query loop.
Peak RSS covers the entire process.

| Mode | Submitted path constraints | CPU time | Peak RSS |
|---|---:|---:|---:|
| Legacy | 49,152 | 119.16 ms | 34.34 MiB |
| Full | 192 | 10.72 ms | 35.16 MiB |

The two modes agreed on all 256 decisions. Large source projects and paths
with little shared structure still need separate benchmarking.
