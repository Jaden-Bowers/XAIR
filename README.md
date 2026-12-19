# XAIR

XAIR is a program analysis library and command-line toolkit for C and C++ source
and x86 or x86-64 binaries. It helps you trace where a value came from, follow
it across function calls, and check whether a program can reach a particular state.

## Capabilities

- Read PE and ELF binaries, including x64 PE unwind handler metadata, and
  recover [control-flow graphs](cfg/README.md).
- Trace indirect call and jump targets with [XAIR Flow](flow/README.md),
  including pointer origins, direct-call effects, and open target sets.
- Parse C and C++ with Clang and export [program graphs](python/README.md) for
  Python queries or downstream tools.
- Track data dependencies, memory operations, and path constraints with
  [XAIR Symbolic](sym/README.md).
- [Check candidate states](verify/README.md) and reuse source snapshots across
  queries and edits.

## How it works

XAIR lifts machine instructions into an intermediate representation of values,
operations, and control transfers. The source frontend uses Clang to recover
types, expressions, and control flow. Both can export a common program graph.
XAIR Flow traces a queried transfer backward through the lifted representation
and keeps unresolved inputs explicit.

The optional source verifier checks a condition under the supplied input bounds
and memory assumptions. A **reachable** result includes a concrete witness.
**Unreachable** means the model excludes the condition. **Unknown** means the
analysis could not decide, for example because a call was unresolved or a
resource limit was reached.

## Quick start

Use CMake, Python 3, and a C/C++ compiler. The default build fetches pinned
Zydis and Z3 sources if local copies are unavailable.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Analyze a binary or generate a graph from the included C example. The source
command requires Clang on your path.

```sh
./build/xair analyze --json --fast --graph-only ./build/xair_case_run
./build/xair_flow/xair_flow_dump ./driver.sys
cd python
python -m xair examples/main.c examples/helper.c -o graph.json -- -std=c11
```

In binary JSON output, `analysis_incomplete_reasons` and `completeness` explain
the CFG result. Graph-only mode intentionally skips instruction semantics.
The `layout` object reports section properties independently. The previous
`packed_or_obfuscated` boolean is now `null` (unassessed) because section
properties alone cannot establish packing. Consumers should handle this
as unknown. The `skipped_instructions` counter counts excess decode attempts,
while `completeness.skipped_items` counts skipped CFG work.

`indirect_coverage` in the CLI and CFG dump groups calls and jumps by
whether they have candidates, identify an external slot, or remain unknown.
Each transfer counts once. The separate `truncated` count overlaps those
groups and flags scans that reached a cap without a known bound or ended
before the expected number of entries. Candidates may be speculative.
`partial` counts candidate sets that remain open, including targets inferred
from writes to writable globals and table scans without a proven index bound;
those transfers remain incomplete.

`unresolved_transfers` separates calls and jumps with no candidate. Its
`calls_marked_external` count is a subset of calls. An external symbol
does not establish the loaded address. `instruction_accounting` separates
instructions in exact blocks from nonopaque instructions in incomplete
blocks. The legacy `failed_instructions` field is an accounting remainder,
not a measured count of lift failures. On cache hits, `build_stats_available`
is false because the original decode attempts and peak memory are unavailable.

The `xair_binary_verify` tool accepts a binary, an SSA value name,
`#VALUE_ID`, or `mem:VA`, followed by `eq` and an unsigned value. It asks
whether that value or memory byte can equal the constant at a terminal state.
Use `--entry VA` to start at a known function address, including a dispatch
callback. Use `--at VA` to test a lifted block's entry state. The VA uses the image base
reported by `xair analyze`. Inspect value IDs with `xair_program_export`.
It returns `possible` or `impossible` only
when the CFG and bounded symbolic exploration are complete. Otherwise it
returns `unknown` with the phase and completion status. This is a narrow
binary query interface. It does not yet support instruction-level query points,
memory effect queries, interprocedural binary calls, concrete witness replay, or
kernel callback scheduling.
The JSON reports processed states, forks, and budget hits so an incomplete
query can be diagnosed. Sequential peak memory is unmeasured and reported
as `null`. `MOVNTI` is lifted for
single-thread value and address flow; its non-temporal ordering is not modeled.
Build-only counters are `null` on cache hits. Stable graph and instruction
counts remain available.

For an x64 WDM dispatch experiment, `xair_binary_verify` also accepts
`--wdm-layout x64-28000 --wdm-ioctl CODE --wdm-in N --wdm-out N` with
`--entry`. It seeds `DEVICE_OBJECT`, IRP, I/O stack, and request buffers using
the selected IOCTL transfer method. This is a conditional request model:
the CLI reports `unknown` as its overall verdict and a `model_verdict` for
the selected request assumptions. The C library exposes the initializer in
[`xair_sym_wdm.h`](sym/include/xair_sym/xair_sym_wdm.h).
Library consumers can seed `DriverEntry` with
`xair_sym_wdm_driver_entry_initialize`, read a concrete `MajorFunction` slot
with `xair_sym_wdm_dispatch_target`, then use `xair_sym_state_reenter` and
`xair_sym_wdm_dispatch_initialize` to analyze a request from that path.
For a symbolic callback pointer, `xair_sym_wdm_dispatch_target_expr` returns
the 64-bit expression so the caller can check candidate entry addresses with
the solver. `xair_sym_check_target_set` tests each proposed address against
the full path constraints and reports whether another target remains feasible.
`xair_sym_check_cfg_indirect_targets` uses the transfer's lifted target value
for a path state at that call or jump. Use it with candidates returned by
`xair_flow_query_indirect`; `xair_flow_dump` reports the static evidence.
`xair_indirect_verify` accepts a bounded entry state with register values,
memory objects, and pointer slots, then checks candidates across paths that
reach a selected transfer. Its answers are conditional on that supplied state.

With Visual Studio, use `build/Release/xair.exe`. For an embedded application,
link the CMake targets `XAIR::xair`, `XAIR::cfg`, `XAIR::flow`, and `XAIR::sym`. The optional
[`XAIR::verify` target](verify/README.md) provides a C API and C++ wrapper.

## Attribution

XAIR uses [Zydis](https://github.com/zyantific/zydis) and
[Zycore](https://github.com/zyantific/zycore) for decoding and
[Z3](https://github.com/Z3Prover/z3) for constraint solving. The source tools
also use [Clang and LLVM](https://github.com/llvm/llvm-project),
[RapidJSON](https://github.com/Tencent/rapidjson), and [SQLite](https://sqlite.org/).

These projects informed XAIR's independent implementations.

| Reference and reviewed revision | Technique used in XAIR |
|---|---|
| [Infer Pulse](https://github.com/meta/infer/tree/2fb6404fb9/infer/src/pulse) | [Ordered procedure effects and argument substitution](verify/summary.hpp) |
| [SeaHorn](https://github.com/seahorn/seahorn/tree/89278017/lib/seahorn) | [Integer procedure relations](verify/horn.cpp) and [checked unsatisfiable cores](verify/cores.hpp) |
| [CBMC](https://github.com/diffblue/cbmc/tree/231236a902/src/pointer-analysis) | [Guarded memory alternatives](verify/memory.hpp) and optional standalone [test comparisons](verify/tests/contracts.c) |
| [IKOS](https://github.com/NASA-SW-VnV/ikos/tree/ac7f7c1/core/include/ikos/core) | [Strided intervals](verify/stride.hpp) and [loop invariant proposals](verify/fixpoint.hpp) |
| [VeriFast](https://github.com/verifast/verifast/blob/0a83dba4/bin/string.h) | [Byte-range preconditions and overlap rules](verify/contracts.hpp) |
| [ESILSolve](https://github.com/radareorg/esilsolve/tree/b232e06/esilsolve) | [Copy-on-write symbolic value storage](sym/src/xair_sym_core.c) |

[License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
