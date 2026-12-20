# XAIR Flow

XAIR Flow traces an indirect call or jump backward through lifted binary values,
memory operations, and direct internal calls. It returns concrete candidate
addresses and evidence about where a pointer may come from. Each result says
whether other targets remain possible. An open result is not an exhaustive
target set.
The memory trace follows SSA memory values across basic blocks and can match
stores and loads through the same symbolic address. Intervening writes that
may alias keep the target set open. For direct internal calls, it also records
callee stores through matched pointer arguments as possible writers.
For a complete straight-line internal callee with one exact store and no
other memory effects, that store replaces the prior memory value. Other
callee stores remain possible-writer evidence even when their values are
unknown.
An exact store traced to a mutable image slot can supply a candidate while
the result remains open to other changes to that slot.
Initial bytes from a readable image segment can supply candidates when the
memory trace leaves that initial value possible. This includes signed relative
table entries; a definite preceding store supersedes the image bytes.
The value trace also evaluates bounded bitwise, shift, rotate, and multiply
operations when their operands have concrete possibilities.
For x86 and x86-64 CFG returns, the first lifted return argument is the
architectural EAX or RAX value used by direct-call summaries.

The C API is in [`xair_flow.h`](include/xair_flow/xair_flow.h). Create an
`xair_flow_analysis` from a CFG and the same binary view, then call
`xair_flow_query_indirect` with an index below `xair_cfg_indirect_count`. The CFG
and binary view must remain alive until the analysis is destroyed. Results are
owned by the analysis. `budget_limited` distinguishes a bounded trace from
other unknowns. `xair_flow_analysis_create_with_budget` permits a larger trace
budget when more analysis time is available. The implementation is C++17 and
exposes a C interface.

`xair_flow_dump <binary>` prints one JSON result per indirect transfer. It
builds a balanced, binary-wide CFG with IR; `--exhaustive` selects the CFG's
exhaustive discovery profile and a larger trace budget. Symbolic facts can
identify a function-entry register, a writer to a memory slot, an imported
return, a named dynamic lookup, or a module table. A fact about a writer is
evidence of a possible source; it does not prove that write reaches every use.

For a path state at the transfer, pass `result->candidates` and
`result->candidate_count` to `xair_sym_check_cfg_indirect_targets`. The final
solver result checks whether a target outside the candidate set is feasible
on that modeled path. Whole-program completeness still depends on the CFG,
memory model, and the result's open-set status.
`xair_sym_verify_indirect_paths` explores from a supplied entry state and
performs these checks at the transfer block; `xair_indirect_verify` exposes the
same path through a command-line interface.

Build from the main XAIR repository. The CMake target is `XAIR::flow`; installed
consumers can use `find_package(XAIRFlow CONFIG REQUIRED)`.
