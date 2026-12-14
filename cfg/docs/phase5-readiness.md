# Phase 5 CFG readiness

Phase 5 is implemented by the `xair.cfg.v1` public contract. The acceptance
surface is intentionally queryable rather than inferred from dump output.

| Requirement | Public evidence | Regression evidence |
| --- | --- | --- |
| CFG-001 | `xair_cfg_node.semantic_coverage`, opaque counts, function and graph completeness summaries | opaque instruction continuation fixture |
| CFG-002 | first-class call edges, `xair_cfg_call_site`, ABI/stack layout, import identity, tail/noreturn flags and `XAIR_OP_CALL` linkage | direct, indirect, tail and noreturn fixtures |
| CFG-003 | multi-record `xair_function_evidence`, overlapping owner query, chunk records | metadata, thunk and shared-tail fixtures |
| CFG-004 | structured switch records with method, confidence, table layout, bounds, default, constraints and truncation flags | pointer/relative table, bound and budget fixtures |
| CFG-005 | immutable function-analysis result with RPO, dominators, postdominators, frontiers, loops, SCCs, control dependence and SESE queries | diamond and loop textbook fixtures |
| CFG-006 | cancellation/progress checkpoints, accounting, content/options hashes, deterministic JSON and bounded validated binary cache | deterministic round-trip, identity rejection and cancellation fixtures |

The binary cache contains the immutable graph, call/switch/function metadata,
and its XA IR module; it is not a substitute for validating the input.
Consumers calculate `xair_cfg_binary_view_hash()` and
`xair_cfg_options_hash()` before calling `xair_cfg_deserialize()`. These framed
identities include binary layout, bytes, symbols and complete metadata strings,
plus every analysis option that can change the result. Identity matching cannot
be disabled with a zero hash. A mismatch is rejected before the cached graph is
returned. `xair_cfg_deserialize_ex()` accepts explicit byte, memory, module,
string and per-table limits; the convenience API applies bounded defaults.
Cache readers validate counts before allocation, then invoke the full CFG/IR
verifier and recompute the content fingerprint before publication. Call/IR
linkage, function evidence, chunk membership, switch metadata, completeness,
trailing data and all cross-table spans are covered.

`xair_fuzz_cfg_builder` is the libFuzzer target for the in-memory CFG-builder
boundary. It uses strict block, edge, indirect-candidate, IR-value and memory
budgets so malformed byte streams cannot turn a fuzz iteration into an
unbounded analysis.
