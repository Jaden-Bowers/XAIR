# XA IR v0.3 Representation

XA IR v0.3 is the representation boundary used by AIRECE. The legacy unary,
binary, extract, select, load, and store builders remain source-compatible, but
all operations are stored and exposed through variable input and result spans.
Consumers should prefer `xair_module_get_op_v3`, `xair_op_inputs`,
`xair_op_results`, and `xair_op_attributes_get`.

## Provenance

`xair_source_record` owns the address-level source description. A module copies
all record strings passed to `xair_module_add_source`; views returned by
`xair_module_get_source` remain valid for the module lifetime. A source records
the instruction VA and length, instruction and micro-op indices, section,
machine/synthetic/loader/inference kind, confidence, decoder identifier,
decoder name/version, and semantic identifier.

Builders attach the module's current source unless an explicit source is present
in `xair_op_spec_v3`. Canonical value reuse merges source IDs rather than losing
them. `xair_op_sources` and `xair_terminator_sources` expose the complete source
set. Text and deterministic JSON formatting include provenance.

## Unknown and effect semantics

`UNKNOWN` and `UNDEF` are origin-distinct and excluded from value numbering.
Concrete execution carries them until a concrete bit is required, then halts
with `XAIR_EXEC_HALTED_UNKNOWN_VALUE_REQUIRED`. Symbolic execution creates a
fresh symbol per operation. An unknown branch consequently retains both feasible
successors.

Pure and effectful Opaque operations use `xair_op_attributes` to describe their
semantic ID, inputs/results, register and flag reads/writes, memory access,
volatility, atomicity, barriers, and may-fault behavior. Effectful operations are
DCE roots and cannot be removed just because their scalar results are unused.

## Calls and memory

Calls are operations at the call site, not reconstructed CFG conventions.
Attributes identify direct/indirect/external/tail/intrinsic calls, the ABI,
target, imports, clobbers, stack delta, confidence, and control/memory effects.
The x86-64 frontend emits Win64 arguments, origin-distinct caller-saved results,
and a new memory token. Callee-saved registers remain unchanged. Symbolic clients
install `xair_sym_state_set_call_model` to intercept a call; absent a model, the
declared results become fresh symbols.

Loads and stores record width, endian, address space, alignment, access category,
volatile/atomic/may-fault flags, and source. Fault-observable accesses and stores
are retained conservatively. Concrete 8–128-bit memory accesses agree for little
and big endian byte order.

## Wide values and passes

Integer types are constructible only from 1 through 128 bits.
`xair_build_const_wide` accepts the exact little-endian byte representation and
rejects excess bits. Concrete execution supports exact 128-bit constants,
bitwise operations, addition/subtraction, comparisons, shifts, extension,
truncation, extraction, concatenation, and endian-aware loads/stores. Wider SIMD
values must be represented as Opaque until their exact contract is added.

`xair_run_passes` runs named passes deterministically with optional before/after
verification, statistics, and an invariant-failure dump callback. The current
named passes are `canonicalize`, `dce`, and `verify`. Canonicalization preserves
source sets and is idempotent; DCE roots include every declared effect.

## Serialization and cache identity

`xair_module_serialize` produces a deterministic little-endian binary artifact
with magic `XAIR_SERIALIZATION_MAGIC` and schema 3. Deserialization bounds every
count and string by the supplied buffer and verifies the complete module before
returning it. `xair_format_module_json` is the deterministic debug/AI view.

The module target and ABI are set with `xair_module_set_target`. The canonical
analysis fingerprint set by `xair_module_set_analysis_fingerprint` must include,
in stable key order: binary SHA-256, XA IR semantic version, Zydis version,
target architecture, ABI, loader options, CFG options, lifter coverage version,
and model-library version. Target, ABI, options fingerprint, source records,
attributes, operations, values, and CFG structure all contribute to
`xair_module_fingerprint`.

Introspection APIs provide value definitions and uses, block predecessors and
successors, operation sources, target/ABI, and operation call-site enumeration
by `XAIR_OP_CALL`.
