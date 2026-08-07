# XA IR Semantic Correctness Contract

Contract version: **1.2.0**
Applies to: XA IR 0.3.x, XA CFG 0.1.x, and XA Symbolic 0.5.x on the `AIRCE-prep` line
Status: **normative**

This document defines the observable meaning of XA IR. Implementations may be more conservative, but they may not silently invent a value, discard an effect or edge, or report a partial result as complete. An incompatible semantic change requires a contract-version bump, tests, and an update to the instruction support matrix.

## Release boundary

XA IR Ready for AIRECE v1 targets static analysis of Windows PE32+ x86-64 first, PE32/x86 second, and preserves ELF x86/x64 loader and CFG support. Win64 is the primary ABI; SysV x64 follows it in implementation priority. ARM, Mach-O, whole-program symbolic execution, automatic unpacking, full AVX-512 semantics, and Ghidra-quality source reconstruction are outside v1.

The x86 instruction tiers are:

- **Tier 0:** control flow, ABI, stack, and basic scalar operations. Accepted forms must be exact.
- **Tier 1:** common compiler and malware operations. Accepted forms must be exact before the MVP.
- **Tier 2:** SIMD, crypto, and specialized operations. Exact semantics are preferred; explicit opaque semantics are acceptable.
- **Tier 3:** privileged, virtualization, obsolete, and rare operations. Explicit opaque semantics are acceptable.

The machine-readable, Zydis-5.0.0-pinned release classification is [x86-instruction-support.csv](x86-instruction-support.csv). Its `disposition` is the required v1 treatment; `current_status` states what the present implementation can honestly claim.

## Result vocabulary

These concepts are disjoint:

- **Unknown** is a stable, typed, unconstrained value with an origin identity. Re-reading the same initial register or uninitialized byte produces the same Unknown; independent origins never compare equal merely because their types match. Concrete execution may carry an Unknown until a concrete choice is required. Symbolic execution creates one fresh symbol per origin.
- **Opaque operation** is a decoded operation whose exact function is unavailable while its declared inputs, outputs, clobbers, memory effects, flag effects, may-fault property, and source are known. Pure opaque operations are deterministic uninterpreted functions of their inputs. Effectful opaque operations consume and produce the relevant effect tokens and cannot be removed or reordered across dependent effects.
- **Fault/poison** ends only the current path because execution cannot validly continue. It is not a scalar value and must not be merged into Unknown. The fault retains its source and reason.
- **Incomplete analysis** describes a result, not a value. It records the stage, source address when available, reason, and skipped work. A partial CFG/module may be returned only when it verifies and is labeled incomplete.

An unsupported instruction is never automatically a NOP, zero, whole-function abort, or silent truncation of the rest of a block. If sufficient effects are known it becomes Opaque; otherwise analysis records an explicit unsupported/incomplete boundary at that instruction.

## Scalar and type rules

Integers are fixed-width bit vectors. Arithmetic is modulo `2^N`; host signed overflow is never used to define IR behavior. Addresses are fixed-width bit vectors in a named address space, but only address operations may manipulate them. Flags are structured summaries, memory values are version tokens, and labels/label sets are control-flow metadata rather than integers.

Pure IR division follows SMT-LIB total bit-vector semantics:

- `udiv(x, 0)` is all ones; `urem(x, 0)` is `x`.
- `sdiv(x, 0)` is all ones for non-negative `x` and one for negative `x`; `srem(x, 0)` is `x`.
- `sdiv(MIN, -1)` is `MIN`; the corresponding `srem` is zero.

These total operations do not erase machine faults. An x86 `DIV` or `IDIV` lowering must test the architectural zero-divisor and quotient-overflow conditions and route them to `FAULT`, either explicitly before pure quotient/remainder operations or inside a versioned exact semantic intrinsic. The concrete x86 division intrinsic implements both faults and never returns a wrapped quotient.

IR shifts do not mask their counts. For a width `N`, `shl` and `lshr` with a count at least `N` return zero; `ashr` with such a count returns all sign bits. Rotates reduce the count modulo `N`. An x86 frontend applies that instruction's architectural count mask before creating IR or flag summaries (five low bits for ordinary 8/16/32-bit scalar shifts and six for 64-bit scalar shifts). Instruction families with different count rules must encode those rules explicitly.

## Opcode contract

“Symbolic” below means the exact same bit-vector function, expressed without host approximation. If an engine cannot implement a row, it returns explicit unsupported/incomplete status; it does not substitute a constant.

| Opcode | Concrete behavior | Symbolic behavior |
|---|---|---|
| `XAIR_OP_CONST_U64` | Low `N` bits of the immediate; construction rejects an unrepresentable promised width. | An `N`-bit numeral with the identical low bits. |
| `XAIR_OP_CONST_WIDE` | Exact 1–128-bit little-endian constant; construction rejects excess high bits. | An exact bit-vector numeral of the same width and bits. |
| `XAIR_OP_UNKNOWN` | Creates one stable unconstrained value identified by its origin. Concrete execution stops only when its bits are demanded. | Creates one fresh symbol per operation/origin; distinct operations never alias. |
| `XAIR_OP_UNDEF` | Creates an uninitialized stable value whose origin is retained; demanding its bits yields unknown-value-required. | Creates a fresh origin symbol and preserves it through uses. |
| `XAIR_OP_OPAQUE_PURE` | Produces declared Unknown results from declared inputs without side effects. | Fresh typed results model an uninterpreted pure semantic identifier. |
| `XAIR_OP_OPAQUE_EFFECT` | Produces declared Unknown results and applies all declared register, flag, memory, fault, volatile, and atomic effects. | Fresh results plus conservative effect-token updates; passes may not remove or reorder it across dependencies. |
| `XAIR_OP_CALL` | Applies the recorded ABI, arguments, returns, clobbers, stack delta, memory version, and control effects. Unknown results stay Unknown. | Dispatches to an installed call model or creates fresh declared results while preserving call effects. |
| `XAIR_OP_INTRINSIC` | Applies the named intrinsic contract and declared effects. | Uses an installed exact model or conservative fresh results/effects. |
| `XAIR_OP_MEMORY_BARRIER` | Produces no scalar result and prevents forbidden memory reordering according to its attributes. | Preserves the same memory-order dependency. |
| `XAIR_OP_ADD` | Modular `N`-bit addition. | `bvadd`. |
| `XAIR_OP_SUB` | Modular `N`-bit subtraction. | `bvsub`. |
| `XAIR_OP_MUL` | Low `N` bits of the product. | `bvmul`. |
| `XAIR_OP_UDIV` | Total unsigned division as defined above. | `bvudiv`. |
| `XAIR_OP_SDIV` | Total two's-complement signed division as defined above. | `bvsdiv`. |
| `XAIR_OP_UREM` | Total unsigned remainder as defined above. | `bvurem`. |
| `XAIR_OP_SREM` | Total signed remainder as defined above. | `bvsrem`. |
| `XAIR_OP_AND` | Bitwise AND. | `bvand`. |
| `XAIR_OP_OR` | Bitwise OR. | `bvor`. |
| `XAIR_OP_XOR` | Bitwise XOR. | `bvxor`. |
| `XAIR_OP_SHL` | Total logical left shift using the unmasked IR count. | `bvshl`. |
| `XAIR_OP_LSHR` | Total logical right shift using the unmasked IR count. | `bvlshr`. |
| `XAIR_OP_ASHR` | Total sign-filling right shift using the unmasked IR count. | `bvashr`. |
| `XAIR_OP_ROL` | Rotate left by count modulo `N`. | Bit-vector rotate by the same reduced count. |
| `XAIR_OP_ROR` | Rotate right by count modulo `N`. | Bit-vector rotate by the same reduced count. |
| `XAIR_OP_EQ` | One iff operands have identical bits. | One-bit equality result. |
| `XAIR_OP_NE` | One iff operands differ. | One-bit negated equality result. |
| `XAIR_OP_ULT` | Unsigned less-than. | `bvult`, converted to `i1`. |
| `XAIR_OP_ULE` | Unsigned less-than-or-equal. | `bvule`, converted to `i1`. |
| `XAIR_OP_SLT` | Two's-complement signed less-than. | `bvslt`, converted to `i1`. |
| `XAIR_OP_SLE` | Two's-complement signed less-than-or-equal. | `bvsle`, converted to `i1`. |
| `XAIR_OP_ZEXT` | Widen with zero high bits. | Zero extension. |
| `XAIR_OP_SEXT` | Widen by replicating the source sign bit. | Sign extension. |
| `XAIR_OP_TRUNC` | Keep the low result-width bits. | Low-bit extraction. |
| `XAIR_OP_EXTRACT` | Extract `[offset, offset + width)`; bit zero is the least-significant bit. | The identical static bit slice. |
| `XAIR_OP_CONCAT` | First operand supplies high bits and second supplies low bits. | Bit-vector concatenation in the same order. |
| `XAIR_OP_SELECT` | Return true-value for condition one, false-value for zero; condition is `i1`. | `ite` with identical arm types. Unknown condition preserves both alternatives. |
| `XAIR_OP_ADDR_ADD` | Modular address plus same-width integer offset. | Bit-vector addition retaining address-space type. |
| `XAIR_OP_ADDR_SUB` | Modular address minus same-width integer offset. | Bit-vector subtraction retaining address-space type. |
| `XAIR_OP_INT_TO_ADDR` | Width-preserving reinterpretation into the specified address space. | Same bits with address sort metadata. |
| `XAIR_OP_ADDR_TO_INT` | Width-preserving reinterpretation as an integer. | Same bits with integer sort metadata. |
| `XAIR_OP_FLAGS_ADD` | Exact ZF/CF/OF/SF/PF/AF summary for `N`-bit addition. | Lazy structured summary from the two operands. |
| `XAIR_OP_FLAGS_SUB` | Exact ZF/CF-borrow/OF/SF/PF/AF summary for `N`-bit subtraction. | Lazy structured summary from the two operands. |
| `XAIR_OP_FLAGS_LOGIC` | Exact ZF/SF/PF, cleared CF/OF, and Unknown AF with an origin tied to this operation. | The same defined bits plus a fresh stable symbol for AF. |
| `XAIR_OP_FLAGS_SHL` | Uses the already x86-masked count. Count zero preserves prior flags and therefore requires them as input; for nonzero counts ZF/SF/PF/CF are exact, OF is exact only for count one, and otherwise-undefined bits are Unknown. | Identical conditional formulas and fresh stable symbols for undefined bits. |
| `XAIR_OP_FLAG_ZF` | Extract the ZF component; demanding an Unknown in concrete control flow yields unknown-value-required. | Extract the exact expression or origin symbol. |
| `XAIR_OP_FLAG_CF` | Extract the CF component under the same Unknown rule. | Extract the exact expression or origin symbol. |
| `XAIR_OP_FLAG_OF` | Extract the OF component under the same Unknown rule. | Extract the exact expression or origin symbol. |
| `XAIR_OP_FLAG_SF` | Extract the SF component under the same Unknown rule. | Extract the exact expression or origin symbol. |
| `XAIR_OP_FLAG_PF` | One for even parity of the low result byte; Unknown stays Unknown. | Exact parity formula or origin symbol. |
| `XAIR_OP_FLAG_AF` | Extract the AF component under the same Unknown rule. | Extract the exact expression or origin symbol. |
| `XAIR_OP_LOAD` | Read the declared byte width/endian from the input memory version. Permission, mapping, boundary, and may-fault violations end this path with `FAULT`. | Read from the symbolic memory version; symbolic addresses retain all bounded feasible objects or produce explicit incomplete status at the address budget. |
| `XAIR_OP_STORE` | Validate the entire access, then atomically produce a new memory version; a fault writes no bytes. | Functional memory update producing a new version; all guards and permission faults match concrete behavior. |

All operations inherit source provenance. Canonicalization may merge equivalent known expressions only when it also preserves all contributing sources. Independent Unknown values, effectful Opaque operations, volatile/fault-observable memory actions, and distinct memory versions are never merged merely by shape.

## Terminator contract

| Terminator | Concrete behavior | Symbolic behavior |
|---|---|---|
| `XAIR_TERM_VIEW_NONE` | Invalid in a frozen reachable block; verification fails. | No symbolic execution is permitted. |
| `XAIR_TERM_VIEW_JUMP` | Transfer to the target and bind arguments simultaneously. | Add no condition and transfer with the same parallel bindings. |
| `XAIR_TERM_VIEW_CBRANCH` | A known `i1` selects exactly one successor. A needed Unknown cannot be guessed. | Fork both successors for an Unknown/symbolic condition, add condition or negation, and retain every feasible path. Solver `unknown` keeps the path feasible but marks it incomplete. |
| `XAIR_TERM_VIEW_RETURN` | End the path and return the ordered values. | Produce a terminal state with the same expressions and completeness metadata. |
| `XAIR_TERM_VIEW_TRAP` | End the path with the explicit trap code; this is a modeled program event. | Produce a trap terminal state, never an infeasible result. |
| `XAIR_TERM_VIEW_FAULT` | End the current path with the explicit fault code and source. | Produce a fault terminal state; do not solve beyond it. |

Unresolved indirect jumps/calls are not encoded as an invented direct jump. CFG retains the target expression and any evidence-backed candidates. If the set is incomplete, the graph/result is explicitly incomplete even when candidate edges are explored.

## Memory, initialization, and external effects

Objects/segments are half-open ranges. Every multi-byte access validates every byte, permissions, and overflow before reading or writing. Crossing an object or segment boundary faults unless the memory model explicitly defines one logical mapped object spanning that range; adjacent unrelated objects do not make an access valid. Misalignment is allowed only where the target architecture permits it. Little/big endian changes byte order, never bit-vector arithmetic.

Initial registers, modeled flags, FS/GS bases, and XMM registers are explicit block inputs so callers and CFG edges can supply or propagate live machine state. A root analysis may bind those inputs to stable Unknown values named by architecture, register, entry context, and origin. Uninitialized readable memory follows the configured policy: stable Unknown bytes by object/offset, or a fault. It is never implicit zero. Unmapped, non-readable, non-writable, arithmetic-wraparound, and faulting accesses end the current path with a recorded fault.

An unknown external call is an effectful Opaque operation. It preserves ABI callee-saved registers, replaces caller-saved registers and returns with origin-distinct Unknowns, consumes and produces memory unless a trusted summary narrows the effect, applies ABI stack rules, and records may-return/may-throw/noreturn uncertainty. It is never modeled as a pure no-op.

## Failure and limit mapping

| Scenario | Required mapping |
|---|---|
| Undefined architectural value | Stable `Unknown` with source/origin. |
| Decoded instruction with bounded known effects but unavailable exact function | Pure or effectful `Opaque operation`. |
| Architecturally faulting execution | Current-path `Fault/poison`. |
| Unsupported instruction whose effects cannot be bounded | Valid prefix plus explicit `incomplete: unsupported instruction` at its address. |
| Read/store outside a valid complete mapping | Current-path `Fault/poison`. |
| Unresolved indirect control flow | Preserved target expression/candidates plus explicit incompleteness. |
| Solver `unknown` | Feasibility remains possible; result is incomplete with solver reason. |
| Solver timeout | Distinct timeout result; never infeasible. |
| Cancellation | Distinct canceled result; valid partial artifact or no artifact. |
| Resource/analysis limit | `limited`/incomplete result naming the limit and skipped work. |
| Malformed binary or violated internal invariant | Failed analysis with stage/address diagnostic; never partial success. |

## Determinism and auditability

For identical bytes, dependency/semantic versions, target/ABI, and options, ordering, fingerprints, and serialized artifacts are identical. Unknown origins, opaque semantic IDs, source locations, unresolved-target evidence, solver outcomes, cancellation, and every reached budget are part of the audit trail. Diagnostics belong to result objects; library code does not silently print or discard them.

A consumer must not derive an unlabeled high-confidence conclusion from an Opaque operation or incomplete region. Confidence can only stay the same or decrease as uncertainty propagates.

## Phase 3 frontend boundary

The v0.3 representation closes the prior Unknown/Opaque, call-effect, provenance,
memory-attribute, 128-bit construction, and Tier 0/Tier 1 frontend gaps. Remaining
Tier 2/Tier 3 instruction-family and solver-model gaps are represented explicitly by
opaque operations, fresh symbolic results, or unsupported/incomplete statuses; they
are not semantic exceptions. The approved PE64 corpus, hash manifest, measurement
gate, and isolated native differential test are normative Phase 3 regression gates.


## Change and test gate

`tools/check_semantic_contract.py` is a required CTest. It verifies that every public opcode and terminator is named here, that every pinned Zydis mnemonic has one matrix row, and that any matrix row claiming an implemented exact/opaque behavior names semantic tests. A change that adds an instruction implementation must update the generated matrix inputs and add those tests in the same commit.
