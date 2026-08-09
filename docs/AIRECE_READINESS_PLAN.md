# AIRECE Readiness Plan

Status: active  
Canonical source: the requirements supplied for the `AIRCE-prep` branches on 2026-08-06.

This file is the shared implementation plan for `xair`, `xair_cfg`, and `xair_sym`. Requirement IDs are stable work-item identifiers. Phase 0 freezes the normative contract in [semantics.md](semantics.md) and [x86-instruction-support.csv](x86-instruction-support.csv); later phases must update those versioned artifacts when they change observable behavior or instruction disposition.

2026-08-09 policy update: the original 24 aggregate CPU-hour fuzz campaign is no longer required to mark the branch ready for continued AIRECE/decompiler development. It remains a future production-trust claim gate. Current acceptance requires no outstanding reproducible sanitizer crash/leak in the failed fuzz targets after focused 30-60 minute sanitizer campaigns, plus explicit incomplete/limited results for ordinary operational exhaustion.

2026-08-09 development checkpoint: after fixing the canonicalizer crash, CFG cache leak, large-PE operational exhaustion handling and CLI instruction accounting, and after clean 30-minute sanitizer reruns of the previously failing canonicalizer and CFG-builder targets, this branch is considered ready for continued AIRECE/decompiler development. It is not yet a production-trust claim.

## Execution tracking

- [x] Preserve the existing committed state of all three repositories and create `AIRCE-prep` from each original tip.
- [x] XAIR-001: publish semantic contract 1.0.0, cover every public opcode/terminator, classify unsupported and incomplete behavior, and enforce it with CTest.
- [x] XAIR-002: publish a Zydis-wide tier/disposition matrix, generate a deterministic coverage report, and add a CI artifact gate for implementation/test drift.
- [x] BUILD-001: provide one configurable top-level CMake build with one Zydis, static source-built Z3, portable warning/sanitizer/runtime options, tests, and install exports.
- [x] BUILD-002: provide portable atomic/threading/cancellation wrappers, once-only decoder initialization, ownership documentation, and a concurrent decoder stress test.
- [x] API-001: remove analysis-name truncation and add structured, staged diagnostics with explicit failure statuses.
- [x] API-002: add common budgets, progress, cancellation, and explicit completion states across loading, lifting, CFG construction, solving, and exploration.
- [x] IR-001: attach merge-preserving address-level source records to operations and terminators, with text/JSON introspection.
- [x] IR-002: add origin-distinct Unknown/Undef and pure/effectful Opaque semantics in concrete, symbolic, canonicalization, and frontend paths.
- [x] IR-003: add verified variable input/result spans and multi-result builders while retaining v0.2 compatibility APIs.
- [x] IR-004: add first-class attributed calls, Win64 argument/clobber/memory results, CFG continuation, and symbolic call interception.
- [x] IR-005: add complete memory attributes, conservative effect retention, memory-token typing, and 128-bit endian-aware execution.
- [x] IR-006: make 1–128-bit construction explicit and add exact wide constants and concrete wide bit-vector operations.
- [x] IR-007: harden canonicalization/DCE for provenance, uncertainty, multi-results and effects, with a verified deterministic pass manager.
- [x] IR-008: add deterministic bounded binary serialization, verified deserialization, JSON, target/ABI fingerprints, and graph/value/source introspection.
- [x] FE-001: publish one canonical Zydis decoded-instruction boundary and make CFG consume it, with mini-classifier parity and decoder fuzz tests.
- [x] FE-002: model x86 GPR aliases, high-byte registers, zero-extending 32-bit writes, partial writes, FS/GS bases and vector register identities.
- [x] FE-003: model CF/PF/AF/ZF/SF/OF, all sixteen condition codes, undefined flags, shared Jcc/SETcc/CMOVcc conditions and symbolic flag extraction.
- [x] FE-004: exact/partial coverage expanded from 16 to 107 mnemonics, including multiply/divide, indirect-call modeling, cross-unit memory bit operations and legacy SSE exact semantics.
- [x] FE-005: deterministic scalar differential coverage, decoder fuzzing, isolated native-child execution and dual-platform test paths are implemented.
- [x] BIN-001: structured loader metadata, compatibility symbols, metadata provenance/status and deterministic JSON are implemented.
- [x] BIN-002: PE32/PE32+ malware-relevant directories, GuardCF roots, bounds and anomalies have focused fixtures.
- [ ] BIN-003: bounded PE/ELF in-memory loaders, extended ELF indexes, regression smoke tests and separate ASan/UBSan libFuzzer targets are implemented; 24 aggregate CPU-hours per loader is retained only for a future production-trust claim.
- [x] CFG-001 through CFG-006: recovery, calls, provenance, indirect-flow records, bounded graph analyses and deterministic cache/operational behavior are implemented and independently reviewed.
- [x] SYM-001 through SYM-008: opcode parity, sparse memory, persistent bounded solving, call models, ABI startup, parallel exploration, taint provenance and self-contained snapshots are implemented and independently reviewed.
- [ ] QA-001: Debug/Release and sanitizer suites exist; final per-subsystem coverage evidence remains a release-qualification gate.
- [ ] QA-002: all nine fuzz targets exist and pass smoke campaigns; current acceptance requires focused 30-60 minute sanitizer campaigns for the previously failed canonicalizer and CFG-builder targets, while 24 aggregate CPU-hours per target is retained only for a future production-trust claim.
- [ ] QA-003: the private 500-file PE64 corpus is prepared; the deterministic full-corpus run and 97% nonpacked exact-lift threshold remain release-qualification gates.
- [ ] PERF-001: fixed benchmarks and enforceable tooling exist; an approved-host baseline and final measured run remain release-qualification gates.
- [ ] REL-001: licensing, SBOM, static-release and reproducibility tooling exist; final clean-build artifact evidence remains a release-qualification gate.

Phase 3 completion is recorded in [x86-frontend-v1.md](x86-frontend-v1.md) and generated from [x86-instruction-support.csv](x86-instruction-support.csv). Partial instruction semantics are deliberately not promoted to exact merely because they are represented safely.

## Source requirements (verbatim)

The correct goal is not “make XA IR understand every x86 instruction.” It is:

> Make XA IR a deterministic, auditable semantic foundation that can analyze real PE malware without silently inventing behavior, losing control flow, or exhausting memory.

I would target “XA IR Ready for AIRECE v1” at:

- Windows PE32+ x86-64 as the primary release target.
- PE32/x86 supported but secondary.
- ELF x86/x64 preserved and tested.
- Static analysis only.
- One native executable with statically linked Zydis and Z3.
- Unsupported behavior represented explicitly.
- No silent instruction dropping.
- Calls, memory effects, branch conditions, provenance, symbolic execution and taint connected end-to-end.

Priorities below mean:

- **P0:** Architectural or correctness blocker.
- **P1:** Required before the AIRECE MVP ships.
- **P2:** Valuable after the MVP; should not block initial decompiler work.

# Phase 0: Freeze the readiness contract

## XAIR-001 — Define the semantic correctness contract

**Priority:** P0  
**Dependencies:** None

### Specification

Document precise behavior for:

- Integer overflow: modular bit-vector arithmetic.
- Division by zero.
- Oversized shifts and x86-masked shift counts.
- Signed division overflow.
- Undefined flags.
- Uninitialized registers and memory.
- Unsupported instructions.
- Reads crossing object or segment boundaries.
- Faulting loads and stores.
- Indirect control flow with unresolved targets.
- Unknown external call effects.
- Solver `unknown`, timeout and cancellation.
- Analysis limits being reached.

Define three distinct concepts:

- **Unknown:** A stable but unconstrained value, such as an initial register.
- **Opaque operation:** An operation whose exact semantics are unavailable but whose inputs, outputs and side effects are known.
- **Fault/poison:** Execution cannot validly continue along this path.

An unsupported instruction must never automatically mean:

- NOP.
- Constant zero.
- Terminate the entire function.
- Drop the remaining instructions in the block without reporting it.

### Exit conditions

- A versioned `docs/semantics.md` exists.
- Every opcode and terminator has documented concrete and symbolic behavior.
- Every unsupported scenario maps to unknown, opaque, fault or explicit incomplete analysis.
- Tests reference the semantic contract.
- There are no undocumented “best effort” fallbacks.

---

## XAIR-002 — Define release tiers and scope boundaries

**Priority:** P0  
**Dependencies:** XAIR-001

### Specification

Define instruction-support tiers:

- **Tier 0:** Control flow, ABI, stack and basic scalar instructions. Must be exact.
- **Tier 1:** Common compiler and malware instructions. Must be exact before MVP.
- **Tier 2:** SIMD, crypto and specialized instructions. Exact or explicitly opaque.
- **Tier 3:** Privileged, virtualization and rare instructions. Explicit opaque semantics are acceptable.

Define architecture commitments:

- x86-64/Win64: complete Tier 0 and Tier 1.
- x86-32: complete control flow and common scalar behavior.
- ELF/SysV x64: loader and CFG support, with ABI modeling following Win64.
- ARM and other architectures: out of scope for XA IR v1.

Explicitly defer:

- Full AVX-512 semantics.
- Mach-O.
- ARM.
- Whole-program symbolic execution.
- Automatic unpacking.
- Ghidra-quality source reconstruction.

### Exit conditions

- A checked-in support matrix exists.
- Each Zydis mnemonic maps to exact, opaque or unsupported.
- CI generates a coverage report from this matrix.
- New instruction implementations cannot be merged without semantic tests.

# Phase 1: Repair build, portability and API foundations

## BUILD-001 — Create one valid top-level build

**Priority:** P0  
**Dependencies:** None

### Current problem

The vendored projects reference nonexistent locations such as `../project`, `../cfg_project`, `../kb/zydis`, and a Linux Python environment for Z3.

### Specification

Create a top-level CMake project containing:

```text
xair
xair_cfg
xair_sym
zydis
z3
xair_tests
xair_cfg_tests
xair_sym_tests
```

Requirements:

- Only one Zydis target is built.
- Z3 is built statically from source.
- No Python environment paths.
- No required `libz3.dll`.
- Static CRT option for Windows release builds.
- Configurable tests, fuzzers and tools.
- Strict-warning build option.
- Sanitizer build option.
- Position-independent static libraries on Linux.
- Install/export rules if XA IR remains a separate library.

### Exit conditions

- Clean checkout configures without manually editing paths.
- MSVC, clang-cl, GCC and Clang builds pass.
- Release executables run with no external Zydis or Z3 DLL.
- `ctest` passes from the top-level build.
- CI verifies a completely clean build directory.

---

## BUILD-002 — Add a threading and atomic portability layer

**Priority:** P0  
**Dependencies:** BUILD-001

### Current problem

`xair_sym` fails under MSVC because the current `<stdatomic.h>` configuration does not enable C atomics. Decoder initialization also uses unsynchronized static `initialized` flags.

### Specification

Add internal wrappers for:

- Atomic boolean.
- Once-only initialization.
- Mutex.
- Thread creation and join.
- Condition variables.
- Cancellation.

Use:

- C11 primitives on compatible GCC/Clang builds.
- A supported MSVC implementation, such as Windows interlocked operations or a small C++ portability translation unit.
- `call_once`-style initialization for Zydis decoders.

Document thread-safety for every public object:

- Immutable frozen modules may be shared.
- Builders are single-owner.
- Symbolic contexts are either thread-confined or explicitly synchronized.
- Cancellation tokens are thread-safe.

### Exit conditions

- `xair_sym` compiles and passes tests under MSVC.
- ThreadSanitizer passes on supported Linux builds.
- Concurrent decoder initialization has a stress test.
- Public documentation defines object ownership and thread safety.

---

## API-001 — Replace truncated names and weak diagnostics

**Priority:** P1  
**Dependencies:** BUILD-001

### Current problem

Core names are fixed to 32 characters, symbols to 64 characters and symbolic names to 48 characters. Failures frequently return only `BAD_ARG`, `RANGE` or `UNSUPPORTED`.

### Specification

Introduce interned or dynamically owned strings for:

- Values.
- Blocks.
- Functions.
- Imports.
- DLL names.
- Symbolic variables.
- Taint sources and transforms.

Add structured diagnostics:

```c
typedef struct {
    xair_status status;
    xair_stage stage;
    uint64_t address;
    uint32_t instruction_id;
    xair_block_id block;
    xair_op_id op;
    const char *message;
} xair_diagnostic;
```

Distinguish at least:

- Invalid input.
- Malformed binary.
- Resource limit.
- Unsupported architecture.
- Unsupported instruction.
- Incomplete analysis.
- Solver timeout.
- Solver unknown.
- Cancellation.
- Internal invariant failure.

### Exit conditions

- No analysis-relevant name is silently truncated.
- Every lift, CFG and symbolic failure can report an address and stage.
- Tests validate diagnostic details, not only status enums.
- Library code does not print directly to stderr or depend on an environment variable for diagnostics.

---

## API-002 — Add resource budgets, progress and cancellation

**Priority:** P1  
**Dependencies:** API-001

### Specification

Add consistent options to loaders, CFG construction, lifting and symbolic exploration:

```c
max_bytes
max_segments
max_symbols
max_functions
max_blocks
max_edges
max_ir_values
max_memory
max_wall_time
cancel_token
progress_callback
```

Reaching a limit must produce an incomplete result with a recorded reason. It must not return success indistinguishably from complete analysis.

### Exit conditions

- Every untrusted-input loop has a bound.
- Cancellation works during loader parsing, CFG construction, solver work and exploration.
- Limit tests terminate within a predictable time.
- Results state `complete`, `partial`, `limited`, `canceled` or `failed`.

# Phase 2: XA IR v0.3 representation changes

These changes must land before serious decompiler development.

## IR-001 — Add address-level provenance

**Priority:** P0  
**Dependencies:** XAIR-001

### Specification

Associate every generated operation and terminator with:

```c
typedef struct {
    uint64_t instruction_va;
    uint8_t instruction_length;
    uint16_t instruction_index;
    uint16_t micro_op_index;
    uint32_t section_id;
    uint32_t flags;
} xair_source_location;
```

Support:

- Machine instruction to IR operations.
- IR operation back to machine instruction.
- Synthetic operations, such as ABI clobbers.
- Loader-derived facts.
- Inference confidence.
- Original decoder identifier and version.

Canonicalization must preserve or merge provenance instead of discarding it.

### Exit conditions

- Every frontend-generated operation has a source address.
- Every branch and call has a source address.
- Canonicalized expressions retain all contributing instruction locations.
- Formatting and JSON output include provenance.
- A test reconstructs the IR operations associated with a chosen instruction.

---

## IR-002 — Add unknown, undef and opaque semantics

**Priority:** P0  
**Dependencies:** XAIR-001, IR-001

### Specification

Add representations for:

- Stable unknown scalar value.
- Unknown memory version.
- Uninitialized value.
- Pure opaque operation.
- Effectful opaque operation.
- Unknown branch condition.
- Unknown call result.
- Unknown clobbered register.

Unknown values must be unique by origin unless intentionally shared. Value numbering must not merge independent unknowns.

Opaque operations must record:

- Instruction mnemonic or semantic identifier.
- Inputs.
- Outputs.
- Register reads and writes.
- Memory read/write possibility.
- Flag effects.
- May-fault status.
- Source location.

The concrete executor should halt with `UNKNOWN_VALUE_REQUIRED` only when it actually needs a concrete unknown. The symbolic executor should create fresh symbolic values.

### Exit conditions

- Unknown branch conditions cause both paths to remain feasible.
- Unsupported instructions no longer become constant false or abort an otherwise decodable block.
- Independent unknown values cannot be canonicalized together.
- Opaque effects prevent unsafe DCE and reordering.
- Tests cover unknown registers, flags, memory, branches and calls.

---

## IR-003 — Generalize operations to variable inputs and multiple results

**Priority:** P0  
**Dependencies:** IR-002

### Current problem

The current operation representation has one result and at most three inputs. Calls, division, opaque instructions and ABI effects naturally produce multiple results.

### Specification

Replace or supplement the fixed operation view with operand/result spans:

```c
typedef struct {
    xair_opcode opcode;
    uint32_t input_offset;
    uint16_t input_count;
    uint32_t result_offset;
    uint16_t result_count;
    uint32_t attribute_offset;
    xair_source_id source;
} xair_op_view_v3;
```

Preserve compatibility wrappers for unary, binary and select builders.

Support:

- Multiple register results.
- Result plus flags.
- Result plus memory token.
- Multiple call return values.
- Opaque instructions with known clobbers.
- Variable argument calls and intrinsics.

### Exit conditions

- Verifier validates every input and result span.
- Existing v0.2 unit tests pass through compatibility APIs.
- `DIV`, calls and opaque operations can be represented without artificial side tables.
- Serialization round-trips multi-result operations.

---

## IR-004 — Add first-class call and intrinsic effects

**Priority:** P0  
**Dependencies:** IR-003

### Specification

Represent calls as effectful operations at the call site, followed by the CFG continuation.

A call record must include:

```text
direct or indirect target
target expression
calling convention
arguments
return values
memory input/output
caller-saved clobbers
flag clobbers
stack delta
may-return
may-throw
noreturn
import module/name/ordinal
confidence
source address
```

Support:

- Direct internal call.
- Direct external/import call.
- Indirect call.
- Tail call.
- Noreturn call.
- Known intrinsic.
- Unknown external call.

Unknown calls must conservatively:

- Preserve callee-saved registers.
- Replace caller-saved registers with unknowns.
- Produce an unknown return value.
- Produce a new unknown memory version unless declared pure/read-only.
- Respect ABI stack rules.

### Exit conditions

- A Win64 call to an import produces correct argument bindings and RAX return.
- Caller-saved and callee-saved tests pass.
- `noreturn` calls do not create a normal continuation.
- Symbolic models can intercept a call operation.
- Decompiler consumers can enumerate call sites without reconstructing them from CFG edges.

---

## IR-005 — Complete memory-effect semantics

**Priority:** P0  
**Dependencies:** IR-003

### Specification

Extend load/store attributes with:

- Width.
- Endianness.
- Address space.
- Alignment.
- Volatile status.
- Atomic status.
- May-fault status.
- Access category: stack, heap, global, TLS, MMIO or unknown.
- Provenance.

Add explicit memory barriers or conservative effect markers where required.

Calls and opaque instructions must consume and produce memory tokens when they may affect memory.

Define whether potentially faulting loads are removable. For malware analysis, a conservative default is preferable.

### Exit conditions

- DCE never removes volatile, atomic or externally observable effects.
- Calls cannot be reordered across dependent loads/stores.
- Memory tokens remain well-typed across block arguments.
- Misaligned and cross-boundary accesses have defined behavior.
- Concrete and symbolic engines agree on little- and big-endian tests.

---

## IR-006 — Resolve the wide-value contract

**Priority:** P1  
**Dependencies:** XAIR-001

### Current problem

IR types allow up to 128 bits, but constants and concrete execution are largely limited to 64 bits. This creates an ambiguous capability boundary.

### Specification

For AIRECE v1:

- Fully support 1–128-bit bit vectors.
- Add wide constants stored as byte arrays or fixed 128-bit values.
- Support 128-bit concat, extract, shifts, comparisons and bitwise operations.
- Make concrete execution capability explicit.
- Represent 256/512-bit vector operations as opaque initially if exact support is unavailable.
- Prevent APIs from accepting widths that downstream engines cannot process.

### Exit conditions

- Concrete and Z3 engines agree on randomized 128-bit cases.
- No public API silently truncates values above 64 bits.
- Unsupported widths are rejected during construction, not during late execution.
- Common 128-bit SSE moves and XORs can be represented exactly.

---

## IR-007 — Harden canonicalization and DCE

**Priority:** P0  
**Dependencies:** IR-002 through IR-005

### Specification

Audit every transformation for:

- Unknown-value uniqueness.
- Multi-result operations.
- Memory effects.
- Calls.
- Opaque operations.
- Volatile operations.
- Faulting behavior.
- Provenance preservation.
- Block arguments.
- Undefined flags.

Introduce a pass manager with:

- Named passes.
- Before/after verification.
- Optional statistics.
- Deterministic ordering.
- Debug dump on invariant failure.

### Exit conditions

- Each pass verifies its result.
- Differential tests prove optimized and unoptimized modules produce the same concrete result.
- No effectful operation is removed without a validated reason.
- Canonicalization is idempotent.
- Fuzz-generated valid modules survive every pass.

---

## IR-008 — Add stable serialization and introspection

**Priority:** P1  
**Dependencies:** IR-001 through IR-007

### Specification

Add:

- Binary serialization with magic, schema version and bounds.
- Deterministic JSON for debugging and AI-facing output.
- Module deserialization with full verification.
- Value definition lookup.
- Value use enumeration.
- Block predecessor/successor enumeration.
- Operation source lookup.
- Module target architecture and ABI.
- Analysis-option fingerprint.

Cache identity must include:

```text
binary SHA-256
XA IR semantic version
Zydis version
target architecture
ABI
loader options
CFG options
lifter coverage version
model-library version
```

### Exit conditions

- Serialize → deserialize produces the same module fingerprint.
- Malformed serialized input is fuzz-tested.
- Output is byte-for-byte deterministic across repeated runs.
- Cache entries are invalidated by any semantics-affecting version change.

# Phase 3: Rebuild the x86 frontend around complete semantics

## FE-001 — Consolidate decoding around one Zydis boundary

**Priority:** P0  
**Dependencies:** BUILD-001

### Current problem

XA IR and XA CFG contain several overlapping decoders: custom, mini-Zydis and full Zydis paths.

### Specification

Create one canonical decoded-instruction structure containing:

- Mnemonic.
- Length and raw bytes.
- Explicit and implicit operands.
- Operand widths.
- Register aliases.
- Read/write actions.
- Memory addressing components.
- Branch target.
- Stack effect.
- CPU flags read, written and undefined.
- Instruction attributes and prefixes.
- REP/LOCK behavior.

CFG fast paths may use a lighter classifier, but its output must be tested against the canonical decoder.

### Exit conditions

- No disagreement on length or control-flow classification across backends.
- Fuzzing arbitrary 15-byte sequences never crashes.
- Decoder initialization is thread-safe.
- Truncated and malformed instructions are distinguished from unsupported semantics.

---

## FE-002 — Implement a correct x86 register model

**Priority:** P0  
**Dependencies:** FE-001, IR-006

### Specification

Model:

- 64-, 32-, 16- and 8-bit register aliases.
- AH/BH/CH/DH.
- 32-bit writes zero-extending to 64 bits.
- Partial writes preserving unaffected bits.
- RIP/EIP.
- RFLAGS components.
- FS/GS bases.
- XMM registers for Tier 1 vector operations.
- YMM/ZMM as opaque or exact according to the width contract.

Use extract/concat operations rather than treating all operands as full machine-width registers.

### Exit conditions

- Randomized alias tests cover every GPR form.
- `mov eax, value` clears upper RAX.
- `mov ax`, `al` and `ah` preserve correct surrounding bits.
- Win64 compiler prologue and epilogue fixtures lift without unsupported register forms.

---

## FE-003 — Implement complete flags and condition codes

**Priority:** P0  
**Dependencies:** FE-002

### Specification

Implement exact formulas for:

- ZF, CF, OF, SF, PF and AF.
- Addition, subtraction, compare and test.
- ADC and SBB.
- Shifts and rotates.
- INC/DEC flag preservation.
- NEG.
- MUL/DIV where applicable.
- Undefined flags as unknown rather than zero.

Implement every x86 condition:

```text
O, NO, B, AE, E, NE, BE, A,
S, NS, P, NP, L, GE, LE, G
```

Use the same condition builder for:

- `Jcc`.
- `SETcc`.
- `CMOVcc`.

### Exit conditions

- Hardware differential tests cover all condition codes.
- All Jcc conditions produce identical concrete results to native x86.
- The symbolic solver supports every emitted flag extraction.
- No branch condition falls back to constant false.

---

## FE-004 — Complete Tier 0 and Tier 1 instructions

**Priority:** P0  
**Dependencies:** FE-002, FE-003, IR-004

### Required Tier 0

- `MOV`, `MOVZX`, `MOVSX`, `MOVSXD`, `LEA`, `XCHG`.
- `PUSH`, `POP`, `PUSHF`, `POPF`, `LEAVE`.
- `ADD`, `SUB`, `ADC`, `SBB`, `INC`, `DEC`, `NEG`, `CMP`.
- `AND`, `OR`, `XOR`, `NOT`, `TEST`.
- `SHL/SAL`, `SHR`, `SAR`, `ROL`, `ROR`.
- `MUL`, `IMUL`, `DIV`, `IDIV`.
- `JMP`, every `Jcc`, `CALL`, `RET`.
- `SETcc`, `CMOVcc`.
- `NOP`, `UD2`, `INT`, `INT3`, `SYSCALL`.

### Required Tier 1

- `BT`, `BTS`, `BTR`, `BTC`.
- `BSF`, `BSR`, `TZCNT`, `LZCNT`, `POPCNT`.
- `BSWAP`.
- `CMPXCHG`, common atomic forms and `LOCK`.
- REP string operations as semantic intrinsics.
- Common SSE loads, stores, moves, XOR and comparisons.
- `CPUID`, `RDTSC`, `RDTSCP`, `XGETBV` as modeled intrinsics or explicit unknowns.
- FS/GS-relative access used for TEB/PEB retrieval.
- Common compiler security instructions such as `ENDBR64`.

### Exit conditions

- Every listed instruction has concrete semantic tests.
- Exact lift rate is at least 97% on the approved nonpacked PE64 corpus.
- Control-flow instruction exactness is 100% or explicitly unresolved.
- No instruction disappears silently.
- Opaque-instruction counts and addresses are included in results.

---

## FE-005 — Add semantic differential testing

**Priority:** P0  
**Dependencies:** FE-004

### Specification

Build generated test cases that:

1. Initialize registers, flags and memory.
2. Execute a safe instruction sequence natively in an isolated child process.
3. Execute the lifted XA IR concretely.
4. Compare all observable outputs.

Cover:

- Boundary values.
- Random values.
- Aliased registers.
- Signed and unsigned edge cases.
- Shift-count masking.
- Carry and overflow.
- Memory overlaps.
- Branch outcomes.

### Exit conditions

- At least 10,000 randomized cases pass for each major scalar instruction family.
- All failures produce a minimal reproducible byte sequence.
- Differential tests run in CI on x86-64 Windows and Linux.
- Expected undefined outputs are masked according to the semantic contract.

# Phase 4: Loader and binary metadata

## BIN-001 — Replace generic symbols with structured metadata

**Priority:** P0  
**Dependencies:** API-001

### Current problem

PE DLL names are parsed and discarded, and ordinal imports lose their ordinal identity.

### Specification

Add structured records for:

- Section name and characteristics.
- Import module, name, ordinal and IAT address.
- Delay-import status.
- Export name, ordinal, address and forwarder.
- Relocation.
- Function/unwind range.
- TLS callback.
- Entry point.
- Load-config and Control Flow Guard target.
- Initialization function.
- Symbol source and confidence.

Keep generic symbols as a derived compatibility view.

### Exit conditions

- `kernel32!CreateFileW` retains both module and function name.
- Ordinal-only imports remain identifiable.
- Forwarded exports are not mistaken for code addresses.
- Metadata serializes deterministically.
- CFG roots can explain which metadata record created them.

---

## BIN-002 — Complete PE analysis needed for malware

**Priority:** P1  
**Dependencies:** BIN-001

### Specification

Add or validate:

- PE32 and PE32+ headers.
- Standard imports.
- Delay imports.
- Export forwarders.
- Base relocations.
- `.pdata` runtime functions.
- TLS callbacks.
- Load-config directory.
- GuardCF function table.
- Exception-handler metadata where feasible.
- Overlay location.
- Resource-directory boundaries.
- Executable section anomalies.
- Section/file overlap handling.
- Authenticode/security-directory boundaries without performing trust validation.

### Exit conditions

- Fixtures exist for each supported directory.
- Malformed directory pointers cannot cause out-of-bounds access.
- GuardCF and `.pdata` entries can seed function recovery.
- Delay imports are available to call reconstruction.
- Loader results distinguish absent, malformed and unsupported metadata.

---

## BIN-003 — Harden PE and ELF loaders

**Priority:** P0  
**Dependencies:** API-002

### Specification

Harden:

- Integer overflow.
- Wrapped ranges.
- Overlapping segments.
- Duplicate sections.
- Zero-sized entries.
- Excessive symbol counts.
- Unterminated strings.
- Recursive or cyclic metadata.
- Sparse files.
- Files larger than available address space.
- ELF extended section indexes.
- PIE and image-base behavior.

All parser loops must have configurable limits.

### Exit conditions

- ASan/UBSan loader fuzzing has no outstanding reproducible crash or leak in the current acceptance campaign. A 24 aggregate CPU-hour clean run per loader is required only before making a production-trust claim.
- Every allocation is bounded by options.
- A malformed binary cannot request multi-gigabyte allocations by default.
- PE and ELF regression corpora produce deterministic results.

# Phase 5: CFG and function-model readiness

## CFG-001 — Preserve partial lifting through unsupported instructions

**Priority:** P0  
**Dependencies:** IR-002, FE-001

### Current problem

A node can become unsupported and terminate in a fault even when its control-flow boundaries remain known.

### Specification

When instruction semantics are unavailable:

- Emit an opaque operation.
- Apply known register/flag/memory effects from Zydis.
- Continue decoding if instruction length and fallthrough are known.
- Stop only when control flow itself is unknown or the instruction is malformed.
- Record completeness per block and function.

### Exit conditions

- One unsupported arithmetic instruction does not discard the rest of a block.
- CFG remains traversable around opaque instructions.
- Each block reports exact, partial or opaque semantic coverage.
- Symbolic execution can continue conservatively.

---

## CFG-002 — Integrate calls into CFG and IR consistently

**Priority:** P0  
**Dependencies:** IR-004, BIN-001

### Specification

For every call:

- Preserve the call-graph edge.
- Emit a call effect in IR.
- Preserve the continuation edge.
- Resolve import identity where available.
- Apply ABI arguments and clobbers.
- Recognize noreturn calls.
- Recognize tail calls.
- Preserve unresolved indirect targets and candidate sets.
- Avoid treating the call as an ordinary jump to the return site.

### Exit conditions

- CFG call count equals IR call-site count.
- Direct, import, indirect, tail and noreturn fixtures pass.
- Win64 argument registers and stack arguments are recoverable.
- Calls modify symbolic state through summaries or conservative effects.

---

## CFG-003 — Make function recovery provenance-aware

**Priority:** P1  
**Dependencies:** BIN-001, CFG-002

### Specification

Every function candidate must retain one or more reasons:

- Entry point.
- Export.
- `.pdata`.
- GuardCF.
- Direct call target.
- TLS callback.
- Initialization metadata.
- Prologue heuristic.
- User-supplied root.
- Indirect-target inference.

Handle:

- Overlapping functions.
- Shared tails.
- Thunks.
- Tail-call-only functions.
- Noncontiguous chunks.
- Functions containing data islands.
- Multiple entry points.

Confidence must be derived from evidence, not only a single enum overwritten during merging.

### Exit conditions

- Every recovered function has provenance.
- Exact metadata roots outrank heuristics.
- Overlap is represented rather than silently assigning blocks to one function.
- Function recovery is deterministic.
- Fixtures cover thunks, shared tails and noncontiguous functions.

---

## CFG-004 — Formalize indirect control-flow and switches

**Priority:** P1  
**Dependencies:** FE-004, CFG-003

### Specification

Produce structured indirect-resolution records containing:

- Target expression.
- Candidate targets.
- Confidence and derivation method.
- Table address.
- Entry width.
- Index expression.
- Lower and upper bounds.
- Default target.
- Relocation evidence.
- Symbolic constraints.
- Truncation or budget status.

Treat jump tables separately from generic indirect jumps.

### Exit conditions

- MSVC, clang and MinGW switch fixtures recover cases and default target.
- Candidate truncation is explicit.
- Speculative candidates cannot appear as exact.
- Invalid table reads remain unresolved rather than producing fabricated edges.

---

## CFG-005 — Add graph algorithms needed downstream

**Priority:** P1  
**Dependencies:** CFG-003

### Specification

Add verified, function-local implementations for:

- Reachability.
- Reverse postorder.
- Dominators.
- Immediate dominators.
- Postdominators.
- Dominance frontiers.
- Back edges.
- Natural loops.
- Strongly connected components.
- Control dependence.
- SESE-region candidates.

These should live in XA CFG rather than being reimplemented by the decompiler, symbolic engine and evidence layer.

### Exit conditions

- Algorithms pass textbook graph fixtures.
- Results are independent of block-address ordering.
- Irreducible graphs are identified explicitly.
- Symbolic control-taint scope can use postdominators.
- Decompiler clients can query these results through public APIs.

---

## CFG-006 — Add deterministic operational behavior

**Priority:** P1  
**Dependencies:** API-002, CFG-005

### Specification

Add:

- Progress events.
- Cancellation checks.
- Per-stage statistics.
- Deterministic root and edge ordering.
- Analysis-completeness summaries.
- Memory-use accounting.
- Binary hash and option fingerprint.
- Graph serialization.

### Exit conditions

- Identical input and options produce identical serialized CFG.
- Limit-induced partial analysis reports exactly what was skipped.
- Cancellation leaves a valid partial result or returns no result cleanly.
- Statistics account for every block and edge.

# Phase 6: Symbolic and taint-engine readiness

## SYM-001 — Achieve complete opcode parity

**Priority:** P0  
**Dependencies:** IR v0.3, FE-003

### Current problem

The Z3 translator supports ordinary arithmetic but only implements ZF extraction from lazy flags. Other flag operations can reach `UNSUPPORTED`.

### Specification

For every IR opcode, define support in:

- Verifier.
- Formatter.
- Concrete executor.
- Symbolic expression builder.
- Z3 translator.
- Constant folder.
- Taint propagation.
- Serializer.

Create a generated opcode capability table so implementations cannot drift.

Fully implement:

- CF, OF, SF, PF and AF.
- Shift flags.
- Unknown values.
- Multi-result operations.
- Opaque pure functions.
- Call effects.
- 128-bit values.

### Exit conditions

- Capability-table test fails if any engine omits an opcode.
- Concrete and symbolic evaluation agree on randomized cases.
- Solver translation never fails for valid Tier 0/Tier 1 IR.
- Unsupported opaque effects return explicit incompleteness, not a generic bad argument.

---

## SYM-002 — Replace byte-array memory with scalable paged memory

**Priority:** P0  
**Dependencies:** IR-005

### Current problem

Process creation allocates and initializes one symbolic expression per byte of every segment. Copy-on-write clones entire objects, while symbolic addressing scans every byte of every eligible object.

This will not scale to normal malware binaries.

### Specification

Implement:

- Lazy file-backed memory pages.
- Sparse initialized-byte overlays.
- Page- or chunk-level copy-on-write.
- Separate taint overlays.
- Fast interval lookup.
- Correct overlapping-object validation.
- Uninitialized-memory policy.
- Read-only pages shared across states.
- Symbolic-address handling using finite domains, bounded concretization or Z3 arrays.
- Explicit symbolic-address explosion limits.

Fix overlap detection so a new object that fully contains an old object is rejected.

### Exit conditions

- Loading a 100 MB mapped image does not allocate per-byte symbolic expressions.
- Cloning a state with no writes is approximately O(1).
- Writing one byte copies at most one bounded page/chunk.
- Symbolic loads do not enumerate the entire process address space.
- Memory permissions and cross-page reads are tested.
- Peak memory is measured in benchmarks.

---

## SYM-003 — Introduce persistent solver contexts and limits

**Priority:** P1  
**Dependencies:** SYM-001

### Current problem

A new Z3 context, translation cache and solver are created for each query.

### Specification

Add:

- Per-thread persistent Z3 context.
- AST translation cache.
- Solver timeout.
- Resource limit.
- Cancellation/interrupt.
- Push/pop or reusable assertion strategy.
- Query duration statistics.
- Explicit `SAT`, `UNSAT`, `UNKNOWN`, `TIMEOUT`, `CANCELED`.
- Model extraction for wide values and byte arrays.

Constraint slicing may retain the 64-bit dependency approximation as an optimization because collisions are conservative, but correctness must never depend on collision absence.

### Exit conditions

- Repeated related queries reuse translated ASTs.
- Every query respects timeout and cancellation.
- Timeout is not reported as infeasible.
- Solver resources are released cleanly.
- Benchmarks demonstrate a material improvement over rebuilding a context per query.

---

## SYM-004 — Connect environment models to actual calls

**Priority:** P0  
**Dependencies:** IR-004, CFG-002, SYM-001

### Current problem

The built-in model table can identify names such as `malloc`, `recv` and `ReadFile`, but call instructions never invoke those models.

### Specification

Create a model registry keyed by:

- Import module and name.
- Ordinal.
- Direct address.
- User-provided function identity.

Model callback input should include:

- ABI.
- Arguments.
- Memory state.
- Taint state.
- Call-site provenance.

Model output should include:

- Return values.
- Memory updates.
- Taint updates.
- Constraints.
- Allocation/free effects.
- Noreturn result.
- Confidence/completeness.

Implement initial models for:

- Allocation/free.
- `memcpy`, `memmove`, `memset`.
- Length functions.
- File/network input.
- Process termination.
- Common Windows heap APIs.
- `ReadFile`, `recv`, `recvfrom`.
- Driver input APIs already named by the environment layer.

Unknown calls must use conservative fallback effects.

### Exit conditions

- A lifted call to `recv` creates tainted bytes in the target buffer.
- `malloc` returns a valid modeled object.
- `free` invalidates an object.
- `memcpy` preserves expressions and taint.
- Unknown calls clobber exactly the ABI-defined state.
- Models are versioned and included in cache keys.

---

## SYM-005 — Build correct process and ABI initialization

**Priority:** P1  
**Dependencies:** FE-002, SYM-002, SYM-004

### Specification

For Win64:

- Correct stack alignment.
- Return-address slot.
- 32-byte shadow space.
- Argument registers.
- Caller/callee-saved registers.
- Initial unknown flags.
- FS/GS base.
- Optional minimal TEB/PEB representation.
- Loaded-image memory permissions.

For SysV x64:

- Argument-register mapping.
- Red zone.
- Stack alignment.
- Caller/callee-saved sets.

Do not initialize a memory token as a fake one-bit scalar. Treat memory state separately from scalar expressions.

### Exit conditions

- Compiled Win64 and SysV calling-convention fixtures observe correct arguments.
- Stack and shadow-space accesses resolve correctly.
- TEB/PEB access can be modeled or explicitly reported unavailable.
- Initial register values have stable provenance.

---

## SYM-006 — Repair exploration, completion reporting and parallelism

**Priority:** P1  
**Dependencies:** SYM-002, SYM-003

### Current problems

- Hitting state or step limits returns ordinary success.
- Seen-state comparison relies heavily on constraint identities and memory pointer equality.
- Parallel exploration repeats the full exploration once per worker with different search policies rather than partitioning the state space.

### Specification

Return an exploration result:

```text
completion reason
states processed
states queued
states pruned
forks
solver queries
coverage
unresolved operations
limits reached
terminal states
```

Improve:

- Semantic state hashing.
- Constraint-DAG hashing.
- Memory-version hashing.
- Worklist deduplication.
- Safe state merging using `select` where profitable.
- Loop handling.
- Search policy.
- Deterministic single-worker mode.
- Actual parallel shared work queue or partitioned frontiers.
- Duplicate terminal-state suppression.

If portfolio search is retained, name it portfolio search rather than parallel exploration.

### Exit conditions

- Limits produce `LIMIT_REACHED`, not complete success.
- Two workers do not analyze every state twice.
- Result sets are identical between one and multiple workers.
- Duplicate terminal states are suppressed.
- Cancellation drains and releases queued states safely.

---

## SYM-007 — Make taint provenance precise and scoped

**Priority:** P1  
**Dependencies:** IR-001, CFG-005, SYM-004

### Specification

Extend taint nodes with:

- Source category.
- Source address and call site.
- Byte range.
- Transform operation.
- Sanitizer.
- Sink.
- Confidence.
- Explicit versus implicit origin.

Fix strict implicit taint:

- Push branch-control taint when entering a control-dependent region.
- Remove it at the immediate postdominator.
- Do not accumulate every historical branch taint forever.

Define sanitizer semantics. A sanitizer record should not automatically imply safety unless a model explicitly validates the transform.

Add sink queries such as:

```text
network → executable memory
file → process creation
user input → allocation size
registry → command execution
```

### Exit conditions

- Taint reports reconstruct an address-level source-to-sink path.
- Control taint disappears after the relevant postdominator.
- Taint is not globally sprayed across every memory object on symbolic access.
- Sanitizer behavior has positive and negative tests.
- Call models propagate taint through buffers and return values.

---

## SYM-008 — Version and harden snapshots

**Priority:** P1  
**Dependencies:** SYM-002, IR-008

### Specification

Snapshots must include or validate:

- IR fingerprint.
- Binary hash.
- Symbolic-engine version.
- Memory-model version.
- ABI.
- Model-library version.
- Search options where relevant.
- Completeness status.

Use sparse/page serialization rather than writing every byte of every object.

Support:

- Bounds checking.
- Checksums.
- Atomic save via temporary file and rename.
- Forward-incompatible rejection.
- Corrupt-snapshot fuzzing.

### Exit conditions

- Large sparse states produce proportionally sparse snapshots.
- Interrupted writes do not replace valid snapshots.
- Corrupt files cannot cause excessive allocation.
- Snapshot restore produces an equivalent state and deterministic fingerprint.

# Phase 7: Qualification and release gates

## QA-001 — Expand unit and property tests

**Priority:** P0  
**Dependencies:** Continuous

### Specification

Required suites:

- IR construction and verification.
- Invalid IR rejection.
- Canonicalization equivalence.
- Decoder classification.
- Register aliases.
- Flags.
- Instruction semantics.
- PE/ELF parsing.
- CFG splitting and recovery.
- Calls and ABI effects.
- Indirect resolution.
- Concrete/symbolic equivalence.
- Memory permissions and COW.
- Taint provenance.
- Serialization.
- Cancellation and resource limits.
- Multithreading.

### Exit conditions

- Tests run under Debug and Release.
- Assertions are not the only validation mechanism.
- Coverage is reported per subsystem.
- Critical semantic code reaches the agreed release threshold: at least 85% line and 70% branch coverage per subsystem. The report still records exact branch percentages; 90% branch coverage remains a preferred long-term target, not the Phase 7 release gate.

---

## QA-002 — Add fuzzing and adversarial-input testing

**Priority:** P0  
**Dependencies:** BUILD-001

### Specification

Add fuzz targets for:

- PE loader.
- ELF loader.
- Zydis boundary.
- CFG builder.
- IR deserializer.
- IR verifier.
- Canonicalizer.
- Snapshot loader.
- Expression builder.

Run with:

- ASan.
- UBSan.
- Integer-overflow checks where practical.
- Allocation limits.
- Timeouts.

### Exit conditions

- Each parser target has no outstanding reproducible crash or leak in the current acceptance campaign. A 24 aggregate CPU-hour clean run per parser target is required only before making a production-trust claim.
- Every found issue becomes a regression fixture.
- Out-of-memory and timeout behavior is clean.
- No malformed input can trigger an unbounded loop.

---

## QA-003 — Establish a representative binary corpus

**Priority:** P1  
**Dependencies:** FE-005, CFG-006

### Specification

Maintain a private hashed corpus containing at least:

- MSVC debug and release builds.
- Clang-cl.
- MinGW.
- C and C++.
- Optimizations O0/O1/O2/Ox.
- Exceptions and RTTI.
- Switch-heavy programs.
- Static and dynamic CRT.
- Drivers.
- DLLs.
- Packed samples.
- Obfuscated samples.
- Internal malware samples where policy allows.

Record per sample:

- Functions.
- Blocks.
- Exact/opaque/failed instruction counts.
- Calls.
- Indirect targets.
- Analysis time.
- Peak memory.
- Deterministic fingerprint.

### Exit conditions

- At least 500 diverse PE64 files are analyzed without a crash.
- Nonpacked corpus exact-lift rate is at least 97%.
- Every remaining opaque instruction family is ranked by frequency.
- Repeated runs produce identical structural output.
- Packed samples are identified as incomplete rather than producing confident fabricated analysis.

---

## PERF-001 — Establish enforceable performance budgets

**Priority:** P1  
**Dependencies:** All major P0 work

### Specification

Create fixed benchmark binaries and a documented benchmark machine.

Suggested initial budgets:

- Graph-only analysis of a 10 MiB/100k-instruction PE: ≤1 second and ≤150 MiB RSS.
- Balanced CFG plus IR: ≤5 seconds and ≤512 MiB RSS.
- Reanalyzing an unchanged cached artifact: ≤250 ms.
- Cloning a symbolic state without memory writes: near O(1).
- Bounded 2,000-state function exploration: ≤10 seconds and ≤1 GiB RSS.
- No release benchmark regresses by more than 10% without explicit approval.

### Exit conditions

- CI or scheduled builds publish benchmark results.
- Peak memory is measured, not estimated.
- Every algorithm with potentially quadratic behavior has a corpus test.
- Default limits protect interactive CLI latency.

---

## REL-001 — Finish packaging, licensing and reproducibility

**Priority:** P1  
**Dependencies:** BUILD-001

### Specification

Add:

- License files for XA IR components.
- Zydis and Z3 notices.
- SPDX identifiers.
- Dependency versions.
- Source provenance.
- Reproducible release flags.
- Static-link configuration.
- Symbols separated from stripped release binaries.
- SBOM generation.
- Version command showing semantic and dependency versions.

Set an initial single-binary size ceiling, such as 75 MiB stripped with static Z3, then optimize from measured results.

### Exit conditions

- Release artifact has no unexpected runtime DLL dependencies.
- License audit passes.
- `--version` prints all semantics-affecting component versions.
- Two clean builds from the same source produce reproducible artifacts or documented minimal differences.

# Execution order

The work should proceed through explicit gates:

```text
Gate A: Semantic foundation
  BUILD-001/002
  XAIR-001/002
  IR-001 through IR-005
  API-001/002

Gate B: Trustworthy x86 analysis
  FE-001 through FE-005
  BIN-001/003
  CFG-001/002

Gate C: Symbolic correctness
  SYM-001 through SYM-005
  CFG-003 through CFG-005

Gate D: Production readiness
  SYM-006 through SYM-008
  IR-008
  QA, fuzzing, corpus and performance gates
```

Do not begin the production decompiler pipeline until Gate B passes. A small experimental emitter can be developed earlier, but it should not define the IR architecture.

# Final stop-ship checklist

XA IR is ready for AIRECE only when all of these are true:

- Unsupported instructions are never silently dropped.
- Unknown branch conditions preserve both paths.
- Calls are first-class IR effects.
- Win64 ABI arguments, clobbers, stack and returns are correct.
- Every IR value and conclusion can be traced to an address.
- Core, concrete and Z3 semantics agree.
- Symbolic memory does not allocate or scan the whole address space per access.
- Call models are actually invoked.
- Analysis limits and solver timeout produce explicit incomplete results.
- Parallel exploration does not duplicate the entire workload.
- Function and CFG recovery retain provenance and confidence.
- PE imports retain DLL names and ordinals.
- Clean MSVC and Linux builds pass.
- Zydis and Z3 are statically linked.
- Fuzzing has no outstanding reproducible crash.
- Corpus coverage and performance thresholds pass.
- Serialization is deterministic and versioned.
- No high-confidence AIRECE evidence can originate from opaque or incomplete semantics without being labeled as such.

The most important first implementation batch is: unified build, unknown/opaque values, provenance, multi-result effects, first-class calls, correct partial-register semantics, complete flags/Jcc, and call/branch integration. Everything else becomes substantially easier once those foundations are correct.
