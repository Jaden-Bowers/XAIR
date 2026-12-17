# XA IR x86 frontend v1

Status: Phase 3 complete
Primary target: PE32+ / x86-64 / Win64  
Decoder: Zydis 5.0.0 through `xair_x86_decode_instruction`

## Canonical decode boundary

The public `xair_x86_decoded_inst` is the only full x86 decode contract shared by XA IR and XA CFG. It records raw bytes, stable mnemonic and opcode-map identities, all explicit and implicit operands, operand actions and visibility, register aliases, memory components, flags, prefixes, stack adjustment and control flow. Decoding succeeds for instructions whose semantics are not implemented: those instructions retain their identity and become explicit opaque operations during lifting.

XA CFG may run its mini decoder only as a metadata sidecar. Canonical length, control-flow kind, target, widths and prefixes always win. The parity test covers representative normal, branch, call, return and trap instructions.

Decode failures are classified as truncated or malformed. Unsupported semantics are not decode failures.

## Register and flag model

GPR operands carry a parent register, width and bit offset. Reads use extraction. Writes either replace the parent, zero-extend a 32-bit write in 64-bit mode, or mask and merge a partial write. This includes `AH`, `BH`, `CH` and `DH`. FS/GS-relative addresses consume explicit `fs_base` or `gs_base` block parameters. XMM0-XMM31 are explicit 128-bit block state and propagate across CFG edges; wider YMM/ZMM forms remain explicit opaque operations under the width contract.

The frontend tracks CF, PF, AF, ZF, SF and OF independently as explicit block inputs and outputs. Arithmetic and logical formulas are represented by first-class flag operations; ADC/SBB use two carry stages so a wrapped `rhs + carry` cannot lose CF/OF/AF. Shifts apply x86 count masking and preserve flags for a zero count. Architecturally undefined results become origin-carrying `Unknown` values. One shared condition builder implements O, NO, B, AE, E, NE, BE, A, S, NS, P, NP, L, GE, LE and G for Jcc, SETcc and CMOVcc. The Z3 backend translates every emitted flag extraction.

## Semantic coverage policy

`tools/generate_instruction_support.py` is the reviewed source for the checked-in matrix. `exact` means the accepted operand forms have concrete semantics and explicit undefined behavior. `partial` means the instruction is retained with known effects but at least one required form or relation is not exact. `unsupported` means the instruction is still represented by an opaque operation; it is never treated as a NOP or silently discarded.

Phase 3 provides exact accepted forms for every reviewed Tier 0/Tier 1 mnemonic. This includes multiply forms, faulting concrete DIV/IDIV intrinsics, direct and indirect calls, signed cross-unit memory bit addressing, CMPXCHG/XADD plus LOCK barriers, REP string intrinsics, common legacy SSE moves/XOR/comparisons, and FS/GS absolute or based addressing. CPUID, timestamp/XCR reads and SYSCALL remain versioned modeled intrinsics with all known outputs and effects explicit. Indirect control flow retains its target value and is labeled unresolved rather than invented.

The approved deterministic nonpacked PE32+ corpus lives in `tests/corpus/phase3`. Its manifest pins every fixture by SHA-256. `xair_phase3_corpus` regenerates the measurement report, requires at least 97% exact lifting, requires 100% exact-or-explicitly-unresolved control flow, and reports every opaque address. The current corpus contains 64 representative instructions across five PE64 fixtures and measures 64/64 exact with 10/10 control-flow instructions exact.

## Verification

The frontend tests include:

- canonical decoder aliases, implicit operands, prefixes, effects and error classification;
- every condition-code identity;
- exact partial-register execution and 32-bit zero extension;
- shift-count masking, flag consumers and bit counts;
- PUSHFQ/POPFQ flag restoration;
- 10,000 arbitrary 15-byte decoder inputs;
- 10,000 generated reference cases for each of ADD, SUB, AND, OR and XOR (50,000 total);
- 10,000 native hardware cases per operation and width for 64-bit ADD, SUB, AND, OR, XOR, IMUL and NEG, 8/16/32/64-bit ADC and SBB, and 32/64-bit SHL, SHR, SAR, ROL, ROR and BSWAP (270,000 total) on supported x86-64 hosts
- concrete divide success, divide-by-zero fault, multiply, CMPXCHG, cross-unit bit memory, REP, SSE and LOCK/XADD contracts;
- reproducible PE64 corpus hashes and exact/control-flow coverage gates.

The native differential executable emits the minimal instruction bytes and case index on every mismatch. It masks architecturally undefined flags and is registered in the existing Windows/Linux CI matrix.
