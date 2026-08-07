# XA IR x86 frontend v1

Status: Phase 3 implementation checkpoint  
Primary target: PE32+ / x86-64 / Win64  
Decoder: Zydis 5.0.0 through `xair_x86_decode_instruction`

## Canonical decode boundary

The public `xair_x86_decoded_inst` is the only full x86 decode contract shared by XA IR and XA CFG. It records raw bytes, stable mnemonic and opcode-map identities, all explicit and implicit operands, operand actions and visibility, register aliases, memory components, flags, prefixes, stack adjustment and control flow. Decoding succeeds for instructions whose semantics are not implemented: those instructions retain their identity and become explicit opaque operations during lifting.

XA CFG may run its mini decoder only as a metadata sidecar. Canonical length, control-flow kind, target, widths and prefixes always win. The parity test covers representative normal, branch, call, return and trap instructions.

Decode failures are classified as truncated or malformed. Unsupported semantics are not decode failures.

## Register and flag model

GPR operands carry a parent register, width and bit offset. Reads use extraction. Writes either replace the parent, zero-extend a 32-bit write in 64-bit mode, or mask and merge a partial write. This includes `AH`, `BH`, `CH` and `DH`. FS/GS-relative addresses consume explicit `fs_base` or `gs_base` block parameters.

The frontend tracks CF, PF, AF, ZF, SF and OF independently. Arithmetic and logical formulas are represented by first-class flag operations; shifts apply x86 count masking and preserve flags for a zero count. Architecturally undefined results become origin-carrying `Unknown` values. One shared condition builder implements O, NO, B, AE, E, NE, BE, A, S, NS, P, NP, L, GE, LE and G for Jcc, SETcc and CMOVcc. The Z3 backend translates every emitted flag extraction.

## Semantic coverage policy

`tools/generate_instruction_support.py` is the reviewed source for the checked-in matrix. `exact` means the accepted operand forms have concrete semantics and explicit undefined behavior. `partial` means the instruction is retained with known effects but at least one required form or relation is not exact. `unsupported` means the instruction is still represented by an opaque operation; it is never treated as a NOP or silently discarded.

The Phase 3 checkpoint provides exact scalar moves and extensions, GPR aliases, arithmetic and logic excluding carry-edge completion for ADC/SBB, shifts and rotates, stack operations including PUSHFQ/POPFQ, all sixteen condition consumers, LOOP/LOOPE/LOOPNE and JCXZ-family counter branches, common bit scans/counts, direct branches, returns and traps. CPUID, timestamp/XCR reads and SYSCALL are modeled intrinsics with explicit unknown outputs/effects. LOCK and CMPXCHG preserve atomic/barrier and operand effects.

Remaining FE-004 release gates are kept visible as partial or unsupported in the matrix: exact multiply/divide families and fault edges, first-class indirect-call modeling, cross-unit memory bit addressing, REP state transitions, and common legacy SSE value semantics. Indirect jumps already retain their target value as an explicit unresolved terminator. Corpus lift-rate acceptance cannot be claimed until an approved nonpacked PE64 corpus is checked in or supplied.

## Verification

The frontend tests include:

- canonical decoder aliases, implicit operands, prefixes, effects and error classification;
- every condition-code identity;
- exact partial-register execution and 32-bit zero extension;
- shift-count masking, flag consumers and bit counts;
- PUSHFQ/POPFQ flag restoration;
- 10,000 arbitrary 15-byte decoder inputs;
- 10,000 generated cases for each of ADD, SUB, AND, OR and XOR (50,000 total).

The generated scalar suite currently compares lifted execution with the language-level modular reference. FE-005 remains open until the same corpus executes native instructions in an isolated child process on x86-64 Windows and Linux, masks undefined outputs, and emits minimized reproducer bytes for every mismatch.
