# XAIR

XAIR is a C-native cross-architecture analysis IR for binary symbolic execution,
taint tracking, and vulnerability discovery.

The design target is narrower than a compiler IR and more explicit than VEX:
typed SSA values, byte-addressed memory, explicit memory versions, lazy flag
summaries, and no opaque helper calls in optimized hot paths.

Current status: binary-to-IR frontend prototype with raw byte, PE, and ELF
entry lifting paths plus loader metadata for CFG root discovery.

IR version: XAIR v0.3.0.

Build all three components with the [unified build](docs/building.md), and see
[thread safety](docs/thread-safety.md) plus
[diagnostics and limits](docs/diagnostics-and-limits.md) for Phase 1 API rules.
The v0.3 representation, provenance, effects, passes, and serialization APIs are
documented in [IR v0.3](docs/ir-v0.3.md).

Implemented pieces:
- Core XAIR module, verifier, formatter, and metrics.
- Canonicalization pass.
- Concrete C executor baseline.
- VEX-shaped adapter layer.
- Raw x86-32 and x86-64 basic-block lifter with audited exact, partial, and opaque semantics.
- Public canonical Zydis decoder boundary shared with XA CFG, including implicit operands, aliases, flags, prefixes, and flow facts.
- `xair_lift_raw` tool for lifting raw byte blobs into XAIR text.
- `xair_lift_bin` tool for lifting the entry block from PE and ELF binaries.
- `xair_binary_view` metadata for PE exports, PE imports, PE x64 unwind
  starts, PE TLS callbacks, ELF function symbols, ELF init arrays, ELF dynamic
  init/fini entries, and conservative no-return symbol hints.

## Design Boundary

This repository is the IR generator side of the project. CFG recovery,
symbolic execution, taint propagation, and benchmark orchestration are separate
layers that should consume this IR rather than being mixed into the frontend.

The current construction path is still a mutable bootstrap implementation. The
freeze boundary now finalizes the module enough for benchmarking: mutable growth
buffers are shrunk to their used size, per-block arrays are compacted, and the
construction value-numbering table is discarded. A later packed immutable module
format can replace this without changing the external v0 IR contract.

New code can build through `xair_builder`, then freeze the result with
`xair_builder_freeze` or `xair_module_freeze`. Frozen modules reject mutation
and are intended for verification, formatting, execution, and benchmarking.

Address arithmetic is intentionally explicit: integer `add`/`sub` are not valid
for address values. Address updates must use `addr_add`, `addr_sub`,
`int_to_addr`, and `addr_to_int`.

The v0 IR text format is covered by golden tests. Changes to opcode semantics,
type rules, or printed IR should be treated as versioned changes.

## Semantic Contract

The normative, versioned AIRECE contract is [`docs/semantics.md`](docs/semantics.md).
The Zydis-wide release classification is [`docs/x86-instruction-support.csv`](docs/x86-instruction-support.csv),
with schema and workflow documented in [`docs/x86-instruction-support.md`](docs/x86-instruction-support.md).
The Phase 3 frontend boundary, verification suite, and remaining release gates are
documented in [`docs/x86-frontend-v1.md`](docs/x86-frontend-v1.md).
The summary below describes the v0.3 implementation; where it differs, the
normative contract and its explicit non-conformity list control readiness claims.

XAIR integer operations use fixed-width bit-vector semantics. Results are
truncated to their declared width. Shifts are total: logical shifts at or above
the value width produce zero, while arithmetic right shift produces all sign
bits for a negative value and zero for a non-negative value. Rotate counts are
reduced modulo the value width.

`udiv`, `sdiv`, `urem`, and `srem` use the total SMT bit-vector definitions,
including their defined zero-divisor results. A machine instruction that faults
on division by zero or signed quotient overflow must lower its fault condition
explicitly before using these pure operations. This keeps symbolic and concrete
evaluation identical and avoids host-language undefined behavior.

`extract` selects a statically indexed, little-endian bit slice. `select` is a
pure value operation with an `i1` condition and two exactly matching non-memory
value operands. Memory choice is represented through control flow and block
parameters instead of selecting memory tokens.

Address arithmetic remains separate from integer arithmetic. Loads and stores
require matching memory-space address widths, and every store creates a new
memory version. Trap and fault terminators are explicit path-ending events with
caller-defined codes. Unsupported decoded instructions become explicit
conservative Opaque operations; they are never treated as no-ops or silently dropped.

Construction performs structural value numbering for known pure constants,
unary nodes, and binary nodes. Fault-observable loads, stores, Unknowns, calls,
and Opaque operations are never merged by shape. Constants are pooled globally across blocks.
Non-constant expressions remain block-local, which keeps the current dominance
model simple and avoids unsafe global CSE.

Lazy flags cover arithmetic, logic, shifts, and rotates, with extractors for ZF,
CF, OF, SF, PF, and AF. The frontend uses those components for every x86
condition consumed by Jcc, SETcc, and CMOVcc.

The x86 lifter consumes a decoder backend interface. By default, builds use the
local upstream Zydis checkout at `../kb/zydis` when `XAIR_USE_ZYDIS` is enabled.
The private `x86_stub` decoder remains as an opt-in fallback and comparison
backend for compatibility builds. AIRECE sets `XAIR_ENABLE_BOOTSTRAP_DECODER=OFF`.
`xair_x86_decode_instruction` is the public full-decoder contract consumed by
both the production lifter and CFG. Legacy CFG decoders are compatibility-only.
A decoded mnemonic without exact
semantics becomes an attributed Opaque or Intrinsic operation with known inputs,
outputs, register/flag masks, memory effects, atomicity, and provenance.

The binary loader recognizes PE32, PE32+, ELF32, and ELF64 for x86 targets. The
legacy `xair_binary_load_path` path copies the executable section or load
segment containing the requested entry address and lifts one basic block from
that image slice. The newer `xair_binary_view_load_path` path exposes loaded
segments plus bounded metadata for function-root discovery. This is
intentionally not a full operating-system loader: relocation application,
import binding, and full process memory layout belong in the later CFG and
execution layers.

For external harnesses, XAIR exposes `xair_module_fingerprint`, JSON output
from `xair_lift_raw --json`, and a small corpus runner named `xair_case_run`.
The JSON output reports construction value-numbering separately from final
value-numbering so freeze-time table cleanup is visible. The runner accepts
key-value case files with raw bytes, base address, entry address, optional
register inputs, and optional memory bytes.

## Build

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

To force the private decoder stub instead of Zydis:

```sh
cmake -S . -B build-stub -DXAIR_USE_ZYDIS=OFF
cmake --build build-stub
ctest --test-dir build-stub --output-on-failure
```

For strict local cleanup with MSVC, GCC, or Clang:

```sh
cmake -S . -B build-strict -DXAIR_STRICT_WARNINGS=ON
cmake --build build-strict
```

For optimized WSL builds:

```sh
cmake -S . -B build-wsl-release -G Ninja -DCMAKE_BUILD_TYPE=Release -DXAIR_STRICT_WARNINGS=ON
cmake --build build-wsl-release
ctest --test-dir build-wsl-release --output-on-failure
```

## Lift Tools

```sh
build/Debug/xair_lift_raw.exe [--json] [--arch x86_64|x86_32] <raw-binary> <base> <entry> [max-instructions]
build/Debug/xair_lift_bin.exe [--json] <pe-or-elf> [entry-va] [max-instructions]
build/Debug/xair_case_run.exe <case-file>
build/Debug/xair_corpus_measure.exe <pe64> <code-size>
```

`xair_lift_raw` expects a raw byte blob and explicit base and entry addresses.
`xair_lift_bin` reads a PE or ELF binary, detects x86-32 or x86-64, extracts
the entry section or segment, and prints lift metadata plus the generated XAIR
block. CFG construction is intentionally left for a later separate project that
consumes this frontend.

The frontend reports block input registers, output registers, memory tokens,
branch metadata, and generated XAIR so lift speed and IR inflation can be
measured separately from CFG recovery by the sibling benchmark repository.
It also reports opaque-instruction counts and their source addresses. The
approved deterministic Phase 3 PE64 corpus and SHA-256 manifest are under
`tests/corpus/phase3`; CTest enforces its 97% exact-lift and 100% control-flow
gate. The native differential test runs 90,000 isolated hardware cases on
x86-64 Windows and Linux.

## Attribution

The production x86 decoder boundary can build against upstream Zydis from the
local knowledge base checkout. Zydis is MIT licensed by Florian Bernd, Joel
Hoener, and contributors. The private x86 decoder stub is shaped after Zydis'
decoded-instruction and typed-operand API style, but does not vendor Zydis
source code or generated tables.
