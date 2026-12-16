# XAIR

XAIR analyzes x86 and x86-64 binaries and offers a preview [direct C/C++ frontend](python/README.md).
The native libraries include the SSA lifter, [CFG recovery](cfg/README.md) and
[symbolic execution and taint analysis](sym/README.md). Both frontends export
program graph v1 for Python queries. Source extraction runs without a target build.
The optional Clang 21.1 LibTooling adapter imports the compiler CFG, C++ lifetime
events and record layouts. [Build and query the source tools](python/README.md)
for interprocedural symbolic execution and indirect pointer analysis.

## Build

XAIR uses CMake and can build with MSVC, Clang, or GCC. By default it uses
Zydis for x86 decoding.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Set `XAIR_ZYDIS_ROOT` when Zydis is not available in one of the automatically
detected sibling locations.

## How it works

The binary loader maps PE or ELF segments and metadata into an
`xair_binary_view`. The canonical decoder turns machine instructions into
normalized operands and control-flow facts. The frontend then lifts each block
into XAIR operations, values, block parameters, and terminators. Frozen modules
can be verified, formatted, executed concretely, or consumed by CFG and
symbolic-analysis components.

## Source verification and acknowledgments

The [source verifier](verify/README.md) checks candidate states in C++17 and exposes a C API.
The [qualification report](verify/qualification.md) covers native comparisons, cross-frontend tests
and incremental snapshot refresh. The [versioned C interface and C++ wrapper](verify/README.md#c-and-c-clients)
are available through the optional `XAIR::verify` build target.
The following projects informed XAIR's implementations. These are independent implementations
against XAIR's own IR and existing Z3 interface. No upstream project is vendored or linked.

| Reference and reviewed revision | Technique used in XAIR |
|---|---|
| [Infer Pulse](https://github.com/meta/infer/tree/2fb6404fb9/infer/src/pulse) | [Ordered procedure effects and argument substitution](verify/summary.hpp) |
| [SeaHorn](https://github.com/seahorn/seahorn/tree/89278017/lib/seahorn) | [Integer procedure relations](verify/horn.cpp) and [checked unsatisfiable cores](verify/cores.hpp) |
| [CBMC](https://github.com/diffblue/cbmc/tree/231236a902/src/pointer-analysis) | [Guarded memory alternatives](verify/memory.hpp) and optional standalone [test comparisons](verify/tests/contracts.c) |
| [IKOS](https://github.com/NASA-SW-VnV/ikos/tree/ac7f7c1/core/include/ikos/core) | [Strided intervals](verify/stride.hpp) and [loop invariant proposals](verify/fixpoint.hpp) |
| [VeriFast](https://github.com/verifast/verifast/blob/0a83dba4/bin/string.h) | [Byte-range preconditions and overlap rules](verify/contracts.hpp) |
| [ESILSolve](https://github.com/radareorg/esilsolve/tree/b232e06/esilsolve) | [Copy-on-write symbolic value storage](sym/src/xair_sym_core.c) |

## Binary tools

The command-line tools can lift raw bytes or a binary entry point:

```sh
build/Release/xair_lift_raw <raw-binary> <base> <entry>
build/Release/xair_lift_bin <pe-or-elf> [entry-address]
```
