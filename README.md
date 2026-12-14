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

The command-line tools can lift raw bytes or a binary entry point:

```sh
build/Release/xair_lift_raw <raw-binary> <base> <entry>
build/Release/xair_lift_bin <pe-or-elf> [entry-address]
```
