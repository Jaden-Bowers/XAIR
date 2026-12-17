# XAIR CFG

XAIR CFG is a C library for recovering control-flow graphs and function
structure from x86 and x86-64 PE and ELF binaries. It uses XAIR for binary
loading, decoding, and lifted block semantics.

## Build

Build the full project from the XAIR root or run these commands inside `cfg/` for this component and its dependencies.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

XAIR uses Zydis for the canonical x86 decoder. Set `XAIR_ZYDIS_ROOT` if Zydis
is not available in an automatically detected sibling location.

## How it works

The builder discovers roots from the binary entry point, symbols, loader
metadata, imports, and direct calls. It decodes blocks, creates typed edges,
splits overlapping intervals, follows calls, and records indirect targets such
as pointer tables and x64 jump tables. Each graph node is connected to its XAIR
block, so graph structure and instruction semantics share one representation.

Inspect a binary with the dump tool:

```sh
build/Release/xair_cfg_dump --profile balanced <pe-or-elf> [root-address]
```
