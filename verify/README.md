# XAIR Verify

XAIR Verify checks whether a C or C++ function can satisfy a condition at a
label, instruction, or return. It supports scalar predicates and selected
memory effects, including whether caller storage was written, changed, or released.

## Build

From the repository root on Linux or WSL, use GCC or Clang with C++17,
LLVM and Clang 21.1 development files including clang-cpp, RapidJSON headers,
and SQLite development files. The verifier uses 128-bit integer extensions.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DXAIR_BUILD_ALL=ON -DXAIR_BUILD_CLANG_CFG=ON -DXAIR_BUILD_VERIFY=ON
cmake --build build --parallel
```

## Check a state

The [sample loop](tests/sample.c) adds six to `x` on each iteration. Check
whether `x` can equal 42 at the label `done` for any input from 0 through 10.
Then replay the concrete input 7.

```sh
v=build/verify/xair_check
"$v" verify/tests/sample.c loop done x eq 42 --input n 0 10
"$v" verify/tests/sample.c loop done x eq 42 --witness 7
```

Use `--list` to inspect available slots and locations. Input ranges are inclusive
raw bit patterns. Comparisons use the slot's signedness. Read the verdict text.
Both reachable and unreachable exit with code 0. Unknown and invocation errors
exit with code 2.

## Reuse a snapshot

```sh
g=build/verify/xair_graph
"$g" lift verify/tests/sample.c sample.xvi --partial
"$v" sample.xvi loop done x eq 42 --graph --input n 0 10
"$g" refresh verify/tests/sample.c sample.xvi --partial
```

Use a new path for `lift`. After editing the source or its headers, run
`refresh` with the same compiler flags. Partial import lets independent paths
remain usable when a construct is unsupported. An unresolved path may yield
unknown. Conclusions apply only within the modeled input and memory bounds.

## C and C++ clients

Link `XAIR::verify` in the build tree or call
`find_package(XAIRVerify 0.3 CONFIG REQUIRED)` after installation.
See the [C API](include/xair_verify.h), [C++ wrapper](include/xair_verify.hpp),
and [example client](tests/consumer/main.cpp). Zero-initialize configurations
and requests. Use one thread per session. Copy C results before checking the
next query or closing the session.
