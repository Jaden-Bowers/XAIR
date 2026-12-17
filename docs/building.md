# Unified build

The XAIR checkout includes `cfg/` and `sym/`. The default build creates the core, CFG,
symbolic, Zydis, Z3, test, and tool targets from one configuration. Zydis
5.0.0 and Z3 5.0.0 are pinned; local source checkouts may be selected with
`XAIR_ZYDIS_ROOT` and `XAIR_Z3_SOURCE_ROOT`. If absent, CMake fetches the
pinned sources. The [source frontend](../python/README.md) runs separately with Python and Clang.

```console
cmake -S xair -B build -DXAIR_STRICT_WARNINGS=ON
cmake --build build --config Release --parallel 4
ctest --test-dir build -C Release --output-on-failure
```

Important options are `XAIR_BUILD_TESTS`, `XAIR_BUILD_TOOLS`,
`XAIR_BUILD_FUZZERS`, `XAIR_STRICT_WARNINGS`, `XAIR_ENABLE_SANITIZERS`,
`XAIR_ENABLE_THREAD_SANITIZER`, and `XAIR_STATIC_MSVC_RUNTIME`. Static
libraries are position independent on Linux. Windows release packaging uses
`XAIR_STATIC_MSVC_RUNTIME=ON`. Install rules export `XAIR::xair`, `XAIR::cfg`,
and `XAIR::sym` and install their public headers.

With [the optional verifier](../verify/README.md#build-and-try-it) enabled, installation
also exports `XAIR::verify` and includes `xair_check` and `xair_graph`. Consumers need
the Z3 CMake package, SQLite development files, LLVM 21.1 and clang-cpp.
Supply `Z3_DIR` and `LLVM_DIR` if their CMake packages are outside the search path.
From the repository root, test the installed C and C++ interfaces independently.

```sh
cmake --install build --config Release --prefix "$PWD/stage"
cmake -S verify/tests/consumer -B client-build -DCMAKE_PREFIX_PATH="$PWD/stage"
cmake --build client-build --config Release
ctest --test-dir client-build -C Release --output-on-failure
```

Configure `cfg/` or `sym/` directly to build a component with its dependencies.
Use `-DXAIR_BUILD_ALL=OFF` at the root for a core-only build.

CI uses `.github/workflows/phase1-clean-build.yml` as a reusable or manually
dispatched workflow. Every compiler and ThreadSanitizer job
configures in a new runner-temporary directory.

ThreadSanitizer is supported on native Linux with Clang or GCC. Some WSL
releases use a high-entropy ASLR layout that the ThreadSanitizer runtime
rejects before user code executes; run the sanitizer lane on a native Linux
CI runner in that case.
