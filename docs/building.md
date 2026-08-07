# Unified build

The `xair` checkout is the top-level CMake project for XA IR. With sibling
`xair_cfg` and `xair_sym` checkouts, the default build creates the core, CFG,
symbolic, Zydis, Z3, test, and tool targets from one configuration. Zydis
5.0.0 and Z3 5.0.0 are pinned; local source checkouts may be selected with
`XAIR_ZYDIS_ROOT` and `XAIR_Z3_SOURCE_ROOT`. If absent, CMake fetches the
pinned sources. Prebuilt Z3 libraries and Python environments are never used.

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

Each component remains independently configurable when all three repositories
are sibling directories. Component CMake files discover those exact sibling
names and contain no workstation-specific paths.

CI uses `.github/workflows/phase1-clean-build.yml` as a reusable or manually
dispatched workflow. Supply the GitHub repository names for the sibling
`xair_cfg` and `xair_sym` projects; every compiler and ThreadSanitizer job
configures in a new runner-temporary directory.

ThreadSanitizer is supported on native Linux with Clang or GCC. Some WSL
releases use a high-entropy ASLR layout that the ThreadSanitizer runtime
rejects before user code executes; run the sanitizer lane on a native Linux
CI runner in that case.
