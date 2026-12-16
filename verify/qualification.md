# Native and cross-frontend qualification

These results were obtained on x86-64 Ubuntu under WSL, using a Release build with Zydis, Clang 21 and the optional verifier. Follow the [build instructions](README.md#build-and-try-it), then run the checks with CTest.

```sh
ctest --test-dir build -R 'xair_verify_qualification|xair_native_differential_tests' --output-on-failure
ctest --test-dir build --output-on-failure
```

## Evidence

All 36 CTest tests passed. The qualification executable also passed with its native oracle compiled by GCC and Clang 21 at `-O0`, `-O2` and `-O3` against the same Release libraries. A separate AddressSanitizer and UndefinedBehaviorSanitizer build exercised the verifier and qualification tests. These runs did not instrument all linked dependencies.

* The [native differential suite](../tests/test_native_differential.c) passed 160,000 cases across 16 x86-64 scalar instruction families. It compares defined result bits and selected flags. The [frontend tests](../tests/test_frontend.c) also cover MOVBE loads and stores at 16 and 32 bits in both modes and 64 bits in long mode. Those tests use expected bytes and register values.
* The [source oracle](tests/oracle.cpp) is compiled into the test executable and independently lowered from source. The test exhausts an eight-bit input domain for a C++ switch, rejects altered answers and checks all 32 possible target values against the native output set. Both direct and persisted source paths participate.
* With Zydis enabled, the compiler's native `mix` result must match the source verifier and an equivalent hand-encoded block lifted in both x86 modes. The test checks 256 input pairs per mode and source path. It also compares each of three byte-swap widths with a separate arithmetic reference. The [shared contract](../include/xair/xair_bits.h) covers scalar masks and byte permutations. The source and binary IRs still differ in pointer models, arithmetic preconditions and control flow.
* Recursive unsigned XOR, AND and OR updates through a fixed pointer are checked at zero, near the summary threshold and up to 4,294,967,295 iterations. The test distinguishes a write from a changed value on an even XOR count. Unrecognized recursion retains normal resource limits.
* The refresh test changes an included header, inserts and removes entries, verifies transitive caller invalidation, and injects a database failure partway through the update. The C client checks ABI and size mismatch handling. The C++ test retains an owned answer across a subsequent request.

## Large source benchmark

The original 70 libxml2 and Little CMS translation units used the same flags, helpers, budgets and denominators as the [preceding run](memory-effects.md). All recorded site and status columns agreed with that run. The results measure how often the selected questions were decided. The real projects lack labels for independent accuracy measurement.

| Query | Decided | Peak process RSS in MiB |
| --- | ---: | ---: |
| Direct return | 1,410 / 2,711 | 199.0 |
| Snapshot return | 1,410 / 2,711 | 139.8 |
| Changed | 193 / 684 | 216.0 |
| Written | 209 / 684 | 203.3 |
| Released | 299 / 684 | 201.4 |

At least one effect was decided for 349 of 684 functions (51.02%). Of these, 243 had positive witnesses and 106 had exclusions only. The return decision rate was 52.01%. Refreshing copies of the 70 unchanged snapshots retained all 2,711 entries and reported no changes. Refresh took 100.24 summed process seconds and peaked at 159.6 MiB per process. It still parses and lowers each unit. The downstream query pass skips unchanged closures. Raw measurements are under `D:\Datasets\XAIR-verify-phases16`.

## Remaining qualification gaps

The oracle covers focused scalar and memory examples. It does not validate all compiler optimizations, Windows builds, arbitrary object graphs, external effects, C++ unwinding or dynamic dispatch. The mnemonic inventory records 160 of 1,885 exact entries for accepted forms. A representative instruction-frequency measurement is still needed. The v1 verifier interface has build-tree consumer tests. Compatibility across multiple independently packaged releases remains untested.
