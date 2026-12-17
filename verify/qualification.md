# Native and cross-frontend qualification

## Functional accuracy

The [four functional suites](benchmarks/README.md) passed in the Linux Release
build. The original 640 libxml2 predicates retained all 448 prior decisions
and resolved 103 positive and 89 negative unknowns. The final counts were
349 true positives and 291 true negatives. The separate fixed-input suite
resolved 5,120 unknowns across 14,336 queries. Both suites use the same
eight classifiers and partly overlapping inputs.

All 34 upstream checks and 3,072 compiler comparisons also passed. Each suite
had zero observed false positives, false negatives, unknowns and invalid
witnesses. These results describe the fixed functional samples only.

## Earlier checks

These results were obtained on x86-64 Ubuntu under WSL, using a Release build with Zydis, Clang 21 and the optional verifier. Follow the [build instructions](README.md#build-and-try-it), then run the checks with CTest.

```sh
ctest --test-dir build -R 'xair_verify_qualification|xair_native_differential_tests' --output-on-failure
ctest --test-dir build --output-on-failure
```

## Evidence

All 36 CTest tests passed. The qualification executable also passed with its native oracle compiled by GCC and Clang 21 at `-O0`, `-O2` and `-O3` against the same Release libraries. A separate AddressSanitizer and UndefinedBehaviorSanitizer build exercised the verifier and qualification tests. These runs did not instrument all linked dependencies.

* The [native differential suite](../tests/test_native_differential.c) passed 270,000 cases across 27 scalar operation and width combinations on x86-64. It compares defined result bits and selected flags. The [frontend tests](../tests/test_frontend.c) also cover MOVBE loads and stores at 16 and 32 bits in both modes and 64 bits in long mode. Those tests use expected bytes and register values.
* The [source oracle](tests/oracle.cpp) is compiled into the test executable and independently lowered from source. The test exhausts an eight-bit input domain for a C++ switch, rejects altered answers and checks all 32 possible target values against the native output set. Both direct and persisted source paths participate.
* With Zydis enabled, the compiler's native `mix` result must match the source verifier and an equivalent hand-encoded block lifted in both x86 modes. The test checks 256 input pairs per mode and source path. It also compares each of three byte-swap widths with a separate arithmetic reference. The [shared contract](../include/xair/xair_bits.h) covers scalar masks and byte permutations. The source and binary IRs still differ in pointer models, arithmetic preconditions and control flow.
* Recursive unsigned XOR, AND and OR updates through a fixed pointer are checked at zero, near the summary threshold and up to 4,294,967,295 iterations. The test distinguishes a write from a changed value on an even XOR count. Unrecognized recursion retains normal resource limits.
* The refresh test changes an included header, inserts and removes entries, verifies transitive caller invalidation, and injects a database failure partway through the update. The C client checks ABI and size mismatch handling. The C++ test retains an owned answer across a subsequent request.

## Earlier large source benchmark

The original 70 libxml2 and Little CMS translation units used the same flags, helpers, budgets and denominators as the [preceding run](memory-effects.md). All recorded site and status columns agreed with that run. The results measure how often the selected questions were decided. The real projects lack labels for independent accuracy measurement.

| Query | Decided | Peak process RSS in MiB |
| --- | ---: | ---: |
| Direct return | 1,410 / 2,711 | 199.0 |
| Snapshot return | 1,410 / 2,711 | 139.8 |
| Changed | 193 / 684 | 216.0 |
| Written | 209 / 684 | 203.3 |
| Released | 299 / 684 | 201.4 |

At least one effect was decided for 349 of 684 functions (51.02%). Of these, 243 had positive witnesses and 106 had exclusions only. The return decision rate was 52.01%. Refreshing copies of the 70 unchanged snapshots retained all 2,711 entries and reported no changes. Refresh took 100.24 summed process seconds and peaked at 159.6 MiB per process. It still parses and lowers each unit. The downstream query pass skips unchanged closures. Raw measurements are under `D:\Datasets\XAIR-verify-phases16`.

## Incremental parsing and heap benchmark

The matched rerun in `D:\Datasets\XAIR-verify-r75e` kept the original sources, helpers, budgets and function IDs. Each function counts once when at least one of the three effect queries is decided. The three effect rows overlap. Peak memory is the largest process RSS for each pass.

| Query | Reachable | Excluded | Decided | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Direct return | 928 | 526 | 1,454 / 2,711 | 197.9 |
| Snapshot return | 928 | 526 | 1,454 / 2,711 | 139.0 |
| Changed | 175 | 83 | 258 / 684 | 231.7 |
| Written | 193 | 83 | 276 / 684 | 203.0 |
| Released | 134 | 171 | 305 / 684 | 201.2 |

At least one effect was decided for 397 of 684 functions (58.04%). Of these, 313 had a positive witness and 84 had exclusions only. No previously decided query lost its verdict. The direct and snapshot return sites and verdicts agreed. A separate check replayed all 928 positive return results with their traces. The effect harness replays every positive effect.

A Clang signature audit matched all 2,711 names. The 735 void functions have no scalar return site, so the original return metric has a ceiling of 1,976 / 2,711 (72.89%). The measured return rate was 53.63% across all functions and 73.58% among value-returning functions. The original denominator includes import failures and unknowns.

All 70 unchanged groups reused their parses, preserving 2,711 entries with zero changes. Refresh took 124.84 summed process seconds and peaked at 90.0 MiB. The earlier and later runs had different concurrent loads. Reuse still pays for preprocessing and checking the database. Changes to helper bodies, include resolution, same-timestamp headers and flags force a new parse. The tests also check recovery after removing a row.

The C++ oracle now checks loop condition declarations over 256 inputs through direct and saved source queries, including continue and break paths. The C corpus measurements preceded this C++ loop extension. The x86 tests cover six accumulator sign extensions and four flag-preserving BMI2 shifts and rotates.

### Additional helper definitions

The supplemental run in `D:\Datasets\XAIR-verify-r75linked3` added `error tree xmlmemory parser` for libxml2 and `cmshalf cmsalpha cmscnvrt` for Little CMS. It retained the same query IDs and limits. It reused the libxml2 results from `r75linked2` and reran Little CMS without `cmserr`, which had introduced unresolved locking and error handling calls in allocator paths.

This configuration decided 454 of 684 functions (66.37%), including 360 with witnesses and 94 with exclusions only. Peak effect RSS was 232.5 MiB. The return count fell to 1,434 of 2,711. Larger closures exceeded the heap input limit in some entries. Among the 230 functions with no decided effect, the release query reported 53 null accesses, 25 entries without modeled caller storage, 18 incomplete heap partitions and 21 variadic storage failures including helper failures. These diagnostics describe verification limits. They do not establish defects in the libraries.

## Earlier memory-effect recheck

The recheck uses 394 libxml2 and 290 Little CMS function IDs from the original skip list. Each of the 684 functions gets three queries on normal exit, with a 1,000 ms and 256-case limit per query, two objects per type and four elements per buffer. One decided query earns a function one count. Each reachable result must replay with the proposed inputs and trace. Unknown results and import failures remain in the denominator.

Both source configurations keep `--partial --global-inputs --allocators`. Neither overrides linked allocator definitions or substitutes observer contracts. The expanded configuration uses the same seven additional helper units listed above. The comparison is within each configuration.

| Helper definitions | Earlier | Current | With a witness | Exclusions only |
| --- | ---: | ---: | ---: | ---: |
| Original | 397 | 416 (60.82%) | 334 | 82 |
| Expanded | 454 | 520 (76.02%) | 428 | 92 |

Both runs preserved all previous decisions within their respective configurations. Peak RSS per process was 533.3 MiB with the original helpers and 401.3 MiB with expanded helpers. In the expanded run all 761 positive query results replayed. Three functions exceeded the heap input budget on import (`xmlParseContent`, `xmlParseContentInternal` and `xmlParseReference`). Of the 684 functions, 164 had no decision. These are coverage measurements. They do not measure the accuracy of findings in the two libraries.

| Expanded query | Reachable | Excluded | Unknown | Import failure | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Changed | 294 | 83 | 304 | 3 | 401.3 |
| Written | 309 | 83 | 289 | 3 | 399.0 |
| Released | 158 | 182 | 341 | 3 | 216.6 |

All 36 CTest checks passed. The verifier and qualification suites passed under AddressSanitizer and UndefinedBehaviorSanitizer in a separate build. A native harness checked selected positive state and variadic fixtures with GCC and Clang 21 at `-O0`, `-O2` and `-O3`. The tests also cover consumed and incompatible variadic arguments, truncation, pointer-table restoration, bounded symbolic subscripts, shared global state and a call that changes its assignment destination.

The full source runs, per-query TSV files and per-unit process RSS measurements are in `D:\Datasets\XAIR-verify-r76small` and `D:\Datasets\XAIR-verify-r76verified`. The latter includes isolated measurements under `rss`. The Little CMS function `FillFirstShaper` alone peaked at 487,372 KiB on the write query. Excluding both shaper functions from that **diagnostic only** brought the remaining `cmsopt` write pass to 106,308 KiB. Both shapers remained unknown and are included in all headline measurements.

## Integration audit

The strict Release build passed 37 CTest checks and 136 Python tests. A standalone
C and C++ consumer linked against a relocated installation and passed its verifier
test. The installed graph and check tools also lifted and replayed the swap32 fixture.

The audit reran all 2,052 queries on the 70 saved source snapshots from `r90g`
using the original limits and denominator. It reproduced all 1,327 decisions from
`r90i`. At least one query was decided for 356 of 394 libxml2 functions and 260
of 290 Little CMS functions. Of the 684 functions, 525 had a replayed witness,
91 had exclusions only and 68 remained unknown. This yields **90.06% function
coverage**. Peak query process RSS was 190.5 MiB in this run. The source snapshots
were reused, so this measurement excludes parsing and snapshot construction.

### Static instruction frequency

For each compiler, build the same 70 translation units with the benchmark flags
and `-O2 -c` on x86-64. Extract each object's main code section with
`objcopy -j .text -O binary unit.o unit.bin` and run
`xair_corpus_measure --raw64 unit.bin` on each nonempty result. The tool also
accepts `--raw32` for 32-bit streams. An undecodable byte fails the measurement.

| Project | Compiler | Nonempty sections | Instructions | Without opaque fallback | Opaque |
| --- | --- | ---: | ---: | ---: | ---: |
| libxml2 | Clang 21 | 24/44 | 119,128 | 118,979 | 149 |
| libxml2 | GCC 15 | 24/44 | 114,813 | 114,583 | 230 |
| Little CMS | Clang 21 | 26/26 | 66,951 | 61,974 | 4,977 |
| Little CMS | GCC 15 | 26/26 | 64,792 | 61,262 | 3,530 |

XAIR lifted 356,798 of 365,684 instructions (97.57%) without opaque fallback,
including all 84,973 classified control transfers. This static count includes
alignment padding, omits other sections and gives every instruction equal weight.
Only the separate differential tests check hardware agreement. Local reports
are under `D:\Datasets\XAIR-verify-audit16`.

## Production qualification checks

The Linux Release suite now has 38 checks, including a relocated installation.
It runs both installed tools and links C and C++ clients, including a C object
compiled against the frozen v1 header from `5d032e8`. This exercises the
original header against the current library. There is no earlier published
verifier package in the repository to use for a release-to-release test.

The guarded throw oracle compares all 256 inputs with the compiler's result
and rejects a changed result for both direct import and stored snapshots.
Separate tests cover rejection of destructor cleanup and unmatched throws.
On both source paths, a skipped external or virtual call permits replay and
an executed unresolved call yields an incomplete result.

The local Linux runs also passed the GCC Debug and Clang 21 Debug and Release
core suites, the ThreadSanitizer suite, and the verifier and native oracle
under ASan and UBSan. The sanitizer checks used existing dependency libraries.
Windows MSVC and clang-cl passed the 32 core Release checks with Clang 21
as the source parser. Those builds omit the optional LibTooling verifier.
Two local Linux builds produced identical stripped CLI and debug file hashes
with a shared static Z3 archive. The [release gate](../docs/release-qualification.md)
requires independent dependency builds and CI evidence for a single commit.

## Remaining qualification gaps

The oracle covers focused scalar and memory examples. It does not validate all compiler optimizations, the Windows verifier, arbitrary object graphs, general external effects, cross-frame C++ unwinding or dynamic dispatch. The mnemonic inventory records 170 of 1,885 exact entries for accepted forms. The static sample covers two libraries on x86-64. Compatibility across multiple independently packaged releases remains untested.
