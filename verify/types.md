# Typed source verification, 14 December 2026

## Query scope

The source verifier can save Clang's typed lowering without changing existing graph exports. Each SQLite `.xvi` row holds a checksummed entry closure or the import diagnostic. A closure includes the supported record sizes, field types, offsets, nested paths and object identities. Only the selected closure needs to be decoded. Shared callees may take disk space more than once. Use trusted, immutable snapshots and a new filename after source or build changes. Existing `.xvg` files retain their original limitations.

```sh
g=build/verify/xair_graph
v=build/verify/xair_check
"$g" lift verify/tests/types.c /tmp/types.xvi
"$v" /tmp/types.xvi hop --list --graph --heap 2
"$v" /tmp/types.xvi hop '#17' '$result' eq 55555 --graph --heap 2 \
  --input p.ref 1 1 --input 'p[1].next.ref' 2 2 --input 'p[2].value' 1 99999 --cases 1
```

Use `--heap N` or set `xv_config.heap_objects` to 1 through 16. Zero-initialize and rebuild C clients. Each supported pointee type has N live objects. Selector zero means null and selectors 1 through N choose objects. Equal selectors of the same type alias. Independent field selectors allow cycles and chains spanning multiple record types. The verifier splits only demanded selectors, leaving scalar fields symbolic. Every successful candidate requires replay. Exclusion requires full coverage of the chosen domain. Incomplete partitions cannot justify exclusion. The model uses at most 64 scalar inputs and the partition search visits at most 4,096 nodes.

Exclusions apply only to modeled pools. This mode omits allocation and deallocation, arbitrary interior pointers, overlapping storage, unknown pointer types, unconstrained void-pointer inputs and general memory effects across symbolic branches. Unsupported shapes can fail import or leave the query unknown. The separate `--objects` domain assumes nonnull records with initially null pointer fields and explicit aliases. Never combine exclusion counts across these domains.

Typed recovery through void pointers checks live backing storage. Corresponding signed and unsigned integer views share storage. C enums use Clang's compatible integer type. C++ enums require a fixed underlying type. Float and double use binary32 and binary64 with nearest-even arithmetic, no contraction and truncating float-to-integer conversion. Numeric predicates apply IEEE comparisons, including unordered NaNs. CLI values and witnesses use unsigned decimal bit patterns. Input ranges use unsigned bit-pattern ordering. The model excludes dynamic rounding modes, floating exception flags, extended precision and fast math. Invalid conversions stop replay. Z3 checks symbolic operations and LLVM APFloat independently replays them.

## Independent checks

All 35 integrated tests passed. The C API suite passed under Clang AddressSanitizer and UndefinedBehaviorSanitizer. Tests cover invalid typed recovery, unsigned views, signed zero, unordered comparisons, narrowing ties, invalid float conversions, C and fixed C++ enums, all nine two-object scalar selector pairs, mixed-type chains, incomplete partitions, snapshot checksum failure and reloaded queries. The binary32 differential test draws 4,096 bit patterns, skips nonfinite inputs and checks compiled C results and deliberately wrong outcomes.

I compiled the original libxml2 2.12.7 dict.c with Clang and enumerated both object relationships over every pair of counts from 0 through 100. At xmlDictSize return #17 the two-object verifier agreed with all six questions. With a self-link, 42 was possible and 43 and 201 were impossible. With a distinct linked dictionary, 42 and 43 were possible and 201 was impossible. These are structural inputs without additional library construction invariants.

Four Little CMS 2.16 queries originally exhausted the solver budget. Short acyclic single-input floating kernels now try up to 256 evenly spaced bit patterns within the case budget before invoking Z3. Sampling only supplies replayed witnesses. A miss cannot prove exclusion. Compiling the original cmspcs.c and exhaustively checking the 65,536 unsigned inputs of each conversion confirmed the unique zero-producing values of 0 for L2float2 and L2float4 and 32,896 for ab2float4. The fourth witness was RADIANS(0), also checked against C.

## Sweep

The [previous benchmark](fields.md) used the same sources and queries. On 70 translation units from libxml2 and Little CMS the driver selects the first nonvoid return and asks whether its value can equal zero, with 1,000 ms and 256 cases. It counts failures and skipped entries in the denominator. Each query tests a particular program location. An early null guard can dominate the result. Coverage cannot establish accuracy across the full corpus.

| Mode | Reachable | Excluded | Unknown | Skipped | Import failed | Seconds | Peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Direct | 33 | 11 | 159 | 69 | 2439 | 6.43 | 224776 |
| Separate objects | 43 | 33 | 103 | 49 | 2483 | 6.48 | 223760 |
| Two-object heap | 56 | 23 | 50 | 37 | 2545 | 6.90 | 224700 |
| Typed snapshot | 33 | 11 | 159 | 69 | 2439 | 11.06 | 205580 |
| Typed snapshot with heap | 56 | 23 | 50 | 37 | 2545 | 11.80 | 205580 |

Default imports rose from 159 to 272. Definite answers rose from 28 to 44 by default and 51 to 76 for separate objects. The heap returned 79 (2.91%). Every previously definite answer retained its target and verdict in the corresponding mode. Direct and typed rows matched by unit, function, location and status across all 2,711 entries in both comparable modes. The original v1 indexes also retained all 3,065 statuses across four projects, with 11 definite answers in 38.67 seconds and 166,772 KiB peak RSS.

Elapsed times sum per-process wall time, with maximum worker RSS from GNU time. The source and v1 sweeps overlapped, so timing is approximate. Typed snapshot construction took another 6.55 seconds, peaked at 95,732 KiB and used about 2.6 MiB on disk. Many rows hold only diagnostics. The previous default worker peak was 224,196 KiB. These are workload measurements, not memory limits. During development, a run before the floating replay pass exceeded 500 MiB on cmspcs.c.

The leading source import errors are nonlocal array decay (182), unsupported pointer views (142, previously 512), discarded pointer qualifiers (123), assignment order (119), void scalar handling (113) and switch statements (111). Diagnostics count the first blocker. Of 159 remaining default unknowns, 110 need pointer bindings and 49 lack a valid scalar predicate. First priorities for broader coverage are bounded array inputs and pointer-valued predicates such as nullness and object identity.

The raw rows, timings, diffs, typed snapshots, dictionary query logs and compiled C reference checks are under `D:\Datasets\XAIR-verify-typed-replay`. Use `xair_graph source`, `source-objects` or `source-heap` with the source and compile flags. Use `bench` or `bench-heap` with a typed snapshot.
