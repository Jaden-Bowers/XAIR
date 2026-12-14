# Field-sensitive verification, 14 December 2026

The baseline is [the d1b6c5b sweep](benchmark.md). The release build used the same 70 source files, 72 indexed snapshots, flags, first non-void return, equality-to-zero question and budgets. File and entry identifiers matched exactly. Individual status comparisons use the file stem and function ID or name. The direct path parses one translation unit per process and uses Clang layouts. The indexed path still lacks dependable offsets, overlap and bit-field information. No layout was inferred from declaration text offsets.

## Results

| Mode | Project | Entries | Reachable | Excluded | Unknown | No value return | Import failed | Seconds | Peak KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Clang | libxml2 | 1533 | 5 | 2 | 76 | 30 | 1420 | 4.32 | 181204 |
| Clang | Little CMS | 1178 | 14 | 7 | 19 | 6 | 1132 | 1.69 | 224196 |
| Object inputs | libxml2 | 1533 | 9 | 15 | 43 | 16 | 1450 | 4.65 | 181204 |
| Object inputs | Little CMS | 1178 | 18 | 9 | 10 | 3 | 1138 | 1.75 | 223872 |
| Indexed | TinyXML-2 | 202 | 0 | 0 | 0 | 3 | 199 | 1.26 | 74108 |
| Indexed | zlib | 152 | 0 | 1 | 1 | 1 | 149 | 2.59 | 80632 |
| Indexed | libxml2 | 1533 | 6 | 2 | 18 | 17 | 1490 | 25.09 | 165824 |
| Indexed | Little CMS | 1178 | 0 | 2 | 4 | 6 | 1166 | 13.19 | 152316 |

**Default direct coverage.** Import succeeded for 159 of 2,711 functions, previously 75. The 84 additional imports produced 73 unknowns and 11 entries without a value return. All previous definite statuses held. The result is still 28 definite answers (1.03%). Total time went from 5.83 to 6.01 seconds and maximum worker RSS went from 222,428 to 224,196 KiB. Single runs use GNU time and include startup. Timings may vary with host load.

**Conditional object coverage.** For a separate sweep, replace the source command with source-objects. This enables the [explicit object model](README.md) where applicable. It assumes distinct nonnull objects, symbolic integer fields and initially null pointer members. Unsupported configurations can fail at session creation. There were 51 definite results (1.88%), including 8 additional witnesses and 15 additional exclusions relative to the scalar baseline. These are restricted-domain results. In particular, the benchmark selects the first return, often an early null guard that cannot fire under these assumptions. Other calls and inputs to those functions can give different results. These counts do not measure accuracy.

**Indexed coverage.** All statuses were unchanged, with 11 definite results out of 3,065. Indexed verification took 42.13 seconds and peaked at 165,824 KiB. The same persisted files were reused. No repacking cost was included.

## Checks beyond the first return

For the actual field-reading returns of libxml2 2.12.7, the object mode checked xmlHashSize at #9 and xmlDictSize at #21. With hash.nbElems or dict.nbElems constrained to 0 through 65,535, both replayed the input 42,000 for the matching result and both independently checked Spacer exclusions for 65,536. The dictionary's subdict starts null. Use --cases 1 to avoid exhaustive search. Example from the repository root in WSL:

```sh
q=/mnt/d/Datasets/XAIR-source-qualification/group-a
src="$q/libxml2-2.12.7"
build/verify/xair_check "$src/hash.c" xmlHashSize '#9' '$result' eq 42000 \
  --objects --input hash.nbElems 0 65535 --cases 1 \
  --flag -I"$q/generated/libxml2" --flag -I"$src" --flag -I"$src/include"
```

Tests exercise aliases across helper calls, separate objects, nested paths, pointer links, fixed array fields with symbolic indices, expired pointers, disallowed unions and bit-fields, and entry aliases. Alias-sensitive outcomes for 256 inputs on each of three small functions were checked against independent arithmetic expectations, including rejected wrong results. All 35 integrated tests passed. The verifier API suite also passed under Clang ASan and UBSan.

## Artifacts and next bottlenecks

D:\Datasets\XAIR-verify-fields contains summary.tsv, per-project rows and timings, status changes against the prior sweep, and the four field query logs. The baseline snapshots and measurements under D:\Datasets\XAIR-verify-large remain intact.

The default Clang sweep still stopped at unsupported pointer views in 512 functions, cmsFloat64Number in 160 and xmlElementType in 100. Supporting typed pointer conversions and capturing verified record layouts in future graph exports would address both frontends. General symbolic heap graphs, unrestricted pointer inputs, overlapping storage and arbitrary branching memory effects remain outside the current model.
