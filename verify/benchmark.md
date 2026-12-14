# Source verification sweep, 14 December 2026

**Coverage is the main constraint.** The indexed path gave 11 definite answers out of 3,065 functions (0.36%). The direct Clang path gave 28 out of 2,711 (1.03%). These are distinct sweeps with overlapping functions. They measure whether verification completed for one specific question. They do not measure accuracy or establish properties of entire projects.

## Workload

The release build ran under Ubuntu WSL with source inputs and artifacts on D. Each benchmark attempted the first non-void return in lowered instruction order and asked whether its operand could equal zero immediately before that instruction. With multiple returns, an exclusion applies only to that location. Inputs were unrestricted, with a 1,000 ms query budget and at most 256 enumeration cases. The budget excludes opening the graph or parsing the source.

The indexed sweep covered all 72 v1 exports in the four input directories under D:\Datasets\XAIR-test-rep. Per-project function ID lists matched the existing compact.tsv inventories exactly. The direct sweep used the same 44 libxml2 and 26 Little CMS source filenames with flags from group-a and group-c units.json under D:\Datasets\XAIR-source-qualification. It parsed each translation unit once, then tried each main-file definition by qualified name. Cross-unit resolution in these single-file runs is limited. The two frontends can order return locations differently.

| Path | Project | Functions | Reachable | Unreachable | Unknown | No value return | Import failed | Wall s | Peak KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Indexed | TinyXML-2 | 202 | 0 | 0 | 0 | 3 | 199 | 1.15 | 70,984 |
| Indexed | zlib | 152 | 0 | 1 | 1 | 1 | 149 | 2.39 | 81,320 |
| Indexed | Little CMS | 1,178 | 0 | 2 | 4 | 6 | 1,166 | 12.55 | 151,048 |
| Indexed | libxml2 | 1,533 | 6 | 2 | 18 | 17 | 1,490 | 25.15 | 164,756 |
| Clang | Little CMS | 1,178 | 14 | 7 | 3 | 4 | 1,150 | 1.67 | 222,428 |
| Clang | libxml2 | 1,533 | 5 | 2 | 19 | 21 | 1,486 | 4.16 | 176,512 |

Import failures and missing value returns yield no verdict. Indexed import rejected 1,256 entries at unsupported storage, 188 at unsupported functions and 141 at double precision types. Direct import stopped at unmodeled lvalues for 739 entries and unsupported pointer views for 432. The next priority is typed field access through pointers, including field identity, layout, lifetime and effects. Do not treat unresolved storage as independent fresh scalars.

Wall time sums GNU time measurements per file, including process startup and parsing. Peak RSS is the largest single worker observation. The indexed sweep took 41.24 s after a separate 70.22 s streaming build (80,856 KiB maximum, 348 MiB of snapshots). The direct sweep took 5.83 s. Per-entry median and p95 were 10.363 and 29.814 ms for indexed runs and 5 and 24 µs for Clang after shared parsing. Most entries failed early. These figures cannot predict full solver throughput. The files were on a warm filesystem and some runs shared host resources.

## Comparison to earlier checks

All nine queries from the [earlier trial](README.md) retained their outcomes, including two unknowns. The zlib gz_intmax process went from 124,648 to 73,352 KiB and 150 to 20 ms. The libxml2 xmlCtxtUseOptions process went from 150,696 to 74,180 KiB and 190 to 30 ms. The latter still failed import. The solver-heavy xmlIsChar query went from 175,364 to 174,944 KiB and 180 to 200 ms. These are single observations with the index already built.

Additional native regressions check the full-domain recurrence 5+6*n modulo 2^32, a nonlinear fallback, fixed and variable pointer aliases across calls, bounds, null comparisons, local C++ fields, lvalue references, templates and static methods. The verifier suite checks both reachable and excluded results for symbolic array stores. It requires unknown when the index can leave the object.

## Reproduction

Build as described in [the verifier guide](README.md). Use one worker per file and a fresh destination for each pack.

```sh
g=build/verify/xair_graph
r=/mnt/d/Datasets/XAIR-test-rep
out=/mnt/d/Datasets/XAIR-verify-large
q=/mnt/d/Datasets/XAIR-source-qualification/group-a
/usr/bin/time -f '%e %M' "$g" pack "$r/libxml2/input/uri.json" "$out/uri-example.xvg"
/usr/bin/time -f '%e %M' "$g" bench "$out/uri-example.xvg"
src="$q/libxml2-2.12.7"
/usr/bin/time -f '%e %M' "$g" source "$src/uri.c" -std=gnu11 \
  -I"$q/generated/libxml2" -I"$src" -I"$src/include"
```

The run directory D:\Datasets\XAIR-verify-large contains summary.tsv and selected.log. Each project directory contains snapshots, pack.log, times.tsv and results.tsv. The direct sweeps also write native.tsv, native.time and native.log. Row fields are file stem, function ID or name, PC, status, elapsed microseconds, solver microseconds, replay microseconds, estimated IR bytes and diagnostic.
