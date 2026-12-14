# Compact v4 · Pointer, field and global state

These are historical results. See [Compact v5](EFFECTS.md) for the current comparison and output queries.

**Compact now recovers both inputs of libxml2's `xmlXPathNextChildElement`.** The earlier graph reused a `next` field read after the pointer had changed. It followed the path from the parser context and missed the path from the current node. The new graph reads the field using the pointer version at each use. This was the only explicit parameter-to-return data mask that changed among the 3,065 primary functions. The function still has an unsupported control-flow warning.

## What the comparison measures

Both C++ builds used the same 86 source translation units and the same 183 supplemental header definitions as [v3](COMPLETENESS.md). The replay matched all archived v3 indexes byte for byte. Counts below exclude header functions. Build cost, file size and peak memory include them. The benchmark checked primary function IDs and order, verified each whole index and compared the cached and forced scan checksums.

| Four projects | Previous v3 | Current v4 |
|---|---:|---:|
| Any warning | 2,868 | 2,840 |
| Approximate memory | 2,798 | 2,746 |
| Unresolved calls affecting a function | 1,557 | 1,540 |
| Sites bound to source | 11,531 | 11,531 |
| Sites with a library model | 874 | 995 |
| Unresolved call sites | 2,116 | 1,995 |
| Build time including source JSON import | 4.87 s | 5.05 s |
| Peak build RSS | 90.41 MiB | 90.83 MiB |
| Index size | 17.02 MiB | 17.14 MiB |
| Shuffled scan time | 606 ms | 581 ms |
| Peak scan RSS | 5.04 MiB | 4.97 MiB |

| Project | Functions | Flagged v3 → v4 | Memory warnings v3 → v4 | Unresolved sites v3 → v4 |
|---|---:|---:|---:|---:|
| TinyXML-2 | 202 | 202 → 202 | 194 → 194 | 121 → 121 |
| zlib | 152 | 141 → 126 | 140 → 125 | 103 → 100 |
| Little CMS | 1,178 | 1,065 → 1,062 | 1,045 → 1,041 | 318 → 282 |
| libxml2 | 1,533 | 1,460 → 1,450 | 1,419 → 1,386 | 1,574 → 1,492 |

Warnings overlap and include inherited limitations. No formerly clean function gained a warning. Local memory warnings dropped from 2,771 to 2,719. 225 functions now have no warnings, up from 76 in v1. Scan times sum the per-project median of five shuffled passes after one initial pass. RAM is the maximum process RSS across projects. Small timing and RAM differences are within ordinary run variation. Figures exclude source lifting, filesystem cache, optional evidence replay and audit file sizes.

## What changed

- **Pointer writes and reads.** Compact follows simple scalar setters through direct single-call wrappers with reordered inputs. A getter returning `*p` sees the current pointee after a store while a helper returning `p` keeps the pointer itself. A conditional write keeps the original value on the other branch. Multiple candidate destinations retain weak writes and a warning.
- **Fields.** For read-only field paths with rebinding, Compact uses the live pointer at each read. A saved pointer copy keeps its earlier value. Stable copies of a parameter share named scalar fields. Simple field setters can update the caller. Possible writes to same-named fields through other same-type parameters remain speculative. An interned field's line in an explanation can still refer to its first occurrence. The enclosing statement identifies the use.
- **Globals.** Previously a nonlocal operand could disappear from the local graph. Compact now imports a per-function cell with ordered definitions. This restored three previously missing return values and the previous setting returned by `xmlThrDefDefaultBufferSize`. A constant lookup table keeps a source row and separate index dependencies. Mutable global state retains warnings. Arbitrary cross-function state, aliasing through casts, and concurrent modifications are outside this model.
- **Library effects.** The 121 fewer unresolved sites come from 55 weak string writes (`strcat`, `strcpy`, `strncpy`) and 66 external-storage accessors (`__errno_location`, `__ctype_b_loc`). The latter still flag memory. A constant zero-length copy adds no write to the destination. Models assume ordinary library semantics and cannot prove precise byte coverage.
- **Callbacks.** Compact can resolve a directly initialized constant function pointer in the same export or a direct reassignment immediately before dispatch in the same block. Ambiguous targets stay open. An incoming function pointer selecting a target can contribute a control dependency. The new `compact.xflow.callbacks` audit contains tab-separated slot name, slot node ID, initial or later assignment, source kind, source name or symbol, source node ID and source line. Use IDs to distinguish scopes. Matching a name across exports provides evidence only.

The remaining 1,995 unresolved sites consist of 1,145 global callbacks, 512 other indirect calls and 338 unmatched names. All 11 libxml2 callback names appear in assignments from parameters. Initializers name a default target for slots used by 1,114 sites. Treating the default as the sole target would miss configurable behavior. The project run gained no new direct bindings. Tracking the possible targets passed into registration calls across translation units remains open.

## Accuracy and checks

| Diagnostic sample | v3 | v4 |
|---|---:|---:|
| Earlier synthetic cases, all three roles | 56/56 | 56/56 |
| [State, calls and transfers](tests/state.tsv), all three roles | 4/20 | 20/20 |
| [Field cases](tests/fields.tsv), all three roles | 4/11 | 11/11 |
| Previous project checks, data only | 26/26 | 26/26 |
| [Additional libxml2 checks](tests/check-project-state.sh) | 0/5 | 5/5 |

The additional libxml2 checks exercise four paths from global rows to a return and one data and guard mask pair. They were selected after inspecting the changes. All project samples are diagnostic and cannot estimate whole-project accuracy. Agreement with the earlier Python pass was unchanged at 2,012 of 2,563 completed comparisons. Warnings still affect 92.7% of primary functions. A clear warning mask cannot establish semantic independence.

Release and AddressSanitizer/UndefinedBehaviorSanitizer CTest passed. All six other representations and Compact v1 produced byte-identical indexes on the small fixture and four projects.

## Replay in Ubuntu WSL

The recorded output is under `D:\Datasets\XAIR-test-rep\v4\measured`. The paired benchmark takes a saved executable directory and two header directories. Use the same headers for both sides. From this directory, use a fresh output path.

```sh
r=/mnt/d/Datasets/XAIR-test-rep
b="$r/build"
v="$r/v4"
out="$r/v4-repeat"
h="$r/v3/headers"
cmake --build "$b" -j3
ctest --test-dir "$b" --output-on-failure
bash compact-bench.sh "$b" "$r" "$out" "$v/before" "$h" "$h"
bash tests/score-projects.sh "$out" compact-v3
ORACLE=tests/project-union.tsv bash tests/score-projects.sh "$out" compact-v3
bash tests/check-project-state.sh "$b" "$out"
"$b/flow-query" "$out/compact/libxml2/compact.xflow" explain xmlXPathNextChildElement
```
