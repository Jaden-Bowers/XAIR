# Source verification after the reference review

Compared with [the prior run](prefix-coverage.md) at `136b6cd`. Both use 70 Clang source units from libxml2 and Little CMS, the same helper files, partial lowering, default library allocators and symbolic integer globals. Each return question asks whether the first scalar return can equal zero or null. The denominator includes 696 skips and 242 import failures. This measures decisions on those questions. It does not estimate accuracy or coverage for other program states.

## Matched one-second comparison

| Query | IDs | Prior definite | Reachable | Excluded | New definite | Prior peak KiB | New peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Direct source return | 2,711 | 1,375 | 861 | 523 | 1,384 | 434,016 | 474,544 |
| Snapshot return | 2,711 | 1,375 | 861 | 523 | 1,384 | 373,260 | 418,456 |
| Changed | 684 | 100 | 94 | 11 | 105 | 407,632 | 430,204 |
| Written | 684 | 114 | 109 | 11 | 120 | 433,624 | 384,656 |
| Released | 684 | 118 | 106 | 17 | 123 | 438,328 | 467,588 |

The new run decided 848 libxml2 and 536 Little CMS return questions, or 51.05% overall. All previously definite one-second results retained their verdicts. Six of nine new return witnesses came from probes derived from record comparisons. The other changes were measured together. These counts cannot isolate the effect of each optimization.

Direct and snapshot return results matched on IDs, instruction indices and verdicts. All 861 positives passed input and trace replay from snapshots, including 503 null and 358 scalar answers. The exclusions include 401 constant contradictions and 119 pointer-position contradictions, which require no proof of reaching that return. Retrying explicit timeouts at five seconds added one replayed witness and one checked Spacer exclusion. This brings coverage to 1,386 of 2,711 (51.13%), compared with 1,379 previously.

At least one memory effect was decided on 219 of 684 IDs (32.02%), up from 209. Effects use four-element buffers and two objects per type. Release queries assume individually freeable roots. The effect solver now reserves up to 80 ms within its budget for replay and fallback, so a slow partition may end with a replay diagnostic instead of an explicit timeout.

Direct checks used 97.51 aggregate process seconds, snapshot checks 71.72 and lifting 127.77. These are sums across concurrent processes. The largest direct process was Little CMS cmspcs. The direct peak rose from 423.8 to 463.4 MiB. Solver allocations can dominate this workload. Treat timing and peak memory as single-run observations.

## Allocator assumptions

Across 158 Little CMS IDs in cmsio0, cmsopt and cmsps2, the usual helper set decided 69. Adding cmserr, cmspack, cmssamp and cmsxform exposed actual allocator implementations and reduced this to 48. The same expanded set with `--allocator-contracts` decided 70. This separate experiment assumes default allocator behavior and omits custom implementation effects. The full comparison above keeps the original allocator selection.

## SYM clone experiment

A separate C fixture initializes 65,536 symbolic value slots and keeps 256 cloned states alive. Each modified clone writes one slot. GNU time measured peak RSS in KiB against the original C sources at `136b6cd`.

| Clones modified | Previous | Copy-on-write |
|---|---:|---:|
| 0 | 158,672 | 9,112 |
| 32 | 158,724 | 27,800 |
| 256 | 158,592 | 158,828 |

The first write detaches the entire value, definedness and taint bank. Workloads where every clone writes see little benefit. Parallel accounting reserves the full logical allocation per clone. These measurements do not predict the source verifier's peak memory.

## Validation and artifacts

The 35 configured tests passed, including 256 compiled C offset comparisons, all four two-object alias combinations, ownership, overlap, restored writes, invalid arithmetic, core reuse and clone isolation. AddressSanitizer and UndefinedBehaviorSanitizer passed on the verifier test driver and SYM execution, environment and taint internal tests. CBMC was unavailable, so the optional external check was not run.

The local run is under `D:\Datasets\XAIR-verify-integrated`, including the TSVs, replay data, retries, `run-bench.sh` and `run-clones.sh`. Run the scripts from the parent of the XAIR checkout under WSL with the existing build and datasets. The separate allocator comparison is under `D:\Datasets\XAIR-reference-comparison-1797382691`.
