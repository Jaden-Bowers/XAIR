# Nested memory summaries and numeric replay

The 70 libxml2 and Little CMS source units used the [previous settings](relations-coverage.md) and a one-second query budget. All verdicts matched the previous build at c8aa6eb, including the saved graphs. Ten explicit timeouts remained unknown at five seconds.

| Query | Decided | Previous peak RSS (MiB) | Current peak RSS (MiB) |
| --- | ---: | ---: | ---: |
| Source returns | 1,386 / 2,711 | 205.0 | 202.1 |
| Saved graph returns | 1,386 / 2,711 | 140.8 | 141.3 |
| Changed | 108 / 684 | 228.5 | 231.5 |
| Written | 123 / 684 | 202.5 | 202.7 |
| Released | 123 / 684 | 197.0 | 196.8 |

At least one memory effect was decided for 222 distinct functions. The return queries produced 862 witnesses and 524 exclusions. Coverage stayed at 51.13% for returns and 32.46% for memory effects. Replay checks the lowered model. These counts do not measure accuracy against an independent oracle.

## What changed

The new test invokes a branching memory helper through five calls to a wrapper with 900 slots. Separate expansion of those frames exceeds the 4,096-slot limit. Reusing private frames verifies both expected and excluded values for all four pairs of two object identities. Other tests check symbolic pointer comparisons and fallback for repeated or reordered roots. These changes still expand memory instructions at each call site. They do not provide recursive heap contracts or cache complete input/output region relations.

For one-argument numeric functions, replay tries the integer midpoint or floating constants and their rounded arithmetic results. The hint budget comes from the existing case limit. A first attempt shifted the sample grid and lost the witness for `ab2float4`. The final implementation preserves the grid spacing and replaces a bounded number of interior samples. Witnesses for `f_1`, `ab2float2` and `fclamp` passed replay without solver time. A missed hint proves nothing.

On the identical `cmspcs` graph, median peak RSS across three runs was 148,828 KiB before this work, 151,284 KiB after the nested summary changes and 134,812 KiB after numeric replay. The final return peak moved to `cmspack`. The highest overall RSS was the changed query set on `xmlsave`. The improvement on one graph did not translate to lower memory across every workload.

The most frequent remaining changed-query diagnostics were null accesses and non-base allocation pointers. The next investigation should distinguish missing model information from unsuitable input choices before changing pointer validity rules.

Raw tables, retry logs and replay inputs are in `D:\Datasets\XAIR-verify-nested-checked`. The earlier controlled profiles and shared graph are in `D:\Datasets\XAIR-verify-nested`.
