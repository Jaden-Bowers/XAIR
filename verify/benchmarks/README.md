# Functional accuracy benchmarks

Use a Linux or WSL [verifier build](../README.md#build-and-try-it) with
`-DXAIR_BUILD_ACCURACY=ON`. The runner requires GCC, Clang 21, Bash, GNU time,
GNU coreutils, tar, sed and awk. Give it a new output directory for every run.
It compiles and runs the native references, so use trusted source inputs.

```sh
cmake -S . -B build -DXAIR_BUILD_ACCURACY=ON
cmake --build build --parallel 4
ctest --test-dir build -R xair_accuracy_scoring --output-on-failure
bash verify/benchmarks/run.sh build /mnt/d/Datasets/XAIR-source-qualification \
    "/mnt/d/Datasets/XAIR-functional-accuracy-$(date +%s)"
```

The first command updates an existing build configured with both
`XAIR_BUILD_VERIFY` and `XAIR_BUILD_CLANG_CFG`. Inputs relative to the dataset root are
`group-a/libxml2-2.12.7`, its configuration in `group-a/generated/libxml2` and
`group-c/lcms2.16.tar.gz`. The runner checks the Little CMS archive digest before
extracting the test code. It checks native answers and bounded labels against
fixed digests. It never reads a previous XAIR decision to label a case.

## Query populations

| Suite | Ground truth | Rows |
| --- | --- | ---: |
| Native differential | Eight libxml2 character functions on 896 fixed inputs each. Both output bits are queried separately. GCC and Clang must agree. | 14,336 |
| Exhaustive bounded | Original 40 windows of 16 values per function. Both possible results are queried. A negative label requires absence across the entire window. | 640 |
| Upstream functional | Little CMS 2.16 fixed-point conversion checks from testcms2.c. Eleven signed 15.16 and six unsigned 8.8 cases use the original tolerance checks. Each has a pass and a fail query. | 34 |
| [Cross-compiler](cross/README.md) | Four scalar C fixtures on 64 inputs with true and altered outputs, repeated against GCC and Clang at three optimization levels. | 3,072 |

The verifier receives an input range and target with no proposed witness. Each
positive must return an in-range witness that produces the target natively.
The XML suites use a fresh partial source snapshot, 256 cases and 1,000 ms per
query. The singleton upstream and cross-compiler queries use one case and 1,000 ms.
An oracle disagreement, unexpected input file, or broken invocation fails the run.

## Scoring

Each suite must independently pass all of these criteria.

- False-positive rate FP / (FP + TN) below 1%.
- False-negative rate FN / (FN + TP) below 1%.
- Native agreement on every returned witness.
- Decision coverage at least 95%, with unknowns at most 5%.

Precision and recall are calculated on decisions. Unknowns are split by truth
class and included in the total for coverage. Missing, duplicate and malformed
rows fail validation. A missing decision class cannot pass. Thresholds use exact
counts before rounding. The scorer returns 0 on success, 1 for a failed threshold
and 2 for malformed input. To rescore, run
`build/verify/benchmarks/xair_accuracy_score OUTPUT_DIR` after a completed run.

The output contains each query's truth, verdict and witness status, a summary,
diagnostic logs, tool versions, hashes and process measurements. GNU time records
elapsed seconds and peak process RSS in KiB. XML timings exclude lifting and native
compilation. Upstream timing includes extraction, compilation and CLI calls.
Cross-compiler timing excludes reference compilation.

## Interpretation

The original libxml2 pilot and the fixed-input suite overlap. The compiler suite
repeats 512 distinct predicates six times. Count neither repetition as independent
evidence. These checks measure functional agreement on specific C source programs.
They do not estimate production defect-detection accuracy or binary lifting fidelity.
The 34 upstream rows are especially small. Rates below 1% on new projects would
require separate holdouts and substantially larger independent samples.
