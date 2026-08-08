# Release qualification

XA IR may print `XA IR Ready for AIRECE v1` only when the source-bound final
gate accepts all eight machine-generated files: seven evidence records and
the source-bound hash manifest.

## Producer workflows

- `phase1-clean-build.yml` produces Windows/Linux Debug/Release JUnit evidence
  and strict-warning build stamps.
- `release-qualification.yml` produces two independent 12-CPU-hour shards for
  each of the nine ASan/UBSan fuzz targets.
- `coverage-qualification.yml` enforces 85% line and 70% branch coverage in
  each of the IR, CFG and symbolic subsystems. It merges independently tested
  Zydis-enabled and built-in-decoder builds, because the decoder sources are
  mutually exclusive in one configuration. Coverage builds disable source-path
  prefix mapping so gcov can resolve the three source trees directly. The
  report records exact branch percentages; 90% branch coverage remains the
  preferred long-term target rather than this prep branch's release blocker.
- `corpus-performance-qualification.yml` runs on the controlled
  `xair-qualification` host. It consumes a private category-attested corpus
  manifest and the approved host baseline without publishing private paths.
- `reproducible-release.yml` builds twice with independent FetchContent binary
  trees on Windows and Linux, compares stripped executables and separate
  symbols, audits linkage/licenses/versions, and emits an SPDX 2.3 SBOM.
- `final-qualification.yml` downloads those artifacts by immutable workflow
  run ID, verifies that all records name the checked-out commits, creates the
  hash manifest and evidence-backed stop-ship references, then runs the gate.

## Evidence contract

`qualification/results/` contains:

1. `builds.json`
2. `fuzz.json`
3. `corpus.json`
4. `coverage.json`
5. `performance.json`
6. `release.json`
7. `stop-ship.json`
8. `manifest.json`

Every producer record has a fixed schema/generator identity, UTC timestamp and
the full commits of `xair`, `xair_cfg` and `xair_sym`. The manifest records the
exact byte length and SHA-256 of each evidence file, normalized build options,
host fingerprint and a qualification identity derived from all of them. The
gate rejects stale, future-dated, cross-commit, missing, modified, non-finite,
or internally inconsistent records.

Stop-ship claims are JSON-pointer references into measured records. Bare
boolean claims and references back into `stop-ship.json` are rejected.
Build-contract claims are additionally tied to the reviewed
`qualification/contract-tests.json` inventory. Each named source anchor must
be tracked at the recorded commit, defined, invoked by its passing CTest
target, and byte-hashed into `builds.json`.

## Fixed release profile

- Zydis, Zycore and Z3 are source-built static dependencies.
- Windows uses the static MSVC CRT.
- Source and build paths are normalized; `SOURCE_DATE_EPOCH` is the source
  commit timestamp.
- Windows clean builds run sequentially at the same canonical build and
  dependency path, then archive their physically independent trees. MSVC
  records object-output paths in debug data even when `/pathmap` is enabled.
- Windows reproducible symbols are a deterministic `/Brepro` COFF archive of
  all 34 sorted `/Z7` XA IR, CFG, symbolic and CLI objects. The native full PDB
  is retained as diagnostic output, but its nondeterministic container bytes
  are not represented as matching release evidence.
- The stripped executable ceiling is 75 MiB.
- Separate symbols from both clean builds must match.
- `xair --version --json` must match the configured dependency versions,
  linkage mode and SBOM.

Coverage compilation uses target-local GCC atomic profile updates on XA IR,
CFG, symbolic and test targets because frontend and symbolic tests execute
worker threads. Third-party dependency targets are not instrumented. The pinned
gcovr invocation warns once per file for any remaining GCC negative-counter
parse artifact, but does not exclude zero-count lines or branches.
`--exclude-unreachable-branches` may be used for a separately named diagnostic
report; it is intentionally absent from the release gate.

## Local finalization

After placing the six producer records in a results directory, run:

```text
python tools/finalize_qualification.py \
  --results qualification/results \
  --xair-root . --cfg-root ../xair_cfg --sym-root ../xair_sym \
  --build-options qualification/build-options.json
```

`qualification/results/` and `qualification/build-options.json` are generated
evidence paths ignored by Git. Other untracked or modified files still cause
the source-bound finalizer to reject the repository as dirty.

The source repositories must be clean. Generated result directories are
ignored by Git; final evidence is retained as a CI artifact rather than a
hand-authored source claim.
