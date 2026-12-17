# Cross-compiler functional consistency

Configure with the verifier benchmarks or use an installed XAIRVerify package.
The native reference builds require GCC and Clang on the same host. Override
`XAIR_CROSS_GCC` or `XAIR_CROSS_CLANG` to select the compiler executables.

```sh
cmake -S verify/benchmarks/cross -B build-cross -DCMAKE_PREFIX_PATH="$prefix"
cmake --build build-cross --target xair_cross_accuracy
build-cross/xair_cross_accuracy verify/benchmarks/cross/scalars.c > cross.tsv
```

GCC and Clang each compile the four C functions at O0, O2 and O3. The driver
tests sixteen boundary values and 48 deterministic pseudorandom values for
each function. It aborts if any compiler disagrees with the others. Discard
the output if the command exits unsuccessfully.

XAIR imports the same C source. Each query asks whether an exact output is
possible given a singleton input range, with one case and 1,000 ms allowed.
The two targets are the reference output and that output with its low bit
flipped. The driver supplies no witness. Each reported positive must provide
the specified input and reproduce the target in that native build.

The 3,072 rows represent 512 distinct predicates repeated across six native
configurations. Count compiler repetitions separately when comparing builds.
These controlled scalar fixtures test source semantics. They do not measure
binary lifting or provide independent project-level samples.
