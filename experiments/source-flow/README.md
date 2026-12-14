# Source flow experiments

[Compact v7 results](DISPATCH.md) · [Compact v6](ALIAS.md) · [Compact v5](EFFECTS.md) · [Compact v4](STATE.md) · [Compact v3](COMPLETENESS.md) · [Compact v2](COMPACT.md) · [Initial comparison](RESULTS.md) · [Known answers](tests/known.tsv)

Seven optional C++17 indexes for XAIR v1 Clang **source** exports. This is a standalone build. It changes neither XAIR's graph nor its build, CLI, Python API, ML views or existing analyses. The input graph stays available for those uses. Each option produces its own local file. Switch options by opening another file.

## Try it on the existing machine

From this directory in Ubuntu WSL, the saved small example is ready to query.

```sh
r=/mnt/d/Datasets/XAIR-test-rep
q="$r/build/flow-query"
db="$r/v7/unprofiled/compact/small/compact.xflow"
"$q" "$db" list bytes
"$q" "$db" explain bytes
"$q" "$db" trace bytes 5
"$q" "$db" trace bytes 10
"$q" "$db" trace bytes 13
db="$r/v7/unprofiled/compact/lcms/compact.xflow"
"$q" "$db" outputs Pack4Bytes
"$q" "$db" effects cmsCIECAM02Done
"$q" "$r/build/check/dispatch/compact.xflow" explain two_writes
"$q" "$r/build/check/dispatch/compact.xflow" explain table_lookup
```

In this fixture the three rows are `load[2]`, `load[0]` and `load[1]`. The first controls the branch and the others feed the addition. `explain` shows the comparison against 7 and the values paired with each branch. Always use `list` to get row numbers for a particular index. Row 0 is the union of the function's return values. Choose another destination with `trace FUNCTION FROM TO` or `explain FUNCTION TO`. These row queries are local to one function and use summaries at call sites. Use a graph function ID to disambiguate overloads.

`trace` reports `candidate`, `unknown` or `no-structural-path`. The last answer means there is no path in this projection. Even an unflagged result cannot prove semantic independence. `explain` prints a dependency graph, including alternative paths that may be incompatible. It does not solve their joint conditions.

## What changes between options

All use a packed reverse CSR store. Each row points to its immediate dependencies. The names below identify experimental subsets of the corresponding techniques.

| Option | Added semantics or storage | Remaining limit |
|---|---|---|
| `csr` | Flow-insensitive scalar definitions and explicit operand and index dependencies | Reassignments accumulate. Branch guards are omitted. |
| `gsa` | Ordered scalar definitions, lazy joins, guards paired with incoming values, return guards | Structural branch analysis. There is no predicate satisfiability test. |
| `rvsdg` | GSA plus shared region input/output ports for branch arms and loop feedback | RVSDG-inspired scalar subset. Irregular control flow and memory state lack a full regional model. |
| `dyck` | GSA plus a fixed point of formal-to-return dependencies over direct calls, including recursion | A matched-call specialization of Dyck reachability. Only the call site's own actuals are bound. No general CFL index. |
| `poly` | GSA plus last-writer selection for constant elements in a block and simple one-dimensional affine loops | Limited integer domains with a static trip count, unit step, linear subscripts and a constant observation. Other shapes fall back. |
| `hybrid` | Region ports, matched calls and array selection | Region crossings can dominate storage. |
| `compact` | Matched calls and array selection on GSA plus versioned memory, store and call outputs, callback sets, library models and optional header definitions | See [current results](DISPATCH.md) for limits. Use `compact-v1` in a separate directory to reproduce the original. |

For `v[a*i+b]` at a constant read index `k`, the loop rule solves `a*i+b = k` in the integer iteration range and selects the last matching iteration and statement. It never expands iterations. It handles a narrow subset of polyhedral analysis. The control model finds distinct reachable arms up to a potential back edge. Complex nested loops, switch dispatch, unstructured jumps and exceptional exits can be approximated incorrectly.

## Build and lift

Tested with Ubuntu WSL, GCC 15 or Clang 21, CMake, Ninja, Python 3, RapidJSON headers, Bash, jq and GNU time. The scripts use `clang-21`. Paths below are relative to this experiment directory. The first command is only needed for a fresh build. Ubuntu's RapidJSON 1.1.0 headers can perform pointer arithmetic on an unallocated stack. `prepare-headers.sh` guards the first allocation in a private header copy and leaves system files alone. This machine already has the prepared headers under `$r/headers` and the original package in `$r/deps/usr/include`.

```sh
r=/mnt/d/Datasets/XAIR-test-rep
bash prepare-headers.sh /usr/include "$r/headers-new"
b="$r/build-new"
cmake -S . -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=Release -DRAPIDJSON_INCLUDE_DIR="$r/headers-new"
cmake --build "$b" -j 3
ctest --test-dir "$b" --output-on-failure
export PYTHONPATH="$PWD/../../python" PYTHONDONTWRITEBYTECODE=1
mkdir -p "$r/example"
python3 -m xair --clang clang-21 --project ../../python/examples/mixed/project.json -o "$r/example/source.json"
"$b/flow-build" compact "$r/example" "$r/example/source.json"
"$b/flow-query" "$r/example/compact.xflow" explain score
```

`flow-build MODE OUTDIR EXPORT.json ...` accepts `all` or a single option. Use one project per invocation. The builder reads one JSON document at a time. For large projects supply individual translation-unit exports together, with consistent flags. In-export calls bind by graph ID. Between exports only unique external symbols can bind. Ambiguous or missing targets are flagged. The current source frontend and its own peak memory remain a separate cost. Only feed trusted local exports and caches to these experimental tools.

The binary cache format uses native layout and endianness. Rebuild after changing compiler ABI or format. The directory, call targets and any precomputed masks remain resident. A scan reads one function's rows and edges at a time and reuses scratch space. Labels stay on disk until requested. The largest single function can still be expensive. OS file caching is outside the process memory measurement.

## Read the output

`dump` prints TSV fields in order. They are function ID, name, parameter count, explicit data mask, guard mask, address/index mask and issue flags. Bit `i` denotes parameter `i` with a 64-parameter limit. A parameter may appear in multiple masks. The outer role wins when roles nest. A pointer parameter identifies the input expression and can label both the pointer and reads through it. Individual loads can be queried by row. General byte-range and alias tracking are incomplete.

| Issue bit | Meaning |
|---|---|
| 1 | Incomplete unit, lowering or graph |
| 2 | Approximate memory, reference, field or storage behavior |
| 4 | Opaque operation |
| 8 | Unresolved call |
| 16 | Call arguments merged without a summary |
| 32 | Parameter or argument outside the mask |
| 64 | No modeled value return, including void functions with output events |
| 128 | Unsupported control flow or method semantics |

Flags are intentionally broad. They may apply to the entire function or propagate through a called function. An issue-free mask is still an experimental structural result. `verify` reads all records, checks offsets and references and replays indexed summaries. `scan 6` forces six shuffled passes over the function records. `bench 6` permits cached return-mask lookups when present. Both report the first pass and median of the remaining passes separately from opening the store.

Compact keeps return masks separate from outputs. `outputs FUNCTION` prints the row ID, source line, event, three masks and issues. `effects FUNCTION` follows bound calls and maps the rows to the starting function's arguments. It can reveal additional callee warnings. `ports` counts store rows, outgoing call rows and bound outgoing call rows per function. See [the paired run](ALIAS.md) for the warning definitions and replay commands.

Open callbacks stay unresolved by default. See [v7 profiles and replay](DISPATCH.md) before setting `XAIR_FLOW_ALLOCATORS`, `XAIR_FLOW_CALLBACKS`, `XAIR_FLOW_NO_PERCENT_N` or `XAIR_FLOW_VIRTUALS`. A `model:` entry in the call audit identifies a modeled operation. Use the source binding column to count actual target bindings. Keep each profile in a separate output directory.

## Reproduce the comparison

Use an empty output directory on D:. Source archives and configured include directories in `XAIR-source-qualification` are read-only inputs. The stock Python frontend, `trace_inputs` baseline and optional source scalar solver are invoked unchanged. All new representations, queries and indexing are implemented in C++. The shell scripts drive builds, time the existing tools and collate their output.

```sh
b=/mnt/d/Datasets/XAIR-test-rep/build
run=/mnt/d/Datasets/XAIR-test-rep/rerun
bash tests/check.sh "$b" "$run/small"
bash tests/solver.sh "$run/small/input/small.json"
bash lift.sh "$run"
dirs=("$run"/{small,tinyxml2,zlib,lcms,libxml2})
bash baseline.sh "${dirs[@]}"
bash compare.sh "$b" "${dirs[@]}"
bash tests/score.sh "$run"/small/{xair,csr,gsa,rvsdg,dyck,poly,hybrid,compact}.tsv
bash summarize.sh "$run"/{tinyxml2,zlib,lcms,libxml2} > "$run/comparison.csv"
```

The optional solver check takes the native `xair_scalar_check` path as its second argument. It uses the source graph only. The dataset script excludes test programs and command-line utilities and never builds or runs a target.
