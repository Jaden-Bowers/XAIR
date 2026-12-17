# XAIR program graph v1

Run from this directory with Python 3.9+ and Clang on PATH. The sample files are
analysis inputs only. They deliberately include invalid operations. Do not run them.

```sh
python -m xair examples/main.c examples/helper.c -o graph.json -- -std=c11
python -m unittest discover -s tests -v
```

Clang preprocesses and parses each translation unit with `-fsyntax-only`.
The default driver builds normalized execution blocks from Clang's JSON AST.
The optional LibTooling adapter adds the compiler's CFG to the same graph.
Neither mode runs the project's build command or links the target.

## Windows quick start with WSL

With the native adapters built in Ubuntu under `~/.cache/xair-expansion-merge`,
run this from the repository root in PowerShell. Use `-ToolsDirectory` to
select a different WSL build directory.

```powershell
$demo = '.\python\examples\mixed'
.\tools\xair_source.ps1 -Project "$demo\project.json" -Queries "$demo\queries.json" -Profile
```

This creates `xair-graph.json` and `xair-report.json` in the working directory.
The mixed project calls a C function from C++ and updates a scalar through a
reference. For the supplied inputs, score can return 14 and cannot return 15.
Only the first two of its three input labels reach the result. The second
query checks a C function receiving a string table. Its explicit data-flow
result is partial because input rows share an abstract cell.

Use `-Files .\a.c,.\b.cpp` for individual files or `-Commands` for a compilation
database. The launcher converts Windows input and output paths. Paths embedded
inside flags or a compilation database must be valid in WSL. Use `-Workers`
to set parallelism, `-Cache` to reuse artifacts and `-Store` to save SQLite.
The launcher needs WSL Python 3.11 or later and both native tools.

## Native Clang CFG

Use matching Clang and LLVM 21.1 development files, including the clang-cpp
library. The optional executable keeps those dependencies out of the core.
From the repository root, a Linux build with the distribution LLVM prefix uses

```sh
cmake -S . -B build -DXAIR_BUILD_CLANG_CFG=ON -DLLVM_DIR=/usr/lib/llvm-21/lib/cmake/llvm
cmake --build build --target xair_clang_cfg xair_scalar_check --parallel 4
cd python
python3 -m xair examples/choose.c --clang clang-21 --clang-cfg ../build/xair_clang_cfg -o native.json
```

For headers in a separate prefix set `XAIR_CLANG_INCLUDE_DIR` to the directory
containing `clang/Analysis/CFG.h`. The two passes share the same input file,
flags and working directory. A version or pointer-width mismatch fails the
import. Partial parses retain AST diagnostics and skip the native pass.

```python
from xair import analyze

graph = analyze(["examples/choose.c"], clang="clang-21",
                clang_cfg="../build/xair_clang_cfg")
fn = next(graph.select("function", name="choose"))
flow = graph.cfg(fn["id"])
print(flow["entry"], flow["exits"], flow["idom"], flow["unreachable"])
for block in flow["blocks"]:
    for item in graph.related(block, "contains"):
        print(graph.nodes[item]["element"], list(graph.related(item, "lowers_to")))
```

`Graph.cfg` prefers the compiler view when present. Request `view="clang"`
to require it, or `view="normalized"` for the execution model. Each compiler
block retains its number, ordered elements and successor slots, including
pruned edges and empty slots. Reachability and immediate dominators exclude
pruned edges. Edge labels are inferred from terminators and successor order.
Clang's native CFG can omit implicit destruction on some unwind paths.
Normalized blocks retain explicit throw cleanup independently. The solver
and pointer analysis use normalized operations. A compiler element links to
the operations matching its AST class and byte span when available.

The importer records instantiated templates, method overrides, constructors,
implicit destructors, temporary lifetimes, exception edges, and target field
offsets and widths. Virtual calls retain observed candidates and stay unresolved
because other overrides can exist. Nonvirtual methods and overloaded operators
have a receiver separate from numbered arguments. Main-file definitions are
the extraction boundary. Header-only definitions can remain unresolved.

## Project inputs

- `python -m xair -p path/to/compile_commands.json --cache cache --store index.db -o graph.json`
  reads an existing database. Prefer an `arguments` array. Commands are tokenized
  with host quoting rules. The adapter discards the compiler name, output paths
  and common build flags. The database directory also works. Common ccache
  and sccache prefixes are recognized. Unsupported arguments identify the
  affected file. Response files and arbitrary plugin options are unsupported.
- `python -m xair --project project.json -o graph.json` reads a file such as
  `{"files":["src/main.c","src/helper.c"],"flags":["-Iinclude","-DDEBUG=1","-std=c11"]}`.
  Paths are relative to the project file. Flags after `--` apply to all jobs.
  Use independent runs for mutually exclusive configurations. A combined graph
  can have ambiguous definitions.
- Supply a trusted executable with `--clang`. Use UTF-8 sources and provide
  required generated headers, target options and include directories. A missing
  header normally fails the run. `--tolerant` retains recoverable Clang output,
  stores diagnostics and marks failed units partial. Some errors yield no AST.
- `--models models.json` overrides or extends the default malloc and free entries.
  For example, `{"make_buffer":{"allocate":0},"dispose_buffer":{"release":0}}`
  uses zero-based size and pointer argument positions. Registry keys are
  linker symbols. Definitions take precedence over external models.

The optional cache rechecks preprocessing and header contents each time,
then reuses unchanged unit graphs. Cache keys include source, compiler
version, flags, directory, dependency contents and adapter code. Partial
units bypass storage. A second cache groups files linked by possible direct
calls. It reuses alias and release summaries when the whole group's graph,
models and analysis code match. Unit metadata records `reused` and
`effects_reused` separately. A changed callee can invalidate its entire
connected group. The merged graph still resides in memory. Use `-j 4` to
parse up to four translation units concurrently. The default is one.
The optional SQLite snapshot replaces the previous graph in a dedicated file.

## Queries

```python
from xair import Graph, history
from xair.views import region, tile

with open("graph.json", encoding="utf8") as stream:
    graph = Graph.load(stream)
heap = next(graph.select("object", storage="heap"))
print(heap["extent_bytes"])
for event in history(graph, heap["id"])["events"]:
    print(event["relation"]["kind"], event["event"]["origin"], event["guards"])
    if "evidence" in event:
        print(event["evidence"]["origin"], event["evidence_guards"])
view = region(graph, heap["id"], limit=48)
channels = tile(view)
```

The example has a 16-byte allocation, a possible escape to an unresolved
call, a release through dispose and a guarded write through q. The release
points back to the free call in helper.c. The two stores to Record.name have
indices 7 and 8 and retain the field's eight-element bound.

```python
from xair.store import Store
store = Store("index.db")
for function in store.functions("dispose"):
    for edge in store.edges(function["id"], "calls", reverse=True):
        print(store.node(edge["src"]))
```

The store queries individual indexed rows. In memory, use
`graph.walk(key, "flow", reverse=True, budget=100)` for a backward slice.
The result includes the unvisited frontier and unresolved node IDs.
Region features exclude file paths, graph IDs and binary immediates that
could encode addresses. Sparse relations, event subsets, operation sequences
and adjacency channels share local row indices. Sequence order is breadth-first
neighborhood order. A tile has at most 256 rows per channel.

`xair.evaluation.evaluate(records)` compares scores for explicitly labeled
pairs. Supply project, group (duplicate family), split, pair, label (0 or 1)
and score for each row. The report counts complete extractions, ties and pairs
where label 1 ranks higher. A missing score is recorded as None. Project or
duplicate-group overlap between splits raises an error. Review labels and
assign groups and chronological splits before using this helper.

## Reports and source taint

Use `--report report.json` with the Python CLI for unit status, node and
edge counts, unresolved calls, incomplete functions and diagnostics. Add
`--profile` for timing information. Supply `--queries examples/mixed/queries.json`
with the matching project to request explicit input tracking and return
checks. Set `--solver` to the native executable if it is outside PATH.
Function names must be unique. Use a full symbol or graph ID for overloads.
Inputs and memory bindings constrain symbolic checks only. Taint labels
always describe the selected source parameters independently of their values.

```python
from xair import analyze, trace_inputs

g = analyze(project="examples/mixed/project.json")
score = next(g.select("function", name="score"))
result = trace_inputs(g, score["id"], parameters=[0, 1, 2])
print(result["status"], result["returns"], result["issues"])
```

The Python source pass propagates zero-based input labels through explicit
value flows, local assignments, direct calls, reference updates and selected
memory operations. It uses normalized blocks, unions incoming states and
iterates loops until stable or the block budget is exhausted. By default
it processes up to 4,096 blocks and 12 nested calls. The `labels` dictionary
maps graph node IDs to observed labels across invocations. The native binary
taint engine remains separate.

Results describe potential explicit dependencies. Branch conditions alone
do not label either return value. This pass does not establish feasibility,
detect vulnerabilities or model arbitrary external effects. Review partial
results for unresolved calls, merged pointer rows, unsupported storage,
recursion or exhausted budgets. An empty return label set is not a safety
assessment.

## Symbolic memory and interprocedural execution

Build the native `xair_scalar_check` tool and put it on PATH or pass its
path with `tool=`. From the python directory, try the example below.

```python
from xair import analyze, check_return

graph = analyze(["examples/choose.c"])
fn = next(graph.select("function", name="choose"))
for value in (2, 3, 8):
    result = check_return(graph, fn["id"], value)
    print(value, result["status"])
```

The expected statuses are sat, sat and unsat. The last return would require
x to be both negative and nonnegative. A sat result includes the block path
and replayable text constraints for the checker. An unsat result covers the
modeled, defined executions only. Bounds and initialization constraints exclude
invalid accesses. An unsat return query therefore says nothing about safety.
Unsupported paths, loop-unroll limits, timeouts and exhausted budgets produce unknown
unless another path establishes sat. The default budget is 64 block entries
and call continuations, with 12 frames and a five-second timeout per query.
Set `loop_unroll=` to a positive block-visit bound (at most 64) when a known
path needs several loop iterations. Infeasible branch prefixes are pruned by
the native checker; a feasible path past the bound stays unknown.
The checker accepts
at most 2,048 lines of 128 bytes each.

The bridge supports integer parameters, local initialization and direct
assignment, comparisons, short circuiting, conditional expressions, casts,
bitwise operations and defined shifts, addition, subtraction, multiplication, integer division
and remainder. It reads target widths from Clang. Unsigned math wraps.
Signed addition, subtraction and multiplication exclude overflowing
executions unless `-fwrapv` applies. The checker widens operands up to 32
bits and uses sign and inverse checks for 64-bit operations. Division and
remainder exclude zero divisors and the signed minimum divided by -1.
Rebuild the `xair_scalar_check` target to enable the division and remainder
query operations.
Integer casts use two's-complement truncation and extension.

Direct calls across files get separate frames and share referenced storage.
The executor tracks local lifetimes, scalar pointer slots, arrays, symbolic
element offsets, ordered writes, allocation failure, symbolic malloc sizes
and free. A branch copies the memory state while preserving aliases inside
that path. A pointer to an integer array needs an explicit binding. For a function taking
`int *p` as its first parameter, `check_return(graph, fn_id, 9, memory={0: [None, 5]})`
binds a two-element array with one symbolic value and one fixed value.
`memory={0: None}` binds a null pointer. Each supplied array is distinct and
has at most 128 elements. Two-level pointer inputs accept a list of rows.
For example, pass `inputs={0: 2}, memory={1: ["demo", "ok", None]}` for a
count and string table. Character strings use UTF-8 plus a trailing zero.
The count is independent of the table length. Scalar and scalar-reference
parameters without explicit integer bindings remain symbolic. Direct helpers
can update scalar references in caller storage. A unique function reference
passed through a callback parameter or local pointer is executed in its own
frame. The initial return from `setjmp` is zero; a possible later `longjmp`
continuation remains in `unexplored`. Unsupported forms include unresolved
indirect and member calls, deeper pointer tables, arbitrary byte reinterpretation,
floating point, and complex evaluation-order effects.

Opaque C struct pointers can be left unbound. Scalar fields start as symbolic
values, and repeated reads of the same field share a value. Field writes and
compound assignments update that value. Pointer fields can lead to another
opaque object. These assumptions model a local source path and do not encode
application invariants or arbitrary aliasing. C enum typedefs with a known
Clang integer representation use that representation. A table initializer
adds `may_call` candidates for matching function pointer fields without
resolving the chosen target. Local function-pointer assignments also add
evidence-backed `may_call` candidates. Record copies retain known fields.
An exact pointer-to-integer-to-pointer cast keeps pointer identity; other
pointer integer arithmetic is unsupported.

Bind entry fields with `fields={0: {"flags": 0}}`. Nested records use
`{"child": {"fields": {"value": 7}}}`. A pointer field can bind an array,
`None` for null, or a record with `{"owned": True, "fields": {...}}` when the
input object is known to be allocated and may be freed. Omitted fields stay
symbolic. The checker does not infer those application invariants.

```python
from xair import check_call_argument, check_out_of_bounds

# Ask whether a call can receive the integer 1 at argument position 0.
canary = check_call_argument(graph, fn_id, call_id, 0, 1, tool="xair_scalar_check")
# Ask whether a load or store can use an index outside its fixed or supplied extent.
bounds = check_out_of_bounds(graph, fn_id, access_id, tool="xair_scalar_check")
```

Both queries return `sat`, `unsat`, or `unknown` with path or reason details.
An access query needs a scalar index and either a source graph bound or a
tracked pointer allocation extent. It checks the index after preceding
constraints. A `sat` result with user-supplied `fields` is conditional on
those field values and ownership declarations. Unresolved external effects
can still block a path. For an external call with an established argument
scope, pass `external_models={"name": {"effect": "havoc_arguments"}}`. This
clears tracked storage reachable from its pointer arguments and assigns a
symbolic integer return. The result records `external_models_used`; the
caller is responsible for the contract that the function has no effects
outside that argument scope. The built-in `memset` case handles a zero fill
of one complete opaque record. Other uses of an unknown record size remain
unsupported. Reading a pointer field after a bytewise zero fill remains
unknown until the target pointer representation is modeled.

## Interchange contract

The native `xair_program_export BINARY` command writes the same JSON envelope
to stdout. Open its output with Graph.load. The reader checks version, unique
string IDs and edge endpoints. IDs are local to an export and may change
after edits. Preserve unknown attributes when transforming a graph.

| Field | Meaning |
| --- | --- |
| version | Integer 1 |
| metadata | Source units, input hashes, flags, coverage and models, or native binary hash |
| nodes | Records with id and kind. Optional origin includes source file, byte offset, exclusive end, one-based line and byte column, or hexadecimal binary address |
| edges | Directed records with src, dst and kind. Arguments and operands use zero-based index |
| diagnostics | Parser messages, incomplete semantics and traversal limits |

Functions have names and symbols. Containment links functions to blocks and
parameters and blocks to operations. Source type nodes hold spelling, canonical
type and array dimensions. Native value nodes hold machine types and widths.
Source integer constants are JSON integers. Native constants are hex strings.
Use an arbitrary-precision reader. Source spelling and target layout details
are partial. Source nodes require no virtual addresses.

| Relations | Direction |
| --- | --- |
| contains, type, field | Parent to child, entity to type, aggregate to field |
| initializes, extent | Global initializer to destination, array count to allocated object |
| true, false, next, exceptional, guard | Block to successor or condition to guarded block |
| flow, argument, calls, return | Input to result, actual to call, call to function, value to return operation |
| allocate, read, write, release, escape, lifetime_start, lifetime_end, cleanup | Object or value to event |
| may_release, may_precede | Function to effect site with parameter index, or release site to reachable access for an object |
| may_return_alias, return_alias | Function to return site or actual argument to call, with parameter index |
| cfg, lowers_to | Function to compiler block, compiler element to normalized node |
| compiler_call, may_call, receiver | Compiler element to known definition, virtual or table call to candidate, receiver to call |
| field_layout, layout | Record to field layout, source field object to matching layout |
| points_to | Value to possible object at the use identified by at. Depth 1 reads an argument slot |
| may_assign_out, out_value | Function to out-parameter store, possible stored object to store |

Initializer flow edges record the block and the last evaluated node before
the local binding takes effect. Conditional result inputs identify their
predecessor block. Atomic operations retain the memory-order operand when
one exists. Initialization has no ordering operand.

Each explicit main-file global initializer has a `global_initializer` root
with a declaration-order index, its own blocks and a result-to-object
`flow` edge marked `global_initializer`. This records the expression and
its dependencies. The executor does not simulate cross-unit startup order.
With the updated LibTooling adapter, constant `offsetof` operations carry
the target byte offset. Ambiguous or dynamic offsets remain unresolved.
Enum references use Clang's evaluated constants and implicit increments.
Referenced header variables share a global object per declaration within
the translation unit. Its origin points to the first use in the main file.
`value_known=false` keeps external runtime values unspecified.

Native machine operands use indexed flow edges. ABI argument recovery is
outside this adapter. The native graph is an inspection view and omits parts
of the executable module. For native symbolic analysis, call
`xair_sym_check_invalid_access8` before a byte access to query whether the
current path permits an unmapped or disallowed address. Check both the returned
status and SAT result. Unknown is inconclusive.

## Coverage limits

The frontend handles main-file definitions, branches, loops, common switch
labels and fallthrough, nested direct labels, GNU statement expressions,
predefined function strings and array fields. A jump past an ordinary local
declaration introduces uninitialized storage on the jump path. Bypassed
nontrivial lifetimes are flagged. C++ support includes reference-valued
operator calls, available default arguments, base and delegating constructor
initializers and ordinary new/delete expressions.

- Standard scalar and array placement new preserve the supplied pointer.
  Fixed-arity custom placement calls retain the selected symbol, an abstract
  allocation size and ordered arguments. Array extents use element counts.
  A matching placement delete is recorded as a failure-only action. Within a
  try region, a throwing initializer can reach this action. Variadic or
  ambiguous placement signatures are flagged. Array cookies and partial
  array construction are outside the model.
- Conditional temporaries use saved branch selections for reverse-order
  cleanup. This includes short-circuit expressions and local reference
  extension. A graph traversal must respect the predecessor of the selection
  to distinguish feasible cleanup paths.
- Explicit throws use ordered handlers, unambiguous public bases, simple
  pointer conversions and catch-all fallback. Rethrows preserve known type
  alternatives. In a try region, potentially throwing calls and constructors
  have a normal continuation and an exceptional path. Unknown exception
  types use conservative handler alternatives with an escape when needed.
  The model does not simulate termination during unwinding, function try
  blocks, all template-dependent matches or interprocedural exception sets.

Template and virtual dispatch coverage remains partial.
Basic atomic init, load and store nodes record operations without
modeling thread interleavings. Review diagnostics,
unresolved nodes and incomplete functions. Absence of a diagnostic does not
guarantee full language coverage. Clang 12 on Windows can fail to dump dependent
C++ templates. Clang 21 on Linux also passed the included subset tests.

Pointer slots are distinct from the objects they reference. A direct or
indirect write to one known local slot replaces its points-to set. Ambiguous
writes merge possibilities. Fields and constant array indices have separate
slots. Unknown indices overlap all elements. Joins union possible targets
and loops iterate until stable. Summaries support direct out parameters and
one caller-memory dereference at offset zero for returns and releases.
Inspect `points_to` edges at a specific call or access, including casts on
actual arguments. Heap objects represent allocation sites. Byte-level
overlap, arbitrary chains of out parameters, and cross-call global state
remain partial. Guards describe immediate
branches only. Reachability does not prove path feasibility. An unknown call
may let arguments escape. Interpret inferred relationships as candidates.
Integer return queries do not validate memory safety.
