# Native source-state verifier

This optional C++17 library accepts a fixed problem from a client and checks candidate evidence separately. Its public interface is [C](include/xair_verify.h). It links the existing XAIR Symbolic library and Z3. The source path uses Clang or a normalized v1 source export. The other representations and binary lifter are unchanged.

## Verification strategy

See the [cross-frontend qualification results](qualification.md) for the native oracle, incremental refresh measurements and current limits.

See the [memory-effect results](memory-effects.md), [previous candidate-state benchmark](domains.md) and [original single-file and linked controls](prefix-coverage.md).

### Ordered candidate states

Use `--via` repeatedly or pass up to 256 ordered predicates in `xv_request.waypoints` with `waypoint_count`. Rebuild C clients and zero-initialize requests. Each predicate consumes a separate visit in the entry frame before its instruction executes. The target must occur on a later visit in that same execution. For example, this loop must first visit `point` with `n == 3`, later visit it with `total == 5`, then return 6.

```sh
build/verify/xair_check verify/tests/domains.c visit_states '$return' '$result' eq 6 \
  --via point n eq 3 --via point total eq 5 --witness 3
```

Replay checks the whole sequence. A proof excluding the target also excludes every sequence ending there. A failed proposal leaves the query open unless other evidence decides it. Waypoints do not compare two stored values across visits. Use `--and` for predicates on a single visit.

### Joint candidate states

Rebuild C clients and zero-initialize requests. The public request and result layouts changed. Supply up to 256 additional predicates in `xv_request.conditions` and set `condition_count`. Each predicate must resolve to the same instruction as the primary target. All share the same before/after phase and must hold on the same visit. This interface accepts comparisons to constant values. It does not combine different visits, memory-effect queries or arbitrary expressions.

```sh
build/verify/xair_check verify/tests/domains.c pair_sum '$return' '$result' eq 7 \
  --and '$return' a eq 3 --and '$return' b eq 4
```

The scalar solver and Horn relations use compatible scalar conditions together. Additional pointer conditions are checked during replay. An exclusion of the primary predicate alone also excludes the conjunction. Cache entries include each condition. The result field `ownership_candidates` lists input aliases observed at attempted ownership transfers in unresolved queries. Confirm the caller contract before using `--owned`. A matching pointer alone cannot establish ownership.

### How verification uses summaries

The [summary compiler](summary.hpp) orders reachable instructions in acyclic helpers and checks that every read has a definition on every incoming path. Integer summaries merge live values under branch conditions and guard arithmetic validity by the path that executes the operation. Multiple returns and nested scalar calls are supported. Memory helpers preserve branch edges, aliasing and ordered effects. Every return resumes at the same caller continuation. Unsupported cases use bounded expansion or replay.

An acyclic memory helper may call another summarized helper, including a void function. Each helper reuses its own private frame across calls. Ordered writes still reach the caller's cells. Two non-null pointers can be compared by their captured selectors when both selectors use the same one-to-one mapping to live objects. Different orderings, repeated objects and uncertain lifetimes fall back to ordinary partitioning or an unknown result.

The [tail-call transform](tail.hpp) combines supported groups of directly or mutually recursive integer helpers into a loop below the queried frame. Each internal call must directly return its callee's result. Actual arguments are captured before resetting the destination frame. The solver checks the resulting loop without an unrolling cutoff. An exclusion concerns reaching the requested state. It does not prove termination. Recursive heap effects and arbitrary non-tail recursion remain outside this transform.

Direct recursive calls use the original pointer signature below the heap entry and share its storage. The [memory recurrence matcher](recurrence.hpp) recognizes a restricted unsigned update. A helper with a zero-count exit, one self call on the same pointer with count decremented by one, and one constant addition or subtraction through that pointer can combine the updates modulo the word width. This preserves the zero-count path without touching storage. The summary is used below the entry, so it preserves the observable outer instruction numbers.

For other pointer helpers the solver expands up to three simultaneous frames per recursive helper. It leaves deeper paths open unless the caller constraints rule them out. Recursive bodies containing indirect calls or unsupported instructions fall back to replay and entry-only reasoning. Replay can go deeper within the machine's step and storage budgets. General inductive summaries for recursive heap effects remain open.

For small non-null object sets the verifier can guard each scalar access by its selector. Other cases retain explicit partitions. Replay can try one live link or one live root independently, respecting caller ranges. Unsigned strided intervals narrow array choices. A worklist with widening proposes scalar loop bounds, which must pass induction checks. Within one heap query, contradictory sets of SMT assertions may be reused after a separate solver recheck. An incomplete set of partitions cannot establish exclusion.

Source import recognizes Clang builtins for `strchr`, `strrchr`, `strcat` and `strncpy` without local definitions. Replay checks termination for searches and concatenation. Bounded copies stop reading at a terminator and pad the remaining bytes with zero. Copies and concatenation between pointers to the same object remain unsupported. A C return expression that directly yields a string literal cannot satisfy a null-result predicate at that site.

The byte transfer contracts require live, sufficiently large ranges. `memcpy` requires disjoint ranges. `memmove` snapshots the source before writing. Proof support for unexpanded transfers currently requires a known length up to 64 bytes and byte storage. Caller release requires a live, owned allocation base. Unsupported operations can still yield a replayed witness on another path.

Use `--allocators` to supply default library allocator models for unresolved calls. Use `--allocator-contracts` only when the six recognized Little CMS allocation functions follow the default contracts even if linked definitions exist. This deliberately bypasses custom allocator implementations and their side effects. The option implies `--allocators`. The listing shows the ABI, selected models and callees. The ABI and model version contribute to the cache scope. Rebuild snapshots to change the selection.

With tests enabled, CMake looks for a standalone `cbmc` executable. Set `XAIR_CBMC_EXECUTABLE` to its path if needed. The optional `xair_verify_cbmc_contracts` test checks the same alias, restored-write and offset properties as the native tests with unwinding assertions enabled. An incomplete unwind is a failed comparison. The regular suite also compares replay with compiled C on the finite test inputs.

## Build and try it

Install SQLite 3 development files alongside the dependencies below. The verifier uses SQLite for indexed source snapshots. See the [full benchmark](benchmark.md) for the population, failures and memory costs.

Use the top-level build with LLVM and Clang 21.1 development files, RapidJSON headers, and the normal XAIR dependencies. The tested target is little-endian x86-64 Ubuntu under WSL with GCC or Clang and Z3 5.0.0. Integer replay uses the compiler's 128-bit integer extension. Set XAIR_VERIFY_JSON to the directory containing rapidjson/document.h when it is outside the include search path.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DXAIR_BUILD_ALL=ON -DXAIR_BUILD_CLANG_CFG=ON -DXAIR_BUILD_VERIFY=ON -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
v=build/verify/xair_check
f=verify/tests/sample.c
"$v" "$f" loop --list
"$v" "$f" loop done x eq 42 --witness 7
"$v" "$f" loop done x eq 43 --cases 1 --repeat 2
"$v" "$f" loop done x eq 43 --replay
"$v" "$f" bounded head x gt 5 --invariant head x le 5
"$v" "$f" twice '$return' '$result' eq 120 --input n 60 60 --repeat 2
"$v" verify/tests/clang_input.c cross '$return' '$result' eq 21 --file verify/tests/clang_other.c --witness 7
"$v" verify/tests/graph.json loop e8ab9fc68fc1b19e7d88.9 x eq 6 --graph --input n 0 1
```

The CLI exits 0 for either definite verdict and 2 for unknown or an error. Read the verdict itself. Use --list for the entry's slots, instruction indices and labels. Select an operation by label, saved ID or #index. $return requires one return operation. $result selects its operand. Queries observe the entry frame before the operation by default. Use --after for the post-state. Repeat --input for inclusive **raw bit-pattern** bounds on separate scalar parameters. The comparison uses the slot's signedness. All CLI numbers are decimal unsigned patterns. Omitted ranges span the type. Repeat --flag to supply shared compiler arguments.

For embedding, link the in-tree CMake target XAIR::verify. Zero-initialize xv_config and xv_request. Open a session per immutable entry and source snapshot. Handle a null session as unknown with the supplied diagnostic. Call xair_verify_check repeatedly on one thread, copy any output arrays or strings before the next query, then call xair_verify_close. Reopen after source changes. See [the API tests](tests/test.cpp) and [C caller](tests/reference.c).

## What a result means

- **Reachable** requires concrete execution to the requested state. Supply one --witness per input in parameter order and optionally repeat --pc for the exact outer-frame trace through the hit. The verifier checks all branches and nested calls. Supplied evidence cannot change input bounds.
- **Unreachable** requires a full straight-line XAIR Symbolic UNSAT result, a checked inductive proof, or complete finite enumeration with no missing cases. A supplied --invariant applies before its operation. Repeat it to form conjunctions or annotate multiple cut points. Checking uses SMT for initiation, preservation and target exclusion without running Spacer.
- **Unknown** covers missing semantics, failed checks, exhausted resources and unresolved searches. Proposal status is independent. For example, changing the bound on x in the invariant above to 4 produces a rejected proposal and unknown verdict. Resubmit without evidence to request automatic search.
- Missing evidence enables local solving, then Spacer where applicable, then bounded replay. Live values and initialization tags cross Horn region boundaries. Derivable candidates require replay. A separate SMT check validates Spacer covers against the encoded transitions. Unsupported or undefined behavior cannot justify an exclusion. --replay disables automatic solvers. The proof field may contain a diagnostic summary, a checked invariant or a witness record. It is not a portable standalone proof for every backend.

## Caller memory at normal return

See the [effects baseline](effects.md), [memory model benchmark](model-coverage.md) and [evaluation order and heap benchmark](order-coverage.md) for the return queries and three effect queries.

```sh
v=build/verify/xair_check
"$v" verify/tests/effects.c restore_value '$exit' '$written' eq 1 --heap 1
"$v" verify/tests/effects.c restore_value '$exit' '$changed' eq 1 --heap 1
"$v" verify/tests/effects.c fail '$return' '$result' eq 1 --input '$alloc_fail' 1 1
```

Use `$exit` as the C API location and `$written`, `$changed` or `$released` as its slot. Compare with 0 or 1 using EQ or NE. The query ranges over all normal returns of the entry. Leave `after` clear. Supply `heap_objects` for pointer inputs and `buffer_elements` for buffers. A modeled mutable global also suffices for write and change queries. A missing object domain gives unknown.

`$written` asks whether a store to modeled caller storage occurred during the execution, including stores in callees. `$changed` compares final contents with their original bit patterns or pointer identities. Writing the same value or restoring the original counts only for `$written`. Input construction, by-value arguments, scratch variables and new private allocations are excluded. The model does not track arbitrary global mutations or I/O. Pointer and floating field changes can require concrete replay. Unresolved paths do not establish exclusion.

By default `$released` assumes input pool roots are individually freeable allocations. Other queries leave caller ownership unspecified. A successful free or realloc of a caller allocation counts as release. Null and private allocations do not count. Release invalidates the object and its modeled fields. Repeated and interior frees stop replay. An ownership candidate such as `p[1].next` names a pool field that selected the same allocation. Only entry parameters can be passed to `--owned`.

For C, the source lifter independently checks whether all paths preserve the initial false release or caller-write flag. It follows direct definitions and checks both sides of branches. A constant integer argument can rule out a leading guard when its parameter is unchanged and no jump can enter the guarded block. The recursion check distinguishes calls with and without that proof. System POSIX mutex lock, unlock and destroy calls preserve the release flag but may write to the mutex.

Stores through unknown aliases block the write proof. Unresolved calls outside recognized contracts block both proofs. This check includes source statements that partial value lowering could not translate. If successful it can exclude a positive effect query without proving termination or constructing a heap. Trusted native snapshots retain the check result and include it in the cache identity. Rebuild existing snapshots to enable the checks.

Replay supports the first element of indexed records where the layout and offset can be verified. A full-size `memset` of a modeled record invalidates its field values. Subsequent reads require defining stores and a change query can remain unknown. Dynamic byte allocations retain byte semantics. Replay also tries circular sentinel lists, terminated byte arrays and cursor/capacity pairs. These inputs can only produce witnesses.

`--owned p` selects just the allocation passed through entry parameter `p` under every query, including `$released`. A null selection grants no ownership. Aliases of that root share its lifetime. The verifier can resize scalar input buffers, preserving the defined prefix on success and the original object on failure. Other caller roots cannot be freed under this contract. Rebuild C clients with the updated header and zero-initialize `xv_config` before setting the optional `owned_parameter` field.

## Arrays, library calls and allocation

The importer preserves ordinary string literals and up to 4,096 elements of a constant-initialized, nonvolatile, read-only integer array with a visible definition. Missing constant definitions and writes into immutable data remain unsupported. Ambiguous comparisons of separately emitted string literals can stop replay.

Use `--initial-globals` only when integer globals and static locals start at their constant initializer or static zero state. Each execution shares one cell or array per declaration across calls. A later execution starts fresh. Writes can contribute to `$written` and `$changed`. Prior invocations, thread-local storage and arbitrary external state are outside this contract.

For a C function called with arbitrary prior state, `--global-inputs` exposes supported mutable integer globals as additional witness values. An explicit `--state=NAME=BITS` binding takes precedence. Replay shares the cells across calls. A positive result can depend on a state that program startup never creates. Inspect the listing for state inputs and callback choices. A nonzero selector for an `@callback-zero` input supplies a matching callback that returns zero or void without modifying storage. This is one concrete callback choice. It cannot establish exclusion for all callbacks.

The source flag `--observer=NAME` is a caller-specified contract for an unresolved void function. Replay evaluates the arguments and assumes the call returns normally without changing modeled state. Use this only when the application guarantees those semantics. The contract affects snapshot identity and is disabled by default.

Replay supports floating-point constant arrays and immutable tables of up to 256 character-string literals or nulls. C++ support includes scalar list initialization, default argument expressions, local references to supported scalar objects and C++17 right-before-left assignment ordering within the supported subset.

For example, use `xair_graph lift main.c project.xvi --partial --allocators --unit=helpers.c --global-inputs`. Repeat `--unit` for additional definitions compiled with the same flags. Only the primary file supplies benchmark entries. With `xair_check`, use `--file helpers.c` for additional source files.

Partial C lifting can retain a return expression when the body fails to lower. Only a contradiction at that return can decide a query from this summary. Specify the return instruction explicitly for a function with multiple returns. A matching constant alone leaves reachability unknown. Regenerate older snapshots to include these annotations.

For a single C translation unit, `--state=external_count=41` gives an externally declared integer without a definition an initial bit pattern. Supply unsigned decimal bits within the declared width. Writes update the same storage in subsequent calls. Use one flag per symbol. An unresolved external has no implicit zero binding. Like other source flags, these options are fixed when a snapshot is lifted.

Use `--partial --typed-buffers` when a byte pointer actually denotes aligned scalar storage. One unambiguous direct cast determines the element type for the entry heap. The buffer length counts elements of the recovered type, and compatible parameters can share a pool. This assumption changes the input domain. It does not guarantee non-null pointers. To constrain an individual selector, use `--input p.ref 1 2` with `--heap 2`. The separate `xair_graph source-nonnull` experiment uses two objects per type, eight elements each, and excludes null for every direct pointer parameter. Links inside objects remain nullable.

In partial mode a stored conversion from const void pointer to a typed pointer retains a read-only restriction through offsets and record fields. Writes or releases through that view stop replay. The verifier can group non-null choices until object identity matters. If a call graph exceeds expansion limits, a second pass can search the entry with calls blocked. Only a replayed positive witness can be accepted from that fallback.

Use `--callback=visit_value=set_value` to bind a stable external function-pointer variable to a unique, signature-compatible definition in the same translation unit. The verifier executes the target body and observes its memory effects. Missing or incompatible targets leave the affected paths unresolved. Both options are source flags stored during lifting. Select ownership when opening the source or snapshot.

```sh
"$v" verify/tests/effects.c global_steps '$return' '$result' eq 42 --initial-globals
"$v" verify/tests/effects.c external_steps '$return' '$result' eq 42 --state=external_count=41
"$v" verify/tests/effects.c typed_words '$return' '$result' eq 42 --partial --typed-buffers --heap 1 --buffer 2
"$v" verify/tests/effects.c callback_write '$exit' '$changed' eq 1 --heap 1 --callback=visit_value=set_value
"$v" verify/tests/effects.c release_alias '$exit' '$released' eq 1 --heap 2 --owned p --partial
```

Fixed numeric array fields support up to 64 elements, or 128 in partial mode. Each caller object consumes one input per numeric element. If a partial heap still exceeds 512 words after packing links, XAIR may defer whole numeric fields longer than 64 elements. The ABI lists these as `:deferred-array`. Accessing an omitted field stops that path. A fully defined zero-filled allocation can acquire a record layout. Partial byte fills and byte access after fields materialize remain unsupported. In partial mode a character pointer can recover a compatible typed view. An immediate read through a cast may discard const qualification without granting write access.

Heap pointer tables and fixed arrays of pointers use independent selectors per element. Entries can be null or share a pointee. Building the initial table does not count as a caller write. In partial mode a single consistent cast after loading a `void *` field can select a backing type, recorded as `:field-view` in the ABI. Results depend on that layout. A conflicting cast leaves the field opaque.

When the flat heap and trailing state would exceed 512 input words, `:packed-links-v1` groups up to seven nested data links into one word. For `N` objects per type, link `k` is `(word / (N+1)^k) % (N+1)`, starting at zero. The listing shows the divisor and range. Parameters and callback selectors remain separate. Replay can change one link without disturbing its neighbors. Symbolic memory specialization stops at packed links. If the packed inputs still exceed the limit, import fails.

In partial C mode, XAIR collects callbacks from field and array assignments, direct call arguments and global record initializers. It follows matching declarations across the supplied files. Entry calls and forwarded parameters can select non-leaf functions. Nested candidates are limited to small functions with stores or deallocation. Up to 16 candidates with matching canonical signatures are retained. A callback union may use one arm per closure. A positive result replays the selected body. This shows what a caller can supply and does not establish which function a particular application installed. Explicit callback-output mode keeps its original selector map.

When indexing a compatible record pool, the final selector can arrange the existing objects in a contiguous array. Mixing that selection with separate roots from the same pool stops replay. One-past pointers may be compared but cannot be read. A void pointer used as an integer tag can select the opaque token `(void*)1`. Replay never substitutes an object address for a numeric tag.

With `--global-inputs`, taking the address of a small mutable global record can expose its flat integer fields even if a callee only forwards the pointer. Callback fields in global records can select matching source functions after null and the zero-returning function. An `@environment:` input supplies either an absent variable or the string `"1"`. Replay never reads the host environment. The unsigned scanner accepts bounded decimal digits with a literal `%u` format and optional literal suffix. For release queries an opaque owned POSIX mutex can be supplied initialized, unlocked and without waiters. A successful destroy ends that mutex lifetime. Only a subsequent release of the allocation counts as a free. These restricted input models support concrete witnesses and do not establish exclusions through enumeration.

For a whole-array `memcpy`, a matching scalar pointer can select a declared array member of a record as its backing storage. The listing marks this choice with `:member-alias`. Standalone scalar buffers keep the requested extent. Replay checks overlap and refuses to release an interior member. A recovered pointer table must match the declared element pointer type.

In partial heap mode, inline character arrays of 129 to 4096 bytes retain their full storage. Only the prefix selected by `--buffer` has initial input values. A read of an unwritten byte beyond that prefix stops the path. The verifier does not assume a trailing zero. The `:bounded-chars-v1` marker disables scalar solving and exclusions based on exhaustive input enumeration for that heap.

Partial C lifting supports checked jumps between compatible scopes, local fixed two-dimensional arrays with separate row bounds, and copies of supported scalar record fields into locals. Jumps across an unmodeled lifetime, reads of uninitialized fields and record field accesses at nonzero offsets can still stop a path. Direct `snprintf` uses the same bounded conversion checks as `vsnprintf`.

For eligible C callback inputs, a nonzero heap selector can denote a concrete function returning zero, a null pointer or void. The optional `--partial --callback-outputs` mode gives selector 2 a specific implementation. It stores one zero byte through the last eligible buffer parameter if its value is non-null, then returns as above. Eligible parameters point to unqualified void, character or ordinary unsigned integer types. The store uses the usual lifetime, bounds and write checks. Results that execute it report the callback write. This is a conditional witness for a caller-supplied function. It says nothing about the behavior of a particular external library implementation. Bind known callbacks explicitly or use their source when checking a specific application.

With `--partial --global-inputs`, supported mutable pointer globals have an extra selector. Zero supplies a null initial pointer. For a record's pointer array, selector 1 can reuse a direct record address from its static initializer. The listing identifies these choices with `@record-link`. Two slots selecting the same target share its mutable fields. Eligible callback fields can select the same zero-returning function as heap selector 1. An unbound nonzero address stops that path. These alternatives can produce witnesses and do not exhaust all possible global states. Explicit callback bindings and allocator hooks retain their own contracts. A failed probe, including a comparison-guided retry, never establishes an exclusion.

Partial C lifting resolves immutable integer arrays across units when a single compatible definition provides the missing bound. It can also resolve two-dimensional local static function tables when the only use is a checked subscript read. Calls through the selected entry execute the actual function body. Mutable or escaping tables remain unsupported. For supported read-only helpers comparing two identical literals, replay checks that pooling the literals and keeping them separate yield the same scalar result.

On systems using glibc, the C lifter recognizes the header expansion of `isdigit` and preserves the implementation's mask. Other character classes and locale-dependent case mappings remain unsupported. The case conversion model handles EOF and NUL.

The C global input model also accepts scalar floating-point state, fixed numeric arrays up to 64 elements and accessed fields of supported mutable records. Each element has an input. Addressing a record through a helper shares the same cells as direct field access. The finite memory solver can track integer globals and pointer tables across supported helper calls. It checks changes against the original pointee identities. A write followed by a restore satisfies `$written` and leaves `$changed` false.

In partial mode, an address such as `&owner->part` retains its path within the owning record. Field reads and writes through a helper reach that subobject. Ambiguous parent and child pointer comparisons, raw byte access to a subrecord and attempts to free interior pointers remain unresolved. Zeroing a fully modeled record uses the same zero representations as the allocation model.

### Variadic C helpers

Partial lifting specializes directly called C definitions on the promoted argument types. The supported local array form of `va_list` tracks start, copy, consumption and end. A mismatched or exhausted argument stops that path. Passing a list through arbitrary helpers and variadic entry points remain unsupported.

Replay interprets a bounded subset of `vsnprintf` with an ASCII format and up to 4,096 output bytes. It supports strings, characters, decimal and hexadecimal integers, octal, literal percent, decimal widths, string precision and fixed decimal `%f` for finite doubles in the C locale with round-to-nearest. It checks argument types, rejects overlapping buffers and tracks actual destination writes, including the terminator on truncation. A zero capacity writes nothing. Unsupported conversions stay unknown.

The verifier recognizes Clang builtins for bounded byte operations, strlen, strcpy, memchr and comparisons against zero using memcmp, strcmp and strncmp. The comparison models supply only the specified sign. Dynamic library operations generally require concrete replay.

The standard allocation model covers malloc, calloc, realloc and free. In a closure with an allocation, the last input is `$alloc_fail`. Bit zero requests failure of the first allocation, bit one the second and so on. Set the mask to zero to test successful allocations within the model. The 32 decisions are shared across calls in execution order. Failure of realloc leaves its input live. Replay tracks defined bytes, bounds and lifetime. Successful allocations are bounded to 4,096 bytes each. A successful record resize retires the old fields. Their byte offsets are unavailable, so reads of preserved contents remain unresolved until overwritten. Zero-sized requests, releasing arbitrary caller storage and mixing allocated record fields with byte access remain outside the model.

Only pass `--allocators` during import or lifting when the default xmlMalloc, xmlMallocAtomic, xmlRealloc, xmlFree and Little CMS memory hooks are appropriate. It is an explicit assumption that these hooks implement standard allocation, zeroing or duplication without other observable effects. This option does not model installed replacement callbacks or context-specific policies. C API callers pass this option in the source flags. Snapshots retain the assumption in their ABI and cache scope.

## Scope and limits

See the [path and buffer coverage report](paths.md) for the previous results. Rebuild clients and zero-initialize `xv_config` after the addition of `buffer_elements`.

```sh
v=build/verify/xair_check
g=build/verify/xair_graph
"$v" verify/tests/paths.c branch_write '$return' '$result' eq 42 \
  --heap 1 --buffer 4 --input p.ref 1 1 --cases 1
"$v" verify/tests/paths.c identity --list --heap 2
"$v" verify/tests/paths.c identity '$return' '$result' ne 0 --heap 2
"$g" lift verify/tests/paths.c /tmp/paths.xvi --partial
"$v" /tmp/paths.xvi guarded '#3' '$result' eq 42 --graph
```

- `--partial` is an opt-in source import flag. Pass it in `xv_config.flags` or when lifting the snapshot. A failed statement ends the affected path at an unsupported instruction. A different path may still yield a replayed witness. Strict import remains the default. Always inspect the listing for the chosen mode before saving query locations.
- `--heap N --buffer K` provides 1 through 255 objects per type and 1 through 64 elements per scalar object. The 512-input budget still applies. C callers set `heap_objects` and `buffer_elements`. Use the listing for names such as `p[1][2]`, element two of object one. Larger selector intervals split in halves on demand. Replay can propose finite chains and trace a failed null access back to an input selector. It respects supplied ranges. Eligible direct tail calls below the entry reuse private frames when no local address can escape. The step and storage budgets still apply.
- For a pointer-valued slot, `eq 0` and `ne 0` check nullness. A nonzero comparison value names a backing object from the listing's `choose` line. It tests storage identity, including offsets into the same array. These IDs are local to the session layout. Input selectors are separate, numbered 0 through N within each type. Pointer ordering queries are rejected.
- Partial heap mode can represent opaque pointers for null and identity tests. If a void parameter is directly recovered as a single modeled type, the listing's ABI line records the chosen backing type. Ambiguous handles remain opaque. Opaque contents are unavailable. A field has its own storage identity.
- Integer switches support grouped cases, fallthrough, default, break and loop continue. Case ranges, nested case labels inside other statements and unscoped switch declarations remain unsupported. Symbolic memory branches use guarded paths with at most 64 branch decisions per path and 4,096 total partition visits. Repeated memory regions and unresolved paths can yield unknown.
- Short constant-size `memmove` and `memset` calls expand into byte operations. Replay also models bounded dynamic sizes, `memcpy` and `strlen` on supported storage. Overlapping `memcpy`, out-of-bounds operations and unterminated strings stop replay. Unmodeled external calls have no assumed return value or memory effects.

See [typed source verification and benchmarks](types.md) for the new `.xvi` format, floating-point queries, enums and the finite input heap. Rebuild C clients and zero-initialize `xv_config` because it now includes `heap_objects`.

`xair_graph lift file.c file.xvi` stores Clang layouts and independently loadable entry closures. Open an entry with `xair_check file.xvi ENTRY --list --graph --heap 2`. The optional heap gives typed pointer inputs independent selectors for null and shared objects. Exclusions apply only to the selected pool size and types.

### Records and aliasing

See the [field-sensitive benchmark](fields.md) for the default and conditional sweeps. The graph benchmark driver uses source-objects for the conditional sweep.

Direct Clang import uses a separate cell per supported leaf of each local C structure or trivial, standard-layout C++ aggregate. Keys include the record type, size, byte offset, declared field type and nested path. Direct member access, a pointer to the same member, and an access through a helper share that cell. Local pointer members and bounded one-dimensional integer array members are supported. A pointer to a dead object or expired field cannot establish a verdict. Unions, bit-fields, overlapping fields, unsupported packing, whole-record copies, arbitrary reinterpretation and nontrivial C++ lifetimes remain unsupported. The saved v1 graphs lack reliable ABI field offsets. Their declaration offsets refer to text in a source file. This implementation leaves v1 field accesses unsupported.

Entry pointer arguments still yield unknown by default. With **--objects** each supported record pointer denotes a separate live, nonnull object. Referenced integer fields become scalar inputs. Modeled pointer fields start null. Use **--alias right left** to make right and left refer to one object instead. This enables object binding and uses the owner's field names. Alias chains, unsupported pointer parameters and recursive calls back into a bound entry are rejected. These assumptions change the query domain. An exclusion under this model says nothing about omitted initial states.

```sh
v=build/verify/xair_check
f=verify/tests/records.c
"$v" "$f" bound --list --objects
"$v" "$f" bound '$return' '$result' eq 14 --objects --input n 7 7 --input right.x 9 9
"$v" "$f" bound '$return' '$result' eq 14 --alias right left --input n 7 7
```

The first check excludes 14 because writing 7 through left leaves right.x at 9. The alias check replays a witness for 14 because both reads see 7. Use the listing for input order and the current scope for persisted evidence. In C, rebuild clients with the extended zero-initialized xv_config and use distinct_objects, aliases and alias_count. The object binding prologue runs before the original entry PC. The original operation numbers remain stable within the same lowered function.

### Remaining limits

The C++ frontend handles a direct integer throw at the end of a try block,
optionally guarded by a simple `if`. It can end the lifetimes of initialized
automatic integer locals before entering the first matching by-value handler
or catch-all. It rejects unmatched throws, reference catches, destructor
cleanup and propagation through calls. In partial mode, a path that invokes
an unresolved external or virtual method can remain unknown while an
independent path still returns a replayable result.

The semantics cover a sequential, fixed-width integer subset, local objects and arrays, casts and promotions, byte views on little-endian integers, branches, loops, direct calls and selected resolved function pointers. A signed overflow encountered during replay stops that execution. Direct Clang and typed snapshots also support scalar IEEE binary32 and binary64 and selected enum types. Conservative rejection includes ambiguous symbols, many global and external effects, nontrivial C++ lifetime behavior and unsupported evaluation orders. Use trusted normalized graphs matching this ABI and trusted project build inputs. Treat verdicts as scoped to the selected frontend's lowered semantics.

Direct import accepts up to 128 translation units sharing flags, 32 MiB of main files and 512 MiB of accounted AST storage. Lowering follows reachable dependencies. ASTs coexist during import. The default 64 MiB IR estimate is checked after lowering. These checks do not cap transient parsing memory. Supply flags explicitly.

The v1 importer streams each node and edge into a temporary SQLite database. For repeated queries, build a persistent snapshot once. Pass the resulting .xvg file with --graph or set graph_json in the C configuration. Each read uses a 4 MiB SQLite page cache target, loads metadata and fetches incident edges and records for the requested closure. The decoded closure and large individual records can exceed the page cache. Treat snapshots as immutable and trusted. Repack to a new filename when exports change. Raw JSON mode rebuilds the temporary index on every open.

```sh
build/verify/xair_graph pack verify/tests/graph.json loop.xvg
build/verify/xair_check loop.xvg loop e8ab9fc68fc1b19e7d88.9 x eq 6 --graph --input n 0 1
build/verify/xair_graph bench loop.xvg
build/verify/xair_graph source verify/tests/clang_cpp.cpp -std=c++17
```

Horn search expands direct calls up to 64 levels, 16,384 instructions and 4,096 slots. Straight-line pointer regions can share scalar cells across aliases and direct calls. Symbolic array indices require a proven unsigned upper bound from the input domain or a bit mask and at most 64 elements. Unsupported aliasing, unresolved heap partitions and indirect calls can fall back to replay. The direct Clang path additionally handles unambiguous instantiated function templates, static methods, simple integer references and nonescaping trivial local aggregates with integer fields. Object layout, virtual dispatch and nontrivial destructors remain outside this subset.

For unsigned single-input functions the [recurrence checker](recurrence.hpp) recognizes a constant zero case and a single recursive step `a*f(n-1)+b` with constant coefficients. It checks both arms and composes powers of the affine update modulo the result width for nested calls in Horn search and larger replay inputs. The entry frame retains its observable operations. Other recursion retains exact-input memoization and depth limits. Replay caps depth at 128, frame accounting at 16 MiB and the outer trace at 65,536 operations. Default query limits are 3,000 ms, 1,000,000 replay steps and 256 enumeration cases. --timeout, --steps and --cases control these separately. Solver witnesses and cache checks are additional replay attempts.

A process allows four concurrent solver calls through the API. The local symbolic context has a 256 MiB budget. Horn search limits relations, terms, time and solver work. There is no hard in-process Z3 memory cap. Linux --isolate puts import and all repeats in one worker with a 2 GiB address-space limit and a 30-second alarm. Timeouts within the library are cooperative. A worker killed by the supervisor gives no definite result for the unfinished query.

## Repeated queries

### Incremental typed snapshots

```sh
g=build/verify/xair_graph
"$g" lift main.c project.xvi --partial --unit=helpers.c
"$g" bench-heap project.xvi
# After editing a source file or header, repeat the original build arguments.
"$g" refresh main.c project.xvi --partial --unit=helpers.c
"$g" bench-delta project.xvi
```

Refresh requires a typed snapshot created with source identity metadata. Rebuild older snapshots once. The canonical primary file must match. Pass the entire helper list and all flags on every refresh.

Clang preprocesses the primary file and helpers to resolve the current include tree. A SHA-256 fingerprint covers source and header contents, include resolution, flags, working directory and tool identity. When the fingerprint and stored rows still match, refresh skips AST construction and lowering. Time-dependent macros, embedded resources and oversized inputs disable reuse. Use a stable source checkout during refresh.

On a miss the lifter reparses the group and compares each serialized entry with its previous closure, including referenced helpers and import diagnostics. It rewrites only changed entries, adds new ones and deletes removed ones in one SQLite transaction. Parse or transaction failure preserves the previous revision. Individual lowering failures become diagnostic rows.

Refresh prints tab-separated change kinds and names. Delete results for removed names. `bench-delta` reruns the first-return heap query on added and modified names from the last successful refresh. Consume the delta before refreshing again. Recheck everything if the verifier, query, contract or resource policy changes. A delta tracks the lifted representation and does not identify every textual change. Use separate snapshots for separate configurations. Existing sessions keep their previous program until reopened.

### C and C++ clients

Link `XAIR::verify` in the build tree or use `find_package(XAIRVerify 0.3 CONFIG REQUIRED)` with the [installed package](../docs/building.md). The [C header](include/xair_verify.h) exposes `xair_verify_v1()` for version and structure size negotiation. Check for a null table before calling through it. Zero-initialize configurations and requests. A zero return from `api->check` indicates an invalid or failed API call. A successful call can produce `XV_UNKNOWN`. The session owns the C result pointers until the next check or close. Existing direct functions remain available.

The [C++17 wrapper](include/xair_verify.hpp) manages session lifetime and copies results, including trace and witness storage. Use one thread per session. The [C client](tests/client.c) and [C++ qualification test](tests/qualification.cpp) show both APIs in use.

### Query cache

The session retains up to 4,096 pure value summaries and 16 checked exclusions. A private --cache directory stores records up to 256 KiB each. Manage overall disk usage externally. SHA-256 covers the semantic version, ABI and all lowered dependencies including callee bodies. The query key also includes position, operand, comparison and all input ranges. A changed helper invalidates the caller when reopened. Disk witnesses are replayed and user invariants are checked again. Other disk exclusions are audit records only. Supplied evidence always receives its own check. Pure summaries and fast exclusion reuse are session-local.

## Earlier measurements at 4f5af5b

Release build under WSL. All 35 integrated tests passed. The new API suite compared every byte input with a separately compiled C loop and checked a wrong result for each. Tests also cover later loop visits, malformed traces, invalid invariants, C and C++ inputs, helper changes and corrupt witness records. A separate Clang 21 ASan/UBSan build of the verifier passed the API suite.

The table uses the commands above with --repeat 21. Each row starts with a fresh process. Times are microseconds inside the API, excluding import. The median and nearest-rank p95 use the next 20 queries. Isolated repeats share a single Linux child. Sub-microsecond times round down to zero.

| Query | First | Warm median / p95 | Isolated first | Isolated warm median / p95 |
|---|---:|---:|---:|---:|
| Loop 43, Spacer and checked exclusion reuse | 33088 | <1 / 2 | 31533 | <1 / 2 |
| Loop 43, exhaustive replay | 2460 | 2460 / 2734 | 2570 | 2464 / 2780 |
| Supplied bound 5, rechecked each time | 11195 | 8820 / 9156 | 10619 | 8579 / 8910 |
| sum returns 520000, XAIR Symbolic | 6898 | 612 / 714 | 6791 | 613 / 903 |
| twice(60), pure recursion | 104 | 2 / 4 | 106 | 2 / 3 |

The isolated and in-process scalar medians were close on this machine. These are serial measurements. They do not establish a parallel throughput advantage. The verifier keeps in-process execution as the default.

Selected v1 exports in D:\Datasets\XAIR-test-rep were checked in separate processes with a warm filesystem. Wall time and peak RSS from GNU time include import. Each definite query lowered one function. Use --graph and $return / $result unless an operation is specified.

| Export and entry | Predicate and input range | Result | Wall ms | Peak KiB |
|---|---|---|---:|---:|
| zlib/input/project.json gz_intmax | == 2147483647 | reachable | 150 | 124648 |
| libxml2/input/uri.json is_hex #8 | == 1, c 0–47 | unreachable | 130 | 144028 |
| libxml2/input/uri.json is_hex #8 | == 1, c 48–57 | reachable | 110 | 140684 |
| libxml2/input/chvalid.json xmlIsChar | == 0, ch 32–126 | unreachable | 180 | 175364 |
| libxml2/input/dict.json xmlDictCombineHash | == 0 | unreachable | 30 | 111804 |
| libxml2/input/encoding.json xmlEncConvertError | == 0, code 0–255 | reachable | 50 | 120748 |
| lcms/input/cmsalpha.json FormatterPos #15 | == 5, frm 0–255 | unreachable | 120 | 152832 |
| libxml2/input/parser.json xmlCtxtUseOptions | == 0 | unknown, storage | 190 | 150696 |
| tinyxml2/input/project.json 8ccb6a5adfd75aa5e831.2779 | == 1 | unknown, method | 30 | 80512 |

Replay agreed on the six finite examples checked separately. The hash example used a checked Spacer exclusion. The examples are selected functional checks and cannot estimate whole-project coverage or accuracy.
