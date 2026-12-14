"""Flow-sensitive may-alias and release summaries for source graphs."""
from collections import defaultdict, deque


MODELS = {"malloc": {"allocate": 0}, "free": {"release": 0}}
CONTROL = ("true", "false", "next", "exceptional")
EMPTY = frozenset()


def _cells(targets, offset=0):
    """Translate pointer targets to storage keys, distinct from value IDs.

    &p addresses the local variable, not the object represented by an incoming
    parameter p. A second nonzero offset widens to an unknown element so that
    repeated indexing in a loop cannot construct an infinite abstract domain.
    """
    cells = set()
    for target in targets:
        if isinstance(target, str):
            cells.add(("element", target, offset))
        elif target[0] == "address":
            cells.add(target[1])
        else:
            _, base, index = target
            cells.add(("element", base, index if offset == 0 else offset if index == 0 else None))
    return cells


def _load(state, cells):
    values = set()
    for cell in cells:
        values.update(state.get(cell, EMPTY))
        if isinstance(cell, tuple) and cell[0] == "element":
            if cell[2] is None:
                for key, items in state.items():
                    if isinstance(key, tuple) and key[:2] == cell[:2]:
                        values.update(items)
            else:
                values.update(state.get(("element", cell[1], None), EMPTY))
    return frozenset(values)


def _store(g, state, cells, values, definite=True):
    """Overwrite one known local slot. Merge writes through ambiguous pointers."""
    for cell in cells:
        root = cell if isinstance(cell, str) else cell[1]
        owner = g.nodes[root]
        local = owner["kind"] == "parameter" or owner.get("storage") == "stack"
        exact = isinstance(cell, str) or cell[2] is not None
        if definite and local and exact and len(cells) == 1:
            state[cell] = values
        else:
            state[cell] = state.get(cell, EMPTY) | values


def _out_parameters(g, pointers, parents, first):
    """Record direct *formal writes before iterating callers.

    Pre-registering the write lets a must-store kill the old binding even when
    its callee's source aliases have not propagated yet.
    """
    writes = defaultdict(dict)
    for param in g.select("parameter"):
        key = param["id"]
        stores = list(g.related(key, "write"))
        if any(not g.nodes[s].get("indirect") for s in stores):
            continue
        fn = parents[key]
        for site in stores:
            node = g.nodes[site]
            if site not in pointers or node.get("opcode") != "store" or node.get("index") != 0:
                continue
            definite = len(stores) == 1 and parents[site] == first.get(fn)
            writes[fn][site] = (param["index"], definite, set())
            g.edge(fn, site, "may_assign_out", index=param["index"], definite=definite,
                   status="inferred")
    return writes


def _formal(g, obj):
    """Return parameter identity and number of dereferences, if modelled."""
    node = g.nodes[obj]
    if node.get("storage") == "parameter_pointee":
        return node["parameter"], 1
    if node["kind"] == "parameter":
        return obj, 0
    return None, 0


def _local_function_candidates(g, functions):
    """Track function references through local assignments and CFG joins.

    The result is a may-call set. It never upgrades an indirect call to a
    definite call because another path or caller may bind a different value.
    """
    candidates = set()
    initializers = defaultdict(list)
    for edge in g.edges:
        if edge.get("initializer"):
            initializers[edge.get("block"), edge.get("after")].append(edge)
    for fn in list(g.select("function")):
        blocks = [key for key in g.related(fn["id"], "contains")
                  if g.nodes[key]["kind"] == "block"]
        if not blocks:
            continue
        entries = {blocks[0]: {}}
        pending = deque([blocks[0]])
        scheduled = {blocks[0]}
        while pending:
            block = pending.popleft()
            scheduled.remove(block)
            state = entries[block].copy()

            def refs(key):
                return state.get(key, EMPTY)

            def initialize(after):
                for edge in initializers.get((block, after), ()):
                    state[edge["dst"]] = refs(edge["src"])

            initialize(None)
            for key in g.related(block, "contains"):
                node = g.nodes[key]
                if node["kind"] == "object" and node.get("storage") == "stack":
                    state[key] = EMPTY
                elif node["kind"] == "operation":
                    op = node.get("opcode")
                    if op == "reference":
                        state[key] = frozenset([key]) if node.get("symbol") else EMPTY
                    elif op == "load" and not node.get("indirect"):
                        sources = list(g.related(key, "read", reverse=True))
                        state[key] = refs(sources[0]) if len(sources) == 1 else EMPTY
                    else:
                        value = frozenset(ref for src in g.related(key, "flow", reverse=True)
                                          for ref in refs(src))
                        state[key] = value
                        if op == "store" and not node.get("indirect"):
                            for dst in g.related(key, "write", reverse=True):
                                if g.nodes[dst]["kind"] in ("object", "parameter"):
                                    state[dst] = value
                elif node["kind"] == "call" and node.get("indirect"):
                    callees = list(g.related(key, "callee", reverse=True))
                    if len(callees) == 1:
                        for ref in refs(callees[0]):
                            symbol = g.nodes[ref].get("symbol")
                            options = functions.get(symbol, ())
                            local = [target for target in options
                                     if target["id"].partition(".")[0] == key.partition(".")[0]]
                            targets = local or [target for target in options
                                                if target.get("linkage") != "internal"]
                            if len(targets) == 1:
                                candidates.add((key, targets[0]["id"], ref))
                initialize(key)
            for successor in g.related(block, *CONTROL):
                if successor not in entries:
                    entries[successor] = state.copy()
                    if successor not in scheduled:
                        pending.append(successor)
                        scheduled.add(successor)
                else:
                    entry = entries[successor]
                    changed = False
                    for slot, value in state.items():
                        merged = entry.get(slot, EMPTY) | value
                        if merged != entry.get(slot, EMPTY):
                            entry[slot] = merged
                            changed = True
                    if changed and successor not in scheduled:
                        pending.append(successor)
                        scheduled.add(successor)
    for call, target, ref in sorted(candidates):
        g.edge(call, target, "may_call", status="inferred", source="local_value",
               evidence=ref)


def guards(g, event):
    block = next(g.related(event, "contains", reverse=True), None)
    return [e for e in g.incoming.get(block, ()) if e["kind"] == "guard"]


def history(g, obj):
    """Return object events and the immediate guards on their blocks."""
    events = []
    for e in g.outgoing[obj]:
        if e["kind"] in ("read", "write", "release", "allocate", "lifetime_end", "escape"):
            record = dict(relation=e, event=g.nodes[e["dst"]], guards=guards(g, e["dst"]))
            if "evidence" in e:
                record.update(evidence=g.nodes[e["evidence"]],
                              evidence_guards=guards(g, e["evidence"]))
            events.append(record)
    return dict(object=g.nodes[obj], events=events)


def _aliases(g, parents, callers, arguments):
    """Compute may-pointees at uses, reprocessing callers as returns grow.

    The finite domain is parameter identities and allocation/declaration sites.
    Direct local writes replace the current set. CFG joins take the union.
    Return summaries substitute actual arguments separately at each call.
    """
    g.metadata["alias_analysis"] = dict(
        scope="local pointers, indirect loads and stores, parameter returns and direct out parameters",
        limits=["allocation-site abstraction", "path-insensitive joins",
                "unknown array indices overlap all elements, no byte-level layout",
                "direct out parameters and one caller-memory dereference at offset zero",
                "no cross-function global state or unknown call effects"])
    types = {e["src"]: g.nodes[e["dst"]].get("canonical", "")
             for e in g.edges if e["kind"] == "type"}
    pointers = {k for k, spelling in types.items() if "*" in spelling}
    pointers.update(n["id"] for n in g.select("operation", opcode="address"))
    fields = {e["dst"]: e["src"] for e in g.edges if e["kind"] == "field"}
    arrays = {e["src"] for e in g.edges if e["kind"] == "type"
              and g.nodes[e["dst"]].get("dimensions")}
    # Most expression temporaries never leave their defining block.
    live_out = {e["src"] for e in g.edges
                if e["kind"] in ("flow", "read", "write", "argument", "return")
                and parents.get(e["src"]) != e.get("block", parents.get(e["dst"]))}
    initializers = defaultdict(list)
    for edge in g.edges:
        if edge.get("initializer") and edge["dst"] in pointers:
            initializers[edge["block"], edge["after"]].append((edge["dst"], edge["src"]))

    # The state at each reachable block's entry. Copy maps, share immutable sets.
    entries = {}
    pending = deque()
    scheduled = set()
    returns = defaultdict(set)
    uses = defaultdict(set)
    first = {}

    def schedule(block):
        if block not in scheduled:
            pending.append(block)
            scheduled.add(block)

    for fn in list(g.select("function")):
        children = list(g.related(fn["id"], "contains"))
        entry = next((k for k in children if g.nodes[k]["kind"] == "block"), None)
        if entry:
            first[fn["id"]] = entry
            entries[entry] = {k: frozenset([k]) for k in children
                              if g.nodes[k]["kind"] == "parameter" and k in pointers}
            # A symbolic initial slot enables summaries for free(*pp) and
            # return *pp without mixing values from different callers.
            for param in tuple(entries[entry]):
                if types.get(param, "").count("*") >= 2:
                    obj = g.node("object", storage="parameter_pointee", parameter=param,
                                 origin=g.nodes[param]["origin"])
                    g.edge(param, obj, "pointee", depth=1, status="inferred")
                    entries[entry]["element", param, 0] = frozenset([obj])
            schedule(entry)
    writes = _out_parameters(g, pointers, parents, first)

    while pending:
        block = pending.popleft()
        scheduled.remove(block)
        state = entries[block].copy()
        fn = parents[block]

        def slots(key):
            if key not in fields:
                return {key}
            base = fields[key]
            field = g.nodes[key]
            roots = points(base) if field.get("is_arrow") else [base]
            return {("field", obj, field["name"]) for obj in roots if isinstance(obj, str)}

        def points(key):
            if key in fields and key not in arrays:
                return _load(state, slots(key))
            if key in state:
                return state[key]
            node = g.nodes[key]
            if key in arrays or (key in pointers and node["kind"] == "object"
                                 and node["storage"] != "stack"):
                return frozenset([key])
            return frozenset()

        def initialize(after):
            for dst, src in initializers.get((block, after), ()):
                if dst in arrays:
                    for e in g.incoming[src]:
                        if e["kind"] == "flow":
                            state["element", dst, e.get("index")] = points(e["src"])
                else:
                    state[dst] = points(src)

        initialize(None)
        for key in g.related(block, "contains"):
            node = g.nodes[key]
            for e in g.incoming[key]:
                if e["kind"] in ("read", "write", "argument", "escape"):
                    targets = points(e["src"])
                    for obj in targets:
                        if isinstance(obj, str):
                            uses[e["src"], key].add(obj)
                        elif obj[0] == "element":
                            uses[e["src"], key].add(obj[1])
                    if e["kind"] == "argument" and not node.get("indirect"):
                        uses[e["src"], key, 1].update(
                            obj for obj in _load(state, _cells(targets)) if isinstance(obj, str))

            if node["kind"] == "call":
                # Modelled allocators have a heap object as a flow input.
                result = set(g.related(key, "allocate", reverse=True))
                for target in g.related(key, "calls"):
                    actuals = {index: points(arg) for index, arg in arguments[key].items()}
                    def substitute(index, depth):
                        values = actuals.get(index, EMPTY)
                        return _load(state, _cells(values)) if depth else values

                    for index, depth in returns[target]:
                        result.update(substitute(index, depth))
                    for position, definite, sources in writes[target].values():
                        cells = _cells(actuals.get(position, EMPTY))
                        values = set()
                        for obj in sources:
                            param, depth = _formal(g, obj)
                            if param:
                                values.update(substitute(g.nodes[param]["index"], depth))
                            else:
                                values.add(obj)
                        _store(g, state, cells, frozenset(values), definite)
                if key in pointers:
                    state[key] = frozenset(result)
            elif node["kind"] == "operation" and key in pointers:
                inputs = list(g.related(key, "flow", reverse=True))
                if node["opcode"] == "address":
                    if node.get("indirect"):
                        cells = _cells(points(inputs[0]), node.get("index"))
                        state[key] = frozenset(c if isinstance(c, tuple) and c[0] == "element"
                                               else ("address", c) for c in cells)
                    elif inputs[0] in pointers:
                        state[key] = frozenset(("address", c) for c in slots(inputs[0]))
                    else:
                        state[key] = frozenset(inputs)
                elif node["opcode"] in ("load", "atomic_load") and node.get("indirect"):
                    base = next(g.related(key, "read", reverse=True))
                    state[key] = _load(state, _cells(points(base), node.get("index", 0)))
                elif node["opcode"] in ("+", "-") and len(inputs) == 2:
                    base, displacement = inputs
                    if base not in pointers and base not in arrays:
                        base, displacement = displacement, base
                    offset = g.nodes[displacement].get("value")
                    if not isinstance(offset, int):
                        offset = None
                    elif node["opcode"] == "-":
                        offset = -offset
                    cells = _cells(points(base), offset)
                    state[key] = frozenset(c if isinstance(c, tuple) and c[0] == "element"
                                           else ("address", c) for c in cells)
                else:
                    state[key] = frozenset(obj for src in inputs for obj in points(src))
                if node["opcode"] == "store":
                    for dst in g.related(key, "write", reverse=True):
                        cells = (_cells(points(dst), node["index"]) if node.get("indirect")
                                 else slots(dst))
                        _store(g, state, cells, state[key])
                    if key in writes[fn]:
                        sources = writes[fn][key][2]
                        for obj in sorted(x for x in state[key] if isinstance(x, str)):
                            if obj in sources:
                                continue
                            sources.add(obj)
                            g.edge(obj, key, "out_value", status="inferred")
                            for call in callers[fn]:
                                if parents[call] in entries:
                                    schedule(parents[call])
            elif node.get("opcode") == "return":
                for value in g.related(key, "return", reverse=True):
                    for obj in sorted(x for x in points(value) if isinstance(x, str)):
                        param, depth = _formal(g, obj)
                        if not param:
                            continue
                        index = g.nodes[param]["index"]
                        if (index, depth) in returns[fn]:
                            continue
                        returns[fn].add((index, depth))
                        g.edge(fn, key, "may_return_alias", index=index, depth=depth, status="inferred")
                        for call in callers[fn]:
                            actual = arguments[call].get(index)
                            if actual:
                                g.edge(actual, call, "return_alias", index=index, depth=depth,
                                       status="inferred")
                            if parents[call] in entries:
                                schedule(parents[call])
            initialize(key)

        state = {k: v for k, v in state.items() if v and
                 (isinstance(k, tuple) or k in live_out or g.nodes[k]["kind"] in ("parameter", "object"))}
        for succ in g.related(block, *CONTROL):
            if succ not in entries:
                entries[succ] = state.copy()
                schedule(succ)
                continue
            incoming = entries[succ]
            for key, values in state.items():
                if values and not values.issubset(incoming.get(key, ())):
                    incoming[key] = incoming.get(key, frozenset()) | values
                    schedule(succ)
    return uses


def connect(g, models=None):
    registry = {**MODELS, **(models or {})}
    for name, model in registry.items():
        if (not isinstance(model, dict) or len(model) != 1 or
                not set(model) <= {"allocate", "release"} or
                any(type(i) is not int or i < 0 for i in model.values())):
            raise ValueError(f"Invalid model for {name}")
    g.metadata.update(models=registry, model_version=1)
    parents = {e["dst"]: e["src"] for e in g.edges if e["kind"] == "contains"}
    order = {k: i for i, k in enumerate(g.nodes)}
    functions = defaultdict(list)
    for fn in g.select("function"):
        functions[fn["symbol"]].append(fn)

    def unit(key):
        return key.partition(".")[0]

    callers = defaultdict(list)
    arguments = {}
    work = deque()
    for call in list(g.select("call")):
        key = call["id"]
        args = arguments[key] = {e["index"]: e["src"] for e in g.incoming[key]
                                  if e["kind"] == "argument"}
        if call.get("ast") == "CXXNewExpr" and not call.get("placement"):
            # The frontend recorded the heap object and its element count.
            continue
        if call.get("ast") == "CXXDeleteExpr":
            work.append((key, 0, key, 0))
            continue
        dynamic = call.get("indirect") or call.get("dispatch") in ("virtual", "indirect")
        candidates = [] if dynamic else functions[call["symbol"]]
        local = [fn for fn in candidates if unit(fn["id"]) == unit(key)]
        targets = local or [fn for fn in candidates if fn["linkage"] != "internal"]
        if len(targets) == 1:
            target = targets[0]["id"]
            g.edge(key, target, "calls")
            callers[target].append(key)
            continue
        model = registry.get(call["symbol"]) if not targets and not dynamic else None
        if model and "allocate" in model and model["allocate"] in args:
            size = args[model["allocate"]]
            obj = g.node("object", storage="heap", origin=call["origin"],
                         extent_bytes=g.nodes[size].get("value"))
            g.edge(size, obj, "size")
            g.edge(obj, key, "allocate", model=call["name"])
            g.edge(obj, key, "flow")
        elif model and "release" in model and model["release"] in args:
            work.append((key, model["release"], key, 0))
        else:
            call.update(status="unresolved", effects="unknown")
            for value in (*args.values(), *g.related(key, "receiver", reverse=True)):
                g.edge(value, key, "escape", status="inferred")

    # A global aggregate initializer can bound the candidates of a call
    # through a function-pointer field. Preserve every matching candidate as
    # a may-call edge. A table entry does not prove which one was selected.
    table_references = defaultdict(list)
    for initializer in g.select("global_initializer"):
        for block in g.related(initializer["id"], "contains"):
            for item in g.related(block, "contains"):
                node = g.nodes[item]
                if node["kind"] == "operation" and node.get("opcode") == "reference" and node.get("symbol"):
                    table_references[node["symbol"]].append(item)
    for call in g.select("call"):
        if call.get("dispatch") != "indirect":
            continue
        fields = [g.nodes[key] for key in g.related(call["id"], "callee", reverse=True)
                  if g.nodes[key].get("storage") == "field"]
        for field in fields:
            typ = next((g.nodes[t]["canonical"] for t in g.related(field["id"], "type")), "")
            signature = typ.replace("(*)", "")
            if signature == typ:
                continue
            for symbol, references in table_references.items():
                for fn in functions[symbol]:
                    fn_type = next((g.nodes[t].get("canonical", "")
                                    for t in g.related(fn["id"], "type")), "")
                    if fn_type == signature:
                        g.edge(call["id"], fn["id"], "may_call", status="inferred",
                               evidence=references[0], source="global_initializer")

    # A direct caller can supply a known function to a callback parameter.
    # Keep the supplying callsite on the edge because other callers may pass
    # different callbacks or unknown values.
    callback_sites = defaultdict(lambda: defaultdict(list))
    for indirect in g.select("call", dispatch="indirect"):
        for callee in g.related(indirect["id"], "callee", reverse=True):
            if g.nodes[callee]["kind"] == "parameter":
                callback_sites[parents.get(callee)][g.nodes[callee]["index"]].append(indirect["id"])
    for call in g.select("call"):
        actuals = arguments[call["id"]]
        for target in g.related(call["id"], "calls"):
            for index, indirects in callback_sites.get(target, {}).items():
                if index not in actuals:
                    continue
                actual = actuals[index]
                value = g.nodes[actual]
                if value.get("opcode") != "reference" or not value.get("symbol"):
                    continue
                candidates = functions[value["symbol"]]
                local = [fn for fn in candidates if unit(fn["id"]) == unit(call["id"])]
                options = local or [fn for fn in candidates if fn.get("linkage") != "internal"]
                if len(options) == 1:
                    for indirect in indirects:
                        g.edge(indirect, options[0]["id"], "may_call", status="inferred",
                               source="argument", context=call["id"], evidence=actual)

    _local_function_candidates(g, functions)

    aliases = _aliases(g, parents, callers, arguments)
    # Record the use site so queries can distinguish aliases before and
    # after a reassignment without conflating every value of the pointer.
    for use, targets in aliases.items():
        value, site, *depth = use
        for obj in sorted(targets):
            g.edge(value, obj, "points_to", at=site, depth=depth[0] if depth else 0,
                   status="inferred")

    # Each (call, argument, original model site, depth) is propagated at most once,
    # including through recursive call groups.
    visited = set()
    releases = defaultdict(list)
    while work:
        site, position, evidence, depth = work.popleft()
        if (site, position, evidence, depth) in visited:
            continue
        visited.add((site, position, evidence, depth))
        if position not in arguments[site]:
            g.diagnostics.append(dict(status="unresolved", call=site, argument=position))
            continue
        value = arguments[site][position]
        for obj in sorted(aliases[value, site, 1] if depth else aliases[value, site]):
            g.edge(obj, site, "release", evidence=evidence, status="inferred")
            releases[obj].append(site)
            param, derefs = _formal(g, obj)
            if param:
                index = g.nodes[param]["index"]
                fn = parents[param]
                g.edge(fn, site, "may_release", index=index, depth=derefs, evidence=evidence)
                for caller in callers[fn]:
                    work.append((caller, index, evidence, derefs))

    def before(a, b):
        x, y = parents[a], parents[b]
        if x == y and order[a] < order[b]:
            return True
        result = g.walk(x, *CONTROL)
        if result["frontier"]:
            g.diagnostics.append(dict(status="budget", root=x))
        if x == y:
            # The access may execute again on a later loop iteration.
            return any(pred in result["nodes"] for pred in g.related(x, *CONTROL, reverse=True))
        return y in result["nodes"]

    for edge in list(g.edges):
        if edge["kind"] not in ("read", "write", "escape"):
            continue
        access = edge["dst"]
        if edge["kind"] != "escape" and not g.nodes[access].get("indirect"):
            continue
        for obj in sorted(aliases[edge["src"], access]):
            if obj != edge["src"]:
                g.edge(obj, access, edge["kind"], status="inferred", via=edge["src"])
            if edge["kind"] == "escape":
                continue
            for site in dict.fromkeys(releases[obj]):
                if before(site, access):
                    g.edge(site, access, "may_precede", object=obj, status="inferred")
