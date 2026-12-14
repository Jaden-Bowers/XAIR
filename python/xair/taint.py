"""Explicit input dependencies in the normalized source CFG.

Facts describe parameter labels and abstract storage locations. Branches join
by union. Direct calls use the caller's actual bindings and distinct local
storage. This pass never interprets an absent label as a safety guarantee.
"""
from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Fact:
    labels: frozenset = frozenset()
    locations: frozenset = frozenset()
    functions: frozenset = frozenset()

    def __or__(self, other):
        return Fact(self.labels | other.labels, self.locations | other.locations,
                    self.functions | other.functions)


EMPTY = Fact()
DEFAULT = "initial"


def combine(items):
    merged = EMPTY
    for item in items:
        merged |= item
    return merged


def join(state, incoming):
    changed = False
    for slot in state.keys() | incoming.keys():
        obj, index = slot
        old = state.get(slot, state.get((obj, DEFAULT), EMPTY) if isinstance(index, int) else EMPTY)
        value = incoming.get(slot, incoming.get((obj, DEFAULT), EMPTY) if isinstance(index, int) else EMPTY)
        new = old | value
        if new != old:
            state[slot] = new
            changed = True
    return changed


def read(state, locations):
    values = []
    for key, index in locations:
        if index is None:
            values.extend(v for (obj, _), v in state.items() if obj == key)
        else:
            values.extend((state.get((key, index), state.get((key, DEFAULT), EMPTY)),
                           state.get((key, None), EMPTY)))
    return combine(values)


def write(state, locations, value):
    for slot in locations:
        if len(locations) == 1 and slot[1] is not None:
            state[slot] = value
        else:
            state[slot] = state.get(slot, EMPTY) | value


def address(key):
    return Fact(locations=frozenset([(key, 0)]))


def shifted(value, displacement):
    return frozenset((obj, None if displacement is None or i is None else i + displacement)
                     for obj, i in value.locations)


class Analysis:
    def __init__(self, graph, budget):
        self.g = graph
        self.remaining = budget
        self.events = defaultdict(set)
        self.issues = set()
        self.init = defaultdict(list)
        self.types = {}
        self.functions = defaultdict(list)
        for fn in graph.select("function"):
            self.functions[fn.get("symbol")].append(fn["id"])
        for edge in graph.edges:
            if edge.get("initializer"):
                self.init[edge["block"], edge["after"]].append(edge)
            if edge["kind"] == "type":
                self.types[edge["src"]] = graph.nodes[edge["dst"]].get("canonical", "")

    def issue(self, key, reason):
        self.issues.add((key, reason))

    def run(self, fn, arguments, outer, stack):
        g = self.g
        if fn in stack or len(stack) >= 12:
            self.issue(fn, "recursive call or depth limit")
            return combine(arguments.values()), outer
        if g.nodes[fn].get("incomplete"):
            self.issue(fn, "incomplete lowering")
        if g.metadata.get("units", {}).get(fn.partition(".")[0], {}).get("mode") != "semantic":
            self.issue(fn, "incomplete source unit")
        children = list(g.related(fn, "contains"))
        entry = next((k for k in children if g.nodes[k]["kind"] == "block"), None)
        if entry is None:
            self.issue(fn, "missing body")
            return combine(arguments.values()), outer
        owners = {slot[0] for slot in outer}
        initial = outer.copy()
        for key in children:
            n = g.nodes[key]
            if n["kind"] == "parameter":
                initial[key, 0] = arguments[n["index"]]
        states = {entry: initial}
        pending = deque([entry])
        outputs = {}
        result = EMPTY
        returned = False
        while pending:
            if not self.remaining:
                self.issue(fn, "block budget exhausted")
                break
            self.remaining -= 1
            block = pending.popleft()
            state = states[block].copy()

            def locations(key):
                node = g.nodes[key]
                if node.get("storage") == "field":
                    bases = list(g.related(key, "field", reverse=True))
                    if len(bases) != 1:
                        self.issue(key, "ambiguous field base")
                        return frozenset()
                    base = bases[0]
                    roots = get(base).locations if node.get("is_arrow") else locations(base)
                    if not roots:
                        self.issue(key, "unknown field base")
                    return frozenset((f"{obj}.field:{node['name']}", index)
                                     for obj, index in roots)
                if "&" in self.types.get(key, "") and g.nodes[key]["kind"] in ("parameter", "object"):
                    return state.get((key, 0), EMPTY).locations
                return address(key).locations

            def get(key):
                if "[" in self.types.get(key, "") and g.nodes[key]["kind"] == "object":
                    return address(key)
                if g.nodes[key].get("storage") in ("global", "static"):
                    self.issue(key, "nonlocal storage")
                return read(state, locations(key))

            def bind(after):
                for edge in self.init.get((block, after), ()):
                    dst, src = edge["dst"], edge["src"]
                    typ = self.types.get(dst, "")
                    if "[" in typ:
                        if g.nodes[src].get("opcode") != "InitListExpr":
                            self.issue(dst, "unsupported array initializer")
                        for arg in g.incoming[src]:
                            if arg["kind"] == "flow":
                                state[dst, arg["index"]] = get(arg["src"])
                    elif "&" in typ:
                        state[dst, 0] = Fact(locations=locations(src))
                    else:
                        state[dst, 0] = get(src)

            bind(None)
            for key in g.related(block, "contains"):
                n = g.nodes[key]
                op = n.get("opcode")
                args = [e["src"] for e in g.incoming[key] if e["kind"] == "flow"]
                if op == "begin_scope":
                    for obj in g.related(key, "lifetime_start", reverse=True):
                        for slot in [slot for slot in state if slot[0] == obj]:
                            del state[slot]
                        state[obj, 0] = EMPTY
                    continue
                if n["kind"] == "object":
                    if n.get("storage") == "field":
                        cells = locations(key)
                        bases = list(g.related(key, "field", reverse=True))
                        if cells and len(bases) == 1:
                            base = bases[0]
                            origin = get(base)
                            inherited = origin.labels | read(state, origin.locations).labels
                            for slot in cells:
                                if "*" in self.types.get(key, ""):
                                    pointee = slot[0] + ".pointee"
                                    state.setdefault(slot, Fact(inherited,
                                                                frozenset([(pointee, 0)])))
                                    state.setdefault((pointee, DEFAULT), Fact(inherited))
                                else:
                                    state.setdefault(slot, Fact(inherited))
                        bind(key)
                        continue
                    state[key, 0] = EMPTY
                    if n.get("storage") != "stack":
                        self.issue(key, "unsupported storage duration or subobject")
                    bind(key)
                    continue
                if n["kind"] == "call":
                    targets = list(g.related(key, "calls"))
                    if not targets and n.get("indirect"):
                        callee = list(g.related(key, "callee", reverse=True))
                        if len(callee) == 1:
                            targets = sorted(get(callee[0]).functions)
                    supplied = {e["index"]: e["src"] for e in g.incoming[key]
                                if e["kind"] == "argument"}
                    actual = {i: get(k) for i, k in supplied.items()}
                    formals = ({g.nodes[p]["index"]: p for p in g.related(targets[0], "contains")
                                if g.nodes[p]["kind"] == "parameter"} if len(targets) == 1 else {})
                    if (len(targets) != 1 or supplied.keys() != formals.keys() or
                            any(g.related(key, "receiver", reverse=True))):
                        self.issue(key, "unmodeled call")
                        value = combine(actual.values())
                    else:
                        for i, formal in formals.items():
                            if "&" in self.types.get(formal, ""):
                                actual[i] = Fact(locations=locations(supplied[i]))
                        value, state = self.run(targets[0], actual, state, stack + (fn,))
                elif op == "return":
                    value = combine(get(k) for k in g.related(key, "return", reverse=True))
                    result |= value
                    returned = True
                    # Propagate updates to caller-owned cells only.
                    final = {slot: v for slot, v in state.items() if slot[0] in owners or
                             any(slot[0].startswith(owner + ".field:") for owner in owners)}
                    if not outputs:
                        outputs = final
                    else:
                        join(outputs, final)
                elif op in ("load", "store", "address"):
                    relation = {"load": "read", "store": "write", "address": "flow"}[op]
                    bases = [e["src"] for e in g.incoming[key]
                             if e["kind"] == relation and e.get("status") != "inferred"]
                    if len(bases) != 1:
                        self.issue(key, "ambiguous lvalue")
                        value = EMPTY
                    else:
                        base = bases[0]
                        cells = (shifted(get(base), n.get("index", 0)) if n.get("indirect")
                                 else locations(base))
                        if not cells:
                            self.issue(key, "unknown memory location")
                        if op == "address":
                            value = Fact(locations=cells)
                        elif op == "load":
                            value = read(state, cells)
                        else:
                            value = combine(get(k) for k in args)
                            write(state, cells, value)
                else:
                    if n.get("status") == "unresolved" or op in (
                            "destroy", "throw", "catch", "atomic_init", "atomic_load", "atomic_store",
                            "member_init", "CXXConstructExpr", "CXXTemporaryObjectExpr"):
                        self.issue(key, "unsupported operation")
                    value = combine(get(arg) for arg in args)
                    if op == "reference" and n.get("symbol"):
                        matches = self.functions[n["symbol"]]
                        if len(matches) == 1:
                            value = Fact(functions=frozenset(matches))
                    if op in ("+", "-") and value.locations:
                        value = Fact(value.labels, shifted(value, None))
                    if op in ("++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="):
                        if args and g.nodes[args[0]]["kind"] in ("object", "parameter"):
                            write(state, locations(args[0]), value)
                state[key, 0] = value
                if value.labels:
                    self.events[key].update(value.labels)
                bind(key)
            for nxt in g.related(block, "true", "false", "next", "exceptional"):
                if nxt not in states:
                    states[nxt] = state.copy()
                    pending.append(nxt)
                elif join(states[nxt], state) and nxt not in pending:
                    pending.append(nxt)
        if not returned:
            self.issue(fn, "no modeled return")
            return result, outer
        return result, outputs


def trace_inputs(graph, function, *, parameters=None, budget=4096):
    """Return explicit parameter labels reaching return values and operations."""
    if graph.nodes[function]["kind"] != "function" or type(budget) is not int or budget <= 0:
        raise ValueError("Expected a function and a positive block budget")
    params = {graph.nodes[k]["index"]: k for k in graph.related(function, "contains")
              if graph.nodes[k]["kind"] == "parameter"}
    selected = set(params if parameters is None else parameters)
    if any(type(i) is not int or i not in params for i in selected):
        raise ValueError("Unknown input parameter index")
    analysis = Analysis(graph, budget)
    initial, args = {}, {}
    for index, key in params.items():
        label = Fact(frozenset([index])) if index in selected else EMPTY
        typ = analysis.types.get(key, "")
        if "*" in typ or "&" in typ:
            obj = "input." + key
            args[index] = address(obj)
            initial[obj, DEFAULT if "*" in typ else 0] = label
            if typ.count("*") > 1:
                # Input rows share one abstract cell. They can be read, but
                # an individual row cannot be inferred from its index here.
                row = obj + ".row"
                initial[obj, DEFAULT] = address(row)
                initial[row, DEFAULT] = label
                analysis.issue(key, "nested input rows merged")
        else:
            args[index] = label
    value, _ = analysis.run(function, args, initial, ())
    return dict(status="partial" if analysis.issues else "complete",
                parameters=sorted(selected), returns=sorted(value.labels),
                labels={k: sorted(v) for k, v in analysis.events.items()},
                blocks=budget-analysis.remaining,
                issues=[dict(node=k, reason=r) for k, r in sorted(analysis.issues)])
