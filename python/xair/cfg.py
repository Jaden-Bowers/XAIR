"""Clang CFG import and graph queries shared with normalized source and binary CFGs."""
from bisect import bisect_right
from collections import defaultdict
import re


CONTROL = ("next", "true", "false", "exceptional", "case", "default")


def integrate(g, data, source):
    """Import a native translation unit without conflating compiler and execution blocks."""
    config = g.metadata
    version = re.search(r"clang version (\d+\.\d+)", config["version"])
    if (data["version"] != 1 or not version or
            not data["clang_version"].startswith(version[1] + ".")):
        raise ValueError("Clang driver and CFG adapter need matching major.minor versions")
    if config["integer_bits"].get("pointer") != data["pointer_bits"]:
        raise ValueError("Clang CFG and AST use different pointer widths")
    config.update(target=data["target"], cfg_version=data["clang_version"])
    lines = [0] + [m.end() for m in re.finditer(b"\n", source)]

    def origin(offset):
        if offset is None or offset < 0 or offset > len(source):
            return {"file": config["file"]}
        line = bisect_right(lines, offset)
        return dict(file=config["file"], offset=offset, line=line,
                    column=offset-lines[line-1]+1)

    for diag in data["diagnostics"]:
        g.diagnostics.append(dict(diag, origin=origin(diag.get("offset")), status="unresolved"))
    offsets = defaultdict(set)
    for item in data.get("offsets", []):
        offsets[item["offset"], item["end"]].add(item.get("value"))
    for op in g.select("operation", opcode="offsetof"):
        loc = op["origin"]
        values = offsets[loc["offset"], loc["end"]]
        if len(values) == 1 and None not in values:
            op["value"] = next(iter(values))
            op.pop("status", None)
        else:
            g.diagnostics.append(dict(origin=loc, status="unresolved",
                                      message="Could not uniquely evaluate offsetof"))
    fields = defaultdict(list)
    for record in data["records"]:
        layout = g.node("record", origin=origin(record["offset"]),
                        **{k: v for k, v in record.items() if k != "fields"})
        for field in record["fields"]:
            key = g.node("field_layout", origin=origin(field["offset"]), **field)
            g.edge(layout, key, "field_layout")
            fields[field["offset"], field["type"]].append(key)
    for obj in g.select("object", storage="field"):
        typ = next(g.related(obj["id"], "type"), None)
        if typ and obj.get("declaration_offset") is not None:
            matches = fields[obj["declaration_offset"], g.nodes[typ]["name"]]
            if len(matches) == 1:
                g.edge(obj["id"], matches[0], "layout")

    by_symbol = defaultdict(list)
    for fn in g.select("function"):
        by_symbol[fn["symbol"]].append(fn)
    matched = set()
    for native in data["functions"]:
        symbol = native["symbol"]
        matches = [n for n in by_symbol[symbol] if n["id"] not in matched]
        if len(matches) != 1:
            # Constructor/destructor ABI variants can use different mangled names.
            matches = [fn for fn in g.select("function", name=native["name"])
                       if fn["id"] not in matched and
                       fn["origin"]["offset"] <= native["offset"] < fn["origin"]["end"]]
        if len(matches) == 1:
            fn = matches[0]
        else:
            key = g.node("function", symbol=symbol, name=native["name"],
                         origin=origin(native["offset"]), linkage="internal",
                         incomplete=True, native_only=True)
            fn = g.nodes[key]
        matched.add(fn["id"])
        fn.update({k: native[k] for k in ("qualified", "signature", "virtual", "method", "overrides")})
        fn["template_instantiation"] = bool(fn.get("template_instantiation") or native["template_instantiation"])
        fn["compiler_symbol"] = symbol
        _blocks(g, fn, native, origin)
    for fn in g.select("function"):
        if fn["id"] not in matched:
            g.diagnostics.append(dict(status="unresolved", origin=fn["origin"],
                                      message="No matching Clang CFG", function=fn["id"]))


def _blocks(g, fn, native, origin):
    expressions = defaultdict(list)
    variables = defaultdict(list)
    for block in g.related(fn["id"], "contains"):
        for key in g.related(block, "contains"):
            n = g.nodes[key]
            pos = n["origin"]
            expressions[pos["offset"], pos["end"], n.get("ast")].append(key)
            if n["kind"] == "object":
                variables[n.get("name")].append(key)
    ids = {}
    for block in native["blocks"]:
        number = block["id"]
        if number in ids:
            raise ValueError("Duplicate compiler block")
        attrs = {k: v for k, v in block.items() if k not in ("id", "elements", "successors")}
        key = ids[number] = g.node("clang_block", number=number, **attrs)
        g.edge(fn["id"], key, "cfg")
        for index, element in enumerate(block["elements"]):
            attrs = dict(element)
            attrs["element"] = attrs.pop("kind")
            item = g.node("clang_element", origin=origin(attrs.get("offset")), **attrs)
            g.edge(key, item, "contains", index=index)
            if "variable_offset" in element:
                for obj in variables[element["variable"]]:
                    loc = g.nodes[obj]["origin"]
                    if loc["offset"] <= element["variable_offset"] < loc["end"]:
                        g.edge(item, obj, "variable")
            if "stmt" not in element or element.get("implicit"):
                continue
            span = (element.get("offset"), element.get("end"), element["stmt"])
            for expr in expressions[span]:
                g.edge(item, expr, "lowers_to")
                node = g.nodes[expr]
                if node["kind"] == "call" and "dispatch" in element:
                    node.update(dispatch=element["dispatch"],
                                indirect=element["dispatch"] != "direct")
                    if element.get("callee_symbol"):
                        node["symbol"] = element["callee_symbol"]
    fn.update(cfg_entry=ids[native["entry"]], cfg_exit=ids[native["exit"]])
    for block in native["blocks"]:
        src = ids[block["id"]]
        for edge in block["successors"]:
            dest = edge["target"]
            if dest is None:
                g.nodes[src].setdefault("empty_successors", []).append(edge)
            else:
                g.edge(src, ids[dest], edge["kind"], reachable=edge["reachable"], index=edge["index"])


def virtual_targets(g):
    """Retain open-world dispatch even when all observed overrides are known."""
    definitions = defaultdict(list)
    derived = defaultdict(list)
    for fn in g.select("function"):
        symbol = fn.get("compiler_symbol", fn["symbol"])
        definitions[symbol].append(fn["id"])
        for parent in fn.get("overrides", []):
            derived[parent].append(symbol)
    for call in g.select("call", dispatch="virtual"):
        todo = [call["symbol"]]
        seen = set()
        while todo:
            symbol = todo.pop()
            if symbol in seen:
                continue
            seen.add(symbol)
            for dst in definitions[symbol]:
                g.edge(call["id"], dst, "may_call", status="inferred")
            todo.extend(derived[symbol])
    for item in g.select("clang_element"):
        if item.get("dispatch") != "direct" or not item.get("callee_symbol"):
            continue
        targets = definitions[item["callee_symbol"]]
        if len(targets) == 1:
            g.edge(item["id"], targets[0], "compiler_call")


def control_flow(g, key, view):
    fn = g.nodes[key]
    if fn["kind"] != "function" or view not in ("auto", "clang", "normalized"):
        raise ValueError("Expected a function and auto, clang or normalized view")
    native = view == "clang" or (view == "auto" and "cfg_entry" in fn)
    if native:
        blocks = list(g.related(key, "cfg"))
    else:
        blocks = [k for k in g.related(key, "contains") if g.nodes[k]["kind"] == "block"]
    if not blocks:
        raise ValueError(f"Function has no {view} CFG")
    entry = fn["cfg_entry"] if native else blocks[0]
    members = set(blocks)
    edges = []
    succ, pred = defaultdict(list), defaultdict(list)
    for src in blocks:
        for edge in g.outgoing[src]:
            dst = edge["dst"]
            if edge["kind"] in CONTROL and dst in members:
                edges.append(edge)
                if edge.get("reachable", True):
                    succ[src].append(dst)
                    pred[dst].append(src)
    idom = _dominators(entry, succ, pred)
    return dict(view="clang" if native else "normalized", entry=entry,
                blocks=blocks, edges=edges, idom=idom,
                exits=[fn["cfg_exit"]] if native else [k for k in blocks if not succ[k]],
                unreachable=[k for k in blocks if k not in idom])


def _dominators(entry, succ, pred):
    # Cooper, Harvey and Kennedy's reverse-postorder fixed point.
    seen = set()
    post = []
    stack = [(entry, False)]
    while stack:
        key, done = stack.pop()
        if done:
            post.append(key)
        elif key not in seen:
            seen.add(key)
            stack.append((key, True))
            stack.extend((child, False) for child in succ[key])
    order = {k: i for i, k in enumerate(reversed(post))}
    dom = {entry: entry}
    changed = True
    while changed:
        changed = False
        for key in order:
            if key == entry:
                continue
            parents = iter(p for p in pred[key] if p in dom)
            common = next(parents)
            for other in parents:
                while other != common:
                    if order[other] > order[common]:
                        other = dom[other]
                    else:
                        common = dom[common]
            if dom.get(key) != common:
                dom[key] = common
                changed = True
    dom[entry] = None
    return dom
