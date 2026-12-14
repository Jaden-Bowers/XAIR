"""Source extraction statistics and explicitly requested function queries."""
from collections import Counter

from .scalar import check_return
from .taint import trace_inputs


def _bindings(query, field):
    raw = query.get(field, {})
    if not isinstance(raw, dict) or any(not str(k).isdecimal() for k in raw):
        raise ValueError(f"{field} must be keyed by zero-based parameter index")
    return {int(k): v for k, v in raw.items()}


def report(graph, queries=(), *, solver="xair_scalar_check"):
    counts = Counter(n["kind"] for n in graph.nodes.values())
    units = graph.metadata.get("units", {})
    result = dict(version=1, frontend=graph.metadata.get("frontend"),
                  units=[dict(file=u["file"], mode=u["mode"], reused=u["reused"],
                              effects_reused=u["effects_reused"]) for u in units.values()],
                  nodes=dict(counts), edges=len(graph.edges), diagnostics=graph.diagnostics,
                  unresolved_calls=sum(1 for _ in graph.select("call", status="unresolved")),
                  incomplete_functions=sum(1 for _ in graph.select("function", incomplete=True)),
                  queries=[])
    if "profile" in graph.metadata:
        result["profile"] = graph.metadata["profile"]
    for spec in queries:
        if not isinstance(spec, dict) or not isinstance(spec.get("function"), str):
            raise ValueError("Each query requires a function name or symbol")
        extra = set(spec) - {"function", "taint", "returns", "memory", "inputs", "budget"}
        if extra:
            raise ValueError(f"Unsupported query keys {sorted(extra)}")
        name = spec["function"]
        candidates = [fn for fn in graph.select("function")
                      if name in (fn["id"], fn.get("symbol"), fn.get("name"), fn.get("qualified"))]
        if len(candidates) != 1:
            raise ValueError(f"Expected one function matching {name!r}, found {len(candidates)}. "
                             "Use an unambiguous symbol or graph ID.")
        fn = candidates[0]
        entry = dict(function=name, id=fn["id"], origin=fn["origin"])
        limit = spec.get("budget")
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("Expected a positive integer budget")
        if "taint" in spec:
            params = spec["taint"]
            if params != "all" and not isinstance(params, list):
                raise ValueError("taint must be 'all' or a list of parameter indices")
            entry["taint"] = trace_inputs(graph, fn["id"], parameters=None if params == "all" else params,
                                           budget=limit or 4096)
        expected = spec.get("returns", [])
        if not isinstance(expected, list) or any(type(x) is not int for x in expected):
            raise ValueError("returns must be a list of integers")
        if not expected and "taint" not in spec:
            raise ValueError("Specify taint or expected returns")
        if expected:
            entry["returns"] = [dict(expected=x, **check_return(
                graph, fn["id"], x, tool=solver, inputs=_bindings(spec, "inputs"),
                memory=_bindings(spec, "memory"), budget=limit or 64)) for x in expected]
        result["queries"].append(entry)
    return result
