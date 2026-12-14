"""Local model inputs. Keep origin, path and ID lookup in the source graph."""
from collections import deque

EVENTS = {"allocate", "lifetime_end", "read", "write", "release", "escape", "cleanup"}
FEATURES = ("kind", "opcode", "value", "extent", "extent_bytes", "bound", "index",
            "storage", "bits", "machine_type", "dimensions", "status")


def region(graph, seed, limit=64):
    """BFS neighborhood. Sequence order is structural, never an execution trace."""
    if not 1 <= limit <= 256:
        raise ValueError("Region limit must be between 1 and 256")
    todo = deque([seed])
    seen = {seed}
    keys = []
    while todo and len(keys) < limit:
        key = todo.popleft()
        keys.append(key)
        for reverse in (False, True):
            for other in graph.related(key, reverse=reverse):
                if other not in seen:
                    seen.add(other)
                    todo.append(other)
    index = {k: i for i, k in enumerate(keys)}
    features = []
    for key in keys:
        n = graph.nodes[key]
        row = {f: n[f] for f in FEATURES if f in n}
        if "binary_hash" in graph.metadata:
            # A native immediate may encode an absolute address.
            row.pop("value", None)
        if n["kind"] == "call" and n.get("name") in graph.metadata.get("models", {}):
            row["api"] = n["name"]
        features.append(row)
    relations = [(index[k], e["kind"], index[e["dst"]], e.get("index"), e.get("truth"))
                 for k in keys for e in graph.outgoing[k] if e["dst"] in index]
    events = [e for e in relations if e[1] in EVENTS]
    return dict(features=features, relations=relations, events=events,
                sequence=[i for i, n in enumerate(features) if n["kind"] in ("operation", "call")],
                truncated=bool(todo))


def tile(view):
    """Binary adjacency channels with shared feature row order."""
    size = len(view["features"])
    if size > 256:
        raise ValueError("Expected a bounded region")
    channels = {}
    for src, kind, dst, _, _ in view["relations"]:
        if kind not in channels:
            channels[kind] = [[0] * size for _ in range(size)]
        channels[kind][src][dst] = 1
    return channels
