"""Address-independent, JSON-serializable program graph."""
from collections import defaultdict, deque
import json


class Graph:
    def __init__(self, prefix="n"):
        self.prefix = prefix
        self.nodes = {}
        self.edges = []
        self.diagnostics = []
        self.metadata = {}
        self.outgoing = defaultdict(list)
        self.incoming = defaultdict(list)

    def node(self, kind, **attrs):
        key = f"{self.prefix}{len(self.nodes)}"
        self._insert(dict(attrs, id=key, kind=kind))
        return key

    def _insert(self, node):
        key = node["id"]
        if not isinstance(key, str) or not node["kind"] or key in self.nodes:
            raise ValueError(f"Invalid or duplicate node {key}")
        self.nodes[key] = node

    def edge(self, src, dst, kind, **attrs):
        if src not in self.nodes or dst not in self.nodes:
            raise ValueError(f"Dangling {kind} edge {src} -> {dst}")
        edge = dict(attrs, src=src, dst=dst, kind=kind)
        self.edges.append(edge)
        self.outgoing[src].append(edge)
        self.incoming[dst].append(edge)

    def select(self, kind, **attrs):
        return (n for n in self.nodes.values() if n["kind"] == kind and
                all(n.get(k) == v for k, v in attrs.items()))

    def cfg(self, function, *, view="auto"):
        """Get a function's compiler or normalized CFG and immediate dominators."""
        from .cfg import control_flow
        return control_flow(self, function, view)

    def related(self, key, *kinds, reverse=False):
        index, field = (self.incoming, "src") if reverse else (self.outgoing, "dst")
        for e in index.get(key, ()):
            if not kinds or e["kind"] in kinds:
                yield e[field]

    def walk(self, key, *kinds, reverse=False, budget=10000):
        """Breadth-first slice, with an explicit frontier when truncated."""
        if key not in self.nodes or budget < 1:
            raise ValueError("Invalid slice root or budget")
        todo = deque([key])
        seen = {key}
        result = []
        while todo and len(result) < budget:
            current = todo.popleft()
            result.append(current)
            for other in self.related(current, *kinds, reverse=reverse):
                if other not in seen:
                    todo.append(other)
                    seen.add(other)
        return dict(nodes=result, frontier=list(todo),
                    unresolved=[i for i in result if self.nodes[i].get("status") == "unresolved"])

    def merge(self, data):
        if data["version"] != 1:
            raise ValueError("Unsupported program graph version")
        for node in data["nodes"]:
            self._insert(node.copy())
        for edge in data["edges"]:
            self.edge(**edge)
        self.diagnostics.extend(data["diagnostics"])

    def export(self):
        return dict(version=1, nodes=list(self.nodes.values()), edges=self.edges,
                    diagnostics=self.diagnostics, metadata=self.metadata)

    @classmethod
    def load(cls, stream):
        data = json.load(stream)
        graph = cls()
        graph.merge(data)
        graph.metadata = data.get("metadata", {})
        return graph
