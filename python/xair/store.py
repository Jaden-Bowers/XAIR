"""Indexed snapshots for querying individual nodes and neighborhoods on disk."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3


class Store:
    def __init__(self, path):
        self.path = Path(path)

    def save(self, graph):
        """Atomically publish a snapshot in a dedicated SQLite database."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS xair_nodes "
                       "(id TEXT PRIMARY KEY, kind TEXT, symbol TEXT, data TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS xair_edges (src TEXT, dst TEXT, kind TEXT, data TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS xair_info (data TEXT)")
            db.execute("CREATE INDEX IF NOT EXISTS xair_symbols ON xair_nodes(kind,symbol)")
            db.execute("CREATE INDEX IF NOT EXISTS xair_sources ON xair_edges(src,kind)")
            db.execute("CREATE INDEX IF NOT EXISTS xair_destinations ON xair_edges(dst,kind)")
            db.execute("DELETE FROM xair_nodes")
            db.execute("DELETE FROM xair_edges")
            db.execute("DELETE FROM xair_info")
            db.executemany("INSERT INTO xair_nodes VALUES (?,?,?,?)",
                           ((n["id"], n["kind"], n.get("symbol"), json.dumps(n))
                            for n in graph.nodes.values()))
            db.executemany("INSERT INTO xair_edges VALUES (?,?,?,?)",
                           ((e["src"], e["dst"], e["kind"], json.dumps(e)) for e in graph.edges))
            info = dict(version=1, metadata=graph.metadata, diagnostics=graph.diagnostics)
            db.execute("INSERT INTO xair_info VALUES (?)", (json.dumps(info),))

    def _query(self, sql, args=()):
        with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            for row in db.execute(sql, args):
                yield json.loads(row[0])

    def info(self):
        return next(self._query("SELECT data FROM xair_info"))

    def functions(self, symbol):
        return self._query("SELECT data FROM xair_nodes WHERE kind='function' AND symbol=?", (symbol,))

    def node(self, key):
        return next(self._query("SELECT data FROM xair_nodes WHERE id=?", (key,)), None)

    def edges(self, key, kind, reverse=False):
        field = "dst" if reverse else "src"
        return self._query(f"SELECT data FROM xair_edges WHERE {field}=? AND kind=?", (key, kind))
