import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from xair import Graph, analyze, history
from xair.views import region, tile
from xair.store import Store
from xair.evaluation import evaluate

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class GraphTests(unittest.TestCase):
    def test_paired_evaluation(self):
        rows = [dict(project="p", group="family", pair=i, split="test", label=label, score=score)
                for i, scores in enumerate([(0.1, 0.8), (None, 0.5), (0.5, 0.5)])
                for label, score in enumerate(scores)]
        self.assertEqual(evaluate(rows)["test"], dict(pairs=3, extracted=2, ranked=1, ties=1))
        with self.assertRaises(ValueError):
            evaluate(rows[:-1])
        with self.assertRaises(ValueError):
            evaluate(rows + [dict(rows[0], project="other", split="train")])

    def test_validation_and_budget(self):
        g = Graph()
        a, b = g.node("function"), g.node("block")
        g.edge(a, b, "contains")
        self.assertEqual(g.walk(a, budget=1)["frontier"], [b])
        with self.assertRaises(ValueError):
            g.edge(a, "missing", "contains")
        with self.assertRaises(ValueError):
            g.merge({"version": 2})
        with self.assertRaises(ValueError):
            g.merge(g.export())


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class ProjectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for src in EXAMPLES.glob("*.[ch]"):
            shutil.copy(src, self.root)
        self.main = self.root / "main.c"
        self.helper = self.root / "helper.c"

    def test_example(self):
        g = analyze([self.main, self.helper], flags=["-std=c11"])
        self.assertEqual(Graph.load(io.StringIO(json.dumps(g.export()))).export(), g.export())
        obj, = g.select("object", storage="heap")
        self.assertEqual(obj["extent_bytes"], 16)
        events = history(g, obj["id"])["events"]
        self.assertEqual({e["relation"]["kind"] for e in events}, {"allocate", "release", "write", "escape"})
        release, = [e for e in events if e["relation"]["kind"] == "release"]
        self.assertEqual(g.nodes[release["relation"]["evidence"]]["name"], "free")
        self.assertTrue(release["evidence_guards"][0]["truth"])
        write, = [e for e in events if e["relation"]["kind"] == "write"]
        self.assertTrue(write["guards"][0]["truth"])
        self.assertIn(write["event"]["id"], g.related(release["event"]["id"], "may_precede"))
        self.assertTrue(list(g.select("call", name="observe", status="unresolved")))
        self.assertEqual([(n["index"], n["bound"]) for n in g.select("operation", opcode="store")
                          if n.get("bound")], [(7, 8), (8, 8)])
        self.assertFalse(any("address" in n.get("origin", {}) for n in g.nodes.values()))
        self.assertFalse(list(self.root.glob("*.o*")))
        view = region(g, obj["id"])
        self.assertTrue(view["events"])
        self.assertTrue(any(n.get("value") == 16 for n in view["features"]))
        self.assertNotIn(str(self.root), str(view))
        self.assertNotIn(obj["id"], str(view))
        self.assertEqual(len(tile(view)["release"]), len(view["features"]))
        self.assertTrue(region(g, obj["id"], 2)["truncated"])

    def test_reordered_control(self):
        self.main.write_text(self.main.read_text().replace(
            "dispose(p);\n    if (enabled) q[0] = 1;", "q[0] = 1;\n    dispose(p);"))
        g = analyze([self.main, self.helper])
        self.assertTrue(any(e["kind"] == "release" for e in g.edges))
        self.assertFalse(any(e["kind"] == "may_precede" for e in g.edges))

    def test_parallel_merge_is_deterministic(self):
        files = [self.main, self.helper]
        self.assertEqual(analyze(files).export(), analyze(files, workers=2).export())
        with self.assertRaises(ValueError):
            analyze(files, workers=0)

    def test_effect_invalidation(self):
        separate = self.root / "other.c"
        separate.write_text("int independent(void) { return 9; }")
        files = [self.main, separate, self.helper]

        def run(expected, **options):
            g = analyze(files, workers=2, cache=self.root / "cache", **options)
            self.assertEqual([unit["effects_reused"] for unit in g.metadata["units"].values()],
                             expected)
            cold = analyze(files, **options)
            self.assertEqual(g.nodes, cold.nodes)
            self.assertEqual(g.edges, cold.edges)
            return g

        run([False] * 3)
        run([True] * 3)
        self.helper.write_text("void dispose(char *p) {}")
        updated = run([False, True, False])
        self.assertFalse(any(e["kind"] == "release" for e in updated.edges))
        self.assertTrue(next(iter(updated.metadata["units"].values()))["reused"])
        run([False] * 3, models={"observe": {"release": 0}})
        self.helper.write_text("void renamed(char *p) {}")
        split = run([False, True, False])
        self.assertTrue(list(split.select("call", name="dispose", status="unresolved")))

    def test_lazy_queries(self):
        store = Store(self.root / "index.db")
        g = analyze([self.main, self.helper])
        store.save(g)
        fn, = store.functions("dispose")
        call, = store.edges(fn["id"], "calls", reverse=True)
        self.assertEqual(store.node(call["src"])["name"], "dispose")
        self.assertEqual(store.info()["metadata"], g.metadata)
        store.save(analyze([self.main]))
        self.assertFalse(list(store.functions("dispose")))

    def test_pointer_assignment_is_not_a_pointee_store(self):
        self.main.write_text("void free(void *); void f(char *p) { free(p); p = 0; }")
        g = analyze([self.main])
        self.assertFalse(any(e["kind"] == "may_precede" for e in g.edges))

    def test_global_handler_table_candidates(self):
        self.main.write_text("""
            typedef int (*Handler)(int);
            struct Entry { Handler link; };
            int first_handler(int x) { return x + 1; }
            int second_handler(int x) { return x + 2; }
            struct Entry entries[] = {{first_handler}, {second_handler}};
            int dispatch_table(int i, int x) { return entries[i].link(x); }
        """)
        g = analyze([self.main])
        call, = [n for n in g.select("call") if n.get("dispatch") == "indirect"]
        self.assertFalse(list(g.related(call["id"], "calls")))
        self.assertEqual({g.nodes[k]["name"] for k in g.related(call["id"], "may_call")},
                         {"first_handler", "second_handler"})

    def test_callback_argument_candidates_keep_context(self):
        self.main.write_text("""
            int plus_one(int x) { return x + 1; }
            int plus_two(int x) { return x + 2; }
            int apply(int (*callback)(int), int value) { return callback(value); }
            int run(int x) { return apply(plus_one, x) + apply(plus_two, x); }
        """)
        g = analyze([self.main])
        indirect, = g.select("call", dispatch="indirect")
        self.assertFalse(list(g.related(indirect["id"], "calls")))
        candidates = [edge for edge in g.outgoing[indirect["id"]]
                      if edge["kind"] == "may_call" and edge.get("source") == "argument"]
        self.assertEqual({g.nodes[edge["dst"]]["name"] for edge in candidates},
                         {"plus_one", "plus_two"})
        self.assertEqual(len({edge["context"] for edge in candidates}), 2)

    def test_local_function_pointer_candidates(self):
        self.main.write_text("""
            int first(int x) { return x + 1; }
            int second(int x) { return x + 2; }
            int run(int x) {
                int (*selected)(int) = first;
                if (x) selected = second;
                return selected(x);
            }
        """)
        g = analyze([self.main])
        call, = g.select("call", dispatch="indirect")
        self.assertFalse(list(g.related(call["id"], "calls")))
        candidates = [edge for edge in g.outgoing[call["id"]]
                      if edge["kind"] == "may_call" and edge.get("source") == "local_value"]
        self.assertEqual({g.nodes[edge["dst"]]["name"] for edge in candidates},
                         {"first", "second"})
        self.assertEqual(len({edge["evidence"] for edge in candidates}), 2)

    def test_cache_and_configuration(self):
        self.main.write_text('#include "lifetime.h"\nint f(void){ return NUMBER; }')
        self.helper.write_text("int g(void){return 2;}")
        db = self.root / "compile_commands.json"
        db.write_text(json.dumps([dict(directory=str(self.root), file=p.name,
                                       arguments=["unused-compiler", "-c", "-DNUMBER=7",
                                                  p.name, "-o", "ignored.o"])
                                  for p in [self.main, self.helper]]))

        def run():
            g = analyze(commands=db, cache=self.root / "cache")
            self.assertTrue(list(g.select("constant", value=7)))
            return [u["reused"] for u in g.metadata["units"].values()]

        self.assertEqual(run(), [False, False])
        self.assertEqual(run(), [True, True])
        (self.root / "lifetime.h").write_text("void changed(void);")
        self.assertEqual(run(), [False, True])
        self.assertFalse((self.root / "ignored.o").exists())

    def test_partial_mode(self):
        self.main.write_text('#include "absent.h"\nint f(void){return 0;}')
        with self.assertRaises(ValueError):
            analyze([self.main])
        g = analyze([self.main], tolerant=True)
        self.assertEqual(next(iter(g.metadata["units"].values()))["mode"], "partial")
        self.assertIn("absent.h", g.diagnostics[0]["message"])

    def test_project_and_command_strings(self):
        src = self.root / "two words.c"
        src.write_text("int number(void) { return NUMBER; }")
        config = self.root / "config.json"
        config.write_text(json.dumps(dict(files=[src.name], flags=["-DNUMBER=23"])))
        db = self.root / "commands.json"
        db.write_text(json.dumps([dict(directory=".", file=src.name,
            command='cc -c -g -DNUMBER=42 "two words.c" -o ignored.o')]))
        g = analyze(project=config, commands=db)
        self.assertEqual(sorted(n["value"] for n in g.select("constant")), [23, 42])
        self.assertEqual(len(g.metadata["units"]), 2)

    def test_recursive_custom_model(self):
        self.main.write_text("""
            void drop(char *);
            void forward(char *p, int n) {
                if (n) forward(p, n-1);
                else drop(p);
            }
            void f(char *p) { forward(p, 1); p[0] = 0; }
        """)
        g = analyze([self.main], models={"drop": {"release": 0}})
        self.assertTrue(any(e["kind"] == "may_precede" for e in g.edges))
