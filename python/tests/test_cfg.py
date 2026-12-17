"""Integration checks compare the imported graph with LibTooling's own records."""
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from xair import Graph, analyze, check_return

TOOL = os.environ.get("XAIR_CLANG_CFG") or shutil.which("xair_clang_cfg")
SOLVER = os.environ.get("XAIR_SCALAR_CHECK") or shutil.which("xair_scalar_check")
CLANG = os.environ.get("XAIR_CFG_DRIVER", "clang")


class FlowTests(unittest.TestCase):
    def test_dominators_ignore_dead_blocks(self):
        g = Graph()
        fn = g.node("function")
        start, a, b, merge, dead = [g.node("block") for _ in range(5)]
        for key in (start, a, b, merge, dead):
            g.edge(fn, key, "contains")
        g.edge(start, a, "true")
        g.edge(start, b, "false")
        g.edge(a, merge, "next")
        g.edge(b, merge, "next")
        g.edge(merge, a, "next")
        g.edge(dead, a, "next")
        self.assertEqual(g.cfg(fn)["idom"], {start: None, a: start, b: start, merge: start})
        self.assertEqual(g.cfg(fn)["unreachable"], [dead])
        with self.assertRaises(ValueError):
            g.cfg(fn, view="clang")


@unittest.skipUnless(TOOL, "requires Clang 21.1 LibTooling adapter")
class ClangTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.cpp = self.root / "sample.cpp"
        self.cpp.write_text("""
            template<class T> T twice(T n) { return n+n; }
            struct Base { virtual int get() const {return 1;} int id(int n){return n;} };
            struct Child : Base { int get() const override {return 2;} };
            struct Guard { ~Guard(); };
            void use(const Guard&);
            int f(Base& b) {
                Guard g;
                try { use(Guard()); if (b.get()) throw 1; }
                catch (int) { return b.id(3); }
                return twice(4);
            }
            int invoke(int n) { return twice(n); }
        """)

    def build(self, **options):
        return analyze([self.cpp], clang=CLANG, clang_cfg=TOOL, flags=["-std=c++17"], **options)

    def test_native_fidelity_and_cpp(self):
        raw = json.loads(subprocess.check_output([TOOL, self.cpp, "--", "-std=c++17"]))
        graph = self.build(cache=self.root / "cache")
        self.assertEqual(self.build(cache=self.root / "cache").nodes, graph.nodes)
        self.assertEqual(Graph.load(StringIO(json.dumps(graph.export()))).export(), graph.export())
        for fn in raw["functions"]:
            n, = graph.select("function", compiler_symbol=fn["symbol"])
            cfg = graph.cfg(n["id"])
            self.assertEqual(cfg["view"], "clang")
            self.assertEqual(graph.nodes[cfg["entry"]]["number"], fn["entry"])
            self.assertEqual(len(cfg["blocks"]), len(fn["blocks"]))
            for block, key in zip(fn["blocks"], cfg["blocks"]):
                items = [graph.nodes[i]["element"] for i in graph.related(key, "contains")]
                self.assertEqual(items, [e["kind"] for e in block["elements"]])
                actual = [(graph.nodes[e["dst"]]["number"], e["index"], e["reachable"])
                          for e in cfg["edges"] if e["src"] == key]
                self.assertEqual(actual, [(e["target"], e["index"], e["reachable"])
                                          for e in block["successors"] if e["target"] is not None])
        self.assertTrue(list(graph.select("function", template_instantiation=True)))
        f, = graph.select("function", name="f")
        self.assertTrue(any(e["kind"] == "exceptional" for e in graph.cfg(f["id"])["edges"]))
        self.assertEqual(graph.cfg(f["id"], view="normalized")["view"], "normalized")
        for kind in ("AutomaticObjectDtor", "TemporaryDtor", "LifetimeEnds"):
            self.assertTrue(list(graph.select("clang_element", element=kind)), kind)
        virtual, = graph.select("call", dispatch="virtual")
        self.assertEqual(len(list(graph.related(virtual["id"], "may_call"))), 2)
        self.assertFalse(list(graph.related(virtual["id"], "calls")))
        direct, = graph.select("call", name="id")
        self.assertTrue(list(graph.related(direct["id"], "receiver", reverse=True)))
        self.assertTrue(list(graph.related(direct["id"], "calls")))
        self.assertTrue(list(graph.related(direct["id"], "lowers_to", reverse=True)))

    def test_placement_and_unwind_in_both_views(self):
        self.cpp.write_text("""
            struct Pool { void* ptr; };
            struct Entry {
                static void *operator new(__SIZE_TYPE__, Pool& p) { return p.ptr; }
                static void operator delete(void*, Pool&) {}
                Entry();
            };
            struct Guard { ~Guard(); bool ready() noexcept; };
            void create(bool enabled, Pool& p) {
                try { if (enabled && Guard().ready()) new(p) Entry(); }
                catch (...) { return; }
            }""")
        g = self.build()
        self.assertFalse(g.diagnostics)
        fn, = g.select("function", name="create")
        for view in ("normalized", "clang"):
            cfg = g.cfg(fn["id"], view=view)
            self.assertTrue(any(e["kind"] == "exceptional" for e in cfg["edges"]))
        call, = g.select("call", placement=True)
        target, = g.related(call["id"], "calls")
        self.assertEqual(g.nodes[target]["name"], "operator new")
        self.assertTrue(list(g.select("operation", cleanup_decision=True)))
        self.assertTrue(list(g.select("clang_element", element="TemporaryDtor")))
        self.assertTrue(list(g.select("operation", opcode="initialization_failure_delete")))
        self.assertEqual(Graph.load(StringIO(json.dumps(g.export()))).export(), g.export())

    def test_header_declaration_is_shared_without_a_value(self):
        (self.root / "decl.h").write_text("extern int shared; enum Kind { K=17 };")
        src = self.root / "decl.c"
        src.write_text('#include "decl.h"\nint f(void){return shared+K;} int g(void){return shared;}')
        g = analyze([src], clang=CLANG, clang_cfg=TOOL)
        obj, = g.select("object", header_declaration=True)
        self.assertFalse(obj["value_known"])
        self.assertEqual(obj["name"], "shared")
        self.assertFalse(list(g.related(obj["id"], "contains", reverse=True)))
        self.assertEqual(obj["origin"]["line"], 2)
        self.assertTrue(list(g.select("constant", name="K", value=17)))

    def test_offsetof_uses_target_layout(self):
        src = self.root / "offset.c"
        src.write_text("""struct S { char a; int x; };
            unsigned long offset(void) { return __builtin_offsetof(struct S, x); }""")
        g = analyze([src], clang=CLANG, clang_cfg=TOOL)
        op, = g.select("operation", opcode="offsetof")
        field, = g.select("field_layout", name="x")
        self.assertEqual(op["value"] * 8, field["bit_offset"])
        self.assertNotIn("status", op)

    def test_layout_and_pruned_successors(self):
        src = self.root / "record.c"
        src.write_text("struct R {char name[8]; unsigned bits:3;}; int f(void){if(0)return 1;return 2;}")
        g = analyze([src], clang=CLANG, clang_cfg=TOOL)
        record, = g.select("record", name="R")
        one, two = g.related(record["id"], "field_layout")
        self.assertEqual(g.nodes[one]["bit_width"], 64)
        self.assertEqual(g.nodes[two]["bit_width"], 3)
        fn, = g.select("function")
        cfg = g.cfg(fn["id"])
        self.assertTrue(cfg["unreachable"])
        self.assertTrue(any(not e["reachable"] for e in cfg["edges"]))

    def test_member_initialization_and_operator(self):
        self.cpp.write_text("""
            struct Box {
                int x;
                Box(int a): x(a) {}
                int operator+(int y) const {return x+y;}
                ~Box() {}
            };
            int use(int x) { Box b(x); return b+1; }
        """)
        g = self.build()
        init, = g.select("operation", opcode="member_init")
        field, = g.related(init["id"], "write", reverse=True)
        layout, = g.related(field, "layout")
        self.assertEqual(g.nodes[layout]["bit_offset"], 0)
        call, = g.select("call", name="operator+")
        self.assertEqual(len(list(g.related(call["id"], "receiver", reverse=True))), 1)
        self.assertEqual(len(list(g.related(call["id"], "argument", reverse=True))), 1)
        self.assertEqual(len(list(g.related(call["id"], "calls"))), 1)
        dtor, = g.select("clang_element", element="AutomaticObjectDtor")
        target, = g.related(dtor["id"], "compiler_call")
        self.assertEqual(g.nodes[target]["name"], "~Box")

    @unittest.skipUnless(SOLVER, "requires XAIR scalar checker")
    def test_two_file_pointer_update(self):
        helper = self.root / "helper.c"
        caller = self.root / "caller.c"
        helper.write_text("void redirect(int **out, int *p) { *out = p; }")
        caller.write_text("""
            void redirect(int **, int *);
            int example(int x) {
                int a = 1, b = 2;
                int *q = &a;
                redirect(&q, &b);
                *q = x;
                if (x == 4) return a + b;
                return 0;
            }
        """)
        g = analyze([caller, helper], clang=CLANG, clang_cfg=TOOL, workers=2)
        fn, = g.select("function", name="example")
        self.assertEqual(g.cfg(fn["id"])["view"], "clang")
        callee, = g.select("function", name="redirect")
        self.assertTrue(list(g.related(callee["id"], "may_assign_out")))
        self.assertEqual(check_return(g, fn["id"], 5, tool=SOLVER)["status"], "sat")
        self.assertEqual(check_return(g, fn["id"], 6, tool=SOLVER)["status"], "unsat")

    @unittest.skipUnless(SOLVER, "requires XAIR scalar checker")
    def test_template_execution(self):
        g = self.build()
        fn, = g.select("function", name="invoke")
        self.assertEqual(check_return(g, fn["id"], 6, tool=SOLVER)["status"], "sat")
        self.assertEqual(check_return(g, fn["id"], 7, tool=SOLVER)["status"], "unsat")
