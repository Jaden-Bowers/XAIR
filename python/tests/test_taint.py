import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from xair import analyze, report, trace_inputs


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class LabelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b, c = root/"a.c", root/"b.c", root/"c.cpp"
            a.write_text("""
                int first(int x, int y);
                void assign(int *p, int x);
                int simple(int x, int y) { return x + 1; }
                int overwrite(int x) { int a = x; a = 42; return a; }
                int jump(int x, int y) { goto use; int a=x; use: a=y; return a; }
                int join(int x, int y, int n) { if (n) x = y; return x; }
                int constant(int x) { if (x) return 1; return 0; }
                int choose(int x, int y) { return first(x,y) + first(1,x); }
                int local(int x,int y) { int a=x; assign(&a,y); return a; }
                int from_array(int x, int y) { int a[2]={x,y}; return a[1]; }
                int read_array(int *p) { return p[1]; }
                int reset(int *p, int x) { p[0]=x; return p[0]; }
                int maybe(int *p, int x, int c) { if (c) p[0]=x; return p[0]; }
                int loop(int x,int y,int n) { while (n--) x = y; return x; }
                int unresolved(int x);
                int partial(int x) {return unresolved(x);}
                int recursive(int n) { if (!n) return 1; return recursive(n-1); }
                struct Sample { int value; };
                int field_read(struct Sample *p) { return p->value; }
                int field_write(struct Sample *p, int x) { p->value=x; return p->value; }
                int field_local(int x) { struct Sample s; s.value=x; return s.value; }
                struct Outer { struct Sample *next; };
                int nested_field_read(struct Outer *p) { return p->next->value; }
                int identity_callback(int x) { return x; }
                int apply_callback(int (*fn)(int), int x) { return fn(x); }
                int invoke_callback(int x) { return apply_callback(identity_callback, x); }
            """)
            b.write_text("int first(int a, int b){return a;} void assign(int *p, int x){*p=x;}")
            c.write_text("""
                void replace(int& value, int other) { value = other; }
                int reference(int x,int y) { int r=x; replace(r,y); return r; }
                int copy(int x) { const int& r = x; return r; }
            """)
            cls.graph = analyze([a,b,c])

    def find(self, name):
        fn, = self.graph.select("function", name=name)
        return fn["id"]

    def test_explicit_flow(self):
        for name, expected in [("simple",[0]), ("overwrite",[]), ("join",[0,1]),
                               ("constant",[]), ("loop",[0,1]), ("jump",[1])]:
            with self.subTest(name=name):
                result = trace_inputs(self.graph, self.find(name))
                self.assertEqual(result["returns"], expected, result)
                self.assertEqual(result["status"], "complete", result)

    def test_calls_and_memory(self):
        for name, expected in [("choose",[0]), ("local",[1]), ("reference",[1]),
                               ("from_array",[1]), ("read_array",[0]), ("copy",[0]),
                               ("reset",[1]), ("maybe",[0,1])]:
            with self.subTest(name=name):
                result = trace_inputs(self.graph, self.find(name))
                self.assertEqual(result["returns"], expected, result)
                self.assertEqual(result["status"], "complete", result)
        self.assertEqual(trace_inputs(self.graph, self.find("simple"), parameters=[1])["returns"], [])

    def test_struct_fields(self):
        for name, expected in (("field_read", [0]), ("field_write", [1]),
                               ("field_local", [0]), ("nested_field_read", [0])):
            with self.subTest(name=name):
                result = trace_inputs(self.graph, self.find(name))
                self.assertEqual(result["returns"], expected, result)
                self.assertEqual(result["status"], "complete", result)

    def test_bound_function_pointer(self):
        result = trace_inputs(self.graph, self.find("invoke_callback"))
        self.assertEqual(result["returns"], [0], result)
        self.assertEqual(result["status"], "complete", result)

    def test_boundaries(self):
        for name in ("partial","recursive"):
            result = trace_inputs(self.graph, self.find(name))
            self.assertEqual(result["status"], "partial")
            self.assertTrue(result["issues"])
        self.assertEqual(trace_inputs(self.graph, self.find("join"), budget=1)["status"], "partial")
        with self.assertRaises(ValueError):
            trace_inputs(self.graph, self.find("choose"), parameters=[-1])

    def test_report(self):
        summary = report(self.graph, [{"function":"simple", "taint":"all"}])
        self.assertEqual(summary["queries"][0]["taint"]["returns"], [0])
        self.assertEqual(len(summary["units"]), 3)
        with self.assertRaises(ValueError):
            report(self.graph, [{"function":"missing","taint":[0]}])

    @unittest.skipUnless(os.environ.get("XAIR_SCALAR_CHECK"), "requires native solver")
    def test_mixed_project(self):
        root = Path(__file__).resolve().parents[1] / "examples" / "mixed"
        g = analyze(project=root/"project.json", workers=2)
        queries = json.loads((root/"queries.json").read_text())["queries"]
        score, letter = report(g, queries, solver=os.environ["XAIR_SCALAR_CHECK"])["queries"]
        for entry in (score, letter):
            self.assertEqual([r["status"] for r in entry["returns"]], ["sat", "unsat"])
        self.assertEqual(score["taint"]["returns"], [0,1])
        self.assertEqual(letter["taint"]["returns"], [1])
        self.assertEqual(letter["taint"]["status"], "partial")

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "input.c"
            source.write_text("int scale(int n){return n*3;}")
            q = root / "queries.json"
            q.write_text(json.dumps({"queries":[{"function":"scale","taint":[0]}]}))
            summary = root / "summary.json"
            cmd = [sys.executable, "-m", "xair", source, "--queries", q, "--report", summary,
                   "--profile", "-o", root / "out.json"]
            subprocess.run(cmd, check=True)
            data = json.loads(summary.read_text())
            self.assertIn("profile", data)
            self.assertEqual(data["queries"][0]["taint"]["returns"], [0])
            failed = subprocess.run(cmd[:-1]+[source], capture_output=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(source.read_text().startswith("int scale"))
