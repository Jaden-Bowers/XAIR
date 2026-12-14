"""Interprocedural bounded symbolic execution on small synthetic C units."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from xair import analyze
from xair.scalar import check_return


TOOL = os.environ.get("XAIR_SCALAR_CHECK") or shutil.which("xair_scalar_check")


@unittest.skipUnless(shutil.which("clang") and TOOL, "requires clang and xair_scalar_check")
class MemoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            caller = Path(folder) / "caller.c"
            helper = Path(folder) / "helper.c"
            helper.write_text("""
                int choose(int n) { if (n < 0) return 4; return 6; }
                void put(int *p, int i, int value) { p[i] = value; }
                int *identity(int *p) { return p; }
                void redirect(int **slot, int *to) { *slot = to; **slot = 11; }
                int bump(int *p) { *p = *p + 1; return *p; }
                int recur(int x) { return recur(x); }
                int steps(int *p, int n) {
                    if (n <= 0) return *p;
                    int local = n;
                    *p += n;
                    return steps(p, n - 1) + local;
                }
            """)
            caller.write_text("""
                int choose(int); void put(int *, int, int); int *identity(int *);
                int bump(int *); int recur(int);
                void redirect(int **, int *);
                int slots(void) {
                    int a = 3, b = 6;
                    int *p = &a;
                    redirect(&p, &b);
                    return a + b + *p;
                }
                int steps(int *, int);
                void *malloc(__SIZE_TYPE__); void free(void *);
                int calls(int x) {
                    int y = choose(x);
                    if (x < 0) return y;
                    return choose(x) + 1;
                }
                int repeated(void) {
                    int y = 1; int *p = identity(&y);
                    int a = bump(p); int b = bump(&y);
                    return 10 * a + b;
                }
                int array(int i) {
                    int a[3] = {2, 4, 6};
                    int *q = &a[0]; put(q, i, 9);
                    return a[0];
                }
                int same(int i) {
                    int a[4]; int *p = a + i;
                    *p = 13; return a[i];
                }
                int partial(int i) { int a[3] = {2}; return a[i]; }
                int narrow(void) { char c = 42; char *p = &c; return *p; }
                int input(int *p) { if (!p) return -1; put(p,0,4); return p[0]+p[1]; }
                int local(int flag) {
                    int a = 2; int b = 1;
                    int *p = flag ? &a : &b;
                    *p = 3; return a + b;
                }
                int heap(int i) {
                    int *a = malloc(sizeof(int) * 2);
                    if (!a) return -1;
                    put(a, i, 8); int x = a[i]; free(a); return x;
                }
                int dynamic(__SIZE_TYPE__ n) {
                    int *p = malloc(n);
                    if (!p) return -1;
                    p[1] = 5;
                    int result = n < 2 * sizeof(int) ? 7 : p[1];
                    free(p);
                    return result;
                }
                int expired(void) {
                    int *p; { int y = 1; p = &y; }
                    return *p;
                }
                int released(void) {
                    int *p = malloc(sizeof(int)); *p = 1; free(p); return *p;
                }
                int uninitialized(void) { int a[2]; return a[1]; }
                int recursive(void) { return recur(0); }
                int finite(void) { int v = 1; return steps(&v, 3); }
                int updates(void) {
                    int a[2] = {2, 5};
                    int i = 0;
                    a[i++] += 3;
                    int prev = a[i]++;
                    return a[0] + a[1] + prev;
                }
                int out(int i) {
                    int a[2] = {1, 2};
                    if (i >= 2) return a[i]; return 0;
                }
            """)
            cls.graph = analyze([caller, helper])

    def query(self, name, value, **kw):
        fn, = self.graph.select("function", name=name)
        return check_return(self.graph, fn["id"], value, tool=TOOL, **kw)

    def test_memory(self):
        cases = {
            "calls": ([4, 7], [6]),
            "repeated": ([23], [22]),
            "array": ([2, 9], [4]),
            "same": ([13], [0]),
            "partial": ([0, 2], [1]),
            "narrow": ([42], [-1]),
            "local": ([4, 5], [3]),
            "heap": ([-1, 8], [0]),
            "dynamic": ([-1, 5], [7]),
            "slots": ([25], [15]),
            "out": ([0], [1]),
            "finite": ([13], [12]),
            "updates": ([16], [17]),
        }
        for name, (yes, no) in cases.items():
            for value in yes + no:
                with self.subTest(name=name, value=value):
                    result = self.query(name, value)
                    self.assertEqual(result["status"], "sat" if value in yes else "unsat", result)

    def test_memory_parameters(self):
        self.assertEqual(self.query("input", 1)["status"], "unknown")
        self.assertEqual(self.query("input", -1, memory={0: None})["status"], "sat")
        self.assertEqual(self.query("input", 9, memory={0: [0,5]})["status"], "sat")
        self.assertEqual(self.query("input", 6, memory={0: [None,5]})["status"], "unsat")
        self.assertEqual(self.query("input", 6, memory={0: [0,None]})["status"], "sat")
        with self.assertRaises(ValueError):
            self.query("input", 0, memory={1: [1]})

    def test_unknown(self):
        for name in ("expired", "released", "uninitialized", "recursive"):
            with self.subTest(name=name):
                result = self.query(name, 1)
                self.assertEqual(result["status"], "unknown", result)
        self.assertIn("budget", self.query("calls", 4, budget=2)["reasons"])


@unittest.skipUnless(shutil.which("clang") and TOOL, "requires clang and xair_scalar_check")
class BoundInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "values.cpp"
            source.write_text("""
                void add(int &out, const int &amount) { out += amount; }
                void twice(int &n) { add(n, n); }
                int by_ref(int n) {
                    int x = 3;
                    add(x, n);
                    twice(x);
                    return x + n;
                }
                int root_ref(int &x) { twice(x); return x; }
                int literal_ref(int x) { add(x, 3); return x; }
                int row_ref(int i) {
                    int a[2] = {2, 4};
                    twice(a[i]);
                    return a[0] + a[1];
                }
                int pick(int i, char **words) {
                    if (words[i]) return words[i][0];
                    return -1;
                }
                int terminator(char **words) { return words[1][2]; }
                int values(int **rows, int i) { return rows[i][1]; }
                int first(unsigned char *p) { return p[0]; }
                int inc(unsigned char x) { return x + 1; }
            """)
            cls.graph = analyze([source])

    def query(self, name, value, **kw):
        fn, = self.graph.select("function", name=name)
        return check_return(self.graph, fn["id"], value, tool=TOOL, **kw)["status"]

    def test_references(self):
        for name, n, value in (("by_ref", 4, 18), ("root_ref", 3, 6),
                               ("row_ref", 0, 8), ("row_ref", 1, 10), ("literal_ref", 5, 8)):
            with self.subTest(name=name, n=n):
                self.assertEqual(self.query(name, value, inputs={0:n}), "sat")
                self.assertEqual(self.query(name, value + 1, inputs={0:n}), "unsat")

    def test_rows(self):
        words = {1: ["tool", "ok", None]}
        self.assertEqual(self.query("pick", ord("o"), memory=words, inputs={0:1}), "sat")
        self.assertEqual(self.query("pick", ord("t"), memory=words, inputs={0:1}), "unsat")
        self.assertEqual(self.query("pick", -1, memory=words, inputs={0:2}), "sat")
        self.assertEqual(self.query("pick", 99, memory=words), "unsat")
        self.assertEqual(self.query("terminator", 0, memory={0: ["tool", "ok"]}), "sat")
        self.assertEqual(self.query("values", 5, memory={0: [[2, 3], [4, 5]]}), "sat")
        self.assertEqual(self.query("values", 4, memory={0: [[2, 3], [4, 5]]}), "unsat")
        self.assertEqual(self.query("values", 4, memory={0: [[2, None]]}), "sat")
        self.assertEqual(self.query("first", 255, memory={0: bytes([255])}), "sat")
        self.assertEqual(self.query("inc", 256, inputs={0:255}), "sat")

    def test_invalid_bindings(self):
        for kw in (dict(inputs={False: 1}), dict(inputs={0: -1}), dict(inputs={0: True}),
                   dict(inputs={0: 256}), dict(memory=[]), dict(memory={0: [0]})):
            with self.assertRaises(ValueError):
                self.query("inc", 1, **kw)
        for bad in ([1, 2], [[1, True]], [[]], ["str"]):
            with self.assertRaises(ValueError):
                self.query("values", 1, memory={0: bad})
