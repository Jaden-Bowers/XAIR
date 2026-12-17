import os
from pathlib import Path
import shutil
import tempfile
import unittest

from xair import analyze
from xair.scalar import check_return, check_call_argument, check_out_of_bounds


TOOL = os.environ.get("XAIR_SCALAR_CHECK") or shutil.which("xair_scalar_check")


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class ScalarTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        file = root / "input.c"
        file.write_text("""
        int choose(int x) {
            int y = 2;
            if (x < 0) y = 3;
            if (x >= 0 && y == 3) return 8;
            return y;
        }
        unsigned inc(unsigned x) { return x + 1u; }
        int positive(int x) { if (x > 0) return x + 1; return 1; }
        int branch(int x) { return x < 0 ? -3 : 5; }
        int extension(unsigned char x) { return x; }
        int count(int n) { while (n > 0) n = n - 1; return n; }
        int external(void);
        int call(void) { return external(); }
        int skipped(void) { goto L; int x=9; L: return x; }
        int assigned(void) { goto L; int x=9; L: x=4; return x; }
        long long quotient(long long x, long long y) { return x/y; }
        long long remainder64(long long x, long long y) { return x%y; }
        long long product(long long x, long long y) { return x*y; }
        long long sum64(long long x, long long y) { return x+y; }
        long long diff64(long long x, long long y) { return x-y; }
        unsigned residue(unsigned x, unsigned y) { x %= y; return x; }
        unsigned divided(unsigned x, unsigned y) { x /= y; return x; }
        int dispatch(int x) {
            int y = 0;
            do {
                switch (x) {
                    case 3: case 5: y = 1;
                    case 7: y = y + 2; break;
                    default: goto done;
                }
                y = y + 1;
            } while (0);
        done:
            return y;
        }
        void observe(int);
        void marker(int x) { if (x > 0) observe(x == 7); }
        struct Box { int x; };
        void field_marker(struct Box *p) { if (p->x == 7) observe(p->x == 8); }
        int bound_probe(int i) { int a[2]={1,2}; return a[i]; }
        unsigned long shift_probe(unsigned x) { return 1UL << x; }
        int signed_shift(int x) { return 1 << x; }
        int local_field(int x) { struct Box b; b.x=x; return b.x; }
        struct Buffer { char *data; };
        void dynamic_buffer(struct Buffer *b, int i) { b->data[i] = 1; }
        struct Hook { void (*fn)(void); };
        int optional_hook(struct Hook *h) { return h->fn == 0 ? 1 : 2; }
        int pointer_integer_roundtrip(struct Box *p) {
            struct Box *q = (struct Box *)(__UINTPTR_TYPE__)(void *)p;
            return q->x;
        }
        struct Owner { struct Box *child; };
        struct Nested { struct Box item; };
        int nested_value(struct Nested *p) { return p->item.x; }
        typedef struct Box BoxAlias;
        int alias_copy(BoxAlias *p) { BoxAlias local = *p; return local.x; }
        void free(void *);
        int owner_value(struct Owner *p) { return p->child->x; }
        int owner_release(struct Owner *p) { free(p->child); return 1; }
        int external_update(struct Box *);
        int external_model_probe(struct Box *changed, struct Box *separate) {
            external_update(changed);
            return separate->x;
        }
        void *memset(void *, int, __SIZE_TYPE__);
        void *memcpy(void *, const void *, __SIZE_TYPE__);
        struct Pair { int x; int y; };
        int copied_pair(struct Pair *p) {
            struct Pair q;
            memcpy(&q, p, sizeof(q));
            return q.x;
        }
        int zero_whole_box(struct Box *p) { memset(p, 0, sizeof *p); return p->x; }
        int field_compound(struct Box *p) { p->x |= 2; return p->x; }
        int _setjmp(void *);
        int callback(void *context) { ((struct Box *)context)->x = 9; return 1; }
        void callback_host(struct Box *p, int (*fn)(void *)) {
            char checkpoint[8];
            if (_setjmp(checkpoint) == 0) fn(p);
            observe(p->x == 9);
        }
        void callback_entry(struct Box *p) { callback_host(p, callback); }
        typedef enum { Red=1, Blue=2 } Choice;
        int enum_probe(Choice x) { return x == Blue; }
        struct Entry { int value; };
        struct Entry entries[3];
        int entry_values[3];
        const int scalar_constant = 2 * 3;
        int global_constant_probe(void) { return scalar_constant; }
        void die(void);
        int no_return_probe(int x) { if (x) die(); return 1; }
        void loop_bound_probe(int n) {
            int slots[2] = {0, 0};
            for (int i = 0; i < n; i++) slots[i] = 1;
        }
        int guarded_entry(unsigned i) {
            if (i >= sizeof(entries) / sizeof(entries[0])) return 0;
            return entry_values[i];
        }
        """)
        self.graph = analyze([file])

    def query(self, name, value, **kwargs):
        fn, = self.graph.select("function", name=name)
        return check_return(self.graph, fn["id"], value, tool=TOOL, **kwargs)

    def test_unresolved_and_limits(self):
        self.assertEqual(self.query("skipped", 9)["status"], "unknown")
        self.assertEqual(self.query("call", 0)["status"], "unknown")
        self.assertEqual(self.query("choose", 8, budget=1)["reasons"], ["budget"])
        with self.assertRaises(ValueError):
            self.query("count", 0, loop_unroll=0)
        unit, = self.graph.metadata["units"].values()
        self.assertEqual(unit["integer_bits"]["int"], 32)

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_internal_call_argument(self):
        fn, = self.graph.select("function", name="marker")
        call, = [node for node in self.graph.select("call") if node["name"] == "observe" and
                 fn["origin"]["offset"] <= node["origin"]["offset"] < fn["origin"]["end"]]
        query = lambda expected, x: check_call_argument(
            self.graph, fn["id"], call["id"], 0, expected, tool=TOOL, inputs={0: x})
        self.assertEqual(query(1, 7)["status"], "sat")
        self.assertEqual(query(0, 7)["status"], "unsat")
        self.assertEqual(query(1, 3)["status"], "unsat")
        self.assertEqual(query(1, 0)["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_opaque_struct_field_consistency(self):
        fn, = self.graph.select("function", name="field_marker")
        call, = [node for node in self.graph.select("call")
                 if node["name"] == "observe" and
                 fn["origin"]["offset"] <= node["origin"]["offset"] < fn["origin"]["end"]]
        self.assertEqual(check_call_argument(self.graph, fn["id"], call["id"], 0, 1,
                                             tool=TOOL)["status"], "unsat")
        self.assertEqual(check_call_argument(self.graph, fn["id"], call["id"], 0, 0,
                                             tool=TOOL)["status"], "sat")
        self.assertEqual(check_call_argument(self.graph, fn["id"], call["id"], 0, 0,
                                             tool=TOOL, fields={0: {"x": 7}})["status"], "sat")
        self.assertEqual(check_call_argument(self.graph, fn["id"], call["id"], 0, 0,
                                             tool=TOOL, fields={0: {"x": 8}})["status"], "unsat")
        self.assertEqual(self.query("local_field", 3, inputs={0: 3})["status"], "sat")
        self.assertEqual(self.query("field_compound", 2)["status"], "sat")
        self.assertEqual(self.query("field_compound", 0)["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_access_bound_query(self):
        fn, = self.graph.select("function", name="bound_probe")
        access, = [node for node in self.graph.select("operation", opcode="load")
                   if node.get("bound") == 2 and
                   fn["origin"]["offset"] <= node["origin"]["offset"] < fn["origin"]["end"]]
        self.assertEqual(check_out_of_bounds(self.graph, fn["id"], access["id"],
                                             tool=TOOL, inputs={0: 2})["status"], "sat")
        self.assertEqual(check_out_of_bounds(self.graph, fn["id"], access["id"],
                                             tool=TOOL, inputs={0: 1})["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_opaque_array_size_guard(self):
        fn, = self.graph.select("function", name="guarded_entry")
        access, = [n for n in self.graph.select("operation", opcode="load")
                   if n.get("bound") == 3 and
                   fn["origin"]["offset"] <= n["origin"]["offset"] < fn["origin"]["end"]]
        self.assertEqual(check_out_of_bounds(self.graph, fn["id"], access["id"],
                                             tool=TOOL, inputs={0: 3})["status"], "unsat")
        self.assertEqual(self.query("global_constant_probe", 6)["status"], "sat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_explicit_nonreturning_call(self):
        self.assertEqual(self.query("no_return_probe", 1, inputs={0: 1})["status"], "unknown")
        model = {"die": {"effect": "no_return"}}
        self.assertEqual(self.query("no_return_probe", 1, inputs={0: 1},
                                    external_models=model)["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_repeated_access_requires_loop_coverage(self):
        fn, = self.graph.select("function", name="loop_bound_probe")
        access, = [n for n in self.graph.select("operation", opcode="store")
                   if n.get("bound") == 2 and
                   fn["origin"]["offset"] <= n["origin"]["offset"] < fn["origin"]["end"]]
        first = check_out_of_bounds(self.graph, fn["id"], access["id"], tool=TOOL,
                                    inputs={0: 3}, loop_unroll=1, budget=128)
        self.assertEqual(first["status"], "unknown", first)
        self.assertIn("loop unroll limit", first["reasons"])
        later = check_out_of_bounds(self.graph, fn["id"], access["id"], tool=TOOL,
                                    inputs={0: 3}, loop_unroll=4, budget=512)
        self.assertEqual(later["status"], "sat", later)

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_vector_size_and_index_share_extent(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(root))
        source = root / "vector.cpp"
        source.write_text("""
            #include <vector>
            int vulnerable(const std::vector<unsigned char> &v, size_t &pos) {
                if (pos >= v.size() - 3) return 0;
                return v[pos];
            }
            int fixed(const std::vector<unsigned char> &v, size_t &pos) {
                if (pos + 3 >= v.size()) return 0;
                return v[pos];
            }
            struct Limit {
                int value;
                int check(int i) { if (i >= value) return 0; return i; }
            };
        """)
        graph = analyze([source], flags=["-std=c++17"])
        for name, expected in (("vulnerable", "sat"), ("fixed", "unsat")):
            fn, = graph.select("function", name=name)
            accesses = [n for n in graph.select("operation", opcode="load")
                        if n.get("ast") == "CXXOperatorCallExpr" and
                        fn["origin"]["offset"] <= n["origin"]["offset"] < fn["origin"]["end"]]
            self.assertEqual(len(accesses), 1)
            result = check_out_of_bounds(graph, fn["id"], accesses[0]["id"],
                                         tool=TOOL, containers={0: []}, inputs={1: 0})
            self.assertEqual(result["status"], expected, result)
        fn, = graph.select("function", name="check")
        result = check_return(graph, fn["id"], 0, tool=TOOL, inputs={0: 4},
                              this_fields={"value": 3})
        self.assertEqual(result["status"], "sat", result)

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_dynamic_field_extent(self):
        fn, = self.graph.select("function", name="dynamic_buffer")
        access, = [node for node in self.graph.select("operation", opcode="store")
                   if node.get("indirect") and
                   fn["origin"]["offset"] <= node["origin"]["offset"] < fn["origin"]["end"]]
        kwargs = dict(tool=TOOL, fields={0: {"data": [0, 0, 0]}})
        self.assertEqual(check_out_of_bounds(self.graph, fn["id"], access["id"],
                                             inputs={1: 3}, **kwargs)["status"], "sat")
        self.assertEqual(check_out_of_bounds(self.graph, fn["id"], access["id"],
                                             inputs={1: 2}, **kwargs)["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_nullable_function_field_and_pointer_roundtrip(self):
        self.assertEqual(self.query("optional_hook", 1)["status"], "sat")
        self.assertEqual(self.query("optional_hook", 2)["status"], "sat")
        self.assertEqual(self.query("pointer_integer_roundtrip", 7,
                                    fields={0: {"x": 7}})["status"], "sat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_nested_fields_and_owned_external_input(self):
        state = {0: {"child": {"owned": True, "fields": {"x": 7}}}}
        self.assertEqual(self.query("owner_value", 7, fields=state)["status"], "sat")
        self.assertEqual(self.query("owner_value", 8, fields=state)["status"], "unsat")
        self.assertEqual(self.query("nested_value", 7,
                                    fields={0: {"item": {"fields": {"x": 7}}}})["status"],
                         "sat")
        self.assertEqual(self.query("alias_copy", 7,
                                    fields={0: {"x": 7}})["status"], "sat")
        self.assertEqual(self.query("owner_release", 1, fields=state)["status"], "sat")
        borrowed = {0: {"child": {"fields": {"x": 7}}}}
        self.assertEqual(self.query("owner_release", 1, fields=borrowed)["status"], "unknown")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_explicit_external_effect_model(self):
        state = {0: {"x": 1}, 1: {"x": 7}}
        self.assertEqual(self.query("external_model_probe", 7, fields=state)["status"],
                         "unknown")
        result = self.query("external_model_probe", 7, fields=state,
                            external_models={"external_update": {"effect": "havoc_arguments"}})
        self.assertEqual(result["status"], "sat", result)
        self.assertEqual(result["external_models_used"], ["external_update"])
        self.assertEqual(self.query("external_model_probe", 8, fields=state,
                                    external_models={"external_update": {"effect": "havoc_arguments"}})["status"],
                         "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_full_object_zero(self):
        self.assertEqual(self.query("zero_whole_box", 0,
                                    fields={0: {"x": 7}})["status"], "sat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_whole_record_copy(self):
        self.assertEqual(self.query("copied_pair", 7, fields={0: {"x": 7}})["status"], "sat")
        self.assertEqual(self.query("copied_pair", 8, fields={0: {"x": 7}})["status"], "unsat")
        self.assertEqual(self.query("zero_whole_box", 7,
                                    fields={0: {"x": 7}})["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_bounded_loop(self):
        self.assertEqual(self.query("count", 0, inputs={0: 3}, loop_unroll=4,
                                    budget=128)["status"], "sat")
        self.assertEqual(self.query("count", 1, inputs={0: 3}, loop_unroll=4,
                                    budget=128)["status"], "unsat")
        self.assertEqual(self.query("count", 0, inputs={0: 3}, loop_unroll=2,
                                    budget=128)["status"], "unknown")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_unsigned_shift(self):
        self.assertEqual(self.query("shift_probe", 4, inputs={0: 2})["status"], "sat")
        self.assertEqual(self.query("shift_probe", 4, inputs={0: 64})["status"], "unsat")
        self.assertEqual(self.query("signed_shift", 1 << 30, inputs={0: 30})["status"], "sat")
        self.assertEqual(self.query("signed_shift", -(1 << 31), inputs={0: 31})["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_c_enum_typedef(self):
        unit, = self.graph.metadata["units"].values()
        self.assertEqual(unit["enum_types"]["Choice"], "int")
        self.assertEqual(self.query("enum_probe", 1, inputs={0: 2})["status"], "sat")
        self.assertEqual(self.query("enum_probe", 1, inputs={0: 1})["status"], "unsat")

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_cpp_struct_field_canary(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "field.cpp"
            source.write_text("""
                struct Box { int value; };
                void observe(int);
                void mark(Box *p) { if (p->value == 7) observe(p->value == 7); }
            """)
            graph = analyze([source])
            fn, = graph.select("function", name="mark")
            call, = graph.select("call", name="observe")
            result = check_call_argument(graph, fn["id"], call["id"], 0, 1, tool=TOOL)
            self.assertEqual(result["status"], "sat", result)

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_callback_and_initial_setjmp_path(self):
        fn, = self.graph.select("function", name="callback_entry")
        host, = self.graph.select("function", name="callback_host")
        call, = [node for node in self.graph.select("call", name="observe")
                 if host["origin"]["offset"] <= node["origin"]["offset"] < host["origin"]["end"]]
        result = check_call_argument(self.graph, fn["id"], call["id"], 0, 1, tool=TOOL)
        self.assertEqual(result["status"], "sat", result)
        self.assertIn("longjmp continuation", result["unexplored"])

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_defined_integer_arithmetic(self):
        low, high = -(1 << 63), (1 << 63) - 1
        for name, x, y, value, expected in (
                ("quotient", -7, 3, -2, "sat"), ("remainder64", -7, 3, -1, "sat"),
                ("remainder64", 7, -3, 1, "sat"), ("remainder64", -7, 3, 2, "unsat"),
                ("quotient", low, -1, low, "unsat"), ("remainder64", low, -1, 0, "unsat"),
                ("residue", 9, 0, 9, "unsat"), ("divided", 9, 0, 4294967295, "unsat"),
                ("residue", 4294967295, 10, 5, "sat"), ("divided", 8, 3, 2, "sat"),
                ("product", low, -1, low, "unsat"), ("product", -1, low, low, "unsat"),
                ("product", low, 0, 0, "sat"), ("product", low//2, 2, low, "sat"),
                ("product", high, 2, -2, "unsat"), ("sum64", high, 1, low, "unsat"),
                ("diff64", low, 1, high, "unsat"), ("diff64", low, -1, low+1, "sat")):
            with self.subTest(name=name, x=x, y=y):
                result = self.query(name, value, inputs={0:x, 1:y})
                self.assertEqual(result["status"], expected, result)

    @unittest.skipUnless(TOOL, "requires native XAIR scalar checker")
    def test_symbolic_paths(self):
        for name, value, expected in (
                ("assigned", 4, "sat"), ("assigned", 9, "unsat"),
                ("choose", 8, "unsat"), ("choose", 3, "sat"), ("choose", 2, "sat"),
                ("branch", -3, "sat"), ("branch", 4, "unsat"),
                ("inc", 0, "sat"), ("positive", -2147483648, "unsat"),
                ("extension", 256, "unsat"), ("count", 1, "unknown"),
                ("dispatch", 0, "sat"), ("dispatch", 3, "sat"),
                ("dispatch", 4, "sat"), ("dispatch", 2, "unsat")):
            with self.subTest(name=name, value=value):
                result = self.query(name, value)
                self.assertEqual(result["status"], expected, result)
                if expected == "sat":
                    self.assertIn("check", result["constraints"])
                    self.assertTrue(result["path"])
