"""Small positive and negative controls for pointer state at each use."""
from pathlib import Path
import shutil
import tempfile
import unittest

from xair import analyze


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class AliasTests(unittest.TestCase):
    def lift(self, body, helpers=""):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "alias.c"
            path.write_text("void free(void *); void *malloc(__SIZE_TYPE__);\n"
                            "void f(char *p, char *q, int test) { " + body + " }\n" + helpers)
            return analyze([path])

    def preceding(self, graph):
        return [graph.nodes[e["object"]].get("name", "heap")
                for e in graph.edges if e["kind"] == "may_precede"]

    def test_copy_survives_rebinding(self):
        graph = self.lift("char *saved = p; free(p); p = q; *p = 1; *saved = 2;")
        self.assertEqual(self.preceding(graph), ["p"])
        link, = [e for e in graph.edges if e["kind"] == "may_precede"]
        rhs, = graph.related(link["dst"], "flow", reverse=True)
        self.assertEqual(graph.nodes[rhs]["value"], 2)

    def test_rebinding_before_release(self):
        graph = self.lift("char *a = p; a = q; free(a); *p = 1; *q = 2;")
        self.assertEqual(self.preceding(graph), ["q"])

    def test_two_allocations(self):
        graph = self.lift("char *a = malloc(4); free(a); a = malloc(8); a[0] = 0;")
        self.assertEqual(self.preceding(graph), [])
        heap = {n["extent_bytes"]: n["id"] for n in graph.select("object", storage="heap")}
        self.assertTrue(list(graph.related(heap[4], "release")))
        self.assertFalse(list(graph.related(heap[4], "write")))
        self.assertTrue(list(graph.related(heap[8], "write")))
        a, = graph.select("object", name="a")
        free, = graph.select("call", name="free")
        write, = graph.related(heap[8], "write")
        actual, = graph.related(free["id"], "argument", reverse=True)
        targets = {(e["src"], e["at"]): e["dst"] for e in graph.edges
                   if e["kind"] == "points_to" and not e["depth"]}
        self.assertEqual(targets[actual, free["id"]], heap[4])
        self.assertEqual(targets[a["id"], write], heap[8])

    def test_join_and_kill(self):
        graph = self.lift("char *a = p; free(p); if (test) a = q; *a = 1;")
        self.assertEqual(self.preceding(graph), ["p"])
        graph = self.lift("char *a = p; free(p); if (test) a = q; else a = 0; *a = 1;")
        self.assertEqual(self.preceding(graph), [])

    def test_loop_carried_copy(self):
        graph = self.lift("char *a = q; free(p); while (test--) { *a = 1; a = p; }")
        self.assertEqual(self.preceding(graph), ["p"])

    def test_transitive_return_is_instantiated_per_call(self):
        graph = self.lift(
            "char *wrap(char *); char *a = wrap(p); char *b = wrap(q);"
            " free(a); *b = 2; *p = 1;",
            "char *id(char *x) { return x; } char *wrap(char *x) { return id(x); }")
        self.assertEqual(self.preceding(graph), ["p"])
        self.assertEqual(sum(e["kind"] == "may_return_alias" for e in graph.edges), 2)

    def test_recursive_return_summary(self):
        graph = self.lift(
            "char *choose(char *, int); char *a = choose(p, test); free(p); *a = 1;",
            "char *choose(char *x, int n) { if (n) return choose(x, n-1); return x; }")
        self.assertEqual(self.preceding(graph), ["p"])

    def test_loop_revisits_read_after_release(self):
        graph = self.lift("while (test--) { *p = 1; free(p); }")
        self.assertEqual(self.preceding(graph), ["p"])

    def test_conditional_pointer_result(self):
        graph = self.lift("char *a = test ? malloc(5) : malloc(6); free(a); *a = 1;")
        self.assertEqual(self.preceding(graph), ["heap", "heap"])

    def test_return_and_release_summary_after_rebind(self):
        graph = self.lift(
            "void dispose(char *, char *); dispose(p, q); *p = 1; *q = 2;",
            "void dispose(char *a, char *b) { a = b; free(a); }")
        self.assertEqual(self.preceding(graph), ["q"])

    def test_indirect_write_updates_slot_not_previous_pointee(self):
        graph = self.lift("char **pp = &p; free(p); *pp = q; *p = 0; **pp = 1;")
        self.assertEqual(self.preceding(graph), [])
        graph = self.lift("char **pp = &p; *pp = q; free(*pp); *q = 1;")
        self.assertEqual(self.preceding(graph), ["q"])

    def test_indirect_copy_and_rebind(self):
        graph = self.lift("char **pp = &p; char *copy = *pp; *pp = q;"
                          "free(copy); *p = 1; *copy = 2;")
        self.assertEqual(self.preceding(graph), ["p"])

    def test_weak_update_through_either_slot(self):
        graph = self.lift("char *a = p, *b = q; char **pp = test ? &a : &b;"
                          "*pp = q; free(a); *p = 1; *q = 2;")
        self.assertCountEqual(self.preceding(graph), ["p", "q"])

    def test_indexed_slots_and_address(self):
        graph = self.lift("char *a[2]; a[0] = p; a[1] = p; char **slot = &a[1];"
                          "*slot = q; free(a[0]); *a[1] = 0; *a[0] = 1;")
        self.assertEqual(self.preceding(graph), ["p"])

    def test_array_initializer_unknown_index(self):
        graph = self.lift("char *a[2] = {p,q}; free(a[test]); *p = 1; *q = 2;")
        self.assertCountEqual(self.preceding(graph), ["p", "q"])

    def test_indirect_field_update(self):
        graph = self.lift("struct S { char *x, *y; } a, b; struct S *r = &a;"
                          "a.x = p; b.x = p; a.y = p; r->x = q; free(p);"
                          "*a.x = 0; *a.y = 1; *b.x = 2;")
        self.assertEqual(self.preceding(graph), ["p", "p"])

    def test_out_parameter_strong_and_conditional_updates(self):
        body = "void assign(char **, char *, int); assign(&p, q, test); free(p); *q = 1;"
        graph = self.lift(body, "void assign(char **out, char *a, int n) { *out = a; }")
        self.assertEqual(self.preceding(graph), ["q"])
        indices = [e["index"] for e in graph.edges if e["kind"] == "may_assign_out"]
        self.assertEqual(indices, [0])
        graph = self.lift(body.replace("free(p); *q = 1;", "free(q); *p = 1;"),
                          "void assign(char **out, char *a, int n) { if (n) *out = a; }")
        self.assertEqual(self.preceding(graph), ["q"])

    def test_imported_slot_is_per_call(self):
        graph = self.lift("char *get(char **); char *x = get(&p); char *y = get(&q);"
                          "free(x); *y = 1; *p = 2;", "char *get(char **v) { return *v; }")
        self.assertEqual(self.preceding(graph), ["p"])
        self.assertTrue(any(e.get("depth") == 1 and e["kind"] == "may_return_alias"
                            for e in graph.edges))

    def test_release_through_slot_before_clear(self):
        graph = self.lift("void dispose(char **); char *saved = p; dispose(&p); *saved = 1;",
                          "void dispose(char **pp) { free(*pp); *pp = 0; }")
        self.assertEqual(self.preceding(graph), ["p"])
        self.assertTrue(any(e.get("depth") == 1 and e["kind"] == "may_release"
                            for e in graph.edges))

    def test_indirect_call_has_no_definite_effect(self):
        graph = self.lift("void (*unknown)(char **, char *) = 0; unknown(&p, q);"
                          "free(p); *q = 1;")
        self.assertEqual(self.preceding(graph), [])
        self.assertTrue(list(graph.select("call", status="unresolved", effects="unknown")))

    def test_assign_out_kills_previous_pointer(self):
        graph = self.lift("void assign(char **, char *); char *old = p; assign(&p,q);"
                          "free(old); *p = 1;", "void assign(char **out, char *a) { *out = a; }")
        self.assertEqual(self.preceding(graph), [])

    def test_heap_out_parameter(self):
        graph = self.lift("void make(char **); make(&p); free(p); *p = 1;",
                          "void make(char **out) { *out = malloc(8); }")
        self.assertEqual(self.preceding(graph), ["heap"])

    def test_unknown_index_store_overlaps_concrete_slot(self):
        graph = self.lift("char *a[2] = {p,p}; a[test] = q; free(a[0]); *q = 1; *p = 2;")
        self.assertCountEqual(self.preceding(graph), ["p", "q"])

    def test_pointer_arithmetic_on_slots(self):
        graph = self.lift("char *a[2]={p,p}; char **s=a+1; *s=q;"
                          "free(a[0]); *a[1]=1; *a[0]=2;")
        link, = [e for e in graph.edges if e["kind"] == "may_precede"]
        value, = graph.related(link["dst"], "flow", reverse=True)
        self.assertEqual(graph.nodes[value]["value"], 2)
