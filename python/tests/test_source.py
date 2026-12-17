"""Direct parser tests avoid building, linking, or running the input programs."""
import json
import shutil
import subprocess
import unittest

from xair.graph import Graph
from xair.source import lower


def parse(text, language="c", flags=()):
    ast = subprocess.check_output(
        ["clang", "-x", language, *flags, "-fsyntax-only", "-Xclang", "-ast-dump=json", "-"],
        input=text.encode("utf-8"), stderr=subprocess.PIPE)
    graph = Graph()
    lower(json.loads(ast), text, "<stdin>", graph)
    return graph


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class SourceTests(unittest.TestCase):
    def test_enumerator_values(self):
        g = parse("""enum K { A=-3, B, C=1<<6, D };
            int f(void) { enum L { E, F }; return B + D + F; }""")
        self.assertFalse(g.diagnostics)
        self.assertEqual({n["name"]: n["value"] for n in g.select("constant", ast="DeclRefExpr")},
                         {"B": -2, "D": 65, "F": 1})

    def test_namespaced_typedef_enum_underlying_type(self):
        g = parse("namespace n { typedef enum { BAD=-20005, OK=0 } status_t; "
                  "status_t f() { return BAD; } }", "c++")
        self.assertEqual(g.metadata["enum_types"]["n::status_t"], "int")

    def test_global_initializers_and_references(self):
        g = parse("""int add(int x) { return x+1; }
            static int values[3] = {7, 8};
            int (*ops[])(int) = {add};
            int *p = &values[1];""")
        self.assertFalse(g.diagnostics)
        self.assertEqual([n["name"] for n in g.select("function")], ["add"])
        initializers = list(g.select("global_initializer"))
        self.assertEqual([(n["index"], n["name"]) for n in initializers],
                         [(0, "values"), (1, "ops"), (2, "p")])
        for init in initializers:
            obj, = g.related(init["id"], "initializes")
            self.assertEqual(g.nodes[obj]["name"], init["name"])
            edge, = (e for e in g.incoming[obj] if e.get("global_initializer"))
            self.assertIn(edge["block"], g.related(init["id"], "contains"))
        self.assertTrue(list(g.select("operation", opcode="reference", symbol="add")))
        self.assertTrue(list(g.select("operation", opcode="InitListExpr", zero_fill=True)))

    def test_predefined_string_and_local_record(self):
        g = parse("""const char *name() {
            static_assert(sizeof(int) > 0, "size");
            union { int x; char y; } u;
            u.x = 2;
            return __func__;
        }""", "c++")
        self.assertFalse(g.diagnostics)
        literal, = g.select("constant", ast="StringLiteral")
        self.assertEqual(literal["value"], '"name"')
        field, = g.select("object", storage="field")
        self.assertIsNotNone(field["declaration_offset"])

    def test_compound_write_reuses_index_and_postfix_value(self):
        g = parse("int f(int *a, int i) { a[i++] += 3; return a[0]++; }")
        self.assertFalse(g.diagnostics)
        array, = g.select("parameter", name="a")
        load, old = g.related(array["id"], "read")
        store, updated = g.related(array["id"], "write")
        index, = g.related(load, "index", reverse=True)
        self.assertEqual(list(g.related(store, "index", reverse=True)), [index])
        self.assertEqual(len(list(g.select("operation", opcode="++"))), 2)
        self.assertTrue(list(g.related(old, "return")))
        self.assertTrue(list(g.related(updated, "flow", reverse=True)))

    def test_implicit_field_initialization(self):
        source = "struct Pair { int x, y; }; void f(void) { struct Pair p = {1}; }"
        g = parse(source)
        init, = g.select("operation", opcode="value_init", implicit=True)
        self.assertEqual(init["origin"]["column"], source.index("{1}") + 1)
        self.assertTrue(list(g.related(init["id"], "flow")))

    def test_do_switch_control_and_forward_label(self):
        g = parse("""int f(int n) {
            do {
                switch (n) {
                    case 0: goto finish;
                    case 1: continue;
                    default: break;
                }
                n = 1;
            } while (n);
            return 2;
        finish:
            return 3;
        }""")
        self.assertFalse(g.diagnostics)
        jump, = [e for e in g.edges if e.get("transfer") == "goto"]
        self.assertIn("return", [g.nodes[k].get("opcode") for k in g.related(jump["dst"], "contains")])
        param, = g.select("parameter")
        repeat, = [e for e in g.outgoing[param["id"]] if e["kind"] == "guard" and e["truth"]]
        test, = g.related(repeat["dst"], "true", reverse=True)
        self.assertEqual(len(list(g.related(test, "next", reverse=True))), 2)

    def test_throw_unwinds_only_inner_scope_before_handler(self):
        graph = parse("""struct Guard { ~Guard(); };
            int f(int n) {
                Guard outer;
                try { Guard inner; if (n) throw n; }
                catch (const int& code) { return code; }
                return 0;
            }""", "c++")
        throw, = graph.select("operation", opcode="throw")
        self.assertFalse(throw["escapes"])
        block, = graph.related(throw["id"], "contains", reverse=True)
        catch, = graph.related(block, "exceptional")
        body = list(graph.related(block, "contains"))
        self.assertEqual(body[-1], throw["id"])
        inner, = graph.select("object", name="inner")
        outer, = graph.select("object", name="outer")
        self.assertTrue(set(graph.related(inner["id"], "cleanup")).intersection(body))
        self.assertFalse(set(graph.related(outer["id"], "cleanup")).intersection(body))
        self.assertTrue(set(graph.related(outer["id"], "cleanup")).intersection(
            graph.related(catch, "contains")))

    def test_rethrow_and_uncaught_exception(self):
        graph = parse("""void f() { try { throw 7; } catch (...) { throw; } }""", "c++")
        rethrow, = graph.select("operation", opcode="throw", rethrow=True)
        self.assertTrue(rethrow["escapes"])
        self.assertFalse(list(graph.select("operation", opcode="return")))

    def test_temporary_end_and_reference_extension(self):
        graph = parse("""struct Guard { Guard(); ~Guard(); };
            void use(const Guard&); void later();
            void f() { const Guard& g = Guard(); use(Guard()); later(); }
        """, "c++")
        extended, short = graph.select("object", storage="temporary")
        order = list(graph.nodes)
        use, = graph.select("call", name="use")
        later, = graph.select("call", name="later")
        destroy_short, = graph.related(short["id"], "cleanup")
        destroy_extended, = graph.related(extended["id"], "cleanup")
        events = [order.index(k) for k in (use["id"], destroy_short, later["id"], destroy_extended)]
        self.assertEqual(events, sorted(events))

    def test_copy_elision_avoids_double_cleanup(self):
        graph = parse("""struct Guard { Guard(); ~Guard(); };
            Guard make() { return Guard(); }
            void f() { Guard local = Guard(); }
        """, "c++", ["-std=c++17"])
        local, = graph.select("object", name="local")
        destroy, = graph.select("operation", opcode="destroy")
        self.assertEqual(list(graph.related(local["id"], "cleanup")), [destroy["id"]])

    def test_atomic_builtin_access_and_order(self):
        graph = parse("""int f(_Atomic int *p) {
            __c11_atomic_init(p, 3);
            __c11_atomic_store(p, 10, 5);
            return __c11_atomic_load(p, 2);
        }""")
        p, = graph.select("parameter")
        init, store = graph.related(p["id"], "write")
        self.assertEqual(graph.nodes[init]["opcode"], "atomic_init")
        self.assertNotIn("memory_order", graph.nodes[init])
        load, = graph.related(p["id"], "read")
        self.assertEqual(graph.nodes[store]["memory_order"], 5)
        self.assertEqual(graph.nodes[load]["memory_order"], 2)
        val, = graph.related(store, "flow", reverse=True)
        self.assertEqual(graph.nodes[val]["value"], 10)

    def test_recovery_keeps_independent_definition(self):
        text = "int broken(void) { return missing_name; } int ok(void) { return 42; }"
        result = subprocess.run(
            ["clang", "-x", "c", "-fsyntax-only", "-Xclang", "-ast-dump=json", "-"],
            input=text.encode(), capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        graph = Graph()
        lower(json.loads(result.stdout), text, "<stdin>", graph)
        self.assertTrue(list(graph.select("function", name="ok")))
        self.assertTrue(list(graph.select("constant", value=42)))

    def test_size_cast_retains_only_representable_constants(self):
        graph = parse("""void allocate(unsigned long long);
            void narrow(unsigned char);
            void f(void) { allocate(32); narrow(300); }
        """)
        alloc, = graph.select("call", name="allocate")
        narrow, = graph.select("call", name="narrow")
        size, = graph.related(alloc["id"], "argument", reverse=True)
        truncated, = graph.related(narrow["id"], "argument", reverse=True)
        self.assertEqual(graph.nodes[size]["value"], 32)
        self.assertNotIn("value", graph.nodes[truncated])

    def test_flow_and_guard(self):
        graph = parse("""void consume(char *);
            static int f(char *a) {
                char *alias = a;
                if (!alias) return 1;
                consume(alias);
                return 0;
            }""")
        fn, = graph.select("function")
        self.assertEqual(fn["linkage"], "internal")
        arg, = graph.select("parameter")
        alias, = graph.related(arg["id"], "flow")
        call, = graph.select("call")
        self.assertEqual(list(graph.related(alias, "argument")), [call["id"]])
        block, = graph.related(call["id"], "contains", reverse=True)
        guard, = [e for e in graph.incoming[block] if e["kind"] == "guard"]
        self.assertFalse(guard["truth"])
        self.assertEqual(call["origin"]["line"], 5)
        self.assertEqual(len(list(graph.select("operation", opcode="return"))), 2)

    def test_array_subobject_and_literal(self):
        graph = parse("""struct Rec {char name[8]; int flags;};
            unsigned long long f(void) {
                struct Rec r;
                r.name[7] = 1;
                return 18446744073709551615ULL;
            }""")
        field, = graph.select("object", storage="field")
        self.assertEqual(field["extent_bytes"], 8)
        write, = graph.related(field["id"], "write")
        self.assertEqual((graph.nodes[write]["bound"], graph.nodes[write]["index"]), (8, 7))
        self.assertTrue(list(graph.select("constant", value=2**64-1)))

    def test_loop_and_indirect_call(self):
        graph = parse("""int f(int (*check)(int), int n) {
            for (int i=0; i<n; i++) if (check(i)) break;
            return n;
        }""")
        call, = graph.select("call")
        self.assertTrue(call["indirect"])
        block, = graph.related(call["id"], "contains", reverse=True)
        self.assertIn(block, [e["dst"] for e in graph.edges if e["kind"] == "true"])
        self.assertFalse(graph.diagnostics)

    def test_cleanup_before_returns_and_report_gaps(self):
        graph = parse("""struct Guard { ~Guard(); };
            int f(int n) {
                Guard g;
                if (n) return n;
                return 0;
            }
            template<typename T> struct Container {};
        """, "c++")
        obj, = graph.select("object", name="g")
        cleanups = list(graph.related(obj["id"], "cleanup"))
        self.assertEqual(len(cleanups), 2)
        for cleanup in cleanups:
            block, = graph.related(cleanup, "contains", reverse=True)
            ops = list(graph.related(block, "contains"))
            self.assertEqual(graph.nodes[ops[-1]]["opcode"], "return")
            self.assertLess(ops.index(cleanup), len(ops)-1)
        self.assertTrue(any("Template" in d["message"] for d in graph.diagnostics))
