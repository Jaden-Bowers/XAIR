"""Reference-valued calls and implicit C++ arguments."""
import shutil
import unittest

if __package__:
    from .test_source import parse
else:
    from test_source import parse


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class OperatorTests(unittest.TestCase):
    def test_subscript_writes_and_reads_returned_reference(self):
        g = parse("""
            struct Buffer { int &operator[](int); };
            int f(Buffer &b, int i) {
                b[i++] += 1;
                b[0] = 3;
                return b[1];
            }
        """, "c++")
        self.assertFalse(g.diagnostics)
        compound, assign, read = g.select("call", name="operator[]")
        self.assertEqual(len(list(g.select("operation", opcode="++"))), 1)
        receiver, = g.select("parameter", name="b")
        self.assertEqual(list(g.related(receiver["id"], "receiver")),
                         [compound["id"], assign["id"], read["id"]])
        self.assertFalse(list(g.related(receiver["id"], "write")))
        load, = g.related(compound["id"], "read")
        store, = g.related(compound["id"], "write")
        add, = g.related(load, "flow")
        self.assertIn(store, g.related(add, "flow"))
        direct_store, = g.related(assign["id"], "write")
        self.assertTrue(g.nodes[direct_store]["indirect"])
        value, = g.related(read["id"], "read")
        self.assertTrue(list(g.related(value, "return")))

    def test_nonmember_operator_address(self):
        g = parse("struct S {}; int &operator*(S &); int *f(S &s) { return &*s; }", "c++")
        self.assertFalse(g.diagnostics)
        call, = g.select("call", name="operator*")
        address, = g.related(call["id"], "flow")
        self.assertEqual(g.nodes[address]["opcode"], "address")
        self.assertFalse(list(g.related(call["id"], "read")))

    def test_default_evaluated_at_each_use(self):
        g = parse("""
            int next();
            int consume(int x = next());
            void f() {
                consume();
                consume();
                consume(5);
            }
        """, "c++")
        self.assertFalse(g.diagnostics)
        calls = list(g.select("call", name="next"))
        self.assertEqual([c["origin"]["line"] for c in calls], [5, 6])
        for arg, target in zip(calls, g.select("call", name="consume")):
            edge, = [e for e in g.outgoing[arg["id"]] if e["kind"] == "argument"]
            self.assertTrue(edge["default_argument"])
            self.assertEqual(edge["dst"], target["id"])

    def test_constructor_default(self):
        g = parse("struct S { S(int n=42); }; void f(){ S s; }", "c++")
        self.assertFalse(g.diagnostics)
        value, = g.select("constant", value=42)
        edge, = [e for e in g.outgoing[value["id"]] if e["kind"] == "flow"]
        self.assertTrue(edge["default_argument"])
        self.assertEqual(g.nodes[edge["dst"]]["opcode"], "CXXConstructExpr")
