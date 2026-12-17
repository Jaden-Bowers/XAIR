"""Statement expressions and function-scoped labels in the source frontend."""
import shutil
import unittest

if __package__:
    from .test_source import parse
else:
    from test_source import parse


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class SourceFlowTests(unittest.TestCase):
    def test_expression_captures_local_before_cleanup(self):
        g = parse("int f(int x) { return ({ int y=x; y++; y; ; }); }")
        self.assertFalse(g.diagnostics)
        obj, = g.select("object", name="y")
        use, = g.select("operation", ast="StmtExpr", opcode="NoOp")
        self.assertEqual(list(g.related(use["id"], "flow", reverse=True)), [obj["id"]])
        self.assertTrue(list(g.related(use["id"], "return")))
        block, = g.select("block")
        body = list(g.related(block["id"], "contains"))
        inc, = g.select("operation", opcode="++")
        end, = g.related(obj["id"], "lifetime_end")
        self.assertLess(body.index(inc["id"]), body.index(use["id"]))
        self.assertLess(body.index(use["id"]), body.index(end))

    def test_void_expression_and_branch(self):
        g = parse("int f(int x) { ({ if(x) x++; }); return ({ if(x) x--; x; }); }")
        self.assertFalse(g.diagnostics)
        self.assertEqual(len(list(g.select("operation", opcode="++"))), 1)
        self.assertEqual(len(list(g.select("operation", opcode="--"))), 1)
        self.assertEqual(len(list(g.select("operation", opcode="void"))), 1)
        self.assertEqual(len([e for e in g.edges if e["kind"] == "guard"]), 4)

    def test_jump_directly_into_nested_branch(self):
        g = parse("int f(int x) { goto L; if (x) { L: return 5; } return 2; }")
        self.assertFalse(g.diagnostics)
        jump, = [e for e in g.edges if e.get("transfer") == "goto"]
        self.assertEqual([e["kind"] for e in g.outgoing[jump["src"]]
                          if e["kind"] != "contains"], ["next"])
        five, = g.select("constant", value=5)
        self.assertIn(five["id"], g.related(jump["dst"], "contains"))

    def test_switch_nested_label_preserves_outer_scope(self):
        g = parse("""int f(int n) { int x=n;
            switch(n) {
            case 1: { int y=0; goto finish; }
            default: finish: return x;
            }
        }""")
        self.assertFalse(g.diagnostics)
        jump, = [e for e in g.edges if e.get("transfer") == "goto"]
        self.assertEqual(self.ended(g, jump["src"]), ["y"])
        self.assertEqual(self.ended(g, jump["dst"]), ["x"])

    def test_backward_jump_retires_only_later_locals(self):
        g = parse("""struct A { ~A(); };
            int f(int x) { A a; again: A b; if(x--) goto again; return x; }""", "c++")
        self.assertFalse(g.diagnostics)
        jump, = [e for e in g.edges if e.get("transfer") == "goto"]
        self.assertEqual(self.ended(g, jump["src"]), ["b"])
        b, = g.select("object", name="b")
        self.assertEqual(len(list(g.related(b["id"], "cleanup"))), 2)

    def test_bypassed_declaration_is_explicit(self):
        g = parse("int f(void) { goto L; int x=1; L: return x; }")
        self.assertFalse(g.diagnostics)
        jump, = [e for e in g.edges if e.get("transfer") == "goto"]
        start, = g.select("operation", opcode="begin_scope", uninitialized=True)
        self.assertIn(start["id"], g.related(jump["src"], "contains"))
        obj, = g.related(start["id"], "lifetime_start", reverse=True)
        self.assertEqual(g.nodes[obj]["name"], "x")
        init, = g.select("constant", value=1)
        self.assertNotIn(init["id"], g.related(jump["src"], "contains"))

    @staticmethod
    def ended(g, block):
        return [g.nodes[obj]["name"] for op in g.related(block, "contains")
                for obj in g.related(op, "lifetime_end", reverse=True)]
