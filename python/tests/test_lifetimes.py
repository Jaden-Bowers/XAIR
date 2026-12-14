"""Source-only C++ storage duration checks."""
import shutil
import unittest

from xair.effects import connect
if __package__:
    from .test_source import parse
else:
    from test_source import parse


@unittest.skipUnless(shutil.which("clang"), "requires clang")
class LifetimeTests(unittest.TestCase):
    def test_dynamic_count_is_evaluated_once(self):
        g = parse("unsigned count(); char *f() { return new char[count()]; }", "c++")
        self.assertFalse(g.diagnostics)
        count, = g.select("call", name="count")
        heap, = g.select("object", storage="heap")
        self.assertIsNone(heap["extent"])
        bound, = g.related(heap["id"], "extent", reverse=True)
        self.assertIn(bound, g.walk(count["id"], "flow")["nodes"])

    def test_placement_does_not_invent_heap_object(self):
        g = parse("""void *operator new(__SIZE_TYPE__, void *) noexcept;
                  int *f(void *p) { return new(p) int(7); }""", "c++")
        self.assertFalse(g.diagnostics)
        self.assertFalse(list(g.select("object", storage="heap")))
        ptr, = g.select("parameter", name="p")
        placement, = g.select("operation", opcode="placement_new")
        self.assertIn(placement["id"], g.related(ptr["id"], "flow"))
        init, = g.related(placement["id"], "write")
        value, = g.related(init, "flow", reverse=True)
        self.assertEqual(g.nodes[value]["value"], 7)

    def test_constructor_targets(self):
        g = parse("""struct A { A(int); }; struct B : A {
            int m; B(int x): A(x), m(x) {} B(): B(1) {} };""", "c++")
        self.assertFalse(g.diagnostics)
        for op, target in (("base_init", "A"), ("delegating_init", "B")):
            event, = g.select("operation", opcode=op)
            self.assertEqual(event["target_type"], target)
            self.assertTrue(list(g.related(event["id"], "receiver", reverse=True)))
            self.assertTrue(list(g.related(event["id"], "flow", reverse=True)))

    def test_custom_placement_overload_and_failure_delete(self):
        g = parse("""struct Pool {};
            struct A {
                static void *operator new(__SIZE_TYPE__, Pool&, int);
                static void operator delete(void*, Pool&, int);
                A(int);
            };
            int tag(); int payload();
            A *make(Pool& p) { return new(p, tag()) A(payload()); }""", "c++")
        self.assertFalse(g.diagnostics)
        call, = g.select("call", placement=True)
        self.assertIn("Pool", call["signature"])
        args = [g.nodes[i] for i in g.related(call["id"], "argument", reverse=True)]
        self.assertEqual(args[0]["opcode"], "allocation_size")
        self.assertEqual([n["name"] for n in args[1:]], ["p", "tag"])
        self.assertEqual([n["name"] for n in g.select("call")], ["tag", "operator new", "payload"])
        release, = g.select("placement_deallocation", on="initialization_failure")
        self.assertEqual(list(g.related(release["id"], "argument", reverse=True)),
                         [call["id"], args[1]["id"], args[2]["id"]])
        self.assertFalse(list(g.related(release["id"], "contains", reverse=True)))
        self.assertFalse(list(g.select("object", storage="heap")))

    def test_standard_placement_array_bound(self):
        g = parse("""void *operator new[](__SIZE_TYPE__, void *) noexcept;
            int size(); int *make(void *p) { return new(p) int[size()](); }""", "c++")
        self.assertFalse(g.diagnostics)
        size, = g.select("call", name="size")
        op, = g.select("operation", opcode="placement_new")
        count, = g.related(op["id"], "extent", reverse=True)
        self.assertIn(count, g.walk(size["id"], "flow")["nodes"])
        self.assertFalse(list(g.select("object", storage="heap")))

    def test_variadic_placement_remains_explicit(self):
        g = parse("""void *operator new(__SIZE_TYPE__, int, ...);
                  int *f() { return new(1, 2) int(7); }""", "c++")
        self.assertTrue(g.diagnostics)
        self.assertFalse(list(g.select("object", storage="heap")))

    def test_nested_conditional_destruction(self):
        g = parse("""struct T { ~T(); bool ok(); }; bool pick();
            void f(bool y) { pick() ? (y && T().ok()) : T().ok(); }""", "c++")
        self.assertFalse(g.diagnostics)
        self.assertEqual(len(list(g.select("call", name="pick"))), 1)
        decisions = list(g.select("operation", cleanup_decision=True))
        self.assertEqual(len(decisions), 2)
        for d in decisions:
            self.assertEqual({g.nodes[i]["value"] for i in g.related(d["id"], "flow", reverse=True)}, {0, 1})
        left, right = g.select("object", storage="temporary")
        def arm(decision, truth):
            return next(e["dst"] for e in g.outgoing[decision["id"]]
                        if e["kind"] == "guard" and e["truth"] == truth)
        for item, block in ((left, arm(decisions[0], True)), (right, arm(decisions[1], False))):
            destroy, = g.related(item["id"], "cleanup")
            self.assertIn(destroy, g.related(block, "contains"))
        self.assertEqual(arm(decisions[1], True), next(g.related(
            arm(decisions[0], True), "true", reverse=True)))
        self.assertFalse(list(g.related(arm(decisions[0], False), "contains")))

    def test_conditional_reference_extension_and_elision(self):
        g = parse("""struct T { ~T(); }; void later();
            void f(bool c) { const T& t = c ? T() : T(); later(); }
            T make(bool c) { return c ? T() : T(); }""", "c++", ["-std=c++17"])
        self.assertFalse(g.diagnostics)
        later, = g.select("call", name="later")
        temps = list(g.select("object", storage="temporary"))
        self.assertEqual(len(temps), 2)
        for t in temps:
            destroy, = g.related(t["id"], "cleanup")
            self.assertGreater(list(g.nodes).index(destroy), list(g.nodes).index(later["id"]))

    def test_ordered_base_and_pointer_handlers(self):
        g = parse("""struct A {}; struct B : A {}; struct D : B {};
            void f(D d, D *p) {
                try { throw d; } catch (const B&) {} catch (const A&) {} catch (...) {}
                try { throw p; } catch (const A*) {} catch (...) {}
            }""", "c++")
        self.assertFalse(g.diagnostics)
        self.assertEqual([op["catches"] for op in g.select("operation", opcode="catch")],
                         ["B", "const A *"])

    def test_qualified_lifetimes_and_base_catch(self):
        g = parse("""namespace scope {
            struct Guard { ~Guard(); };
            struct Base {};
            struct Error : public Base {};
        }
        void f(scope::Error e) {
            try { scope::Guard live; throw e; }
            catch (const scope::Base&) {}
            catch (...) {}
        }""", "c++")
        self.assertFalse(g.diagnostics)
        live, = g.select("object", name="live")
        destroy, = g.related(live["id"], "cleanup")
        self.assertEqual(g.nodes[destroy]["opcode"], "destroy")
        catch, = g.select("operation", opcode="catch")
        self.assertEqual(catch["catches"], "scope::Base")

    def test_ambiguous_private_and_virtual_bases(self):
        for inheritance, expected in [("public", "..."), ("private", "..."), ("virtual public", "A")]:
            g = parse("""struct A {}; struct L : %s A {}; struct R : %s A {};
                struct D : L, R {}; void f(D d) {
                    try { throw d; } catch (A&) {} catch (...) {}
                }""" % (inheritance, inheritance), "c++")
            self.assertFalse(g.diagnostics)
            catch, = g.select("operation", opcode="catch")
            self.assertEqual(catch["catches"], expected)

    def test_rethrow_preserves_alternative_types(self):
        g = parse("""void f(bool flag) {
            try {
                try { if(flag) throw 1; throw 2.0; } catch (...) { throw; }
            } catch(double) {} catch(int) {}
        }""", "c++")
        self.assertFalse(g.diagnostics)
        self.assertEqual({n["exception_type"] for n in g.select("operation", rethrow=True)},
                         {"int", "double"})
        self.assertEqual([op["catches"] for op in g.select("operation", opcode="catch")],
                         ["...", "double", "int"])

    def test_implicit_unwind_excludes_unfinished_object(self):
        g = parse("""struct T { ~T(); }; T make(); void safe() noexcept;
            void f() { try { T live; safe(); T pending = make(); }
                       catch (int) {} catch (...) {} }""", "c++", ["-std=c++17"])
        self.assertFalse(g.diagnostics)
        safe, = g.select("call", name="safe")
        make, = g.select("call", name="make")
        self.assertFalse(list(g.related(safe["id"], "unwind")))
        throws = list(g.related(make["id"], "unwind"))
        self.assertEqual(len(throws), 2)
        for throw in throws:
            self.assertFalse(g.nodes[throw]["escapes"])
            block, = g.related(throw, "contains", reverse=True)
            self.assertEqual([g.nodes[obj]["name"] for op in g.related(block, "contains")
                              for obj in g.related(op, "cleanup", reverse=True)], ["live"])

    def test_throwing_arm_has_no_normal_continuation(self):
        g = parse("""int f(bool c) {
            try { return c ? 9 : throw 3; } catch(int) { return 7; }
        }""", "c++")
        self.assertFalse(g.diagnostics)
        throw, = g.select("operation", opcode="throw")
        block, = g.related(throw["id"], "contains", reverse=True)
        self.assertFalse(list(g.related(block, "next")))
        self.assertTrue(list(g.related(block, "exceptional")))
        self.assertEqual({g.nodes[e["src"]]["value"] for e in g.edges if e["kind"] == "return"}, {7,9})

    def test_throwing_placement_constructor(self):
        g = parse("""struct Arena {};
            struct X { X(); static void *operator new(__SIZE_TYPE__, Arena&) noexcept;
                static void operator delete(void*, Arena&); };
            void f(Arena& a) { try { new(a) X(); } catch (...) {} }""", "c++")
        self.assertFalse(g.diagnostics)
        alloc, = g.select("call", placement=True)
        self.assertFalse(list(g.related(alloc["id"], "unwind")))
        success, = [e["dst"] for e in g.outgoing[alloc["id"]] if e["kind"]=="guard" and e["truth"]]
        failure, = g.related(success, "exceptional")
        release, = g.select("operation", opcode="initialization_failure_delete")
        self.assertIn(release["id"], g.related(failure, "contains"))
        action, = g.select("placement_deallocation")
        self.assertIn(release["id"], g.related(action["id"], "deallocator"))
        init, = g.select("operation", opcode="placement_init")
        self.assertNotIn(init["id"], g.related(failure, "contains"))

    def test_false_arm_call_does_not_destroy_true_arm(self):
        g = parse("""struct T { ~T(); int value() noexcept; }; int other();
            int f(bool c) { try { return c ? T().value() : other(); }
                            catch (...) { return 0; } }""", "c++", ["-std=c++17"])
        self.assertFalse(g.diagnostics)
        obj, = g.select("object", storage="temporary")
        self.assertEqual(len(list(g.related(obj["id"], "cleanup"))), 1)
        call, = g.select("call", name="other")
        self.assertTrue(list(g.related(call["id"], "unwind")))

    def test_array_count_and_release(self):
        g = parse("void f() { int *a = new int[6]; int *p = a; delete[] p; }", "c++")
        connect(g)
        self.assertFalse(g.diagnostics)
        heap, = g.select("object", storage="heap")
        self.assertEqual(heap["extent"], 6)
        self.assertIsNone(heap["extent_bytes"])
        allocation, = g.related(heap["id"], "allocate")
        release, = g.related(heap["id"], "release")
        self.assertEqual(g.nodes[allocation]["name"], "operator new[]")
        self.assertEqual(g.nodes[release]["name"], "operator delete[]")

    def test_heap_initialization_and_destruction(self):
        g = parse("""struct Guard { Guard(); ~Guard(); };
                  void f() { Guard *p = new Guard; delete p; }""", "c++")
        connect(g)
        self.assertFalse(g.diagnostics)
        heap, = g.select("object", storage="heap")
        init, = g.related(heap["id"], "flow", reverse=True)
        self.assertEqual(g.nodes[init]["opcode"], "CXXConstructExpr")
        destroy, = g.select("operation", opcode="destroy")
        release, = g.related(heap["id"], "release")
        self.assertTrue(destroy["nonnull_only"])
        self.assertLess(list(g.nodes).index(destroy["id"]), list(g.nodes).index(release))

    def test_throw_argument_temporary_and_escape(self):
        g = parse("""struct Arg { Arg(); ~Arg(); };
                  struct Err { Err(const Arg&); ~Err(); };
                  void f() { throw Err(Arg()); }""", "c++", ["-std=c++17"])
        self.assertFalse(g.diagnostics)
        exception, = g.select("object", storage="exception")
        temp, = g.select("object", storage="temporary")
        destroy, = g.related(temp["id"], "cleanup")
        throw, = g.select("operation", opcode="throw", escapes=True)
        order = list(g.nodes)
        self.assertLess(order.index(exception["id"]), order.index(destroy))
        self.assertLess(order.index(destroy), order.index(throw["id"]))
        self.assertEqual(list(g.related(exception["id"], "flow")), [throw["id"]])
        self.assertFalse(list(g.related(exception["id"], "cleanup")))

    def test_rethrow_transfers_ownership(self):
        g = parse("""struct Err { Err(); ~Err(); };
                  void f() {
                    try { try { throw Err(); } catch (...) { throw; } }
                    catch (const Err&) { return; }
                  }""", "c++", ["-std=c++17"])
        self.assertFalse(g.diagnostics)
        first, second = g.select("operation", opcode="catch")
        destroy, = g.select("operation", opcode="destroy")
        self.assertFalse(list(g.related(first["id"], "cleanup")))
        self.assertEqual(list(g.related(second["id"], "cleanup")), [destroy["id"]])
