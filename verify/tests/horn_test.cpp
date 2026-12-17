#include "../ir.hpp"
#include "../horn_program.hpp"
#include "../cores.hpp"
#include "../fixpoint.hpp"
#include "../summary.hpp"
#include "../memory.hpp"
#include "../recurrence.hpp"

#include <cassert>
#include <iostream>

using namespace xv;

namespace {
Inst op(Op code, Id dst = none, Id a = none, Id b = none, Word imm = 0) {
    Inst i;
    i.op = code;
    i.dst = dst;
    i.a = a;
    i.b = b;
    i.imm = imm;
    return i;
}

void expect(const Answer &answer, Answer::Kind kind) {
    if (answer.kind != kind)
        std::cerr << "unexpected Horn answer " << int(answer.kind) << " " << answer.reason << "\n";
    assert(answer.kind == kind);
    if (kind == Answer::excluded)
        assert(!answer.proof.empty());
}

void integration() {
    ProofBank bank;
    auto &c = bank.context;
    auto a = c.bool_const("a"), b = c.bool_const("b");
    auto check = [&](z3::expr x) {
        z3::solver s(c);
        return bank.check(s, x, [] { return 5000u; });
    };
    assert(check(a && !a) == z3::unsat);
    assert(check(b && a && !a) == z3::unsat && bank.hits == 1);
    assert(check(a && b) == z3::sat && bank.hits == 1);
    auto odd =
        Stride{0, 3, 1}.apply(Op::mul, Stride::point(2), 8).apply(Op::add, Stride::point(1), 8);
    for (unsigned i = 0; i < 256; ++i)
        assert(odd.contains(i) == (i < 8 && (i & 1)));
    auto wrapped = Stride{250, 255, 1}.apply(Op::add, Stride::point(5), 8);
    assert(wrapped.contains(0) && wrapped.contains(255));
    Function loop;
    loop.slots = {{"i", 8}, {"mask", 8}};
    loop.code = {op(Op::constant, 0), op(Op::constant, 1, none, none, 3), op(Op::band, 0, 0, 1)};
    loop.code[2].next = 2;
    Goal bound{2, false, {0, Cmp::eq, 4}, {}};
    auto inv = proposeBounds(loop, bound);
    assert(!inv.empty());
    expect(horn(loop, bound, inv, 5000), Answer::excluded);

    // The old expansion would require over 4096 slots across these calls.
    Program program;
    auto &leaf = program.functions["leaf"];
    leaf.params = 1;
    leaf.slots.resize(1024, {"", 8});
    leaf.code = {op(Op::constant, 1, none, none, 1), op(Op::add, 2, 0, 1), op(Op::ret, none, 2)};
    Function caller;
    caller.slots = {{"x", 8}};
    caller.params = 1;
    Inst call = op(Op::call, 0);
    call.name = "leaf";
    call.args = {0};
    caller.code.assign(8, call);
    caller.code.push_back(op(Op::ret, none, 0));
    Goal target{8, false, {0, Cmp::eq, 8}, {{0, 0, 0}}};
    expect(horn_program(program, caller, target, 5000), Answer::possible);
    target.test.value = 9;
    expect(horn_program(program, caller, target, 5000), Answer::excluded);
    for (auto &s : leaf.slots)
        s.sign = true;
    caller.slots.front().sign = true;
    target.inputs[0] = {0, 127, 127};
    assert(horn_program(program, caller, target, 5000).kind != Answer::excluded);
}
void heap_fold() {
    Function fn;
    fn.name = "add";
    fn.params = 2;
    fn.slots.resize(7, {"", 32});
    fn.slots[0] = {"p", 64, false, 1, true};
    fn.code = {op(Op::branch, none, 1), op(Op::constant, 2, none, none, 5),
               op(Op::load, 3, 0), op(Op::sub, 4, 3, 2), op(Op::store, none, 0, 4),
               op(Op::constant, 5, none, none, 1), op(Op::sub, 6, 1, 5), op(Op::call),
               op(Op::ret)};
    fn.code[0].alt = 8;
    fn.code[7].name = fn.name;
    fn.code[7].args = {0, 6};
    assert(memoryRecurrence(fn));
    fn.code[7].args[1] = 1;
    assert(!memoryRecurrence(fn));
    fn.code[7].args[1] = 6;
    fn.code[5].imm = 2;
    assert(!memoryRecurrence(fn));
    fn.code[5].imm = 1;
    fn.slots[3].sign = true;
    assert(!memoryRecurrence(fn));
}
void recursive_heap_frontier() {
    Program p;
    Slot ptr{"", 64, false, 1, true};
    auto &helper = p.functions["write"];
    helper.params = 2;
    helper.slots = {ptr, {"n", 8}, {"tmp", 8}};
    Inst call = op(Op::call);
    call.name = "write";
    call.args = {0, 2};
    helper.code = {op(Op::branch, none, 1), op(Op::constant, 2, none, none, 1),
                   op(Op::sub, 2, 1, 2), call, op(Op::ret),
                   op(Op::constant, 2, none, none, 42), op(Op::store, none, 0, 2), op(Op::ret)};
    helper.code[0].alt = 5;
    Function root;
    root.params = 1;
    root.slots = {{"n", 8}, {"out", 8}, ptr};
    call.args = {2, 0};
    root.code = {op(Op::address, 2, 1), call, op(Op::ret, none, 1)};
    Goal g{2, false, {1, Cmp::eq, 42}, {{0, 1, 2}}};
    expect(horn_program(p, root, g, 5000), Answer::possible);
    g.conjunction.push_back({0, Cmp::eq, 0});
    expect(horn_program(p, root, g, 5000), Answer::excluded);
    g.conjunction.clear();
    g.test.value = 43;
    expect(horn_program(p, root, g, 5000), Answer::excluded);
    g.inputs[0].hi = 4;
    expect(horn_program(p, root, g, 5000), Answer::unknown);
}
void nested_memory() {
    Program p;
    Slot ptr{"", 64, false, 1, true};
    auto &leaf = p.functions["write"];
    leaf.params = 2;
    leaf.slots = {ptr, ptr, {"equal", 1}, {"value", 8}};
    leaf.code = {op(Op::eq, 2, 0, 1), op(Op::branch, none, 2),
                 op(Op::constant, 3, none, none, 7), op(Op::store, none, 0, 3), op(Op::ret),
                 op(Op::constant, 3, none, none, 9), op(Op::store, none, 1, 3), op(Op::ret)};
    leaf.code[1].alt = 5;
    auto &wrapper = p.functions["wrapper"];
    wrapper.params = 2;
    wrapper.slots = {ptr, ptr};
    wrapper.slots.resize(900, {"", 8});
    Inst call = op(Op::call);
    call.args = {0, 1};
    call.name = "write";
    wrapper.code = {call, op(Op::ret)};
    Function f;
    f.params = 2;
    f.slots = {{"x", 8}, {"y", 8}, {"left", 8}, {"right", 8}, ptr, ptr, {"out", 8}};
    f.code = {op(Op::choose, 4, 0), op(Op::choose, 5, 1)};
    f.code[0].args = f.code[1].args = {2, 3};
    call.name = "wrapper";
    call.args = {4, 5};
    f.code.insert(f.code.end(), 5, call);
    f.code.push_back(op(Op::load, 6, 5));
    f.code.push_back(op(Op::ret, none, 6));
    Goal g{8, false, {6, Cmp::eq, 7}, {{0, 1, 1}, {1, 1, 1}}};
    for (Word x : {1, 2})
        for (Word y : {1, 2}) {
            g.inputs = {{0, x, x}, {1, y, y}};
            g.test.value = x == y ? 7 : 9;
            expect(horn_program(p, f, g, 5000), Answer::possible);
            g.test.value = 16 - g.test.value;
            expect(horn_program(p, f, g, 5000), Answer::excluded);
        }

    // Test the lowering directly so partition fallback cannot hide a mistake.
    f.code.resize(2);
    f.code.push_back(op(Op::ne, 6, 4, 5));
    f.code.push_back(op(Op::ret, none, 6));
    g = {3, false, {6, Cmp::eq, 1}, {{0, 1, 2}, {1, 1, 2}}};
    auto body = f;
    auto query = g;
    specialize_memory(body, query);
    expect(horn(body, query, {}, 5000), Answer::possible);
    query.inputs[1].lo = query.inputs[0].lo = 2;
    expect(horn(body, query, {}, 5000), Answer::excluded);
    for (auto roots : {std::vector<Id>{3, 2}, std::vector<Id>{2, 2}}) {
        body = f;
        body.code[1].args = roots;
        if (roots[0] == roots[1])
            body.code[0].args = roots;
        try {
            specialize_memory(body, g);
            assert(false);
        } catch (NeedChoice) {
        }
    }
}
void branch_domain() {
    Program p;
    Function &choose = p.functions["choose"];
    choose.params = 1;
    choose.slots.resize(1024, {"", 4});
    choose.code = {op(Op::constant, 1, none, none, 1),
                   op(Op::band, 2, 0, 1),
                   op(Op::branch, none, 2),
                   op(Op::add, 3, 0, 1),
                   op(Op::sub, 3, 0, 1),
                   op(Op::ret, none, 3)};
    choose.code[2].alt = 4;
    choose.code[3].next = 5;
    Function caller;
    caller.params = 1;
    caller.slots = {{"x", 4}};
    auto call = op(Op::call, 0);
    call.name = "choose";
    call.args = {0};
    caller.code.assign(5, call);
    caller.code.push_back(op(Op::ret, none, 0));
    for (unsigned n = 0; n < 16; ++n) {
        Word expected = (n + (n & 1 ? 1 : 15)) & 15;
        Goal g{5, false, {0, Cmp::ne, expected}, {{0, n, n}}};
        expect(horn_program(p, caller, g, 5000), Answer::excluded);
        g.test.cmp = Cmp::eq;
        expect(horn_program(p, caller, g, 5000), Answer::possible);
    }
    // One arm leaves the merge value undefined. Reusing an earlier
    // invocation's scratch would be unsound.
    choose.code[3] = op(Op::nop);
    choose.code[3].next = 5;
    Procedure proc;
    assert(!summarize(choose, proc));
}
void finite_loop() {
    // Independently enumerate a 4-bit loop, checking all possible targets.
    Function f;
    f.slots = {{"x", 4}, {"step", 4}};
    f.code = {op(Op::constant, 0), op(Op::constant, 1, none, none, 6), op(Op::add, 0, 0, 1)};
    f.code[2].next = 1;
    bool seen[16]{};
    for (unsigned x = 0; !seen[x]; x = (x + 6) & 15u)
        seen[x] = true;
    for (unsigned x = 0; x < 16; ++x) {
        auto result = horn(f, {1, false, {0, Cmp::eq, x}, {}}, {}, 5000);
        expect(result, seen[x] ? Answer::possible : Answer::excluded);
    }

    // A relation carries original inputs even after the parameter changes.
    f.params = 1;
    f.entry = 1;
    auto answer = horn(f, {2, true, {0, Cmp::eq, 12}, {{0, 2, 3}}}, {}, 5000);
    expect(answer, Answer::possible);
    assert(answer.inputs.size() == 1 && answer.inputs[0] == 2);
}

void invariant_and_joins() {
    // Start at 0, then assign 5 if x < 5, otherwise reset x to 1.
    Function f;
    f.slots = {{"x", 8}, {"bound", 8}, {"test", 1}};
    f.code = {op(Op::constant, 0), op(Op::constant, 1, none, none, 5),
              op(Op::lt, 2, 0, 1), op(Op::branch, none, 2),
              op(Op::copy, 0, 1),  op(Op::constant, 0, none, none, 1)};
    f.code[3].alt = 5;
    f.code[4].next = f.code[5].next = 1;
    Goal g{1, false, {0, Cmp::gt, 5}, {}};
    expect(horn(f, g, {}, 5000), Answer::excluded);
    expect(horn(f, g, {{1, {0, Cmp::le, 5}}}, 5000), Answer::excluded);
    for (auto p : {Predicate{0, Cmp::gt, 0}, Predicate{0, Cmp::le, 4}, Predicate{0, Cmp::le, 6}}) {
        auto a = horn(f, g, {{1, p}}, 5000);
        expect(a, Answer::unknown);
        assert(a.reason.find("invalid invariant") == 0);
    }
    expect(horn(f, g, {{0, {0, Cmp::eq, 0}}}, 5000), Answer::unknown);
}

void parameter_loop() {
    // while (n) { x = 1; } A proof must cover all n with no termination assumption.
    Function f;
    f.params = 1;
    f.slots = {{"n", 8}, {"x", 8}};
    f.code = {op(Op::constant, 1), op(Op::branch, none, 0), op(Op::constant, 1, none, none, 1),
              op(Op::ret, none, 1)};
    f.code[1].alt = 3;
    f.code[2].next = 1;
    Goal g{3, false, {1, Cmp::gt, 1}, {}};
    expect(horn(f, g, {{1, {1, Cmp::le, 1}}}, 5000), Answer::excluded);
    // A false invariant is still rejected if the target itself is impossible.
    expect(horn(f, g, {{1, {1, Cmp::eq, 0}}}, 5000), Answer::unknown);
    g.inputs = {{0, 0, 0}};
    expect(horn(f, g, {{1, {1, Cmp::eq, 0}}}, 5000), Answer::excluded);
}

void arithmetic() {
    Function f;
    f.params = 1;
    f.slots = {{"x", 8, true}, {"wide", 32, true}, {"inc", 32, true}, {"result", 32, true}};
    f.code = {op(Op::cast, 1, 0), op(Op::constant, 2, none, none, 1), op(Op::add, 3, 1, 2),
              op(Op::ret, none, 3)};
    // 0xff is -1, so a signed widening followed by +1 must yield zero.
    Goal g{2, true, {3, Cmp::ne, 0}, {{0, 255, 255}}};
    expect(horn(f, g, {}, 5000), Answer::excluded);
    g.pc = 3;
    g.after = false;
    g.test.cmp = Cmp::eq;
    auto answer = horn(f, g, {}, 5000);
    expect(answer, Answer::possible);
    assert(answer.inputs.size() == 1 && answer.inputs[0] == 255);
    g.test = {1, Cmp::ge, 0};
    expect(horn(f, g, {}, 5000), Answer::excluded);
    g.test = {1, Cmp::lt, 0};
    expect(horn(f, g, {}, 5000), Answer::possible);
    expect(horn(f, g, {}, 0), Answer::unknown);
}

void undefined_is_open() {
    // A transfer with undefined semantics may yield a candidate for
    // concrete replay, but must never certify exclusion.
    Function f;
    f.slots = {{"x", 8, true}, {"y", 8, true}, {"result", 8, true}};
    f.code = {op(Op::constant, 0, none, none, 127), op(Op::constant, 1, none, none, 1),
              op(Op::add, 2, 0, 1), op(Op::ret, none, 2)};
    Goal g{3, false, {2, Cmp::eq, 17}, {}};
    assert(horn(f, g, {}, 5000).kind != Answer::excluded);
    f.code[2].op = Op::shl;
    assert(horn(f, g, {}, 5000).kind != Answer::excluded);
    f.code[1].imm = 8;
    f.code[2].op = Op::shr;
    assert(horn(f, g, {}, 5000).kind != Answer::excluded);
    f.code[1].imm = 0;
    f.code[2].op = Op::div;
    assert(horn(f, g, {}, 5000).kind != Answer::excluded);
    f.code[1] = op(Op::end, none, 2);
    f.code[2] = op(Op::copy, 2, 0);
    assert(horn(f, g, {}, 5000).kind != Answer::excluded);
    f.code[1].op = Op::begin;
    expect(horn(f, g, {}, 5000), Answer::excluded);
    f.code[2] = op(Op::nop);
    assert(horn(f, g, {}, 5000).kind != Answer::excluded);
    f.code[2] = op(Op::unsupported);
    expect(horn(f, g, {}, 5000), Answer::unknown);
}
void direct_calls() {
    Program p;
    auto &inc = p.functions["inc"];
    inc.params = 1;
    inc.slots = {{"x", 4}, {"one", 4}};
    inc.code = {op(Op::constant, 1, none, none, 1), op(Op::add, 0, 0, 1), op(Op::ret, none, 0)};
    auto &twice = p.functions["twice"];
    twice.params = 1;
    twice.slots = {{"x", 4}};
    Inst call = op(Op::call, 0);
    call.args = {0};
    call.name = "inc";
    twice.code = {call, call, op(Op::ret, none, 0)};
    Function f;
    f.params = 1;
    f.slots = twice.slots;
    call.name = "twice";
    f.code = {call, op(Op::ret, none, 0)};
    Goal g{0, false, {0, Cmp::eq, 7}, {{0, 7, 7}}};
    auto run = [&] { return horn_program(p, f, g, 5000); };
    expect(run(), Answer::possible);
    g.after = true;
    expect(run(), Answer::excluded);
    g.test.value = 9;
    expect(run(), Answer::possible);
    twice.code[0] = call;
    expect(run(), Answer::unknown);
}

void call_frames() {
    // Each visit must reset the callee's local. On the second visit the
    // missing assignment makes the return undefined, even if discarded.
    Program p;
    Function f;
    auto &callee = p.functions["maybe"];
    callee.params = 1;
    callee.slots = {{"arg", 4}, {"local", 4}};
    callee.code = {op(Op::branch, none, 0), op(Op::constant, 1), op(Op::ret, none, 1)};
    callee.code[0].alt = 2;
    f.slots = {{"x", 4}};
    f.code = {op(Op::constant, 0, none, none, 1), op(Op::call, 0)};
    f.code[1].name = "maybe";
    f.code[1].next = 1;
    f.code[1].args = {0};
    Goal g{1, true, {0, Cmp::eq, 2}, {}};
    auto run = [&] { return horn_program(p, f, g, 5000); };
    assert(run().kind != Answer::excluded);
    f.code[0].imm = 0;
    f.code[1].dst = none;
    assert(run().kind != Answer::excluded);
    callee.code[0].alt = 1;
    expect(run(), Answer::excluded);
    callee.slots[0].sign = true;
    expect(run(), Answer::unknown);
    callee.slots[0].sign = false;
    f.code[1].op = Op::indirect;
    expect(run(), Answer::unknown);
    f.code[1].op = Op::call;
    callee.code[1].op = Op::unsupported;
    expect(run(), Answer::unknown);
    callee.code.resize(16384);
    expect(run(), Answer::unknown);
    expect(horn_program(p, f, g, 0), Answer::unknown);
}
} // namespace

int main() {
    heap_fold();
    recursive_heap_frontier();
    nested_memory();
    branch_domain();
    integration();
    direct_calls();
    call_frames();
    finite_loop();
    invariant_and_joins();
    parameter_loop();
    arithmetic();
    undefined_is_open();
}
