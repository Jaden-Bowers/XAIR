#include "../ir.hpp"
#include <algorithm>
#include <cassert>
#include <iostream>

using namespace xv;

namespace {
bool has(const Function &f, Op op) {
    return std::any_of(f.code.begin(), f.code.end(), [=](const Inst &i) { return i.op == op; });
}
void checkEdges(const Function &f) {
    for (Id pc = 0; pc < f.code.size(); ++pc) {
        const auto &i = f.code[pc];
        assert(i.op != Op::unsupported);
        if (i.op != Op::ret)
            assert((i.next == none ? pc + 1 : i.next) < f.code.size());
        if (i.op == Op::branch)
            assert(i.alt < f.code.size());
    }
}
void rejects(const std::string &path, const std::string &name,
             const std::vector<std::string> &flags = {}) {
    try {
        (void)from_clang(path, name, flags);
    } catch (const std::runtime_error &) {
        return;
    }
    std::cerr << "Unexpected acceptance of " << name << '\n';
    std::abort();
}
} // namespace

int main(int argc, char **argv) {
    assert(argc == 2);
    const auto dir = std::string(argv[1]) + "/";
    auto defined = from_clang(dir + "contracts.c", "allocate_sample", {"--allocators"});
    assert(defined.functions.count("_cmsMalloc"));
    auto modeled = from_clang(dir + "contracts.c", "allocate_sample", {"--allocator-contracts"});
    assert(!modeled.functions.count("_cmsMalloc") && modeled.abi != defined.abi);
    assert(from_clang(dir + "contracts.c", "dispose_sample", {"--allocators"}).writeProof.empty());
    auto disposed = from_clang(dir + "contracts.c", "dispose_sample", {"--allocator-contracts"});
    assert(!disposed.writeProof.empty() && disposed.releaseProof.empty());
    assert(from_clang(dir + "contracts.c", "_cmsFree", {"--allocator-contracts"}).writeProof.empty());
    auto &calls = modeled.functions.at("allocate_sample").code;
    assert(std::any_of(calls.begin(), calls.end(), [](auto &op) { return op.name == "@malloc"; }));
    const auto c = dir + "clang_input.c", cpp = dir + "clang_cpp.cpp";
    auto p = from_clang(c, "cycle", {"-std=c11"});
    const auto &cycle = p.functions.at("cycle");
    assert(p.functions.size() == 2 && p.functions.count("step"));
    checkEdges(cycle);
    assert(cycle.params == 1 && cycle.slots[0].bits == 32 && !cycle.slots[0].sign);
    assert(has(cycle, Op::branch) && has(cycle, Op::cast) && has(cycle, Op::call));
    assert(cycle.code.back().label == "done" && cycle.code.back().op == Op::ret);
    auto saved = std::vector<std::string>{c, dir + "clang_other.c"};
    assert(from_clang(saved, "cross", {}).functions.count("other"));
    for (const auto &name : {"recursive", "callback", "aliases", "byte_view", "ring"}) {
        auto unit = from_clang(c, name, {});
        const auto &fn = unit.functions.at(name);
        checkEdges(fn);
        if (fn.name == "recursive")
            assert(has(fn, Op::call));
        if (fn.name == "callback")
            assert(has(fn, Op::indirect) && has(fn, Op::function));
        if (fn.name == "aliases")
            assert(has(fn, Op::store) && has(fn, Op::load));
        if (fn.name == "byte_view") {
            auto it = std::find_if(fn.code.begin(), fn.code.end(),
                                   [](const Inst &i) { return i.op == Op::offset; });
            assert(it != fn.code.end() && it->imm == 1);
        }
    }
    auto q = from_clang(cpp, "test::narrow", {"-std=c++17"});
    assert(has(q.functions.at("test::narrow"), Op::cast));
    auto discarded = from_clang(c, "discarded", {});
    const auto &first = discarded.functions.at("discarded").code.front();
    assert(first.op == Op::copy && first.a == 0);
    auto sc = from_clang(c, "short_circuit", {});
    const auto &s = sc.functions.at("short_circuit");
    checkEdges(s);
    assert(s.code.front().op == Op::branch && s.code.front().a == 0);
    assert(s.code.at(s.code.front().alt).op == Op::constant);
    assert(s.code.front().next > s.code.front().alt);
    auto switchUnit = from_clang(c, "unsupported", {});
    checkEdges(switchUnit.functions.at("unsupported"));
    assert(has(switchUnit.functions.at("unsupported"), Op::branch));
    for (auto name :
         {"cross", "uses_global", "effect", "badcast", "missing", "dynamic_typedef", "dynamic_parameter",
          "min_size", "callback_order", "operand_order", "dynamic_size", "incompatible_call"})
        rejects(c, name);
    rejects(c, "cycle", {"-x", "objective-c"});
    rejects(c, "cycle", {"-Xclang", "-load"});
    rejects(cpp, "test::effect");
    rejects(cpp, "test::exceptional_cleanup");
    rejects(cpp, "test::unmatched_throw");
}
