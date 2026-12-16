#pragma once
#include "ir.hpp"
#include "contracts.hpp"
#include <deque>

namespace xv {
// A topologically ordered transformer. Each reachable instruction occurs
// once, even when many paths join. Private scratch is safe to recycle only
// if all incoming paths define every value before its next read.
struct Procedure {
    bool scalar = true;
    Id result = none;
    std::vector<Inst> steps;
};
using ResolveScalar = std::function<bool(const Inst &)>;
inline bool summarize(const Function &fn, Procedure &out, const ResolveScalar &resolve = {}) {
    if (fn.params > fn.slots.size() || fn.slots.size() > 4096 || fn.code.size() > 16384 ||
        fn.entry >= fn.code.size())
        return false;
    enum : unsigned char { live = 1, defined = 2 };
    using Facts = std::vector<unsigned char>;
    Facts initial(fn.slots.size(), live);
    for (Id j = 0; j < fn.slots.size(); ++j) {
        auto &s = fn.slots[j];
        if (s.fp || s.count != 1 || !s.bits || s.bits > 64)
            return false;
        if (j < fn.params)
            initial[j] |= defined;
        if (s.pointer)
            out.scalar = false;
    }
    auto next = [](Id pc, const Inst &op) { return op.next == none ? pc + 1 : op.next; };
    std::vector<Id> degree(fn.code.size()), index(fn.code.size(), none);
    std::vector<Id> nodes{fn.entry};
    for (size_t j = 0; j < nodes.size(); ++j) {
        Id pc = nodes[j];
        auto &i = fn.code.at(pc);
        if (i.op == Op::unsupported || (i.op != Op::ret && next(pc, i) >= fn.code.size()) ||
            (i.op == Op::branch && i.alt >= fn.code.size()))
            return false;
        auto edge = [&](Id to) {
            if (!degree.at(to)++ && to != fn.entry)
                nodes.push_back(to);
        };
        if (i.op != Op::ret)
            edge(next(pc, i));
        if (i.op == Op::branch)
            edge(i.alt);
    }
    if (degree[fn.entry] || nodes.size() * fn.slots.size() > 1024 * 1024)
        return false;
    std::deque<Id> work{fn.entry};
    std::map<Id, Facts> pending;
    pending.emplace(fn.entry, std::move(initial));
    bool returned = false;
    while (!work.empty()) {
        Id pc = work.front();
        work.pop_front();
        auto state = std::move(pending.at(pc));
        pending.erase(pc);
        index[pc] = out.steps.size();
        auto &i = out.steps.emplace_back(fn.code[pc]);
        auto read = [&](Id a) { return a == none || (state.at(a) & defined); };
        if (i.op == Op::ret) {
            if (!read(i.a))
                return false;
            if (returned) {
                if ((out.result == none) != (i.a == none))
                    return false;
                if (i.a != none) {
                    auto &a = fn.slots.at(i.a), &b = fn.slots.at(out.result);
                    if (a.bits != b.bits || a.pointer != b.pointer || a.sign != b.sign)
                        return false;
                }
            }
            returned = true;
            out.result = i.a;
            continue;
        }
        i.next = next(pc, i);
        if (i.op == Op::begin || i.op == Op::end) {
            state.at(i.a) = i.op == Op::begin ? live : 0;
            i.op = Op::nop;
            i.a = none;
        } else {
            if (i.op == Op::call) {
                for (auto a : i.args)
                    if (!read(a))
                        return false;
                if (transferContract(i.name) || i.name == "@free")
                    out.scalar = false;
                else if (!resolve || !resolve(i))
                    return false;
            } else if (i.op == Op::load || i.op == Op::store || i.op == Op::offset ||
                       i.op == Op::field || i.op == Op::view)
                out.scalar = false;
            else if (i.op > Op::branch)
                return false;
            if (!read(i.a) || !read(i.b))
                return false;
            if (i.dst != none) {
                if (!(state.at(i.dst) & live))
                    return false;
                state[i.dst] |= defined;
            }
        }
        auto propagate = [&](Id target) {
            auto [it, first] = pending.try_emplace(target, state);
            if (!first)
                for (Id j = 0; j < state.size(); ++j)
                    it->second[j] &= state[j];
            if (!--degree.at(target))
                work.push_back(target);
        };
        propagate(i.next);
        if (i.op == Op::branch)
            propagate(i.alt);
    }
    if (!returned || out.steps.size() != nodes.size())
        return false;
    for (auto &i : out.steps) {
        if (i.op != Op::ret)
            i.next = index.at(i.next);
        if (i.op == Op::branch)
            i.alt = index.at(i.alt);
    }
    return true;
}
} // namespace xv
