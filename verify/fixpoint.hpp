#pragma once
#include "stride.hpp"
#include <optional>
#include <set>

namespace xv {
// A bounded worklist produces invariant *proposals*. A widening can lose
// precision, and no fact is trusted without checking entry, step and exit
// obligations against the original bit-vector transitions.
inline std::vector<Invariant> proposeBounds(const Function &f, const Goal &goal) {
    using Fact = std::optional<Stride>;
    using State = std::vector<Fact>;
    if (f.code.empty() || f.code.size() > 2048 || f.slots.empty() || f.slots.size() > 128 ||
        f.code.size() * f.slots.size() > 32768)
        return {};
    std::set<Id> headers;
    for (Id pc = 0; pc < f.code.size(); ++pc) {
        auto &op = f.code[pc];
        if (op.op == Op::ret)
            continue;
        if (op.next <= pc)
            headers.insert(op.next);
        if (op.op == Op::branch && op.alt <= pc)
            headers.insert(op.alt);
    }
    if (headers.empty() || headers.size() > 16)
        return {};
    std::map<Id, State> incoming;
    auto &entry = incoming[f.entry];
    entry.resize(f.slots.size());
    for (auto &r : goal.inputs)
        if (!f.slots.at(r.slot).sign)
            entry.at(r.slot) = Stride{r.lo, r.hi, r.lo == r.hi ? 0u : 1u};
    std::deque<Id> work{f.entry};
    std::map<Id, unsigned> visits;
    unsigned budget = 8192;
    while (!work.empty()) {
        if (!budget--)
            return {};
        Id pc = work.front();
        work.pop_front();
        ++visits[pc];
        auto state = incoming.at(pc);
        auto &i = f.code.at(pc);
        if (i.op == Op::ret)
            continue;
        if (i.op == Op::begin || i.op == Op::end)
            state.at(i.a).reset();
        if (i.dst != none) {
            auto &slot = f.slots.at(i.dst);
            auto top = Stride::full(slot.bits);
            Fact result;
            if (!slot.sign && !slot.fp && !slot.pointer) {
                if (i.op == Op::constant)
                    result = Stride::point(i.imm & top.hi);
                else if (i.op == Op::copy)
                    result = state.at(i.a);
                else if (i.op >= Op::eq && i.op <= Op::ge)
                    result = Stride{0, 1, 1};
                else if (i.op >= Op::add && i.op <= Op::bxor)
                    result = state.at(i.a).value_or(top).apply(i.op, state.at(i.b).value_or(top),
                                                               slot.bits);
            }
            state.at(i.dst) = result;
        }
        auto merge = [&](Id dest) {
            auto [it, added] = incoming.try_emplace(dest, state);
            bool changed = added;
            if (!added)
                for (Id n = 0; n < state.size(); ++n) {
                    Fact &old = it->second[n];
                    if (!old)
                        continue;
                    if (!state[n]) {
                        old.reset();
                        changed = true;
                        continue;
                    }
                    auto value = old->join(*state[n]);
                    if (headers.count(dest) && visits[dest] >= 3) {
                        if (value.lo < old->lo) {
                            value.lo = 0;
                            value.step = 1;
                        }
                        if (value.hi > old->hi)
                            value.hi = mask(f.slots[n].bits);
                    }
                    if (value.lo != old->lo || value.hi != old->hi || value.step != old->step) {
                        old = value;
                        changed = true;
                    }
                }
            if (changed)
                work.push_back(dest);
        };
        merge(i.next == none ? pc + 1 : i.next);
        if (i.op == Op::branch)
            merge(i.alt);
    }
    std::vector<Invariant> result;
    for (auto h : headers) {
        if (!incoming.count(h))
            continue;
        for (Id n = 0; n < f.slots.size(); ++n) {
            auto &v = incoming.at(h)[n];
            auto &s = f.slots[n];
            if (!v || s.sign || s.fp || s.pointer)
                continue;
            if (v->lo == v->hi)
                result.push_back({h, {n, Cmp::eq, v->lo}});
            else {
                if (v->lo)
                    result.push_back({h, {n, Cmp::ge, v->lo}});
                if (v->hi < mask(s.bits))
                    result.push_back({h, {n, Cmp::le, v->hi}});
            }
            if (result.size() > 64)
                return {};
        }
    }
    return result;
}
} // namespace xv
