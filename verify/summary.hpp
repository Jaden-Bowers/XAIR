#pragma once
#include "ir.hpp"
#include "contracts.hpp"
#include <unordered_set>

namespace xv {
// Compile a straight-line procedure into an ordered transformer. Formal
// arguments are captured by value. Memory operations stay ordered so that
// substitution of two equal actual pointers has the same result as replay.
// A private slot may be recycled only after proving definition before use.
struct Procedure {
    bool scalar = true;
    Id result = none;
    std::vector<Inst> steps;
};
using ResolveScalar = std::function<bool(const Inst &)>;
inline bool summarize(const Function &fn, Procedure &out, const ResolveScalar &resolve = {}) {
    if (fn.params > fn.slots.size() || fn.slots.size() > 4096 || fn.code.size() > 16384)
        return false;
    std::vector<bool> initialized(fn.slots.size()), live(fn.slots.size(), true);
    for (Id j = 0; j < fn.slots.size(); ++j) {
        const auto &t = fn.slots[j];
        if (t.fp || t.count != 1 || !t.bits || t.bits > 64)
            return false;
        initialized[j] = j < fn.params;
        if (t.pointer)
            out.scalar = false;
    }
    std::unordered_set<Id> seen;
    for (Id pc = fn.entry; pc < fn.code.size() && seen.insert(pc).second;) {
        auto &i = fn.code[pc];
        pc = i.next == none ? pc + 1 : i.next;
        if (i.op == Op::nop)
            continue;
        if (i.op == Op::begin || i.op == Op::end) {
            initialized.at(i.a) = false;
            live.at(i.a) = i.op == Op::begin;
            continue;
        }
        if (i.op == Op::ret) {
            out.result = i.a;
            return i.a == none || initialized.at(i.a);
        }
        if (i.op == Op::call) {
            for (auto a : i.args)
                if (!initialized.at(a))
                    return false;
            if (transferContract(i.name) || i.name == "@free")
                out.scalar = false;
            else if (!resolve || !resolve(i))
                return false;
        } else if (i.op == Op::load || i.op == Op::store || i.op == Op::offset ||
                   i.op == Op::field || i.op == Op::view)
            out.scalar = false;
        else if (i.op < Op::constant || i.op > Op::lnot)
            return false;
        for (auto a : {i.a, i.b})
            if (a != none && !initialized.at(a))
                return false;
        if (i.dst != none) {
            if (!live.at(i.dst))
                return false;
            initialized[i.dst] = true;
        }
        out.steps.push_back(i);
    }
    return false;
}
} // namespace xv
