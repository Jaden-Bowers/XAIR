#pragma once
#include "ir.hpp"
#include <set>

namespace xv {
// A tail-recursive scalar component can share one return continuation.
// Do this only below the queried frame. The original frame keeps its own
// instruction numbers and its return sites remain distinct from inner ones.
inline Function tailComponent(const Program &program, const std::string &entry) {
    std::vector<std::string> reachable{entry};
    std::map<std::string, std::set<std::string>> callers;
    std::set<std::string> visited{entry};
    size_t scanned = 0;
    for (size_t j = 0; j < reachable.size(); ++j) {
        auto name = reachable[j];
        auto &f = program.functions.at(name);
        if ((scanned += f.code.size()) > 32768 || reachable.size() > 128)
            return {};
        for (auto &i : f.code)
            if (i.op == Op::call && program.functions.count(i.name)) {
                callers[i.name].insert(name);
                if (visited.insert(i.name).second)
                    reachable.push_back(i.name);
            }
    }
    if (!callers.count(entry))
        return {};
    std::vector<std::string> members{entry};
    std::set<std::string> group{entry};
    for (size_t j = 0; j < members.size(); ++j)
        for (auto &caller : callers.at(members[j]))
            if (group.insert(caller).second)
                members.push_back(caller);
    Function result;
    result.name = entry;
    result.params = program.functions.at(entry).params;
    result.entry = program.functions.at(entry).entry;
    struct Base {
        Id slot, pc;
    };
    std::map<std::string, Base> bases;
    const Slot *returned = nullptr;
    for (auto &name : members) {
        auto &f = program.functions.at(name);
        for (auto &op : f.code) {
            if (op.op == Op::end)
                return {};
            if (op.op != Op::ret)
                continue;
            if (op.a == none)
                return {};
            auto &s = f.slots.at(op.a);
            if (returned && (returned->bits != s.bits || returned->sign != s.sign))
                return {};
            returned = &s;
        }
        if (f.entry >= f.code.size() || f.params > f.slots.size() ||
            result.slots.size() + f.slots.size() > 4096 ||
            result.code.size() + f.code.size() > 16384)
            return {};
        bases[name] = {Id(result.slots.size()), Id(result.code.size())};
        for (auto &s : f.slots) {
            if (s.pointer || s.fp || s.count != 1)
                return {};
            result.slots.push_back(s);
        }
        result.code.resize(result.code.size() + f.code.size());
    }
    if (!returned)
        return {};
    for (auto &name : members) {
        auto &f = program.functions.at(name);
        auto base = bases.at(name);
        auto slot = [&](Id id) { return id == none ? none : base.slot + id; };
        for (Id pc = 0; pc < f.code.size(); ++pc) {
            auto &src = f.code[pc];
            if (src.op > Op::call)
                return {};
            auto i = src;
            i.a = slot(src.a);
            i.b = slot(src.b);
            i.dst = slot(src.dst);
            for (auto &arg : i.args)
                arg = slot(arg);
            Id next = src.next == none ? pc + 1 : src.next;
            if (i.op != Op::ret) {
                if (next >= f.code.size())
                    return {};
                i.next = base.pc + next;
            }
            if (i.op == Op::branch) {
                if (i.alt >= f.code.size())
                    return {};
                i.alt += base.pc;
            }
            if (i.op == Op::call && group.count(i.name)) {
                auto &to = program.functions.at(i.name);
                auto target = bases.at(i.name);
                auto &continuation = f.code[next];
                if (continuation.op != Op::ret || continuation.a != src.dst ||
                    to.params != i.args.size() || result.slots.size() + to.params > 4096 ||
                    result.code.size() + 2 * to.params + to.slots.size() + 1 > 16384)
                    return {};
                // Snapshot every actual before resetting any formals. A
                // swap or an argument mentioning itself must be parallel.
                Id first = result.code.size(), temp = result.slots.size();
                for (Id j = 0; j < to.params; ++j) {
                    auto &a = f.slots.at(src.args[j]), &b = to.slots[j];
                    if (a.bits != b.bits || a.sign != b.sign)
                        return {};
                    result.slots.push_back(b);
                    auto &copy = result.code.emplace_back();
                    copy.op = Op::copy;
                    copy.dst = temp + j;
                    copy.a = i.args[j];
                }
                for (Id j = 0; j < to.slots.size(); ++j) {
                    auto &reset = result.code.emplace_back();
                    reset.op = Op::begin;
                    reset.a = target.slot + j;
                }
                for (Id j = 0; j < to.params; ++j) {
                    auto &copy = result.code.emplace_back();
                    copy.op = Op::copy;
                    copy.dst = target.slot + j;
                    copy.a = temp + j;
                }
                result.code.emplace_back().next = target.pc + to.entry;
                i = Inst{};
                i.next = first;
            }
            result.code[base.pc + pc] = std::move(i);
        }
    }
    return result;
}
} // namespace xv
