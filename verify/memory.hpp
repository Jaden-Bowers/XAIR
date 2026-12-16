#pragma once
#include "engine.hpp"
#include <optional>

namespace xv {
struct NeedChoice {
    Id selector;
    bool nullOnly = false;
};
struct NeedBranch {
    Id pc;
};
// Specialize straight-line memory operations after expanding calls. Pointers
// denote object generations, never numeric addresses. Every alias of an
// element reads and writes the same scalar slot. Preserve the entry PC map.
inline void specialize_memory(Function &f, Goal &goal, const std::map<Id, bool> *path = nullptr,
                              Id *frontier = nullptr, Id stop = none) {
    if (std::none_of(f.slots.begin(), f.slots.end(), [](auto &s) { return s.pointer || s.count != 1; }))
        return;
    auto guard = [](bool ok) { require(ok, "unsupported symbolic memory region"); };
    struct Address {
        Id object = none, generation = 0, index = 0, dynamic = none;
        bool null = false;
        Id selector = none;
        bool readOnly = false;
    };
    auto slots = f.slots;
    std::vector<Address> points(slots.size());
    std::vector<Id> generations(slots.size());
    std::vector<bool> live(slots.size(), true), seen(f.code.size());
    std::vector<std::vector<Id>> cells(slots.size());
    std::vector<std::optional<Word>> constants(slots.size()), upper(slots.size());
    for (auto &range : goal.inputs) {
        guard(range.slot < f.params);
        if (!slots.at(range.slot).sign)
            upper[range.slot] = range.hi;
    }
    auto temp = [&](Slot s) {
        guard(f.slots.size() < 4096);
        s.count = 1;
        f.slots.push_back(s);
        return Id(f.slots.size() - 1);
    };
    for (Id j = 0; j < slots.size(); ++j) {
        guard(!(j < f.params && (slots[j].pointer || slots[j].count != 1)));
        guard(!slots[j].pointer || slots[j].count == 1);
        if (slots[j].count != 1 || slots[j].pointer)
            f.slots[j] = {"", 64};
    }
    auto cell = [&](Id base, Id index) {
        auto &s = slots.at(base);
        guard(index < s.count && !s.pointer);
        if (s.count == 1)
            return base;
        auto &v = cells.at(base);
        while (v.size() <= index)
            v.push_back(temp(s));
        return v[index];
    };
    auto address = [&](Id id, bool nullable = false, bool nullOnly = false) {
        guard(slots.at(id).pointer && live.at(id));
        auto p = points.at(id);
        if (p.selector != none) {
            // Heap roots have entry lifetime. A null test need not select
            // an identity until the program actually accesses the object.
            if (nullOnly && goal.inputs.at(p.selector).lo)
                return p;
            throw NeedChoice{p.selector, nullOnly};
        }
        if (nullable && p.null)
            return p;
        guard(p.object != none && live.at(p.object) && generations.at(p.object) == p.generation);
        return p;
    };
    std::vector<Inst> code;
    auto emit = [&](Op op, Id dst = none, Id a = none, Id b = none, Word k = 0) {
        guard(code.size() < 16384);
        auto &x = code.emplace_back();
        x.op = op;
        x.dst = dst;
        x.a = a;
        x.b = b;
        x.imm = k;
        return Id(code.size() - 1);
    };
    Id target = none;
    std::unordered_set<Id> watched;
    std::unordered_set<Id> initializedData, immutable, literals;
    std::map<Id, Id> originals;
    bool wrote = false;
    std::vector<std::pair<Id, bool>> bypass;
    auto pointerTest = [&]() {
        auto p = address(goal.test.slot, true, goal.test.value == 0);
        auto flag = temp({"", 1});
        bool equal = p.null ? goal.test.value == 0
                            : goal.test.value != 0 && Word(p.object) + 1 == goal.test.value;
        emit(Op::constant, flag, none, none, equal);
        goal.test = {flag, goal.test.cmp, 1};
    };
    for (Id pc = f.entry;;) {
        if (frontier)
            *frontier = pc;
        guard(!seen.at(pc));
        seen[pc] = true;
        if (pc == stop) {
            // Certify reachability of the prefix alone. Opposite branch
            // edges go to the bypass return below and never hit this flag.
            guard(target == none && !bypass.empty());
            auto flag = temp({"", 1});
            emit(Op::constant, flag, none, none, 1);
            target = emit(Op::ret);
            goal.test = {flag, Cmp::eq, 1};
            goal.after = false;
            goal.effect = Effect::none;
            break;
        }
        auto i = f.code.at(pc);
        Id next = i.next == none ? pc + 1 : i.next;
        i.next = none;
        bool ptrGoal = pc == goal.pc && slots.at(goal.test.slot).pointer;
        if (ptrGoal && (!goal.after || i.op == Op::ret))
            pointerTest();
        Id first = code.size();
        auto invalidate = [&](Id j) {
            constants.at(j).reset();
            upper.at(j).reset();
            points.at(j) = {};
        };
        if (i.op == Op::choose) {
            if (goal.effect != Effect::none)
                for (auto root : i.args) {
                    if (f.records.count(root))
                        for (auto &[key, id] : f.records.at(root))
                            watched.insert(id);
                    else
                        watched.insert(root);
                }
            auto &range = goal.inputs.at(i.a);
            guard(range.slot == i.a && range.hi <= i.args.size());
            auto &p = points.at(i.dst);
            p = {};
            if (range.lo != range.hi)
                p.selector = i.a;
            else if (range.lo == 0)
                p.null = true;
            else {
                p.object = i.args.at(range.lo - 1);
                p.generation = generations.at(p.object);
            }
        } else if (i.op == Op::branch) {
            guard(!slots.at(i.a).fp);
            if (slots.at(i.a).pointer) {
                if (address(i.a, true, true).null)
                    next = i.alt;
            } else {
                guard(live.at(i.a));
                if (!constants.at(i.a)) {
                    guard(path != nullptr);
                    if (!path->count(pc))
                        throw NeedBranch{pc};
                    bool taken = path->at(pc);
                    auto branch = emit(Op::branch, none, i.a);
                    bypass.emplace_back(branch, taken);
                    if (!taken) {
                        code[branch].alt = branch + 1;
                        next = i.alt;
                    }
                } else if (!*constants.at(i.a))
                    next = i.alt;
            }
        } else if (i.op == Op::begin || i.op == Op::end) {
            auto &s = slots.at(i.a);
            live[i.a] = i.op == Op::begin;
            ++generations[i.a];
            cells[i.a].clear();
            invalidate(i.a);
            if (s.count == 1 && !s.pointer)
                emit(i.op, none, i.a);
        } else if (i.op == Op::constant && slots.at(i.dst).pointer) {
            guard(!i.imm && live.at(i.dst));
            points[i.dst] = {};
            points[i.dst].null = true;
        } else if ((i.op == Op::eq || i.op == Op::ne || i.op == Op::lnot) && slots.at(i.a).pointer) {
            auto a = address(i.a, true, i.op == Op::lnot || points.at(i.b).null);
            bool result = a.null;
            if (i.op != Op::lnot) {
                auto b = address(i.b, true, a.null);
                guard(a.object == b.object || !literals.count(a.object) || !literals.count(b.object));
                guard(a.null || b.null ||
                      (a.object == b.object && a.dynamic == none && b.dynamic == none) ||
                      (!a.index && !b.index && a.dynamic == none && b.dynamic == none &&
                       f.records.count(a.object) == f.records.count(b.object)));
                bool equal = a.null ? b.null : !b.null && a.object == b.object && a.index == b.index;
                result = equal == (i.op == Op::eq);
            }
            guard(!slots.at(i.dst).pointer && slots.at(i.dst).count == 1 && live.at(i.dst));
            invalidate(i.dst);
            constants[i.dst] = result;
            emit(Op::constant, i.dst, none, none, result);
        } else if (i.op == Op::view) {
            auto p = address(i.a, true);
            guard(p.null || compatibleView(slots.at(p.object), i.name));
            p.readOnly |= i.imm != 0;
            points.at(i.dst) = p;
        } else if (i.op == Op::ret && i.a != none && slots.at(i.a).pointer) {
            address(i.a, true, true);
            emit(Op::ret);
        } else if (i.op == Op::field) {
            auto p = address(i.a);
            guard(!p.index && p.dynamic == none && slots.at(i.dst).pointer && live.at(i.dst));
            auto member = f.records.at(p.object).at(i.name);
            guard(live.at(member));
            points.at(i.dst) = {member, generations.at(member)};
            points.at(i.dst).readOnly = p.readOnly;
        } else if (i.op == Op::address) {
            if (constantData(i.name) && initializedData.insert(i.a).second) {
                if (i.name.rfind("@global:", 0) != 0)
                    immutable.insert(i.a);
                else if (goal.effect != Effect::none)
                    watched.insert(i.a);
                if (i.name.rfind("@literal:", 0) == 0)
                    literals.insert(i.a);
                auto words = constantWords(i);
                for (Id j = 0; j < words.size(); ++j)
                    emit(Op::constant, cell(i.a, j), none, none, words[j]);
            }
            guard(live.at(i.a) && live.at(i.dst) && slots.at(i.dst).pointer && !slots.at(i.a).pointer);
            points.at(i.dst) = {i.a, generations.at(i.a)};
        } else if (i.op == Op::offset) {
            auto p = address(i.a);
            auto &s = slots.at(p.object);
            auto width = (s.bits + 7) / 8;
            guard(live.at(i.dst) && slots.at(i.dst).pointer && p.dynamic == none &&
                  (i.imm == width || (i.imm == 1 && constants.at(i.b))));
            if (constants.at(i.b)) {
                auto delta = number(*constants[i.b], slots.at(i.b)) * i.imm;
                guard(delta % width == 0);
                auto index = delta / width + p.index;
                guard(index >= 0 && index <= s.count);
                p.index = Id(index);
            } else {
                guard(!p.index && upper.at(i.b) && *upper[i.b] < s.count && s.count <= 64);
                p.dynamic = temp(slots.at(i.b));
                emit(Op::copy, p.dynamic, i.b);
            }
            points.at(i.dst) = p;
        } else if (i.op == Op::copy && slots.at(i.dst).pointer) {
            guard(live.at(i.dst) && live.at(i.a));
            points.at(i.dst) = points.at(i.a).selector != none ? points.at(i.a) : address(i.a, true);
        } else if (i.op == Op::load || i.op == Op::store) {
            auto p = address(i.a);
            guard(!f.records.count(p.object));
            bool load = i.op == Op::load;
            guard(load || (!p.readOnly && !immutable.count(p.object)));
            auto &s = slots.at(p.object);
            Id val = load ? i.dst : i.b;
            auto &t = slots.at(val);
            if (!load && watched.count(p.object)) {
                wrote = true;
                if (goal.effect == Effect::changed) {
                    guard(!s.pointer && !s.fp);
                    for (Id k = 0; k < s.count; ++k) {
                        auto current = cell(p.object, k);
                        if (originals.count(current))
                            continue;
                        auto old = temp(s);
                        emit(Op::copy, old, current);
                        originals.emplace(current, old);
                    }
                }
            }
            guard(t.pointer == s.pointer && t.count == 1 && s.bits == t.bits && t.fp == s.fp &&
                  live.at(val));
            if (t.pointer) {
                guard(!p.index && p.dynamic == none && s.count == 1);
                auto src = load ? p.object : val;
                points.at(load ? val : p.object) =
                    points.at(src).selector != none ? points.at(src) : address(src, true);
            } else {
                invalidate(load ? val : p.object);
                auto transfer = [&](Id index) {
                    auto c = cell(p.object, index);
                    // Corresponding signed and unsigned views share the same storage bits.
                    return emit(s.sign == t.sign ? Op::copy : Op::cast, load ? val : c, load ? c : val);
                };
                if (p.dynamic == none)
                    transfer(p.index);
                else {
                    // The offset's upper bound proves the last arm is exhaustive.
                    std::vector<Id> jumps;
                    for (Id k = 0; k + 1 < s.count; ++k) {
                        auto key = temp(f.slots.at(p.dynamic)), cond = temp({"", 1});
                        emit(Op::constant, key, none, none, k);
                        emit(Op::eq, cond, p.dynamic, key);
                        auto br = emit(Op::branch, none, cond);
                        jumps.push_back(transfer(k));
                        code[br].alt = code.size();
                    }
                    transfer(s.count - 1);
                    for (auto j : jumps)
                        code[j].next = code.size();
                }
            }
        } else {
            guard(i.op != Op::branch && i.op != Op::indirect && i.op != Op::function &&
                  i.op != Op::unsupported);
            for (Id j : {i.a, i.b, i.dst})
                if (j != none)
                    guard(!slots.at(j).pointer && slots[j].count == 1 && live.at(j));
            if (i.dst != none) {
                auto &s = slots.at(i.dst);
                std::optional<Word> c, limit;
                if (i.op == Op::constant)
                    c = i.imm & mask(s.bits);
                if (i.op == Op::lnot && !slots.at(i.a).fp && constants.at(i.a))
                    c = !*constants.at(i.a);
                if (i.op == Op::cast && !s.fp && !slots.at(i.a).fp && constants.at(i.a))
                    c = s.bits == 1 ? Word(*constants.at(i.a) != 0)
                                    : Word(number(*constants.at(i.a), slots.at(i.a))) & mask(s.bits);
                if (i.op == Op::copy) {
                    c = constants.at(i.a);
                    limit = upper.at(i.a);
                }
                if (i.op == Op::band && !s.sign && s.bits == slots.at(i.a).bits &&
                    s.bits == slots.at(i.b).bits)
                    limit = constants.at(i.b) ? constants.at(i.b) : constants.at(i.a);
                invalidate(i.dst);
                constants[i.dst] = c;
                upper[i.dst] = limit;
            }
            emit(i.op, i.dst, i.a, i.b, i.imm);
        }
        if (ptrGoal && goal.after && i.op != Op::ret)
            pointerTest();
        if (first == code.size())
            emit(Op::nop);
        if (pc == goal.pc && goal.effect == Effect::none) {
            if (goal.after && code.size() > first + 1)
                emit(Op::nop);
            target = goal.after ? Id(code.size() - 1) : first;
        }
        if (i.op == Op::ret)
            break;
        pc = next;
    }
    if (goal.effect != Effect::none) {
        guard(!code.empty() && code.back().op == Op::ret);
        auto ret = code.back();
        code.pop_back();
        auto flag = temp({"", 1});
        emit(Op::constant, flag, none, none, goal.effect == Effect::written && wrote);
        for (auto [cur, old] : originals) {
            auto neq = temp({"", 1});
            emit(Op::ne, neq, cur, old);
            emit(Op::bor, flag, flag, neq);
        }
        goal.test.slot = flag;
        goal.after = false;
        target = emit(Op::ret, none, ret.a);
        goal.effect = Effect::none;
    }
    if (target == none) {
        // A statically determined branch skipped the goal. Ask Horn to
        // validate the complete remaining path, including undefined reads.
        guard(!code.empty() && code.back().op == Op::ret);
        auto ret = code.back();
        code.pop_back();
        auto flag = temp({"", 1});
        emit(Op::constant, flag);
        target = emit(Op::ret, none, ret.a);
        goal.after = true;
        goal.test = {flag, Cmp::eq, 1};
    }
    if (!bypass.empty()) {
        auto end = emit(Op::ret);
        for (auto [branch, taken] : bypass) {
            if (taken)
                code[branch].alt = end;
            else
                code[branch].next = end;
        }
    }
    goal.pc = target;
    f.entry = 0;
    f.code = std::move(code);
}
} // namespace xv
