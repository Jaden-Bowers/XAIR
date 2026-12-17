#pragma once
#include "engine.hpp"
#include "stride.hpp"
#include "contracts.hpp"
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
        Id choices = none;
    };
    auto slots = f.slots;
    std::vector<Address> points(slots.size());
    using PointerKey = std::pair<Id, Id>;
    std::map<PointerKey, Address> table, savedPointers;
    auto pointerCell = [&](Id base, Id index) -> Address & {
        guard(index < slots.at(base).count);
        return slots[base].count == 1 ? points.at(base) : table[{base, index}];
    };
    std::vector<Id> generations(slots.size());
    std::vector<bool> live(slots.size(), true), seen(f.code.size());
    std::vector<std::vector<Id>> cells(slots.size());
    std::vector<std::optional<Word>> constants(slots.size());
    std::vector<std::optional<Stride>> bounds(slots.size());
    std::map<Id, Stride> offsets;
    struct Pool {
        Id key;
        std::vector<Id> roots;
    };
    std::vector<Pool> pools;
    // Captured selectors are interchangeable with identities only for
    // matching, injective maps over live objects of the same generation.
    auto comparable = [&](Id lhs, Id rhs) {
        const auto &a = points.at(lhs), &b = points.at(rhs);
        if (a.choices == none || b.choices == none || !live.at(lhs) || !live.at(rhs))
            return false;
        const auto &x = pools.at(a.choices), &y = pools.at(b.choices);
        const auto &l = goal.inputs.at(a.selector), &r = goal.inputs.at(b.selector);
        if (l.lo != r.lo || l.hi != r.hi || slots.at(l.slot).bits != slots.at(r.slot).bits ||
            slots.at(l.slot).sign != slots.at(r.slot).sign)
            return false;
        std::unordered_set<Id> distinct;
        for (Word k = l.lo; k <= l.hi; ++k) {
            Id root = x.roots.at(k - 1);
            if (root != y.roots.at(k - 1) || !live.at(root) || generations.at(root) ||
                !distinct.insert(root).second)
                return false;
        }
        return true;
    };
    for (auto &range : goal.inputs) {
        guard(range.slot < f.params);
        if (!slots.at(range.slot).sign)
            bounds[range.slot] = Stride{range.lo, range.hi, range.lo == range.hi ? 0u : 1u};
    }
    auto temp = [&](Slot s) {
        guard(f.slots.size() < 4096);
        s.count = 1;
        f.slots.push_back(s);
        return Id(f.slots.size() - 1);
    };
    for (Id j = 0; j < slots.size(); ++j) {
        guard(!(j < f.params && (slots[j].pointer || slots[j].count != 1)));
        guard(!slots[j].pointer || slots[j].count <= 64);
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
        guard(slots.at(id).pointer && slots.at(id).count == 1 && live.at(id));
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
    bool wrote = false, released = false;
    std::unordered_set<Id> owned;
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
            goal.conjunction.clear();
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
            bounds.at(j).reset();
            points.at(j) = {};
        };
        if (i.op == Op::choose) {
            // A packed word can represent several independent selectors.
            // Do not specialize it as a single object index.
            guard(!(i.imm >> 2));
            if (!i.imm && goal.effect == Effect::released)
                owned.insert(i.args.begin(), i.args.end());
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
            if (!i.name.empty() && range.hi) {
                // Split off the null partition on first use. Callable
                // identities may be null-tested but never used as storage.
                p.selector = i.a;
            } else if (range.lo != range.hi) {
                p.selector = i.a;
                if (range.lo && range.hi - range.lo < 8 && i.name.empty()) {
                    auto key = temp(slots.at(i.a));
                    emit(Op::copy, key, i.a);
                    p.choices = pools.size();
                    pools.push_back({key, i.args});
                }
            } else if (range.lo == 0)
                p.null = true;
            else {
                p.object = i.args.at(range.lo - 1);
                p.generation = generations.at(p.object);
                if (i.imm == 1)
                    owned.insert(p.object);
            }
        } else if (i.op == Op::call && i.name == "@free") {
            guard(i.args.size() == 1 && i.dst == none);
            auto p = address(i.args[0], true);
            if (!p.null) {
                guard(owned.count(p.object) && !p.index && p.dynamic == none && !p.readOnly &&
                      goal.effect != Effect::changed);
                live[p.object] = false;
                if (f.records.count(p.object))
                    for (auto &[key, member] : f.records.at(p.object))
                        live.at(member) = false;
                released = true;
            }
        } else if (i.op == Op::call && transferContract(i.name)) {
            auto &contract = *transferContract(i.name);
            guard(i.args.size() == 3 && constants.at(i.args[2]).has_value());
            Word n = *constants[i.args[2]];
            auto dst = address(i.args[0]);
            auto src = contract.fill ? dst : address(i.args[1]);
            auto room = [&](Address a) {
                auto &s = slots.at(a.object);
                guard(!s.fp && !s.pointer && s.bits == 8 && !f.records.count(a.object) &&
                      a.dynamic == none && a.index <= s.count);
                return s.count - a.index;
            };
            guard(!dst.readOnly && !immutable.count(dst.object) && n <= 64 &&
                  contract.allows(n, room(dst), room(src), dst.object == src.object, dst.index,
                                  src.index));
            auto &type = slots.at(dst.object);
            std::vector<Id> bytes;
            for (Id j = 0; j < n; ++j) {
                auto saved = temp(type);
                Id value = contract.fill ? i.args[1] : cell(src.object, src.index + j);
                guard(!f.slots.at(value).pointer && !f.slots.at(value).fp);
                emit(Op::cast, saved, value);
                bytes.push_back(saved);
            }
            for (Id j = 0; j < n; ++j) {
                auto current = cell(dst.object, dst.index + j);
                if (watched.count(dst.object)) {
                    wrote = true;
                    if (goal.effect == Effect::changed && !originals.count(current)) {
                        auto old = temp(type);
                        emit(Op::copy, old, current);
                        originals.emplace(current, old);
                    }
                }
                emit(Op::copy, current, bytes[j]);
            }
            if (n)
                invalidate(dst.object);
            if (i.dst != none) {
                guard(slots.at(i.dst).pointer && live.at(i.dst));
                points.at(i.dst) = dst;
            }
        } else if (i.op == Op::call) {
            guard(i.dst != none && !slots.at(i.dst).pointer && live.at(i.dst));
            for (auto a : i.args)
                guard(!slots.at(a).pointer && live.at(a));
            invalidate(i.dst);
            auto &op = code.at(emit(Op::call, i.dst));
            op.name = i.name;
            op.args = i.args;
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
            if (s.pointer && s.count > 1)
                for (Id j = 0; j < s.count; ++j)
                    table.erase({i.a, j});
            invalidate(i.a);
            if (s.count == 1 && !s.pointer)
                emit(i.op, none, i.a);
        } else if (i.op == Op::constant && slots.at(i.dst).pointer) {
            guard(!i.imm && live.at(i.dst));
            points[i.dst] = {};
            points[i.dst].null = true;
        } else if ((i.op == Op::eq || i.op == Op::ne) && slots.at(i.a).pointer &&
                   comparable(i.a, i.b)) {
            const auto x = pools.at(points.at(i.a).choices).key;
            const auto y = pools.at(points.at(i.b).choices).key;
            guard(!slots.at(i.dst).pointer && slots.at(i.dst).count == 1 && live.at(i.dst));
            invalidate(i.dst);
            if (x == y) {
                constants[i.dst] = i.op == Op::eq;
                emit(Op::constant, i.dst, none, none, *constants[i.dst]);
            } else
                emit(i.op, i.dst, x, y);
        } else if ((i.op == Op::eq || i.op == Op::ne || i.op == Op::lnot) &&
                   slots.at(i.a).pointer) {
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
        } else if (i.op == Op::field && points.at(i.a).choices != none) {
            auto p = points.at(i.a);
            guard(live.at(i.a) && live.at(i.dst) && slots.at(i.dst).pointer);
            auto pool = pools.at(p.choices);
            auto range = goal.inputs.at(p.selector);
            for (Word k = range.lo; k <= range.hi; ++k) {
                auto &root = pool.roots.at(k - 1);
                if (!live.at(root) || generations.at(root) || !f.records.count(root) ||
                    !f.records.at(root).count(i.name))
                    throw NeedChoice{p.selector};
                root = f.records.at(root).at(i.name);
            }
            p.choices = pools.size();
            pools.push_back(std::move(pool));
            points.at(i.dst) = p;
        } else if (i.op == Op::field) {
            auto p = address(i.a);
            guard(!p.index && p.dynamic == none && slots.at(i.dst).pointer && live.at(i.dst));
            auto member = f.records.at(p.object).at(i.name);
            guard(live.at(member));
            points.at(i.dst) = {member, generations.at(member)};
            points.at(i.dst).readOnly = p.readOnly;
        } else if (i.op == Op::address) {
            // State arguments remain immutable. Initialize the shared
            // mutable backing cells once, at first use on this path.
            if ((i.name.rfind("@state:", 0) == 0 || i.name.rfind("@array-state:", 0) == 0) &&
                initializedData.insert(i.a).second) {
                guard(i.args.size() == slots.at(i.a).count);
                for (Id k = 0; k < i.args.size(); ++k)
                    emit(Op::copy, cell(i.a, k), i.args[k]);
                if (goal.effect != Effect::none)
                    watched.insert(i.a);
            }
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
            guard(live.at(i.a) && live.at(i.dst) && slots.at(i.dst).pointer);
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
                guard(!p.index && bounds.at(i.b) && bounds[i.b]->hi < s.count && s.count <= 64);
                p.dynamic = temp(slots.at(i.b));
                offsets.emplace(p.dynamic, *bounds[i.b]);
                emit(Op::copy, p.dynamic, i.b);
            }
            points.at(i.dst) = p;
        } else if (i.op == Op::copy && slots.at(i.dst).pointer) {
            guard(live.at(i.dst) && live.at(i.a));
            points.at(i.dst) = points.at(i.a).selector != none ? points.at(i.a) : address(i.a, true);
        } else if ((i.op == Op::load || i.op == Op::store) && points.at(i.a).choices != none &&
                   !slots.at(i.op == Op::load ? i.dst : i.b).pointer) {
            // Emit a guarded read/write over the same cells used by every
            // alias. A zero selector is partitioned separately before this.
            auto p = points.at(i.a);
            auto &pool = pools.at(p.choices);
            auto range = goal.inputs.at(p.selector);
            bool load = i.op == Op::load;
            Id val = load ? i.dst : i.b;
            auto &t = slots.at(val);
            if (t.fp)
                throw NeedChoice{p.selector};
            guard(live.at(i.a) && live.at(val) && t.count == 1 && (load || !p.readOnly));
            for (Word k = range.lo; k <= range.hi; ++k) {
                Id root = pool.roots.at(k - 1);
                auto &s = slots.at(root);
                if (root >= f.params || generations.at(root) || !live.at(root) ||
                    f.records.count(root) || s.count != 1 || s.fp || s.pointer ||
                    s.bits != t.bits || immutable.count(root) ||
                    (!load && goal.effect != Effect::none && !watched.count(root)))
                    throw NeedChoice{p.selector};
                if (!load) {
                    invalidate(root);
                    if (goal.effect == Effect::changed && !originals.count(root)) {
                        Id old = temp(s);
                        emit(Op::copy, old, root);
                        originals.emplace(root, old);
                    }
                }
            }
            if (load)
                invalidate(val);
            else
                wrote = true;
            std::vector<Id> jumps;
            for (Word k = range.lo; k <= range.hi; ++k) {
                Id root = pool.roots.at(k - 1);
                Id br = none;
                if (k < range.hi) {
                    Id key = temp(slots.at(p.selector)), flag = temp({"", 1});
                    emit(Op::constant, key, none, none, k);
                    emit(Op::eq, flag, pool.key, key);
                    br = emit(Op::branch, none, flag);
                }
                jumps.push_back(emit(slots[root].sign == t.sign ? Op::copy : Op::cast,
                                     load ? val : root, load ? root : val));
                if (br != none)
                    code[br].alt = code.size();
            }
            for (auto j : jumps)
                code[j].next = code.size();
        } else if (i.op == Op::load || i.op == Op::store) {
            auto p = address(i.a);
            guard(!f.records.count(p.object));
            bool load = i.op == Op::load;
            guard(load || (!p.readOnly && !immutable.count(p.object)));
            auto &s = slots.at(p.object);
            Id val = load ? i.dst : i.b;
            auto &t = slots.at(val);
            if (s.pointer && p.dynamic != none) {
                // Pointer identities cannot be multiplexed as scalar data.
                // Split the bounded subscript into checked equality edges.
                // Each (instruction,index) has a distinct key past the CFG.
                const auto range = offsets.at(p.dynamic);
                guard(path && s.count <= 64 && range.hi < s.count);
                p.index = Id(range.hi);
                for (Id k = 0; k < range.hi; ++k) {
                    if (!range.contains(k))
                        continue;
                    Id key = Id(f.code.size()) + 64 * pc + k;
                    if (!path->count(key))
                        throw NeedBranch{key};
                    auto literal = temp(f.slots.at(p.dynamic)), eq = temp({"", 1});
                    emit(Op::constant, literal, none, none, k);
                    emit(Op::eq, eq, p.dynamic, literal);
                    auto br = emit(Op::branch, none, eq);
                    bool matches = path->at(key);
                    bypass.emplace_back(br, matches);
                    if (matches) {
                        p.index = k;
                        break;
                    }
                    code[br].alt = br + 1;
                }
                p.dynamic = none;
            }
            if (!load && watched.count(p.object) && i.name != "@input-table") {
                wrote = true;
                if (goal.effect == Effect::changed && s.pointer) {
                    savedPointers.try_emplace(PointerKey{p.object, p.index}, pointerCell(p.object, p.index));
                } else if (goal.effect == Effect::changed) {
                    guard(!s.fp);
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
                // Keep selectors lazy. A table assignment copies the selected
                // identity, not the referenced object's current contents.
                guard(p.dynamic == none);
                auto &member = pointerCell(p.object, p.index);
                auto src = load ? member : points.at(val);
                guard(src.null || src.selector != none ||
                      (src.object != none && live.at(src.object) &&
                       generations.at(src.object) == src.generation));
                (load ? points.at(val) : member) = src;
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
                    const auto range = offsets.at(p.dynamic);
                    for (Id k = 0; k < range.hi; ++k) {
                        if (!range.contains(k))
                            continue;
                        auto key = temp(f.slots.at(p.dynamic)), cond = temp({"", 1});
                        emit(Op::constant, key, none, none, k);
                        emit(Op::eq, cond, p.dynamic, key);
                        auto br = emit(Op::branch, none, cond);
                        jumps.push_back(transfer(k));
                        code[br].alt = code.size();
                    }
                    transfer(Id(range.hi));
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
                std::optional<Word> c;
                std::optional<Stride> limit;
                if (i.op == Op::constant)
                    c = i.imm & mask(s.bits);
                if (i.op == Op::lnot && !slots.at(i.a).fp && constants.at(i.a))
                    c = !*constants.at(i.a);
                if (i.op == Op::cast && !s.fp && !slots.at(i.a).fp && constants.at(i.a))
                    c = s.bits == 1 ? Word(*constants.at(i.a) != 0)
                                    : Word(number(*constants.at(i.a), slots.at(i.a))) & mask(s.bits);
                if (i.op == Op::copy) {
                    c = constants.at(i.a);
                    limit = bounds.at(i.a);
                }
                if (i.op >= Op::add && i.op <= Op::bxor && !s.sign && !s.fp &&
                    !slots.at(i.a).sign && !slots.at(i.b).sign && s.bits == slots.at(i.a).bits &&
                    s.bits == slots.at(i.b).bits) {
                    auto top = Stride::full(s.bits);
                    limit =
                        bounds[i.a].value_or(top).apply(i.op, bounds[i.b].value_or(top), s.bits);
                }
                if (c && !s.sign && !s.fp)
                    limit = Stride::point(*c);
                invalidate(i.dst);
                constants[i.dst] = c;
                bounds[i.dst] = limit;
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
        bool pointerChanged = false;
        for (const auto &[key, old] : savedPointers) {
            auto cur = pointerCell(key.first, key.second);
            guard(live.at(key.first));
            if (old.selector != none && old.selector == cur.selector && old.choices == cur.choices)
                continue;
            for (const auto &p : {old, cur}) {
                if (p.selector != none) {
                    auto &range = goal.inputs.at(p.selector);
                    guard(range.lo != range.hi);
                    throw NeedChoice{p.selector};
                }
                guard(p.null || (p.object != none && p.dynamic == none && live.at(p.object) &&
                                 generations.at(p.object) == p.generation));
            }
            pointerChanged |= old.null != cur.null || old.object != cur.object || old.index != cur.index;
        }
        emit(Op::constant, flag, none, none,
             pointerChanged || (goal.effect == Effect::written && wrote) ||
                 (goal.effect == Effect::released && released));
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
