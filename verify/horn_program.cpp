#include "horn_program.hpp"
#include "memory.hpp"
#include "recurrence.hpp"
#include "summary.hpp"
#include "tail.hpp"
#include "cores.hpp"
#include "fixpoint.hpp"

#include <chrono>
#include <set>

namespace xv {
namespace {
using Clock = std::chrono::steady_clock;
void check(bool ok) {
    if (!ok)
        throw std::runtime_error("unsupported scalar call or Horn expansion limit");
}

// Expand a bounded acyclic call graph into scalar IR. Each call site owns
// distinct slots. Re-entering the site through a loop resets the entire frame.
struct Expand {
    const Program &program;
    Goal goal;
    Clock::time_point deadline;
    Function out;
    std::multiset<const Function *> active;
    std::map<std::string, Id> dataSlots{};
    std::map<std::string, Id> stateInputs{};
    bool entryOnly = false;
    std::map<const Function *, std::optional<Procedure>> summaries{};
    std::map<const Function *, Id> scratch{};

    const Procedure *summary(const Function &callee, unsigned depth = 0) {
        if (depth >= 64)
            return nullptr;
        auto [it, fresh] = summaries.try_emplace(&callee);
        if (fresh) {
            Procedure proc;
            auto resolve = [&](const Inst &op) {
                auto found = program.functions.find(op.name);
                if (found == program.functions.end())
                    return false;
                auto &child = found->second;
                auto *rel = summary(child, depth + 1);
                if (!rel || op.args.size() != child.params)
                    return false;
                if (op.dst != none) {
                    if (rel->result == none)
                        return false;
                    match(callee.slots.at(op.dst), child.slots.at(rel->result));
                }
                if (!rel->scalar || op.dst == none)
                    proc.scalar = false;
                for (Id j = 0; j < child.params; ++j)
                    match(callee.slots.at(op.args[j]), child.slots[j]);
                return true;
            };
            if (summarize(callee, proc, resolve))
                it->second = std::move(proc);
        }
        return it->second ? &*it->second : nullptr;
    }
    bool apply(const Function &callee, const Inst &call, Inst &site, Id base, bool root, Id pc) {
        auto *transformer = summary(callee);
        if (!transformer)
            return false;
        auto &proc = *transformer;
        check(call.args.size() == callee.params);
        for (Id j = 0; j < callee.params; ++j)
            match(out.slots.at(base + call.args.at(j)), callee.slots[j]);
        if (site.dst != none)
            match(out.slots.at(site.dst), callee.slots.at(proc.result));
        if (proc.scalar && site.dst != none) {
            site.name = call.name;
            for (auto id : call.args)
                site.args.push_back(base + id);
            return true;
        }
        // A summarized helper cannot take the address of a private slot. Reuse its
        // scratch frame across independent applications, including loops.
        auto [frame, added] = scratch.try_emplace(&callee, Id(out.slots.size()));
        if (added) {
            check(callee.slots.size() <= 4096 - out.slots.size());
            out.slots.insert(out.slots.end(), callee.slots.begin(), callee.slots.end());
        }
        const Id first = frame->second;
        auto map = [first](Id v) { return v == none ? none : first + v; };
        Id at = reserve(callee.params + proc.steps.size() + 1);
        auto dest = site.dst, resume = site.next;
        site = Inst{};
        site.next = at;
        for (Id j = 0; j < callee.params; ++j) {
            auto &arg = out.code[at++];
            arg.op = Op::copy;
            arg.dst = map(j);
            arg.a = base + call.args[j];
        }
        const Id start = at, landing = start + Id(proc.steps.size());
        for (auto &step : proc.steps) {
            auto &op = out.code[at++];
            if (step.op == Op::ret) {
                op.next = landing;
                if (step.a != none) {
                    op.op = Op::copy;
                    op.a = map(step.a);
                    op.dst = dest == none ? op.a : dest;
                }
                continue;
            }
            op.op = step.op;
            op.next = start + step.next;
            if (step.op == Op::branch)
                op.alt = start + step.alt;
            if (step.op == Op::call && !transferContract(step.name) && step.name != "@free") {
                // Child expansion can reallocate out.code. Keep the call
                // and its continuation off-vector until expansion finishes.
                Inst nested;
                nested.op = Op::call;
                nested.dst = map(step.dst);
                nested.next = op.next;
                check(apply(program.functions.at(step.name), step, nested, first, false, none));
                out.code[at - 1] = std::move(nested);
                continue;
            }
            op.name = step.name;
            op.imm = step.imm;
            op.a = map(step.a);
            op.b = map(step.b);
            op.dst = map(step.dst);
            for (auto arg : step.args)
                op.args.push_back(map(arg));
        }
        auto &last = out.code[at];
        last.next = resume;
        if (root && goal.after && goal.pc == pc)
            goal.pc = at;
        return true;
    }

    unsigned remaining() const {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        check(ms > 0);
        return static_cast<unsigned>(ms);
    }

    Id reserve(size_t n) {
        auto pc = static_cast<Id>(out.code.size());
        check(n <= 16384 - pc);
        out.code.resize(pc + n);
        return pc;
    }

    static void match(const Slot &a, const Slot &b) {
        check(a.bits == b.bits && a.sign == b.sign && a.fp == b.fp && a.pointer == b.pointer &&
              a.count == 1 && b.count == 1);
    }

    Id body(const Function &f, Id resume = none, Id result = none) {
        remaining();
        check(active.size() < 64);
        active.insert(&f);
        check(f.entry < f.code.size() && f.params <= f.slots.size());
        Id base = static_cast<Id>(out.slots.size());
        check(f.slots.size() <= 4096 - base);
        for (auto &s : f.slots) {
            check(s.count && s.bits > 0 && s.bits <= 64);
            // Names can be large and are unnecessary in the expanded IR.
            out.slots.push_back({"", s.bits, s.sign, s.count, s.pointer, s.fp, s.type});
        }
        auto slot = [&](Id id) {
            check(id == none || id < f.slots.size());
            return id == none ? none : base + id;
        };
        for (auto &[owner, fields] : f.records)
            for (auto &[key, id] : fields)
                out.records[slot(owner)][key] = slot(id);
        Id start = reserve(f.code.size());
        for (Id pc = 0; pc < f.code.size(); ++pc) {
            if ((pc & 255u) == 0)
                remaining();
            auto &src = f.code[pc];
            Inst i;
            i.op = src.op;
            if (i.op == Op::field || i.op == Op::view ||
                (i.op == Op::store && resume == none && pc >= f.entry && src.name == "@input-table"))
                i.name = src.name;
            i.imm = src.imm;
            i.a = slot(src.a);
            i.b = slot(src.b);
            i.dst = slot(src.dst);
            if (src.op == Op::choose) {
                i.name = src.name;
                for (auto obj : src.args)
                    i.args.push_back(slot(obj));
            }
            if (i.op == Op::unsupported) {
                i.next = start + pc;
            } else if (i.op != Op::ret) {
                Id next = src.next == none ? pc + 1 : src.next;
                check(next < f.code.size());
                i.next = start + next;
                if (i.op == Op::branch) {
                    check(src.alt < f.code.size());
                    i.alt = start + src.alt;
                }
            } else if (resume != none) {
                i.next = resume;
                if (i.a == none) {
                    check(result == none);
                    i.op = Op::nop;
                } else {
                    // Read even ignored returns to preserve undefined reads.
                    i.op = Op::copy;
                    i.dst = result == none ? i.a : result;
                    match(out.slots.at(i.a), out.slots.at(i.dst));
                }
            }
            if (i.op == Op::call && (src.name.rfind("@state:", 0) == 0 ||
                                     src.name.rfind("@array-state:", 0) == 0)) {
                auto bits = unsigned(src.imm & 255);
                auto count = src.name.rfind("@state:", 0) == 0 ? 1u : Id(src.imm >> 8);
                auto type = out.slots.at(i.dst).type;
                check(count && count <= 64 && bits >= 8 && bits <= 64 &&
                      type != "float" && type != "double");
                auto [it, added] = dataSlots.emplace(src.name, Id(out.slots.size()));
                if (added) {
                    check(out.slots.size() < 4096);
                    out.slots.push_back({"", bits, false, count, false, false, type});
                }
                const auto &cell = out.slots.at(it->second);
                check(cell.type == type && cell.bits == bits && cell.count == count);
                i.op = Op::address;
                i.a = it->second;
                i.name = src.name;
                for (Id k = 0; k < count; ++k) {
                    Id input = stateInputs.at(stateElement(src.name, count, k));
                    auto &value = out.slots.at(input);
                    check(value.bits == bits && !value.sign && !value.pointer && !value.fp);
                    i.args.push_back(input);
                }
            } else if (i.op == Op::call && constantData(src.name)) {
                auto [it, added] = dataSlots.emplace(src.name, Id(out.slots.size()));
                if (added) {
                    auto words = constantWords(src);
                    check(out.slots.size() < 4096 && words.size() <= 1024);
                    auto type = out.slots.at(i.dst).type;
                    out.slots.push_back({"", unsigned(src.imm), false, Id(words.size()), false,
                                         type == "float" || type == "double", type});
                }
                i.op = Op::address;
                i.a = it->second;
                i.name = src.name;
            } else if (i.op == Op::call && (transferContract(src.name) || src.name == "@free")) {
                i.name = src.name;
                for (auto a : src.args)
                    i.args.push_back(slot(a));
            } else if (i.op == Op::call &&
                       (entryOnly || (!src.name.empty() && src.name.front() == '@'))) {
                i.op = Op::unsupported;
            } else if (i.op == Op::call) {
                auto &original = program.functions.at(src.name);
                if (active.count(&original)) {
                    bool heap = std::any_of(original.slots.begin(), original.slots.end(),
                                            [](const Slot &s) { return s.pointer; });
                    // Repeating a partial recursive body can multiply
                    // unsolved prefixes at every caller. Keep concrete
                    // replay and the entry-only fallback for these cycles.
                    check(heap && std::none_of(original.code.begin(), original.code.end(),
                                               [](const Inst &op) {
                                                   return op.op == Op::unsupported ||
                                                          op.op == Op::indirect;
                                               }));
                    // Preserve the prefix and its ordered writes. Paths that
                    // reach this frontier remain incomplete unless infeasible.
                    if (active.count(&original) >= 3) {
                        i.op = Op::unsupported;
                        out.code[start + pc] = std::move(i);
                        continue;
                    }
                }
                if (apply(original, src, i, base, resume == none, pc)) {
                    out.code[start + pc] = std::move(i);
                    continue;
                }
                Function reduced;
                if (auto folded = memoryRecurrence(original)) {
                    reduced = std::move(*folded);
                } else if (auto relation = recurrence(original)) {
                    reduced = relation->lower(original.slots[0]);
                } else if (!original.code.empty() && !original.slots.empty() &&
                           std::none_of(
                               original.slots.begin(), original.slots.end(),
                               [](const Slot &s) { return s.pointer || s.fp || s.count != 1; })) {
                    reduced = tailComponent(program, src.name);
                }
                const auto &callee = reduced.code.empty() ? original : reduced;
                check(src.args.size() == callee.params && callee.params <= callee.slots.size());
                Id child = static_cast<Id>(out.slots.size());
                check(callee.slots.size() <= 4096 - child);
                Id landing = reserve(1);
                out.code[landing].next = i.next;
                if (resume == none && goal.after && goal.pc == pc)
                    goal.pc = landing;

                Id setup = reserve(callee.slots.size() + callee.params);
                // Pointers can escape through a field in the caller. Retire
                // every addressable callee cell on all returns, including
                // explicit returns that bypass lexical cleanup.
                Id cleanup = landing;
                if (std::any_of(callee.code.begin(), callee.code.end(),
                                [](auto &op) { return op.op == Op::address; })) {
                    for (Id j = 0; j < callee.slots.size(); ++j) {
                        Id end = reserve(1);
                        out.code[end].op = Op::end;
                        out.code[end].a = child + j;
                        out.code[end].next = cleanup;
                        cleanup = end;
                    }
                }
                Id entry = body(callee, cleanup, i.dst);
                Id at = setup;
                for (Id j = 0; j < callee.slots.size(); ++j) {
                    auto &reset = out.code[at++];
                    reset.op = Op::begin;
                    reset.a = child + j;
                }
                for (Id j = 0; j < callee.params; ++j) {
                    auto &arg = out.code[at++];
                    arg.op = Op::copy;
                    arg.dst = child + j;
                    arg.a = slot(src.args[j]);
                    match(out.slots.at(arg.a), out.slots.at(arg.dst));
                }
                i = Inst{};
                if (at != setup)
                    out.code[at - 1].next = entry;
                i.next = at == setup ? entry : setup;
            }
            out.code[start + pc] = std::move(i);
        }
        active.erase(active.find(&f));
        return start + f.entry;
    }
};
} // namespace

Answer horn_program(const Program &program, const Function &f, const Goal &goal, unsigned timeout_ms) {
    try {
        check(goal.pc < f.code.size() && goal.test.slot < f.slots.size() && goal.inputs.size() <= 1024);
        Expand e{program, goal, Clock::now() + std::chrono::milliseconds(timeout_ms), {}, {}};
        e.out.params = f.params;
        for (Id j = 0; j < f.params; ++j) {
            const auto &name = f.slots.at(j).name;
            if (name.rfind("@state:", 0) == 0 || name.rfind("@array-state:", 0) == 0)
                check(e.stateInputs.emplace(name, j).second);
        }
        try {
            e.out.entry = e.body(f);
        } catch (const std::runtime_error &) {
            // A large or recursive closure may be irrelevant to the witness.
            // Retry the entry with calls as traps, never as no-ops.
            e.remaining();
            if (std::none_of(f.code.begin(), f.code.end(), [](auto &op) { return op.op == Op::choose; }))
                throw;
            e.out = {};
            e.active.clear();
            e.dataSlots.clear();
            e.scratch.clear();
            e.goal = goal;
            e.entryOnly = true;
            e.out.params = f.params;
            e.out.entry = e.body(f);
        }
        if (std::any_of(e.out.slots.begin(), e.out.slots.end(),
                        [](auto &s) { return s.pointer || s.count > 1; })) {
            // Partition only selectors observed along this path. Scalar
            // fields stay symbolic. No partial partition can prove exclusion.
            struct Work {
                Goal query;
                std::map<Id, bool> path;
            };
            std::vector<Work> pending{{e.goal, {}}};
            size_t visited = 0, proved = 0, pruned = 0;
            bool incomplete = false;
            // Only free and successful realloc can mark caller storage
            // released during replay. If a partition already blocks a
            // proof and the closure has neither, further solving cannot
            // yield a replayable release. Keep the obligation unknown.
            bool releaseOnly = goal.effect == Effect::released &&
                               ((goal.test.cmp == Cmp::eq && goal.test.value == 1) ||
                                (goal.test.cmp == Cmp::ne && goal.test.value == 0));
            if (releaseOnly) {
                for (const auto &entry : program.functions)
                    for (const auto &op : entry.second.code)
                        if (op.op == Op::call && (op.name == "@free" || op.name == "@realloc"))
                            releaseOnly = false;
            }
            ProofBank bank;
            while (!pending.empty()) {
                if (incomplete && releaseOnly)
                    break;
                e.remaining();
                check(++visited <= 4096);
                auto item = std::move(pending.back());
                auto &g = item.query;
                auto &path = item.path;
                pending.pop_back();
                Id frontier = none;
                auto impossible = [&]() {
                    // Prefix refutation can only rescue an exclusion. Keep
                    // searching for witnesses when proof is already blocked.
                    if (frontier == none || path.empty() || incomplete || e.entryOnly)
                        return false;
                    try {
                        auto prefix = e.out;
                        auto reach = g;
                        specialize_memory(prefix, reach, &path, nullptr, frontier);
                        if (horn(prefix, reach, {}, e.remaining(), &program, &bank).kind ==
                            Answer::excluded) {
                            ++pruned;
                            return true;
                        }
                    } catch (const std::exception &) {
                        // An uncheckable prefix cannot discharge an obligation.
                    }
                    return false;
                };
                try {
                    auto body = e.out;
                    auto specialized = g;
                    specialize_memory(body, specialized, &path, &frontier);
                    frontier = none;
                    auto ans = horn(body, specialized, {}, e.remaining(), &program, &bank);
                    if (ans.kind == Answer::possible)
                        return ans;
                    if (ans.kind == Answer::excluded)
                        ++proved;
                    else
                        incomplete = true;
                } catch (NeedChoice choice) {
                    if (impossible())
                        continue;
                    auto &r = g.inputs.at(choice.selector);
                    check(r.lo < r.hi && r.hi <= 255);
                    if (!choice.nullOnly && r.hi - r.lo >= 8) {
                        auto left = g;
                        auto mid = r.lo + (r.hi - r.lo) / 2;
                        left.inputs[choice.selector].hi = mid;
                        r.lo = mid + 1;
                        pending.push_back({std::move(g), path});
                        pending.push_back({std::move(left), std::move(path)});
                        continue;
                    }
                    if (choice.nullOnly || (!r.lo && r.hi > 1 && r.hi <= 8)) {
                        check(!r.lo);
                        auto nullCase = g;
                        nullCase.inputs[choice.selector].hi = 0;
                        r.lo = 1;
                        pending.push_back({std::move(g), path});
                        pending.push_back({std::move(nullCase), std::move(path)});
                        continue;
                    }
                    for (Word k = r.lo; k <= r.hi; ++k) {
                        auto child = g;
                        child.inputs[choice.selector] = {choice.selector, k, k};
                        pending.push_back({std::move(child), path});
                    }
                } catch (NeedBranch branch) {
                    check(path.size() < 64);
                    path[branch.pc] = false;
                    pending.push_back({g, path});
                    path[branch.pc] = true;
                    pending.push_back({std::move(g), std::move(path)});
                } catch (const std::exception &) {
                    if (!impossible())
                        incomplete = true;
                }
            }
            if (e.entryOnly || incomplete || !proved)
                return {Answer::unknown, "incomplete heap partition", {}, {}};
            return {Answer::excluded,
                    "checked finite heap partitions",
                    {},
                    "excluded " + std::to_string(proved) + " disjoint cases, pruned " +
                        std::to_string(pruned) + " infeasible prefixes, reused " +
                        std::to_string(bank.hits) + " checked cores"};
        }
        specialize_memory(e.out, e.goal);
        auto hints = proposeBounds(e.out, e.goal);
        if (!hints.empty() && e.remaining() > 20) {
            auto validated =
                horn(e.out, e.goal, hints, std::min(100u, e.remaining() / 4), &program);
            if (validated.kind == Answer::excluded) {
                validated.reason = "checked abstract loop bounds";
                return validated;
            }
        }
        return horn(e.out, e.goal, {}, e.remaining(), &program);
    } catch (const std::exception &ex) {
        return {Answer::unknown, ex.what(), {}, {}};
    }
}
} // namespace xv
