#include "horn_program.hpp"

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
    std::set<const Function *> active;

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
        check(a.bits == b.bits && a.sign == b.sign);
    }

    Id body(const Function &f, Id resume = none, Id result = none) {
        remaining();
        check(active.size() < 64 && active.insert(&f).second);
        check(f.entry < f.code.size() && f.params <= f.slots.size());
        Id base = static_cast<Id>(out.slots.size());
        check(f.slots.size() <= 4096 - base);
        for (auto &s : f.slots) {
            check(!s.pointer && s.count == 1 && s.bits > 0 && s.bits <= 64);
            // Names can be large and are unnecessary in the expanded IR.
            out.slots.push_back({"", s.bits, s.sign});
        }
        auto slot = [&](Id id) {
            check(id == none || id < f.slots.size());
            return id == none ? none : base + id;
        };
        Id start = reserve(f.code.size());
        for (Id pc = 0; pc < f.code.size(); ++pc) {
            if ((pc & 255u) == 0)
                remaining();
            auto &src = f.code[pc];
            Inst i;
            i.op = src.op;
            i.imm = src.imm;
            i.a = slot(src.a);
            i.b = slot(src.b);
            i.dst = slot(src.dst);
            if (i.op != Op::ret) {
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
            if (i.op == Op::call) {
                auto &callee = program.functions.at(src.name);
                check(src.args.size() == callee.params && callee.params <= callee.slots.size());
                Id child = static_cast<Id>(out.slots.size());
                check(callee.slots.size() <= 4096 - child);
                Id landing = reserve(1);
                out.code[landing].next = i.next;
                if (resume == none && goal.after && goal.pc == pc)
                    goal.pc = landing;

                Id setup = reserve(callee.slots.size() + callee.params);
                Id entry = body(callee, landing, i.dst);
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
        active.erase(&f);
        return start + f.entry;
    }
};
} // namespace

Answer horn_program(const Program &program, const Function &f, const Goal &goal, unsigned timeout_ms) {
    try {
        check(goal.pc < f.code.size() && goal.test.slot < f.slots.size() && goal.inputs.size() <= 1024);
        Expand e{program, goal, Clock::now() + std::chrono::milliseconds(timeout_ms), {}, {}};
        e.out.params = f.params;
        e.out.entry = e.body(f);
        return horn(e.out, e.goal, {}, e.remaining());
    } catch (const std::exception &ex) {
        return {Answer::unknown, ex.what(), {}, {}};
    }
}
} // namespace xv
