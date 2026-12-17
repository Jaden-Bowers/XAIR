#pragma once
#if __has_include(<c++/z3++.h>)
#include <c++/z3++.h>
#else
#include <z3++.h>
#endif
#include <vector>
#include <unordered_set>

namespace xv {
// Query-local only. Keep the actual ASTs, including ALL background facts.
// A core is reusable only in a conjunction containing the same assertions.
struct ProofBank {
    z3::context context;
    std::vector<std::vector<z3::expr>> cores;
    size_t hits = 0;
    template <class Remaining>
    z3::check_result check(z3::solver &s, z3::expr formula, Remaining remaining) {
        std::vector<z3::expr> pending{formula};
        std::unordered_set<unsigned> ids;
        z3::expr_vector facts(context);
        while (!pending.empty()) {
            auto x = pending.back();
            pending.pop_back();
            if (!ids.insert(x.id()).second)
                continue;
            if (x.is_and()) {
                for (unsigned i = 0; i < x.num_args(); ++i)
                    pending.push_back(x.arg(i));
            } else if (!x.is_true())
                facts.push_back(x);
            if (ids.size() > 4096) {
                s.add(formula);
                s.set("timeout", remaining());
                return s.check();
            }
        }
        for (auto &core : cores) {
            bool covers = true;
            for (auto &x : core)
                if (!ids.count(x.id())) {
                    covers = false;
                    break;
                }
            if (covers) {
                ++hits;
                return z3::unsat;
            }
        }
        s.set("timeout", remaining());
        auto result = s.check(facts);
        if (result == z3::unsat && cores.size() < 32) {
            auto core = s.unsat_core();
            if (core.size() && core.size() <= 64) {
                z3::solver recheck(context);
                for (unsigned i = 0; i < core.size(); ++i)
                    recheck.add(core[i]);
                recheck.set("timeout", remaining());
                if (recheck.check() == z3::unsat) {
                    cores.emplace_back();
                    for (unsigned i = 0; i < core.size(); ++i)
                        cores.back().push_back(core[i]);
                }
            }
        }
        return result;
    }
};
} // namespace xv
