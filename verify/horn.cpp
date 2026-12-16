#include "ir.hpp"
#include "summary.hpp"
#include "cores.hpp"

#if __has_include(<c++/z3++.h>)
#include <c++/z3++.h>
#else
#include <z3++.h>
#endif

#include <algorithm>
#include <chrono>
#include <deque>
#include <memory>
#include <set>
#include <sstream>
#include <unordered_set>

namespace xv {
namespace {
using namespace z3;
using Clock = std::chrono::steady_clock;
using Terms = std::vector<expr>;
using Live = std::set<Id>;
constexpr size_t proof_limit = 256 * 1024;

Answer inconclusive(std::string reason) {
    return {Answer::unknown, std::move(reason), {}, {}};
}

void require(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}

// A cut point carries live scalar values, each prefixed by an initialized
// and live tag, plus immutable copies of the input arguments for witness extraction.
struct Block {
    Id pc;
    Live live;
    Terms vars;
    func_decl rel;
    expr active;
    Block(context &c, Id p, Live slots, Terms vars_, func_decl pred)
        : pc(p), live(std::move(slots)), vars(std::move(vars_)), rel(pred),
          active(c.bool_const(("enter" + std::to_string(p)).c_str())) {}
};

struct Edge {
    Id from, to; // none denotes the initial fact (from) or the query (to)
    expr guard;
    Terms args;
};

struct Checker {
    const Function &fn;
    const Goal &goal;
    Clock::time_point deadline;
    context &c;
    ProofBank *bank;
    Terms inputs;
    std::map<Id, Block> blocks;
    std::map<Id, std::vector<Predicate>> proposals;
    std::vector<Edge> edges;
    Live tracked_lifetimes, modified;
    const Program *program = nullptr;
    const Function *scope = nullptr;
    struct Relation {
        Terms args;
        expr result, valid;
    };
    std::map<std::string, Relation> relations;
    size_t term_count = 0;

    Checker(const Function &f, const Goal &q, unsigned timeout, context &ctx, ProofBank *proofs)
        : fn(f), goal(q), deadline(Clock::now() + std::chrono::milliseconds(timeout)), c(ctx),
          bank(proofs) {}

    unsigned remaining() const {
        auto n = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        require(n > 0, "solver deadline");
        return static_cast<unsigned>(n);
    }

    expr_vector vector_of(const Terms &args) {
        expr_vector out(c);
        for (auto &x : args)
            out.push_back(x);
        return out;
    }

    func_decl relation(const std::string &name, const Terms &args) {
        sort_vector domain(c);
        for (auto &x : args)
            domain.push_back(x.get_sort());
        return c.function(name.c_str(), domain, c.bool_sort());
    }

    const Slot &slot(Id id) const {
        auto &s = (scope ? *scope : fn).slots.at(id);
        require(s.bits && s.bits <= 64 && !s.pointer && s.count == 1, "non-scalar Horn operand");
        return s;
    }

    static Id next(Id pc, const Inst &i) { return i.next == none ? pc + 1 : i.next; }

    void layout() {
        require(fn.entry < fn.code.size() && goal.pc < fn.code.size(), "invalid location");
        require(fn.code.size() <= 16384 && fn.slots.size() <= 4096 && fn.params <= 128,
                "Horn region limit");
        for (Id i = 0; i < fn.params; ++i)
            inputs.push_back(c.bv_const(("input" + std::to_string(i)).c_str(), slot(i).bits));

        for (const auto &i : fn.code) {
            if (i.op == Op::end)
                tracked_lifetimes.insert(i.a);
            if (i.op == Op::begin || i.op == Op::end)
                modified.insert(i.a);
            if (i.dst != none)
                modified.insert(i.dst);
        }
        std::vector<std::vector<Id>> pred(fn.code.size());
        std::vector<bool> seen(fn.code.size());
        std::deque<Id> work{fn.entry};
        std::set<Id> cuts{fn.entry};
        std::vector<Live> live(fn.code.size());
        for (auto &[pc, tests] : proposals) {
            cuts.insert(pc);
            for (auto &test : tests)
                live.at(pc).insert(test.slot);
        }
        while (!work.empty()) {
            Id pc = work.front();
            work.pop_front();
            if (seen.at(pc))
                continue;
            seen[pc] = true;
            auto &i = fn.code[pc];
            if (i.op == Op::ret)
                continue;
            auto add = [&](Id dest) {
                auto &p = pred.at(dest);
                p.push_back(pc);
                if (i.op == Op::branch || p.size() > 1)
                    cuts.insert(dest);
                work.push_back(dest);
            };
            add(next(pc, i));
            if (i.op == Op::branch)
                add(i.alt);
        }
        auto queued = seen;
        for (Id pc = 0; pc < seen.size(); ++pc)
            if (seen[pc])
                work.push_back(pc);
        size_t facts = 0;
        while (!work.empty()) {
            remaining();
            Id pc = work.front();
            work.pop_front();
            queued[pc] = false;
            const Inst &i = fn.code[pc];
            auto &s = live[pc];
            size_t old = s.size();
            Id def = i.op == Op::begin || i.op == Op::end ? i.a : i.dst;
            auto transfer = [&](Id dest) {
                for (Id id : live.at(dest))
                    if (id != def)
                        s.insert(id);
            };
            if (i.op != Op::ret)
                transfer(next(pc, i));
            if (i.op == Op::branch)
                transfer(i.alt);
            if (goal.pc == pc && (!goal.after || goal.test.slot != def))
                s.insert(goal.test.slot);
            if (goal.pc == pc)
                for (auto &test : goal.conjunction)
                    if (!goal.after || test.slot != def)
                        s.insert(test.slot);
            if (i.op != Op::begin && i.op != Op::end) {
                // A write through an expired destination must be checked
                // even if the stored value itself is never used.
                if (tracked_lifetimes.count(i.dst))
                    s.insert(i.dst);
                if (i.a != none)
                    s.insert(i.a);
                if (i.b != none)
                    s.insert(i.b);
                if (i.op == Op::call)
                    s.insert(i.args.begin(), i.args.end());
            }
            if (s.size() != old) {
                facts += s.size() - old;
                require(facts <= 262144, "Horn liveness budget");
                for (auto p : pred[pc])
                    if (!queued[p]) {
                        work.push_back(p);
                        queued[p] = true;
                    }
            }
        }
        for (Id pc : cuts) {
            remaining();
            require(seen.at(pc), "unreachable invariant location");
            auto &ids = live[pc];
            Terms vars = inputs;
            std::string name = "R" + std::to_string(pc);
            for (Id id : ids)
                vars.push_back(c.bv_const((name + "_" + std::to_string(id)).c_str(), slot(id).bits + 2));
            term_count += vars.size();
            require(term_count <= 65536, "Horn relation budget");
            blocks.emplace(pc, Block(c, pc, std::move(ids), vars, relation(name, vars)));
        }
    }

    expr pack(expr value) { return concat(c.bv_val(3, 2), value); }
    expr uninit(Id id, bool live = true) {
        return concat(c.bv_val(live ? 1 : 0, 2), c.bv_val(0, slot(id).bits));
    }
    expr initialized(expr cell) {
        unsigned w = cell.get_sort().bv_size() - 1;
        return cell.extract(w, w - 1) == c.bv_val(3, 2);
    }
    expr alive(expr cell) {
        unsigned w = cell.get_sort().bv_size() - 2;
        return cell.extract(w, w) == c.bv_val(1, 1);
    }
    expr raw(expr cell) { return cell.extract(cell.get_sort().bv_size() - 3, 0); }
    expr boolean(expr x, unsigned width) { return ite(x, c.bv_val(1, width), c.bv_val(0, width)); }
    expr convert(expr x, unsigned width, bool sign) {
        unsigned src = x.get_sort().bv_size();
        if (width == 1)
            return boolean(x != 0, 1);
        if (src == width)
            return x;
        if (width < src)
            return x.extract(width - 1, 0);
        return sign ? sext(x, width - src) : zext(x, width - src);
    }
    z3::sort floatSort(unsigned width) {
        require(width == 32 || width == 64, "floating width");
        return width == 32 ? c.fpa_sort<32>() : c.fpa_sort<64>();
    }
    expr floating(expr x) { return x.mk_from_ieee_bv(floatSort(x.get_sort().bv_size())); }
    expr floatCompare(Cmp op, expr a, expr b) {
        switch (op) {
        case Cmp::eq:
            return fp_eq(a, b);
        case Cmp::ne:
            return !fp_eq(a, b);
        case Cmp::lt:
            return a < b;
        case Cmp::le:
            return a <= b;
        case Cmp::gt:
            return a > b;
        case Cmp::ge:
            return a >= b;
        }
        throw std::runtime_error("floating comparison");
    }
    expr truth(expr bits, Id id) { return slot(id).fp ? !floating(bits).mk_is_zero() : bits != 0; }
    expr castValue(const Inst &i, expr bits, expr &valid) {
        auto &src = slot(i.a), &dst = slot(i.dst);
        if (dst.fp) {
            auto sort = floatSort(dst.bits);
            auto val = src.fp     ? fpa_to_fpa(floating(bits), sort)
                       : src.sign ? sbv_to_fpa(bits, sort)
                                  : ubv_to_fpa(bits, sort);
            return val.mk_to_ieee_bv();
        }
        if (!src.fp)
            return convert(bits, dst.bits, src.sign);
        if (dst.bits == 1)
            return boolean(truth(bits, i.a), 1);
        auto a = floating(bits);
        auto rm = Z3_mk_fpa_round_toward_zero(c);
        expr rounded(c, Z3_mk_fpa_round_to_integral(c, rm, a));
        expr result(c, dst.sign ? Z3_mk_fpa_to_sbv(c, rm, a, dst.bits)
                                : Z3_mk_fpa_to_ubv(c, rm, a, dst.bits));
        // Compare against exact powers of two. Converting INT_MAX back
        // to float would round up and incorrectly admit one more value.
        unsigned width = dst.bits - (dst.sign ? 1 : 0);
        auto limit = ubv_to_fpa(shl(c.bv_val(1, 65), int(width)), a.get_sort());
        auto low = dst.sign ? -limit : ubv_to_fpa(c.bv_val(0, 1), a.get_sort());
        valid = valid && rounded >= low && rounded < limit;
        return result;
    }
    expr compare(expr x, const Predicate &test) {
        auto &s = slot(test.slot);
        require(s.bits == 64 || (test.value >> s.bits) == 0, "invalid comparison value");
        auto val = c.bv_val(test.value, s.bits);
        if (s.fp)
            return floatCompare(test.cmp, floating(x), floating(val));
        switch (test.cmp) {
        case Cmp::eq:
            return x == val;
        case Cmp::ne:
            return x != val;
        case Cmp::lt:
            return s.sign ? x < val : ult(x, val);
        case Cmp::le:
            return s.sign ? x <= val : ule(x, val);
        case Cmp::gt:
            return s.sign ? x > val : ugt(x, val);
        case Cmp::ge:
            return s.sign ? x >= val : uge(x, val);
        }
        throw std::runtime_error("invalid predicate");
    }

    // valid is conjoined into the normal successor and its negation is
    // separately reachable as an unresolved operation, never silently lost.
    expr binary(const Inst &i, expr a, expr b, expr &valid) {
        unsigned w = slot(i.a).bits, dst = slot(i.dst).bits;
        bool sign = slot(i.a).sign;
        if (slot(i.a).fp || slot(i.b).fp) {
            require(slot(i.a).fp && slot(i.b).fp && slot(i.b).bits == w, "floating operands");
            auto x = floating(a), y = floating(b);
            if (i.op >= Op::eq && i.op <= Op::ge)
                return boolean(floatCompare(Cmp(unsigned(i.op) - unsigned(Op::eq)), x, y), dst);
            require(slot(i.dst).fp && dst == w, "floating destination");
            switch (i.op) {
            case Op::add:
                return (x + y).mk_to_ieee_bv();
            case Op::sub:
                return (x - y).mk_to_ieee_bv();
            case Op::mul:
                return (x * y).mk_to_ieee_bv();
            case Op::div:
                return (x / y).mk_to_ieee_bv();
            default:
                throw std::runtime_error("unsupported floating operation");
            }
        }
        bool shift = i.op == Op::shl || i.op == Op::shr;
        require(shift || (slot(i.b).bits == w && slot(i.b).sign == sign), "invalid binary type");
        require(i.op >= Op::eq || slot(i.dst).sign == sign, "invalid result type");
        auto narrow = [&](expr wide) {
            expr low = wide.extract(w - 1, 0);
            valid = valid && wide == sext(low, w);
            return low;
        };
        switch (i.op) {
        case Op::eq:
            return boolean(a == b, dst);
        case Op::ne:
            return boolean(a != b, dst);
        case Op::lt:
            return boolean(sign ? a < b : ult(a, b), dst);
        case Op::le:
            return boolean(sign ? a <= b : ule(a, b), dst);
        case Op::gt:
            return boolean(sign ? a > b : ugt(a, b), dst);
        case Op::ge:
            return boolean(sign ? a >= b : uge(a, b), dst);
        case Op::add:
            return sign ? narrow(sext(a, w) + sext(b, w)) : a + b;
        case Op::sub:
            return sign ? narrow(sext(a, w) - sext(b, w)) : a - b;
        case Op::mul:
            return sign ? narrow(sext(a, w) * sext(b, w)) : a * b;
        case Op::band:
            return a & b;
        case Op::bor:
            return a | b;
        case Op::bxor:
            return a ^ b;
        case Op::div:
        case Op::rem:
            valid = valid && (b != 0);
            if (sign)
                valid = valid && !(a == c.bv_val(Word(1) << (w - 1), w) && b == -1);
            if (i.op == Op::div)
                return sign ? a / b : udiv(a, b);
            return sign ? srem(a, b) : urem(a, b);
        case Op::shl:
        case Op::shr: {
            auto count = zext(b, 64 - slot(i.b).bits);
            valid = valid && ult(count, c.bv_val(w, 64));
            if (slot(i.b).sign)
                valid = valid && b >= 0;
            expr amount = count.extract(w - 1, 0);
            if (i.op == Op::shr)
                return sign ? ashr(a, amount) : lshr(a, amount);
            if (!sign)
                return shl(a, amount);
            valid = valid && a >= 0;
            return narrow(shl(sext(a, w), zext(amount, w)));
        }
        default:
            throw std::runtime_error("unsupported Horn operation");
        }
    }

    void emit(Id from, Id to, expr guard, const std::map<Id, expr> &state) {
        guard = guard.simplify();
        if (guard.is_false())
            return;
        Terms args = inputs;
        if (to != none)
            for (Id id : blocks.at(to).live)
                args.push_back(state.at(id));
        term_count += args.size();
        require(term_count <= 131072, "Horn transition budget");
        edges.push_back({from, to, guard, std::move(args)});
    }

    // An exact relational summary for an acyclic integer procedure. Keep the domain
    // predicate alongside the result so overflow and invalid arithmetic
    // reach the same unresolved edge as ordinary instructions.
    std::set<std::string> building;
    Relation &relationFor(const std::string &name) {
        auto found = relations.find(name);
        if (found != relations.end())
            return found->second;
        require(program != nullptr, "missing procedure");
        require(building.size() < 64 && building.insert(name).second, "recursive relation");
        auto &f = program->functions.at(name);
        Procedure proc;
        require(summarize(f, proc,
                          [&](const Inst &op) {
                              return op.dst != none && program->functions.count(op.name);
                          }) &&
                    proc.scalar && proc.result != none,
                "unsupported relation");
        auto parent = scope;
        scope = &f;
        Terms args;
        using Values = std::map<Id, expr>;
        struct Incoming {
            expr guard;
            Values values;
        };
        std::map<Id, Incoming> pending;
        expr domain = c.bool_val(true);
        expr result = c.bv_val(0, slot(proc.result).bits);
        Values initial;
        // The summary is topologically ordered, so one backward pass
        // identifies values needed across each fork. Keep operands of
        // dead computations too, since their validity is observable.
        std::vector<std::vector<bool>> needed(proc.steps.size(), std::vector<bool>(f.slots.size()));
        for (size_t j = proc.steps.size(); j-- > 0;) {
            auto &op = proc.steps[j];
            auto &bits = needed[j];
            if (op.op != Op::ret)
                bits = needed.at(op.next);
            if (op.op == Op::branch)
                for (size_t k = 0; k < bits.size(); ++k)
                    bits[k] = bits[k] || needed.at(op.alt)[k];
            if (op.dst != none)
                bits.at(op.dst) = false;
            for (auto id : {op.a, op.b})
                if (id != none)
                    bits.at(id) = true;
            for (auto id : op.args)
                bits.at(id) = true;
        }
        for (Id j = 0; j < f.params; ++j) {
            args.push_back(c.bv_const(("formal_" + std::to_string(j)).c_str(), slot(j).bits));
            initial.emplace(j, args.back());
        }
        pending.emplace(0, Incoming{c.bool_val(true), std::move(initial)});
        for (Id pc = 0; pc < proc.steps.size(); ++pc) {
            remaining();
            auto &op = proc.steps[pc];
            auto current = std::move(pending.at(pc));
            pending.erase(pc);
            auto &state = current.values;
            auto &guard = current.guard;
            auto forward = [&](Id to, expr path, Values values) {
                if (op.op == Op::branch) {
                    for (auto it = values.begin(); it != values.end();) {
                        if (!needed.at(to).at(it->first))
                            it = values.erase(it);
                        else
                            ++it;
                    }
                }
                auto [it, added] = pending.try_emplace(to, Incoming{path, {}});
                auto &incoming = it->second;
                if (added) {
                    incoming.values = std::move(values);
                    return;
                }
                // Guards are disjoint by construction. Retain only slots
                // defined on every incoming path and merge changed values.
                for (auto v = incoming.values.begin(); v != incoming.values.end();) {
                    auto other = values.find(v->first);
                    if (other == values.end()) {
                        v = incoming.values.erase(v);
                        continue;
                    }
                    if (!eq(v->second, other->second))
                        v->second = ite(path, other->second, v->second);
                    ++v;
                }
                incoming.guard = incoming.guard || path;
            };
            if (op.op == Op::ret) {
                result = ite(guard, state.at(op.a), result);
                continue;
            }
            if (op.op == Op::branch) {
                auto take = truth(state.at(op.a), op.a);
                forward(op.next, guard && take, state);
                forward(op.alt, guard && !take, std::move(state));
                continue;
            }
            if (op.op == Op::nop) {
                forward(op.next, guard, std::move(state));
                continue;
            }
            expr valid = c.bool_val(true);
            auto w = slot(op.dst).bits;
            auto eval = [&]() -> expr {
                if (op.op == Op::constant)
                    return c.bv_val(op.imm, w);
                if (op.op == Op::call) {
                    auto &rel = relationFor(op.name);
                    auto formals = vector_of(rel.args);
                    expr_vector actuals(c);
                    for (auto a : op.args)
                        actuals.push_back(state.at(a));
                    require(actuals.size() == formals.size(), "nested summary arity");
                    valid = valid && rel.valid.substitute(formals, actuals);
                    return rel.result.substitute(formals, actuals);
                }
                auto a = state.at(op.a);
                switch (op.op) {
                case Op::copy:
                    require(slot(op.a).sign == slot(op.dst).sign, "summary type");
                    return a;
                case Op::cast:
                    return castValue(op, a, valid);
                case Op::neg:
                    require(slot(op.a).sign == slot(op.dst).sign, "summary negation");
                    if (slot(op.a).sign)
                        valid = valid && a != c.bv_val(Word(1) << (w - 1), w);
                    return -a;
                case Op::bnot:
                    return ~a;
                case Op::lnot:
                    return boolean(!truth(a, op.a), w);
                default:
                    return binary(op, a, state.at(op.b), valid);
                }
            };
            expr value = eval();
            require(value.get_sort().bv_size() == w, "summary width");
            state.insert_or_assign(op.dst, value);
            if (!valid.is_true())
                domain = domain && implies(guard, valid);
            forward(op.next, guard, std::move(state));
        }
        scope = parent;
        building.erase(name);
        return relations.emplace(name, Relation{args, result.simplify(), domain.simplify()})
            .first->second;
    }

    // Collapse a chain with a single predecessor into one transition. UB
    // and target guards share a query. Every positive answer is replayed.
    void lower(const Block &src) {
        Id pc = src.pc;
        std::map<Id, expr> state;
        size_t index = inputs.size();
        for (Id id : src.live)
            state.emplace(id, src.vars[index++]);
        expr path = c.bool_val(true);
        expr hit = c.bool_val(false);
        auto check = [&] {
            expr x = state.at(goal.test.slot);
            expr defined = initialized(x), matches = compare(raw(x), goal.test);
            for (auto &test : goal.conjunction) {
                auto other = state.at(test.slot);
                defined = defined && initialized(other);
                matches = matches && compare(raw(other), test);
            }
            expr stop = !defined || matches;
            hit = hit || (path && stop);
            path = path && !stop;
        };
        for (size_t steps = 0;; ++steps) {
            require(steps < 2048, "Horn segment budget");
            remaining();
            const Inst &i = fn.code.at(pc);
            if (pc == goal.pc && !goal.after)
                check();
            expr valid = c.bool_val(true);
            auto read = [&](Id id) {
                expr x = state.at(id);
                valid = valid && initialized(x);
                return raw(x);
            };
            auto write = [&](expr x) {
                require(x.get_sort().bv_size() == slot(i.dst).bits, "invalid destination width");
                if (tracked_lifetimes.count(i.dst))
                    valid = valid && alive(state.at(i.dst));
                state.insert_or_assign(i.dst, pack(x));
            };
            expr cond = c.bool_val(true);
            switch (i.op) {
            case Op::nop:
                break;
            case Op::begin:
            case Op::end:
                state.insert_or_assign(i.a, uninit(i.a, i.op == Op::begin));
                break;
            case Op::constant:
                write(c.bv_val(i.imm, slot(i.dst).bits));
                break;
            case Op::copy:
                require(slot(i.a).sign == slot(i.dst).sign, "invalid copy type");
                write(read(i.a));
                break;
            case Op::cast:
                write(castValue(i, read(i.a), valid));
                break;
            case Op::neg: {
                require(slot(i.a).sign == slot(i.dst).sign, "invalid negation type");
                expr a = read(i.a);
                unsigned w = slot(i.a).bits;
                if (slot(i.a).fp) {
                    write(a ^ c.bv_val(Word(1) << (w - 1), w));
                    break;
                }
                if (slot(i.a).sign)
                    valid = valid && a != c.bv_val(Word(1) << (w - 1), w);
                write(-a);
                break;
            }
            case Op::bnot:
                write(~read(i.a));
                break;
            case Op::lnot:
                write(boolean(!truth(read(i.a), i.a), slot(i.dst).bits));
                break;
            case Op::branch:
                cond = truth(read(i.a), i.a);
                break;
            case Op::call: {
                auto &rel = relationFor(i.name);
                auto formals = vector_of(rel.args);
                expr_vector actuals(c);
                for (auto a : i.args)
                    actuals.push_back(read(a));
                require(actuals.size() == formals.size(), "summary arity");
                valid = valid && rel.valid.substitute(formals, actuals);
                write(rel.result.substitute(formals, actuals));
                break;
            }
            case Op::ret:
                if (i.a != none)
                    read(i.a);
                break;
            default: {
                require(i.op >= Op::add && i.op <= Op::ge, "unsupported Horn operation");
                expr a = read(i.a), b = read(i.b);
                write(binary(i, a, b, valid));
                break;
            }
            }
            hit = hit || (path && !valid);
            path = path && valid;
            if (pc == goal.pc && goal.after)
                check();
            if (i.op == Op::ret)
                break;
            if (i.op == Op::branch) {
                emit(src.pc, next(pc, i), path && cond, state);
                emit(src.pc, i.alt, path && !cond, state);
                break;
            }
            pc = next(pc, i);
            if (blocks.count(pc)) {
                emit(src.pc, pc, path, state);
                break;
            }
        }
        emit(src.pc, none, hit, state);
    }

    void encode() {
        layout();
        expr init = c.bool_val(true);
        for (auto &r : goal.inputs) {
            auto x = inputs.at(r.slot);
            auto bits = slot(r.slot).bits;
            require(bits == 64 || (r.hi >> bits) == 0, "invalid input range");
            require(r.lo <= r.hi, "invalid input range");
            init = init && uge(x, c.bv_val(r.lo, bits)) && ule(x, c.bv_val(r.hi, bits));
        }
        std::map<Id, expr> state;
        for (auto id : blocks.at(fn.entry).live)
            state.emplace(id, id < fn.params ? pack(inputs[id]) : uninit(id));
        emit(none, fn.entry, init, state);
        for (auto &kv : blocks)
            lower(kv.second);
    }

    check_result check(expr violation) {
        solver s(c);
        s.set("rlimit", 20000000u);
        s.add(violation);
        s.set("timeout", remaining());
        auto result = s.check();
        remaining();
        return result;
    }

    expr candidate(Id pc, const Terms &args) {
        term_count += proposals.at(pc).size();
        require(term_count <= 262144, "invariant obligation budget");
        expr result = c.bool_val(true);
        const Live &live = blocks.at(pc).live;
        // Live parameters are initialized at entry and immutable ones
        // still equal their original input. Include these as auxiliary
        // conjuncts so that every incoming edge must also establish them.
        size_t index = inputs.size();
        for (Id id : live) {
            if (id >= fn.params)
                break;
            const auto &x = args.at(index++);
            result = result && initialized(x);
            if (!modified.count(id))
                result = result && raw(x) == inputs[id];
        }
        for (auto p : proposals.at(pc)) {
            auto it = live.find(p.slot);
            require(it != live.end(), "invalid invariant slot");
            auto x = args.at(inputs.size() + static_cast<size_t>(std::distance(live.begin(), it)));
            result = result && initialized(x) && compare(raw(x), p);
        }
        return result;
    }

    // Split the CFG at annotated PCs. Every path that enters an annotation
    // must establish it. Start each annotated segment with fresh state
    // constrained solely by the proposal. The rest is an acyclic SSA
    // encoding, using one disjunction per join rather than enumerating paths.
    Answer validate() {
        std::map<Id, expr> incoming;
        std::map<Id, size_t> degree;
        std::map<Id, std::vector<Id>> succ;
        expr constraints = c.bool_val(true), violation = c.bool_val(false);
        for (auto &[pc, b] : blocks) {
            remaining();
            if (proposals.count(pc))
                constraints = constraints && (b.active == candidate(pc, b.vars));
            else {
                degree[pc] = 0;
                incoming.emplace(pc, c.bool_val(false));
            }
        }
        for (auto &e : edges) {
            remaining();
            // Inputs are immutable ghosts. Their domain applies also to
            // proof segments beginning at an arbitrary annotated state.
            if (e.from == none)
                constraints = constraints && e.guard;
            auto source = e.from == none ? e.guard : blocks.at(e.from).active && e.guard;
            if (e.to == none)
                violation = violation || source;
            else if (proposals.count(e.to)) {
                violation = violation || (source && !candidate(e.to, e.args));
            } else {
                if (degree.count(e.from)) {
                    succ[e.from].push_back(e.to);
                    ++degree[e.to];
                }
                auto &dest = blocks.at(e.to);
                expr path = source;
                for (size_t k = inputs.size(); k < dest.vars.size(); ++k)
                    path = path && dest.vars[k] == e.args[k];
                incoming.at(e.to) = incoming.at(e.to) || path;
            }
        }
        std::deque<Id> todo;
        for (auto [pc, d] : degree)
            if (d == 0)
                todo.push_back(pc);
        size_t n = 0;
        while (!todo.empty()) {
            remaining();
            Id pc = todo.front();
            todo.pop_front();
            ++n;
            // Existential choice at a join: an active PC has a predecessor
            // but other possible predecessors need not all be taken.
            constraints = constraints && implies(blocks.at(pc).active, incoming.at(pc));
            for (auto dst : succ[pc])
                if (--degree[dst] == 0)
                    todo.push_back(dst);
        }
        if (n != degree.size())
            return inconclusive("invariant missing on cycle");
        if (proposals.empty()) {
            solver smt(c);
            auto status = [&] {
                if (bank)
                    return bank->check(smt, constraints && violation, [&] { return remaining(); });
                smt.add(constraints && violation);
                smt.set("timeout", remaining());
                return smt.check();
            }();
            if (status == unsat)
                return {Answer::excluded, "complete acyclic SMT", {}, "all encoded paths excluded"};
            if (status != sat)
                return inconclusive("acyclic SMT unknown");
            auto solution = smt.get_model();
            std::vector<Word> args;
            for (auto &x : inputs)
                args.push_back(solution.eval(x, true).get_numeral_uint64());
            return {Answer::possible, "acyclic SMT candidate", args, {}};
        }
        auto result = check(constraints && violation);
        if (result == sat)
            return inconclusive("invalid invariant: entry, step or exclusion failed");
        if (result != unsat)
            return inconclusive("invariant checker unknown");
        std::ostringstream proof;
        for (auto &[pc, tests] : proposals)
            for (auto &p : tests)
                proof << pc << " " << p.slot << " " << static_cast<unsigned>(p.cmp) << " " << p.value
                      << "\n";
        require(proof.str().size() <= proof_limit, "proof budget");
        return {Answer::excluded, "checked inductive invariant", {}, proof.str()};
    }

    // Extract only candidate inputs from Spacer's derivation. No proof
    // format or query argument permutation is trusted as a positive verdict.
    Answer witness(expr answer, func_decl target) {
        Terms pending{answer};
        std::unordered_set<unsigned> seen;
        while (!pending.empty()) {
            remaining();
            expr node = pending.back();
            pending.pop_back();
            if (!seen.insert(node.id()).second || !node.is_app())
                continue;
            require(seen.size() <= 65536, "Horn witness budget");
            if (node.decl().id() == target.id()) {
                std::vector<Word> args;
                for (unsigned k = 0; k < node.num_args(); ++k) {
                    Word v;
                    if (!node.arg(k).is_numeral_u64(v))
                        break;
                    args.push_back(v);
                }
                if (args.size() == inputs.size())
                    return {Answer::possible, "Horn candidate requires replay", args, {}};
            }
            require(pending.size() + node.num_args() <= 131072, "Horn derivation budget");
            for (unsigned i = 0; i < node.num_args(); ++i)
                pending.push_back(node.arg(i));
        }
        return inconclusive("missing concrete Horn inputs");
    }

    // Check the invariant supplied by Spacer against the original transitions
    // in a fresh SMT solver. An unavailable or insufficient cover is unknown.
    Answer validate_cover(fixedpoint &fp) {
        std::map<Id, expr> covers;
        std::ostringstream proof;
        for (auto &[pc, b] : blocks) {
            remaining();
            expr cover = fp.get_cover_delta(-1, b.rel);
            covers.emplace(pc, cover);
            proof << pc << " " << cover << "\n";
            require(proof.tellp() <= static_cast<std::streamoff>(proof_limit), "proof budget");
        }
        auto holds = [&](Id pc, const Terms &args) { return covers.at(pc).substitute(vector_of(args)); };
        expr violation = c.bool_val(false);
        for (auto &e : edges) {
            remaining();
            auto body = e.guard;
            if (e.from != none)
                body = body && holds(e.from, blocks.at(e.from).vars);
            if (e.to != none)
                body = body && !holds(e.to, e.args);
            violation = violation || body;
        }
        if (check(violation) != unsat)
            return inconclusive("Horn cover recheck failed");
        return {Answer::excluded, "checked Spacer invariant", {}, proof.str()};
    }

    Answer search() {
        fixedpoint fp(c);
        auto target = relation("candidate", inputs);
        fp.register_relation(target);
        for (auto &kv : blocks)
            fp.register_relation(kv.second.rel);
        for (auto &e : edges) {
            remaining();
            auto body = e.guard;
            if (e.from != none) {
                auto &b = blocks.at(e.from);
                body = body && b.rel(vector_of(b.vars));
            }
            auto consequent =
                e.to == none ? target(vector_of(e.args)) : blocks.at(e.to).rel(vector_of(e.args));
            expr rule = implies(body, consequent);
            auto &vars = e.from == none ? inputs : blocks.at(e.from).vars;
            if (!vars.empty())
                rule = forall(vector_of(vars), rule);
            fp.add_rule(rule, c.str_symbol(""));
        }
        params options(c);
        options.set("engine", "spacer");
        options.set("timeout", remaining());
        options.set("rlimit", 20000000u);
        options.set("spacer.max_level", 4096u);
        options.set("xform.slice", false);
        options.set("xform.inline_eager", false);
        options.set("xform.inline_linear", false);
        fp.set(options);
        func_decl_vector goals(c);
        goals.push_back(target);
        auto result = fp.query(goals);
        remaining();
        if (result == sat)
            return witness(fp.get_answer(), target);
        if (result == unsat)
            return validate_cover(fp);
        return inconclusive(fp.reason_unknown());
    }
};
} // namespace

Answer horn(const Function &fn, const Goal &goal, const std::vector<Invariant> &invariants,
            unsigned timeout_ms, const Program *relations, ProofBank *bank) {
    try {
        std::unique_ptr<context> local;
        if (!bank)
            local = std::make_unique<context>();
        Checker checker(fn, goal, timeout_ms, bank ? bank->context : *local, bank);
        checker.program = relations;
        require(invariants.size() <= 1024 && goal.inputs.size() <= 1024, "predicate budget");
        for (auto &inv : invariants)
            checker.proposals[inv.pc].push_back(inv.test);
        checker.encode();
        for (auto &s : fn.slots)
            if (s.fp) {
                // Avoid retaining bit-blasted floating-point terms between partitions.
                checker.bank = nullptr;
                return checker.validate();
            }
        if (bank)
            return checker.validate();
        return invariants.empty() ? checker.search() : checker.validate();
    } catch (const std::exception &e) {
        return inconclusive(e.what());
    }
}
} // namespace xv
