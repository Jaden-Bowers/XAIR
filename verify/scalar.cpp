#include "engine.hpp"
#include "xair_sym/xair_sym.h"
namespace xv {
namespace {
using Expr = xair_sym_expr_id;
struct Local {
    xair_module *m = nullptr;
    xair_sym_context *c = nullptr;
    xair_sym_state *s = nullptr;
    ~Local() {
        xair_sym_state_destroy(s);
        xair_sym_context_destroy(c);
        xair_module_destroy(m);
    }
    void ok(xair_sym_status v) { require(v == XAIR_SYM_OK, "local solver unavailable"); }
    Expr constant(unsigned bits, Word x) {
        Expr e;
        ok(xair_sym_const(c, uint16_t(bits), x, &e));
        return e;
    }
    Expr binary(xair_opcode op, unsigned bits, Expr a, Expr b) {
        Expr e;
        ok(xair_sym_binary(c, op, uint16_t(bits), a, b, &e));
        return e;
    }
    Answer solve(const Function &f, const Goal &g, unsigned ms,
                 const std::vector<Predicate> &conditions) {
        xair_block_id entry{};
        require(xair_module_create(&m) == XAIR_OK && xair_block_create(m, "source", &entry) == XAIR_OK &&
                    xair_set_return(m, entry, nullptr, 0) == XAIR_OK,
                "local module");
        ok(xair_sym_context_create(&c));
        xair_analysis_options limits;
        xair_analysis_options_init(&limits);
        limits.max_wall_time = ms;
        limits.max_memory = 256u * 1024 * 1024;
        xair_sym_context_set_analysis_options(c, &limits);
        ok(xair_sym_state_create(c, m, entry, &s));
        std::vector<Expr> vars(f.slots.size(), XAIR_SYM_INVALID_ID), args(f.params);
        for (Id j = 0; j < f.params; ++j) {
            ok(xair_sym_symbol(c, uint16_t(f.slots[j].bits), ("p" + std::to_string(j)).c_str(),
                               &args[j]));
            vars[j] = args[j];
        }
        for (auto r : g.inputs) {
            auto b = f.slots.at(r.slot).bits;
            ok(xair_sym_state_assume(s, binary(XAIR_OP_ULE, 1, constant(b, r.lo), args.at(r.slot))));
            ok(xair_sym_state_assume(s, binary(XAIR_OP_ULE, 1, args.at(r.slot), constant(b, r.hi))));
        }
        auto get = [&](Id a) {
            require(vars.at(a) != XAIR_SYM_INVALID_ID, "undefined local");
            return vars[a];
        };
        Id pc = f.entry;
        for (unsigned steps = 0;; ++steps) {
            if (steps > 1024)
                return {};
            auto &i = f.code.at(pc);
            if (pc == g.pc && !g.after)
                break;
            if (i.op == Op::begin || i.op == Op::end)
                vars.at(i.a) = XAIR_SYM_INVALID_ID;
            else if (i.op == Op::ret) {
                if (pc != g.pc)
                    return {};
            } else if (i.op != Op::nop) {
                if (i.dst == none)
                    return {};
                auto &dst = f.slots.at(i.dst);
                if (dst.pointer || dst.count != 1)
                    return {};
                auto &v = vars.at(i.dst);
                if (i.op == Op::constant)
                    v = constant(dst.bits, i.imm);
                else if (i.op == Op::copy && dst.bits == f.slots.at(i.a).bits)
                    v = get(i.a);
                else if (i.op == Op::cast && dst.bits > 1) {
                    auto &src = f.slots.at(i.a);
                    if (src.bits == dst.bits)
                        v = get(i.a);
                    else
                        ok(xair_sym_unary(c,
                                          dst.bits < src.bits ? XAIR_OP_TRUNC
                                          : src.sign          ? XAIR_OP_SEXT
                                                              : XAIR_OP_ZEXT,
                                          uint16_t(dst.bits), get(i.a), 0, &v));
                } else {
                    if (dst.sign)
                        return {};
                    xair_opcode op;
                    switch (i.op) {
                    case Op::add:
                        op = XAIR_OP_ADD;
                        break;
                    case Op::sub:
                        op = XAIR_OP_SUB;
                        break;
                    case Op::mul:
                        op = XAIR_OP_MUL;
                        break;
                    case Op::band:
                        op = XAIR_OP_AND;
                        break;
                    case Op::bor:
                        op = XAIR_OP_OR;
                        break;
                    case Op::bxor:
                        op = XAIR_OP_XOR;
                        break;
                    default:
                        return {};
                    }
                    v = binary(op, dst.bits, get(i.a), get(i.b));
                }
            }
            if (pc == g.pc)
                break;
            if (i.next != none && i.next <= pc)
                return {};
            pc = i.next == none ? pc + 1 : i.next;
        }
        auto compare = [&](const Predicate &test) {
            auto &slot = f.slots.at(test.slot);
            auto a = get(test.slot), b = constant(slot.bits, test.value);
            auto cmp = test.cmp;
            if (cmp == Cmp::gt || cmp == Cmp::ge)
                std::swap(a, b);
            auto op = cmp == Cmp::eq ? XAIR_OP_EQ : cmp == Cmp::ne ? XAIR_OP_NE
                      : (cmp == Cmp::lt || cmp == Cmp::gt) ? (slot.sign ? XAIR_OP_SLT : XAIR_OP_ULT)
                                                           : (slot.sign ? XAIR_OP_SLE : XAIR_OP_ULE);
            return binary(op, 1, a, b);
        };
        auto extra = compare(g.test);
        for (auto &test : conditions)
            extra = binary(XAIR_OP_AND, 1, extra, compare(test));
        xair_sym_sat sat;
        std::vector<Word> lo(f.params), hi(f.params);
        ok(xair_sym_check_full(s, extra, &sat, args.data(), args.size(), lo.data(), hi.data()));
        if (sat == XAIR_SYM_SAT)
            return {Answer::possible, "full-path model", lo, {}};
        if (sat == XAIR_SYM_UNSAT)
            return {Answer::excluded, "full-path UNSAT", {}, "straight-line full conjunction"};
        return {};
    }
};
} // namespace
Answer scalar(const Function &f, const Goal &g, unsigned ms, const std::vector<Predicate> &conditions) {
    for (auto &s : f.slots)
        if (s.fp)
            return {};
    // A first-visit exclusion is insufficient if the target can recur.
    for (Id pc = 0; pc < f.code.size(); ++pc)
        if (f.code[pc].op == Op::end || f.code[pc].next <= pc || f.code[pc].alt <= pc)
            return {};
    if (g.after && f.code.at(g.pc).op == Op::ret)
        return {};
    for (auto &slot : f.slots)
        if (slot.pointer || slot.count != 1)
            return {};
    try {
        return Local().solve(f, g, ms, conditions);
    } catch (const std::exception &) {
        return {};
    }
}
} // namespace xv
