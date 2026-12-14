#pragma once
#include "source.hpp"
#include <optional>

namespace flow {
// Restricted integer polyhedra: a single increasing int induction variable,
// one straight-line body and an observation immediately after the loop.
// Solve { i : lo <= i < hi, a*i+b = read } and maximize (i, statement).
struct Affine {
    int64_t a, b;
};
inline std::optional<Affine> affine(const Source &s, Id x, Id induction, unsigned depth = 0) {
    if (depth > 12 || x == none)
        return {};
    auto &n = s.nodes.at(x);
    if (x == induction)
        return Affine{1, 0};
    constexpr int64_t limit = 1000000;
    if (n.kind == "constant" && n.hasConstant && n.constant >= -limit && n.constant <= limit)
        return Affine{0, n.constant};
    if (n.inputs.size() != 2 || n.type != "int")
        return {};
    auto l = affine(s, n.inputs[0].src, induction, depth + 1);
    auto r = affine(s, n.inputs[1].src, induction, depth + 1);
    if (!l || !r)
        return {};
    Affine out{};
    if (n.op == "+")
        out = {l->a + r->a, l->b + r->b};
    else if (n.op == "-")
        out = {l->a - r->a, l->b - r->b};
    else if (n.op == "*" && (!l->a || !r->a))
        out = {l->a * r->b + r->a * l->b, l->b * r->b};
    else
        return {};
    if (out.a < -limit || out.a > limit || out.b < -limit || out.b > limit)
        return {};
    return out;
}
struct Winner {
    Id store;
    int64_t iteration;
    Id relations;
};
inline std::optional<Winner> lastWriter(const Source &s, Id load) {
    const auto &n = s.nodes;
    const auto &rd = n[load];
    if (rd.index == none || rd.base == none || rd.block == none)
        return {};
    const auto &arr = n[rd.base];
    if (!arr.array() || arr.storage != "stack" || arr.extent == none || rd.index >= arr.extent)
        return {};
    // Zero-dimensional domain: an unconditional constant-element write
    // in this block kills earlier writes, unless another access intervenes.
    Winner fixed{none, -1, 0};
    for (Id k : n[rd.block].body) {
        if (k == load)
            break;
        const auto &wr = n[k];
        if (wr.kind == "call" || wr.op == "opaque" || wr.op == "address" ||
            (wr.op == "store" && wr.indirect && (wr.base != rd.base || wr.index == none))) {
            fixed = {none, -1, 0};
        } else if (wr.op == "store" && wr.base == rd.base) {
            ++fixed.relations;
            if (wr.index == rd.index)
                fixed.store = k;
        }
    }
    if (fixed.store != none)
        return fixed;
    if (n[rd.block].pred.size() != 1)
        return {};
    Id head = n[rd.block].pred[0];
    const auto &h = n[head];
    if (h.succ.size() != 2 || h.succ[1] != rd.block || h.pred.size() != 2)
        return {};
    Id body = h.succ[0], test = n[body].guard;
    if (test == none || n[test].op != "<" || n[test].inputs.size() != 2 || n[body].pred.size() != 1 ||
        n[body].succ.size() != 1)
        return {};
    Id step = n[body].succ[0];
    if (n[step].succ.size() != 1 || n[step].succ[0] != head || n[step].pred.size() != 1)
        return {};
    Id pre = h.pred[h.pred[0] == step ? 1 : 0];
    Id iv = n[test].inputs[0].src, bound = n[test].inputs[1].src;
    if (n[iv].type != "int" || n[iv].storage != "stack" || n[iv].block != pre ||
        n[bound].kind != "constant" || !n[bound].hasConstant)
        return {};
    int64_t lo = -1, hi = n[bound].constant;
    int advances = 0;
    for (const auto &op : n) {
        for (auto [var, value] : op.initializers)
            if (var == iv) {
                if (n[value].kind != "constant" || !n[value].hasConstant || op.block != pre)
                    return {};
                lo = n[value].constant;
            }
        if (op.update == iv && (op.op != "++" || op.block != step || ++advances != 1))
            return {};
        if (op.base == iv || (op.base == rd.base && op.op == "store" && op.block != body))
            return {};
        for (auto input : op.inputs)
            if (input.src == rd.base || (input.src == iv && op.op == "address"))
                return {};
    }
    if (advances != 1 || lo < 0 || hi <= lo || hi > 1000000)
        return {};
    Winner winner{none, -1, 0};
    for (Id k : n[body].body) {
        const auto &wr = n[k];
        if (wr.op != "store" || wr.base != rd.base)
            continue;
        Id expr = none;
        for (auto in : wr.inputs)
            if (in.role == address)
                expr = in.src;
        auto f = affine(s, expr, iv);
        if (!f)
            return {};
        for (int64_t i : {lo, hi - 1}) {
            auto cell = f->a * i + f->b;
            if (cell < 0 || cell >= arr.extent)
                return {};
        }
        ++winner.relations;
        int64_t d = int64_t(rd.index) - f->b;
        if (f->a ? d % f->a != 0 : d != 0)
            continue;
        int64_t i = f->a ? d / f->a : hi - 1;
        if (i >= lo && i < hi && i >= winner.iteration) {
            winner.store = k;
            winner.iteration = i;
        }
    }
    if (winner.store == none)
        return {};
    return winner;
}
} // namespace flow
