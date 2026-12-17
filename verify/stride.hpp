#pragma once
#include "engine.hpp"
#include <numeric>

namespace xv {
// Unsigned interval intersected with lo + k*step. Zero step denotes
// a singleton. Wrapping operations widen to the full machine interval.
struct Stride {
    Word lo, hi, step;
    static Stride full(unsigned bits) {
        return {0, mask(bits), 1};
    }
    static Stride point(Word v) {
        return {v, v, 0};
    }
    bool contains(Word v) const {
        return lo <= v && v <= hi && (!step || (v - lo) % step == 0);
    }
    Stride join(Stride other) const {
        auto a = std::min(lo, other.lo);
        auto b = std::max(lo, other.lo);
        return {a, std::max(hi, other.hi), std::gcd(b - a, std::gcd(step, other.step))};
    }
    Stride apply(Op op, Stride y, unsigned bits) const {
        auto top = full(bits);
        if (hi > top.hi || y.hi > top.hi)
            return top;
        if (op == Op::add && hi <= top.hi - y.hi)
            return {lo + y.lo, hi + y.hi, std::gcd(step, y.step)};
        if (op == Op::sub && lo >= y.hi)
            return {lo - y.hi, hi - y.lo, std::gcd(step, y.step)};
        if (op == Op::mul && !step && y.step)
            return y.apply(op, *this, bits);
        if (op == Op::mul && !y.step && (!y.lo || hi <= top.hi / y.lo))
            return {lo * y.lo, hi * y.lo, step * y.lo};
        if (op == Op::band && !step && y.step)
            return y.apply(op, *this, bits);
        if (op == Op::band && !y.step)
            return {0, y.lo, y.lo & (Word(0) - y.lo)};
        if (op == Op::rem && !y.step && y.lo)
            return {0, y.lo - 1, 1};
        if (op == Op::shl && !y.step && y.lo < bits)
            return apply(Op::mul, point(Word(1) << y.lo), bits);
        return top;
    }
};
} // namespace xv
