#pragma once
#include "engine.hpp"
#include <optional>
namespace xv {
struct Linear {
    Word base, step;
    unsigned bits;
    Word at(Word n) const { return (base + n * step) & mask(bits); }
};
// Check both paths structurally. The zero arm must return a constant;
// the other must return exactly f(n-1)+k. No other effects or edges.
// Unsigned subtraction strictly decreases nonzero n, so induction gives
// f(n) = base + k*n modulo 2^bits for the entire input domain.
inline std::optional<Linear> recurrence(const Function &f) {
    if (f.params != 1 || f.code.size() > 128 || f.slots.empty() || f.slots.size() > 256)
        return {};
    const auto &arg = f.slots.front();
    if (arg.sign || arg.bits < 2 || arg.bits > 64)
        return {};
    for (auto &s : f.slots)
        if (s.fp || s.pointer || s.count != 1 || !s.bits || s.bits > 64)
            return {};
    enum Tag { unset, constant, input, zero, nonzero, previous, recursive };
    struct Value {
        Tag kind = unset;
        Word k = 0;
    };
    Linear result{0, 0, arg.bits};
    for (bool base : {true, false}) {
        std::vector<Value> values(f.slots.size());
        values[0] = {input};
        Id pc = f.entry;
        bool branch = false, called = false, returned = false;
        auto same = [&](Id i) {
            return i < f.slots.size() && !f.slots[i].sign && f.slots[i].bits == arg.bits;
        };
        for (size_t count = 0; count < f.code.size(); ++count) {
            if (pc >= f.code.size())
                return {};
            auto &i = f.code[pc];
            auto value = [&](Id x) { return x < values.size() ? values[x] : Value{}; };
            Value a = value(i.a), b = value(i.b);
            Id next = i.next == none ? pc + 1 : i.next;
            if (i.op == Op::ret) {
                if (!branch || called == base || !same(i.a) || a.kind != (base ? constant : recursive))
                    return {};
                (base ? result.base : result.step) = a.k;
                returned = true;
                break;
            }
            if (i.op == Op::branch) {
                if (branch || (a.kind != zero && a.kind != nonzero && a.kind != input))
                    return {};
                branch = true;
                pc = (base == (a.kind == zero)) ? next : i.alt;
                continue;
            }
            if (i.dst >= values.size() || values[i.dst].kind != unset)
                return {};
            auto &d = values[i.dst];
            auto bits = f.slots[i.dst].bits;
            if (i.op == Op::constant)
                d = {constant, i.imm & mask(bits)};
            else if (i.op == Op::cast && a.kind == constant)
                d = {constant,
                     bits == 1 ? Word(a.k != 0) : Word(number(a.k, f.slots[i.a])) & mask(bits)};
            else if ((i.op == Op::eq || i.op == Op::ne) && a.kind == input && b.kind == constant &&
                     !b.k && same(i.b))
                d = {i.op == Op::eq ? zero : nonzero};
            else if (!same(i.dst))
                return {};
            else if (i.op == Op::sub && a.kind == input && b.kind == constant && b.k == 1 && same(i.b))
                d = {previous};
            else if (i.op == Op::call && branch && !base && !called && i.name == f.name &&
                     i.args.size() == 1 && value(i.args.front()).kind == previous) {
                called = true;
                d = {recursive};
            } else if (i.op == Op::add && same(i.a) && same(i.b)) {
                if (a.kind == constant)
                    std::swap(a, b);
                if (a.kind != recursive || b.kind != constant)
                    return {};
                d = {recursive, (a.k + b.k) & mask(bits)};
            } else
                return {};
            pc = next;
        }
        if (!returned)
            return {};
    }
    return result;
}
} // namespace xv
