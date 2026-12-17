#pragma once
#include "engine.hpp"
#include <optional>
namespace xv {
// A self call on (p,n-1) and a single unsigned update of *p commute.
// The only observable effects are the final bits and whether a store
// occurred. Preserve the n==0 edge, including a potentially null p.
inline std::optional<Function> memoryRecurrence(const Function &f) {
    if (f.name.empty() || f.params != 2 || f.entry || f.code.size() < 8 || f.code.size() > 14 ||
        f.slots.size() < 2 || !f.slots[0].pointer || f.slots[0].count != 1)
        return {};
    const auto bits = f.slots[1].bits;
    auto word = [&](Id id) {
        if (id >= f.slots.size())
            return false;
        auto &s = f.slots[id];
        return !s.pointer && !s.fp && !s.sign && s.count == 1 && s.bits == bits;
    };
    // C++ emits an explicit integer-to-bool conversion for if (n).
    Id branch = 0, condition = 1;
    if (f.code.front().op == Op::cast) {
        auto &cast = f.code.front();
        if (cast.a != 1 || cast.dst >= f.slots.size())
            return {};
        auto &flag = f.slots[cast.dst];
        if (flag.bits != 1 || flag.pointer || flag.fp || flag.count != 1)
            return {};
        branch = 1;
        condition = cast.dst;
    }
    const auto &head = f.code[branch], &exit = f.code.back();
    if (!word(1) || (bits != 32 && bits != 64) || head.op != Op::branch ||
        head.a != condition || head.alt != f.code.size() - 1 || exit.op != Op::ret || exit.a != none)
        return {};
    std::vector<Id> steps;
    std::vector<bool> defined(f.slots.size());
    for (Id pc = 0; pc + 1 < f.code.size(); ++pc) {
        auto &op = f.code[pc];
        if (op.next != none && op.next != pc + 1)
            return {};
        if (op.dst != none) {
            if (op.dst < 2 || op.dst >= f.slots.size() || defined[op.dst])
                return {};
            defined[op.dst] = true;
        }
        if (pc > branch && op.op != Op::nop)
            steps.push_back(pc);
    }
    if (steps.size() != 7 && steps.size() != 8)
        return {};
    auto at = [&](size_t k) -> const Inst & { return f.code[steps[k]]; };
    size_t dec = at(0).op == Op::constant && at(1).op == Op::load ? 4 : 0;
    size_t update = dec ? 0 : steps.size() - 4;
    auto &one = at(dec);
    if (one.op != Op::constant || one.imm != 1 || one.dst == none)
        return {};
    Id amount = one.dst;
    if (steps.size() == 8) {
        auto &cast = at(++dec);
        auto &src = f.slots[amount];
        if (cast.op != Op::cast || cast.a != amount || src.pointer || src.fp ||
            src.count != 1 || src.bits < 2 || src.bits > 64)
            return {};
        amount = cast.dst;
    }
    auto &sub = at(dec + 1), &call = at(dec + 2);
    if (!word(amount) || sub.op != Op::sub || sub.a != 1 || sub.b != amount || !word(sub.dst) ||
        call.op != Op::call || call.name != f.name || call.dst != none ||
        call.args != std::vector<Id>{0, sub.dst})
        return {};
    auto &delta = at(update), &load = at(update + 1), &op = at(update + 2), &store = at(update + 3);
    if (delta.op != Op::constant || !word(delta.dst) || load.op != Op::load || load.a != 0 ||
        !word(load.dst) || (op.op != Op::add && op.op != Op::sub && op.op != Op::bxor &&
                            op.op != Op::band && op.op != Op::bor) || op.a != load.dst ||
        op.b != delta.dst || !word(op.dst) || store.op != Op::store || store.a != 0 ||
        store.b != op.dst)
        return {};
    Function folded = f;
    folded.code[steps[dec + 2]] = Inst{};
    // AND and OR are idempotent for any positive count. XOR applies the
    // mask on odd counts only. Retain the store even for even counts.
    if (op.op == Op::band || op.op == Op::bor)
        return folded;
    Id multiplier = 1;
    if (op.op == Op::bxor) {
        multiplier = Id(folded.slots.size());
        folded.slots.push_back({"", bits});
        folded.code[steps[update]].next = Id(folded.code.size());
        Inst oneBit;
        oneBit.op = Op::constant;
        oneBit.dst = multiplier;
        oneBit.imm = 1;
        folded.code.push_back(oneBit);
        Inst parity;
        parity.op = Op::band;
        parity.a = 1;
        parity.b = parity.dst = multiplier;
        folded.code.push_back(parity);
    } else {
        folded.code[steps[update]].next = Id(folded.code.size());
    }
    auto &scale = folded.code.emplace_back();
    scale.op = Op::mul;
    scale.dst = scale.a = delta.dst;
    scale.b = multiplier;
    scale.next = steps[update] + 1;
    return folded;
}
struct Linear {
    Word base, step;
    unsigned bits;
    Word scale = 1;
    Word at(Word n) const {
        Word a = scale, b = step, value = base;
        for (; n; n >>= 1) {
            if (n & 1)
                value = a * value + b;
            b *= a + 1;
            a *= a;
        }
        return value & mask(bits);
    }
    // Compose powers of x -> a*x+b. Only the low 'bits' bits are
    // observable, so unsigned wrap in Word is valid at every width.
    Function lower(const Slot &arg) const {
        Function f;
        f.params = 1;
        f.slots.resize(7, arg);
        auto emit = [&](Op op, Id dst, Id x = none, Id y = none, Word k = 0) {
            auto &i = f.code.emplace_back();
            i.op = op;
            i.dst = dst;
            i.a = x;
            i.b = y;
            i.imm = k;
        };
        auto constant = [&](Id dst, Word value) {
            emit(Op::constant, dst, none, none, value & mask(bits));
        };
        constant(1, base);
        if (scale == 1) {
            constant(2, step);
            emit(Op::mul, 3, 0, 2);
            emit(Op::add, 1, 1, 3);
        } else {
            Word a = scale, b = step;
            constant(2, 1);
            for (unsigned j = 0; j < bits; ++j) {
                // Apply the correction (a-1)*value+b only for a set bit.
                constant(3, j);
                emit(Op::shr, 4, 0, 3);
                emit(Op::band, 4, 4, 2);
                constant(5, a - 1);
                emit(Op::mul, 6, 1, 5);
                constant(5, b);
                emit(Op::add, 6, 6, 5);
                emit(Op::mul, 6, 6, 4);
                emit(Op::add, 1, 1, 6);
                b *= a + 1;
                a *= a;
                if ((a & mask(bits)) == 1 && !(b & mask(bits)))
                    break;
            }
        }
        emit(Op::ret, none, 1);
        return f;
    }
};
// Check both paths structurally. The zero arm must return a constant;
// the other returns a*f(n-1)+b for fixed unsigned a,b. The sole
// recursive call strictly decreases nonzero n, giving an induction
// over the entire unsigned domain without any unrolling cutoff.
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
        Word scale = 1;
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
                if (!base)
                    result.scale = a.scale;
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
            } else if ((i.op == Op::add || i.op == Op::sub || i.op == Op::mul) && same(i.a) &&
                       same(i.b)) {
                if (a.kind == constant && i.op != Op::sub)
                    std::swap(a, b);
                if (a.kind != recursive || b.kind != constant)
                    return {};
                if (i.op == Op::mul)
                    d = {recursive, (a.k * b.k) & mask(bits), (a.scale * b.k) & mask(bits)};
                else
                    d = {recursive, (i.op == Op::add ? a.k + b.k : a.k - b.k) & mask(bits),
                         a.scale};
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
