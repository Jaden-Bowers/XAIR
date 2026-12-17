#pragma once
#include "engine.hpp"
#include <llvm/ADT/APFloat.h>
#include <llvm/ADT/APSInt.h>
namespace xv {
using Float = llvm::APFloat;
inline const llvm::fltSemantics &format(unsigned bits) {
    require(bits == 32 || bits == 64, "floating width");
    return bits == 32 ? Float::IEEEsingle() : Float::IEEEdouble();
}
inline Float decode(Word x, const Slot &s) {
    return Float(format(s.bits), llvm::APInt(s.bits, x));
}
inline bool fpCompare(Cmp op, const Float &a, const Float &b) {
    auto r = a.compare(b);
    switch (op) {
    case Cmp::eq:
        return r == Float::cmpEqual;
    case Cmp::ne:
        return r != Float::cmpEqual;
    case Cmp::lt:
        return r == Float::cmpLessThan;
    case Cmp::gt:
        return r == Float::cmpGreaterThan;
    case Cmp::le:
        return r == Float::cmpEqual || r == Float::cmpLessThan;
    case Cmp::ge:
        return r == Float::cmpEqual || r == Float::cmpGreaterThan;
    }
    throw std::runtime_error("floating comparison");
}
inline Word fpEval(Op op, Word x, const Slot &src, const Slot &dst, Word y) {
    constexpr auto rn = Float::rmNearestTiesToEven;
    if (op == Op::copy) {
        require(src.fp && dst.fp && src.bits == dst.bits, "floating copy");
        return x;
    }
    if (!src.fp) {
        require(op == Op::cast && dst.fp && !src.pointer, "floating conversion");
        Float out(format(dst.bits));
        out.convertFromAPInt(llvm::APInt(src.bits, x), src.sign, rn);
        return out.bitcastToAPInt().getZExtValue();
    }
    auto a = decode(x, src);
    if (op == Op::lnot)
        return a.isZero();
    if (op == Op::cast) {
        if (dst.fp) {
            bool loses = false;
            if (src.bits != dst.bits)
                a.convert(format(dst.bits), rn, &loses);
            return a.bitcastToAPInt().getZExtValue();
        }
        require(!dst.pointer, "float pointer cast");
        if (dst.bits == 1)
            return !a.isZero();
        llvm::APSInt out(dst.bits, !dst.sign);
        bool exact = false;
        auto status = a.convertToInteger(out, Float::rmTowardZero, &exact);
        require(!(status & Float::opInvalidOp), "invalid float-to-integer conversion");
        return out.getZExtValue();
    }
    auto b = decode(y, src);
    if (op >= Op::eq && op <= Op::ge)
        return fpCompare(Cmp(unsigned(op) - unsigned(Op::eq)), a, b);
    require(dst.fp && dst.bits == src.bits, "floating result width");
    switch (op) {
    case Op::neg:
        a.changeSign();
        break;
    case Op::add:
        a.add(b, rn);
        break;
    case Op::sub:
        a.subtract(b, rn);
        break;
    case Op::mul:
        a.multiply(b, rn);
        break;
    case Op::div:
        a.divide(b, rn);
        break;
    default:
        throw std::runtime_error("unsupported floating operation");
    }
    return a.bitcastToAPInt().getZExtValue();
}
} // namespace xv
