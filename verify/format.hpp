#pragma once
#include "engine.hpp"
#include <charconv>
#include <cmath>
#include <cstring>

namespace xv {
// A bounded, locale-independent subset of C vsnprintf. Never pass a modeled
// format string or modeled pointer to a host formatting routine.
template<class Machine>
Word formatOutput(Machine &m, const Inst &op, const Function &fn, const std::vector<Word> &a) {
    auto types = op.name.substr(8);
    auto slot = [&](size_t i) -> const Slot & { return fn.slots.at(op.args.at(i)); };
    require(a.size() == 4 + types.size() && slot(0).pointer && slot(2).pointer &&
            !slot(1).pointer && !slot(1).sign && !slot(1).fp && slot(1).bits == 64 &&
            a[3] && a[3] <= types.size() + 1, "invalid vsnprintf arguments");
    const auto dest = m.pointers.at(a[0]);
    constexpr size_t limit = 4096;
    const Slot byte{"", 8};
    auto string = [&](Word token, size_t precision) {
        auto p = m.pointers.at(token);
        m.deref(p);
        require(!a[1] || p.object != dest.object, "overlapping vsnprintf buffers");
        std::string value;
        while (value.size() < precision) {
            require(value.size() < limit, "vsnprintf string limit");
            Word ch = m.access(m.ptr(p), byte, false);
            if (!ch)
                break;
            value += static_cast<char>(ch);
            ++p.offset;
        }
        return value;
    };
    size_t index = a[3] - 1;
    auto take = [&](char tag) {
        require(index < types.size() && types[index] == tag, "incompatible vsnprintf argument");
        size_t id = 4 + index++;
        auto &s = slot(id);
        require(tag == 's' ? s.pointer :
                (!s.pointer && !s.fp && s.bits == (tag == 'u' || tag == 'i' ? 32u : 64u) &&
                 s.sign == (tag == 'i' || tag == 'l' || tag == 'q')), "invalid format argument type");
        return a[id];
    };
    std::string format = string(a[2], limit + 1), out;
    auto decimal = [&](size_t &i) {
        size_t n = 0;
        while (i < format.size() && format[i] >= '0' && format[i] <= '9') {
            n = n * 10 + format[i++] - '0';
            require(n <= limit, "vsnprintf field limit");
        }
        return n;
    };
    for (size_t i = 0; i < format.size();) {
        auto ch = static_cast<unsigned char>(format[i++]);
        require(ch < 128, "non-ASCII vsnprintf format");
        if (ch != '%') {
            out += static_cast<char>(ch);
        } else if (format[i] == '%') {
            ++i;
            out += '%';
        } else {
            bool pad = format[i] == '0';
            auto width = decimal(i);
            size_t precision = limit + 1;
            bool hasPrecision = format[i] == '.';
            if (hasPrecision) {
                ++i;
                if (format[i] == '*') {
                    ++i;
                    Word n = take('i');
                    precision = n > INT32_MAX ? limit + 1 : n;
                } else
                    precision = decimal(i);
            }
            unsigned length = 0;
            while (format[i] == 'l') {
                ++i;
                ++length;
            }
            require(i < format.size() && length <= 2, "invalid vsnprintf format");
            char spec = format[i++];
            std::string value;
            if (spec == 's' || spec == 'c') {
                require(!length && !pad && (spec == 's' || !hasPrecision),
                        "unsupported vsnprintf string modifier");
                if (spec == 's')
                    value = string(take('s'), precision);
                else
                    value += static_cast<char>(take('i') & 255);
            } else if (spec == 'f') {
                require(!length && !pad && index < types.size() && types[index] == 'd',
                        "unsupported floating format");
                auto id = 4 + index++;
                require(slot(id).fp && slot(id).bits == 64 && !slot(id).pointer,
                        "invalid floating argument");
                double number;
                static_assert(sizeof(number) == sizeof(Word));
                std::memcpy(&number, &a[id], sizeof(number));
                require(std::isfinite(number), "nonfinite floating argument");
                char buffer[limit];
                auto result = std::to_chars(buffer, buffer + limit, number,
                                            std::chars_format::fixed, hasPrecision ? precision : 6);
                require(result.ec == std::errc{}, "floating output limit");
                value.assign(buffer, result.ptr);
            } else {
                bool sign = spec == 'd' || spec == 'i';
                require((sign || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'o') &&
                        !hasPrecision, "unsupported vsnprintf conversion");
                Word n = take((sign ? "ilq" : "uLQ")[length]);
                unsigned bits = length ? 64 : 32;
                bool negative = sign && (n >> (bits - 1));
                if (negative)
                    n = (Word(0) - n) & mask(bits);
                unsigned radix = spec == 'o' ? 8 : spec == 'x' || spec == 'X' ? 16 : 10;
                const char *digits = spec == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
                do {
                    value.insert(value.begin(), digits[n % radix]);
                    n /= radix;
                } while (n);
                if (pad && width > value.size() + negative)
                    value.insert(0, width - value.size() - negative, '0');
                if (negative)
                    value.insert(value.begin(), '-');
            }
            if (width > value.size())
                out.append(width - value.size(), ' ');
            out += value;
        }
        require(out.size() <= limit, "vsnprintf output limit");
    }
    // Perform no writes before all conversions have succeeded. The return
    // value excludes the terminator, even when the destination truncates.
    if (a[1]) {
        auto p = dest;
        size_t n = std::min<Word>(out.size(), a[1] - 1);
        for (size_t j = 0; j <= n; ++j, ++p.offset)
            m.access(m.ptr(p), byte, true, j == n ? 0 : static_cast<unsigned char>(out[j]));
    }
    return out.size();
}
} // namespace xv
