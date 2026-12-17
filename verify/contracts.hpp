#pragma once
#include "ir.hpp"
#include <string_view>

namespace xv {
// A transfer consumes live ranges, reads the source before any write,
// preserves storage outside the destination and returns its address.
struct Transfer {
    bool fill;
    bool disjoint;
    bool allows(Word n, Word available, Word readable, bool same, Word dst, Word src) const {
        if (n > available || n > 4096 || (!fill && n > readable))
            return false;
        return !disjoint || !same || n <= (dst < src ? src - dst : dst - src);
    }
};
inline const Transfer *transferContract(std::string_view name) {
    static constexpr Transfer copy{false, true}, move{false, false}, fill{true, false};
    if (name == "@memcpy")
        return &copy;
    if (name == "@memmove")
        return &move;
    if (name == "@memset")
        return &fill;
    return nullptr;
}
} // namespace xv
