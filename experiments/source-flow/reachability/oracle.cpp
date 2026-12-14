// Exhaust the reachable cycle of this deterministic finite source model.
#include <array>
#include <cstdint>
#include <iostream>

int main() {
    std::array<int, 256> first;
    first.fill(-1);
    std::uint8_t x = 0;
    int step = 0;
    while (first[x] < 0) {
        first[x] = step++;
        x = static_cast<std::uint8_t>(x + 6);
    }
    for (unsigned target : {42u, 43u, 2u}) {
        std::cerr << "target " << target << " first step " << first[target] << '\n';
        std::cout << (first[target] < 0 ? "unsat" : "sat") << '\n';
    }
    return step == 128 && first[42] == 7 && first[43] == -1 && first[2] == 43 ? 0 : 1;
}
