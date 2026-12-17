#if defined(EXPECT_GCC) && (!defined(__GNUC__) || defined(__clang__))
#error "GCC reference must use GCC"
#endif
#if defined(EXPECT_CLANG) && !defined(__clang__)
#error "Clang reference must use Clang"
#endif
_Static_assert(~0u == 4294967295U, "requires 32-bit unsigned");

unsigned round_scale(unsigned x) {
    unsigned long long scaled = 255ull * x + 2147483647ull;
    return (unsigned)(scaled / 4294967295ull);
}

unsigned pack_color(unsigned x) {
    unsigned r = (x >> 16) & 255u;
    unsigned g = (x >> 8) & 255u;
    unsigned b = x & 255u;
    return ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3);
}

unsigned fold_bytes(unsigned x) {
    unsigned result = 0;
    for (unsigned i = 0; i < 4; ++i) {
        result = result * 257u + (x & 255u);
        x >>= 8;
    }
    return result;
}

unsigned classify_band(unsigned x) {
    unsigned level;
    if (x < 256u)
        level = 0;
    else if (x < 65536u)
        level = 1;
    else if (x < 2147483648u)
        level = 2;
    else
        level = 3;
    return level;
}
