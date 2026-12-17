unsigned guarded_throw(unsigned x) {
    unsigned answer = 13;
    try {
        unsigned code = x + 1u;
        if (code & 1u) {
            throw code;
        }
    } catch (int) {
        return 99;
    } catch (unsigned reason) {
        answer = reason ^ 42u;
    }
    return answer + 1u;
}
unsigned condition_loop(unsigned x) {
    unsigned total = 0;
    for (unsigned i = x & 15u; unsigned left = i; i = left - 1u) {
        if (left == 9) break;
        if (left == 4) continue;
        total += left;
    }
    while (unsigned low = x & 7u) {
        --x;
        if (low == 5) continue;
        total += low;
    }
    return total;
}
unsigned mix(unsigned x, unsigned y) {
    return __builtin_bswap32(((x + y) ^ y) * 7u);
}
unsigned short swap16(unsigned short x) { return __builtin_bswap16(x); }
unsigned swap32(unsigned x) { return __builtin_bswap32(x); }
unsigned long long swap64(unsigned long long x) { return __builtin_bswap64(x); }
unsigned transform(unsigned x) {
    unsigned out = 0;
    switch (unsigned tag = x & 3u; tag) {
    case 0: out = x * 7u; break;
    case 1: out = x ^ 42u; break;
    case 2: out = tag + x; break;
    default: out = x - 3u;
    }
    return out & 31u;
}
static void toggle(unsigned *p, unsigned n) {
    if (n) {
        toggle(p, n - 1u);
        *p ^= 90u;
    }
}
static void restrict_bits(unsigned *p, unsigned n) {
    if (n) {
        *p &= 90u;
        restrict_bits(p, n - 1u);
    }
}
static void set_bits(unsigned *p, unsigned n) {
    if (n) {
        *p |= 90u;
        set_bits(p, n - 1u);
    }
}
unsigned toggled(unsigned *p, unsigned n) { toggle(p, n); return *p; }
unsigned restricted(unsigned *p, unsigned n) { restrict_bits(p, n); return *p; }
unsigned set(unsigned *p, unsigned n) { set_bits(p, n); return *p; }
