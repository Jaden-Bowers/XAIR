namespace test {
enum class Stage : signed char { cold = -4, ready = 7 };
int stage(Stage s) {
    return s == Stage::cold;
}
unsigned reference(unsigned value) {
    unsigned &alias = value;
    alias += 3u;
    return value;
}
struct Pair {
    unsigned left, right;
};
unsigned fields(unsigned n) {
    Pair p{n, 3u};
    p.left += p.right;
    return p.left;
}
template <class T> T triple(T value) {
    return value * 3u;
}
struct Math {
    static unsigned compute(unsigned value) { return triple(value) + 1u; }
};
unsigned apply(unsigned value) {
    return Math::compute(value);
}
unsigned char narrow(unsigned x) {
    return static_cast<unsigned char>(x);
}
struct Cleanup {
    ~Cleanup();
};
int effect() {
    Cleanup c;
    return 1;
}
} // namespace test
