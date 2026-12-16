static unsigned add_default(unsigned x, unsigned delta = 7) {
    return x + delta;
}
unsigned initialized(unsigned x) {
    unsigned zero{};
    double factor{2.0};
    double &ref = factor;
    ref = 3.0;
    unsigned sum = add_default(x);
    return sum + zero + static_cast<unsigned>(factor);
}
