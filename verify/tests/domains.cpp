struct Service {
    virtual void update(unsigned &) = 0;
};
extern Service &service();
extern void external_update(unsigned &);
unsigned dispatch_path(unsigned enabled) {
    unsigned value = 42;
    if (enabled)
        service().update(value);
    return value;
}
unsigned external_path(unsigned enabled) {
    unsigned value = 42;
    if (enabled)
        external_update(value);
    return value;
}
int caught(int x) {
    try {
        throw x;
    } catch (unsigned) {
        return 0;
    } catch (int reason) {
        return reason + 1;
    }
}
static unsigned add_default(unsigned x, unsigned delta = 7) {
    return x + delta;
}
int scoped_init(int x) {
    if (int y = x + 1; y == 42) {
        if constexpr (sizeof(int) == 4)
            return y;
    }
    return 0;
}
unsigned initialized(unsigned x) {
    unsigned zero{};
    double factor{2.0};
    double &ref = factor;
    ref = 3.0;
    unsigned sum = add_default(x);
    return sum + zero + static_cast<unsigned>(factor);
}
