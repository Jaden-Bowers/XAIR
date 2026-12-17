unsigned char loop(unsigned char n) {
    unsigned char x = 0;
    while (n > 0) {
        x += 6;
        --n;
    }
done:
    return x;
}
unsigned char cycle(unsigned char target) {
    unsigned char x = 0;
    for (;;) {
    visit:
        if (x == target)
            return x;
        x += 6;
    }
}
unsigned sum(unsigned n) {
    return n + 7u;
}
unsigned rec(unsigned n) {
    if (n == 0)
        return 0;
    return 1 + rec(n - 1);
}
unsigned twice(unsigned n) {
    return rec(n) + rec(n);
}
void set(unsigned *a, unsigned v) {
    *a = v;
}
unsigned alias(unsigned n) {
    unsigned a[2] = {1, 2};
    unsigned *p = &a[1];
    set(p, n);
    return a[1];
}
unsigned inc(unsigned i) {
    return i + 1;
}
unsigned via(unsigned x) {
    unsigned (*p)(unsigned) = inc;
    return p(x);
}
int overflow(int x) {
    return x + 1;
}
unsigned char bounded(unsigned char n) {
    unsigned char x = 0;
    for (;;) {
    head:
        if (!n)
            return x;
        x = 5;
        --n;
    }
}
unsigned shifted(unsigned n) {
    return inc(n) + 1u;
}
unsigned update(unsigned n) {
mark:
    n += 2;
    return n;
}
unsigned present(unsigned n) {
    unsigned *p = &n;
    return n + (p != (void *)0);
}
unsigned indexed(unsigned n) {
    unsigned a[2] = {4, 6};
    unsigned *p = &a[n & 1u];
    set(p, n);
    return a[1];
}
unsigned series(unsigned n) {
    if (n == 0u)
        return 5u;
    return series(n - 1u) + 6u;
}
unsigned total(unsigned n) {
    return series(n);
}
unsigned nonlinear(unsigned n) {
    if (n == 0u)
        return 5u;
    return nonlinear(n - 1u) + n;
}
unsigned fallback(unsigned n) {
    return nonlinear(n);
}
unsigned select_element(unsigned i, unsigned v) {
    unsigned data[2] = {11, 19};
    data[i] = v;
    return data[0];
}
