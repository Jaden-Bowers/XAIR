extern unsigned other(unsigned);
static unsigned step(unsigned value) {
    return value + 6;
}
unsigned char cycle(unsigned n) {
    unsigned char x = 0;
    while (n > 0) {
        x = step(x);
        --n;
    }
done:
    return x;
}
unsigned cross(unsigned x) {
    return other(x);
}
unsigned recursive(unsigned n) {
    return n ? n * recursive(n - 1) : 1;
}
unsigned callback(unsigned n) {
    unsigned (*fn)(unsigned) = step;
    return fn(n);
}
unsigned aliases(unsigned n) {
    unsigned a[2] = {3, 7};
    unsigned *p = &a[0];
    p[1] = n;
    return a[1];
}
unsigned byte_view(unsigned n) {
    unsigned char *p = (unsigned char *)&n;
    return p[1];
}
unsigned ring(unsigned n) {
    unsigned x = 0;
    for (unsigned i = 0; i < n; ++i) {
        if (i == 2)
            continue;
        if (i > 3)
            break;
        x += i;
    }
    return x;
}
static int global;
int uses_global(void) {
    return global;
}
int effect(void) {
    volatile int flag = 1;
    return flag;
}
int unsupported(int n) {
    switch (n) {
    case 3:
        return 1;
    default:
        return 0;
    }
}
int badcast(const int *p) {
    return *(int *)p;
}
int dynamic_typedef(int n) {
    typedef int B[++n];
    return n;
}
int dynamic_parameter(int n, int a[++n]) {
    return n;
}
int min_size(int a[static 4]) {
    return a[0];
}
int dynamic_size(int n) {
    (void)sizeof(int (*[3])[++n]);
    return n;
}
int incompatible_call(int n) {
    return ((int (*)(int))step)(n);
}
typedef unsigned (*callback_t)(unsigned);
static unsigned reset(callback_t *slot) {
    *slot = 0;
    return 1;
}
unsigned callback_order(void) {
    callback_t f = step;
    return f(reset(&f));
}
unsigned operand_order(void) {
    callback_t f = step;
    return reset(&f) + (f != 0);
}
unsigned discarded(unsigned n) {
    (void)+n;
    return 0;
}
unsigned short_circuit(unsigned n) {
    if (n && --n)
        n += 2;
    return n;
}
