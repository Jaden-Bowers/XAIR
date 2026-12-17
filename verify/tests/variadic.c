#include <stdarg.h>

static int sum(int count, ...) {
    va_list values;
    int n = 0;
    va_start(values, count);
    for (int i = 0; i < count; ++i)
        n += va_arg(values, int);
    va_end(values);
    return n;
}

int promoted(void) {
    int x = sum(2, (unsigned char)20, (short)21);
    int y = sum(1, 1);
    return x + y;
}
int exhausted(void) { return sum(2, 42); }
int mismatch(void) { return sum(1, 42.0); }

static int write_value(int flag, ...) {
    va_list a, b;
    va_start(a, flag);
    int *dest = va_arg(a, int *);
    va_copy(b, a);
    int x = va_arg(a, int);
    va_end(a);
    int y = va_arg(b, int);
    va_end(b);
    *dest = x + y;
    return *dest;
}
int copied(int *p) { return write_value(1, p, 21); }

static int stale(int flag, ...) {
    va_list a;
    va_start(a, flag);
    va_end(a);
    return va_arg(a, int);
}
int expired(void) { return stale(0, 42); }
