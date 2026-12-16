#include <string.h>
#include <stdlib.h>
static unsigned bump(unsigned x) {
    return x + 3u;
}
static unsigned exchange(unsigned *dst, unsigned *src) {
    unsigned v = *src;
    *dst = bump(v);
    return *src;
}
unsigned alias_result(unsigned *a, unsigned *b) {
    *b = 7u;
    return exchange(a, b);
}
static void restore_word(unsigned *a) {
    unsigned v = *a;
    *a = 0;
    *a = v;
}
void round_trip(unsigned *a) {
    restore_word(a);
    restore_word(a);
}
void copy_pair(unsigned char *a, unsigned char *b) {
    memcpy(a, b, 2);
}
void drop(unsigned *p) {
    free(p);
}
unsigned odd_offset(unsigned x) {
    unsigned a[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    return a[(x & 3u) * 2u + 1u];
}
void *_cmsMalloc(void *context, unsigned size) {
    (void)context;
    (void)size;
    return (void *)0;
}
void *allocate_sample(unsigned n) {
    return _cmsMalloc((void *)0, n);
}

#ifdef __CPROVER
extern unsigned nondet_unsigned(void);
int main(void) {
    unsigned x = nondet_unsigned(), y = nondet_unsigned();
    unsigned *p = nondet_unsigned() ? &x : &y;
    unsigned *q = nondet_unsigned() ? &x : &y;
    unsigned result = alias_result(p, q);
    __CPROVER_assert(result == 7u || result == 10u, "alias result domain");
    __CPROVER_assert(result != 8u, "excluded return");
    unsigned saved = *p;
    round_trip(p);
    __CPROVER_assert(*p == saved, "restored value");
    __CPROVER_assert(odd_offset(nondet_unsigned()) != 4u, "stride exclusion");
    return 0;
}
#endif
