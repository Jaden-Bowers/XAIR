#include <string.h>
#include <stdlib.h>
static unsigned affine_call(unsigned n) {
    if (n == 0u)
        return 3u;
    return 5u * affine_call(n - 1u) + 2u;
}
unsigned affine_result(unsigned n) {return affine_call(n);}
static int checked_divisor(int flag, int n) {
    if (flag)
        return 10 / n;
    return 1;
}
int guarded_division(int flag, int n) {return checked_divisor(flag,n);}
static unsigned classify_word(unsigned x) {
    unsigned tag;
    if (x < 9u) {
        if (!x)
            return 17u;
        tag = 80u / x;
    } else if (x == 55u) {
        tag = 50u;
    } else {
        tag = x & 7u;
    }
    switch (tag) {
    case 50u: return 73u;
    case 3u: return 8u;
    default: return tag & 31u;
    }
}
unsigned nested_branches(unsigned x) {
    return classify_word(x) + classify_word(x + 1u);
}
static unsigned rotate_step(unsigned n, unsigned a, unsigned b) {
    if (!n)
        return a;
    return rotate_step(n - 1u, b, a);
}
unsigned recursive_swap(unsigned n) {
    return rotate_step(n, 11u, 23u);
}
static unsigned parity_right(unsigned);
static unsigned parity_left(unsigned n) {
    if (!n)
        return 2u;
    return parity_right(n - 1u);
}
static unsigned parity_right(unsigned n) {
    if (!n)
        return 7u;
    return parity_left(n - 1u);
}
unsigned mutual(unsigned n) {
    return parity_left(n);
}
static void conditional_update(unsigned *a, unsigned *b, unsigned x) {
    if (x == 0) {
        *b = *a;
        return;
    }
    if (x < 3u)
        *a = *b + 1u;
    else
        *b = *a + 2u;
}
unsigned branch_effect(unsigned *a, unsigned *b, unsigned x) {
    *a = 1u;
    *b = 4u;
    conditional_update(a, b, x);
    conditional_update(b, a, x);
    return *a + *b;
}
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
void _cmsFree(void *context, void *p) {
    (void)context;
    *(int *)p = 0;
}
void dispose_sample(int *p) {
    _cmsFree((void *)0, p);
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

double centered_ratio(double x) {
    if (x < 0.5)
        x = 3.0 * (x - 2.0 / 7.0);
    return x;
}

double centered_integer(unsigned short x) {
    return (double)x - 32768.0;
}

double scaled_integer(unsigned short x) {
    return (double)x / 257.0 - 64.0;
}

void recursive_write(unsigned *p, unsigned n) {
    if (n)
        recursive_write(p, n - 1);
    else
        *p = 42;
}

struct Payload { unsigned value; };
const char *static_text(void) { return "example"; }
const char *optional_text(unsigned flag) { return flag ? "example" : NULL; }

unsigned resize_payload(struct Payload *p) {
    unsigned original = p->value;
    void *next = realloc(p, 64);
    if (next)
        free(next);
    else
        original = p->value;
    return original;
}

int string_helpers(char *out, const char *a, const char *b) {
    strncpy(out, a, 4);
    strcat(out, b);
    char *first = strchr(out, 'a');
    char *last = strrchr(out, 'a');
    return (last != first) + (out[3] == 0);
}
