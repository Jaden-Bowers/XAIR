#include <stdlib.h>
#include <string.h>
void dispose(void *p) {
    free(p);
}
void dispose_pair(void *p, void *q) {
    free(p);
    free(q);
}
void private_only(void *p) {
    void *tmp = malloc(8);
    free(tmp);
    (void)p;
}
struct Counters {
    unsigned first, second;
};
unsigned allocated_record(unsigned x) {
    struct Counters *v = calloc(1, sizeof(*v));
    if (!v)
        return 0;
    v->first = x;
    unsigned r = v->first + v->second;
    free(v);
    return r;
}
unsigned small_record(void) {
    struct Counters *v = calloc(1, 1);
    return v->first;
}
void convert8(void *out, const void *src) {
    unsigned char x = *(unsigned char *)src;
    *(unsigned short *)out = (unsigned short)(x * 257u);
}
void move4(void *out, const void *src) {
    memmove(out, src, 4);
}
extern void *_cmsMallocZero(void *, unsigned);
extern void _cmsFree(void *, void *);
int cms_sample(void) {
    int *p = _cmsMallocZero((void *)0, sizeof(int));
    if (!p)
        return 1;
    int result = *p;
    _cmsFree((void *)0, p);
    return result;
}
static const unsigned table[] = {5, 42, 20, 60};
unsigned lookup(unsigned i) {
    return table[i & 3];
}
unsigned local_table(unsigned i) {
    static const unsigned char letters[4] = {3, 7};
    return letters[i & 3];
}
unsigned literal(void) {
    return strlen("keyboard");
}
int equal(const char *s) {
    return strcmp(s, "cat") == 0;
}
int match(const unsigned char *s) {
    return memcmp(s, "hey", 3) < 0;
}
void string_copy(char *out) {
    strcpy(out, "abc");
}
void store(unsigned *p) {
    if (p)
        *p = 42;
}
void helper(unsigned *p) {
    store(p);
}
void touch(unsigned *p) {
    if (p)
        *p = *p;
}
void restore_value(unsigned *p) {
    if (p) {
        unsigned old = *p;
        *p = 9;
        *p = old;
    }
}
void poke(unsigned char *p) {
    if (p)
        p[2] = 3;
}
void scratch(unsigned *p) {
    unsigned a[2];
    a[0] = 3;
    (void)p;
}
void conditional(unsigned *p, unsigned key) {
    if (p && key == 923)
        *p = 21;
}
unsigned allocate(unsigned x) {
    unsigned *p = (unsigned *)calloc(2, sizeof(unsigned));
    if (!p)
        return 99;
    p[1] = x;
    unsigned r = p[0] + p[1];
    free(p);
    return r;
}
unsigned resize(unsigned x) {
    unsigned *p = malloc(sizeof(unsigned));
    if (!p)
        return 1;
    *p = x;
    unsigned *q = realloc(p, 2 * sizeof(unsigned));
    unsigned r = q ? *q : *p;
    if (q)
        free(q);
    else
        free(p);
    return r;
}
int fail(void) {
    void *p = malloc(8);
    int result = !p;
    free(p);
    return result;
}
int uninit(void) {
    int *p = malloc(sizeof(int));
    return *p;
}
int expired(void) {
    int *p = calloc(1, sizeof(int));
    free(p);
    return *p;
}
void allocated_copy(unsigned *dst, unsigned v) {
    unsigned *tmp = malloc(sizeof(unsigned));
    if (tmp) {
        *tmp = v;
        if (dst)
            *dst = *tmp;
        free(tmp);
    }
}
