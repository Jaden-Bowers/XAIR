#include <stdlib.h>
#include <string.h>

extern unsigned external_count;
extern void missing_step(void);
int blocked_multiple(int n) {
    volatile int flag = n;
    if (flag)
        return -1;
    return 0;
}
int blocked_constant(void) {
    missing_step();
    return -1;
}
int blocked_zero(void) {
    missing_step();
    return 0;
}
unsigned *escaped_cursor(unsigned *p) {
    unsigned **alias = &p;
    ++p;
    *alias = NULL;
    return p;
}
int contradictory(unsigned *p, unsigned n) {
    if (n < 10) {
        if (n > 20)
            *p = 7;
    }
    return n == 42;
}
int possible_null(unsigned *p, unsigned n) {
    if (n < 10) {
        if (n > 2)
            *p = 7;
    }
    return n == 42;
}
unsigned *advanced(unsigned *p) {
    ++p;
    return p;
}
unsigned *reset_cursor(unsigned *p) {
    ++p;
    p = NULL;
    return p;
}
unsigned *optional_step(unsigned *p, int n) {
    if (n)
        ++p;
    return p;
}
struct Reader {
    unsigned (*read)(unsigned *);
};
unsigned invoke_reader(struct Reader *r) {
    unsigned u = 7;
    return r->read(&u);
}
unsigned distance(unsigned *p) {
    unsigned *q = p + 1;
    return q - p;
}
unsigned int shared_counter;
unsigned read_next(void) {
    shared_counter++;
    return shared_counter;
}
unsigned uneven_paths(unsigned *p) {
    if (!p) {
        unsigned i = 0;
        while (i < 5000)
            ++i;
    }
    return p ? 42 : 0;
}
static void recursive_helper(unsigned n) {
    if (n)
        recursive_helper(n - 1);
}
void conditional_recursive(unsigned *p, unsigned n) {
    if (n == 923)
        *p = 42;
    else
        recursive_helper(n);
}
struct CountView {
    unsigned value;
};
unsigned stored_read(const void *p) {
    struct CountView *view = (struct CountView *)p;
    return view->value;
}
void stored_write(const void *p) {
    struct CountView *view = (struct CountView *)p;
    view->value = 42;
}
unsigned typed_words(unsigned char *p) {
    *(unsigned short *)p = 12;
    p += 2;
    *(unsigned short *)p = 42;
    return *(unsigned short *)p;
}
unsigned misaligned_word(unsigned char *p) {
    *(unsigned short *)p = 12;
    p++;
    return *(unsigned short *)p;
}
void cursor_copy(unsigned *dst, unsigned *src) {
    *dst++ = *src++;
}
static unsigned visits = 40;
static unsigned bump(void) {
    visits++;
    return visits;
}
unsigned state_steps(void) {
    bump();
    return bump();
}
unsigned external_steps(void) {
    external_count++;
    return external_count;
}
static unsigned identity(unsigned value) {
    return value;
}
void ordered_store(unsigned *p) {
    *p = identity(42);
}
unsigned ordered_add(unsigned n) {
    n += identity(2);
    return n;
}
static unsigned redirect(unsigned **p) {
    *p = 0;
    return 42;
}
void ambiguous_store(unsigned *p) {
    *p = redirect(&p);
}
int separate_elements(unsigned *p) {
    if (!p)
        return 0;
    return p == p + 1;
}
int all_present(unsigned *a, unsigned *b, unsigned *c, unsigned *d) {
    if (a && b && c && d)
        return 1;
    return 0;
}

static unsigned shared[3] = {5, 40};
static unsigned blank[2];
unsigned reset_global(unsigned n) {
    blank[n & 1] = n;
    blank[n & 1] = 0;
    return blank[n & 1];
}
static void increment_shared(void) {
    shared[1] = shared[1] + 1;
}
unsigned global_steps(void) {
    increment_shared();
    increment_shared();
    blank[0] = shared[1];
    return blank[0];
}
void global_restore(void) {
    shared[1] = 50;
    shared[1] = 40;
}
extern void (*visit_value)(unsigned *);
void set_value(unsigned *p) {
    *p = 42;
}
void callback_write(unsigned *p) {
    visit_value(p);
}
struct Packet {
    unsigned data[3];
    unsigned tag;
};
unsigned packet(void) {
    struct Packet *p = malloc(sizeof(*p));
    memset(p, 0, sizeof(*p));
    p->data[2] = 42;
    unsigned result = p->data[2] + p->tag;
    free(p);
    return result;
}
void packet_store(struct Packet *p) {
    p->data[2] = 42;
}
unsigned partial_packet(void) {
    struct Packet *p = malloc(sizeof(*p));
    memset(p, 0, 1);
    return p->tag;
}
unsigned round_trip(unsigned *p) {
    unsigned char *bytes = (unsigned char *)p;
    return *(unsigned *)bytes;
}
void release_alias(void *p, void *q) {
    (void)p;
    free(q);
}
void resize_owned(unsigned *p) {
    unsigned *q = realloc(p, sizeof(*q) * 2);
    if (q)
        free(q);
}
unsigned resize_read(unsigned *p) {
    unsigned *q = realloc(p, sizeof(*q) * 2);
    return q ? *q : *p;
}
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
