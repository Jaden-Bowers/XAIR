struct Pair86 {
    unsigned data;
    unsigned *next;
};

static unsigned sum86(unsigned x, unsigned y) { return x + y; }
static unsigned peek86(const struct Pair86 *p) { return p->data; }
static unsigned replace86(struct Pair86 *p) { p->data = 0; return 21; }
unsigned safe_order86(unsigned n) {
    struct Pair86 x = {n, 0};
    return sum86(x.data, peek86(&x));
}
unsigned ambiguous_order86(unsigned n) {
    struct Pair86 x = {n, 0};
    if (!n)
        return 0;
    return sum86(x.data, replace86(&x));
}

union Bits86 {
    double scalar;
    unsigned halves[2];
};

unsigned read_union86(unsigned n) {
    union Bits86 x;
    if (n)
        x.scalar = 1.0;
    return x.halves[1];
}

unsigned write_overlay86(unsigned n) {
    if (n)
        return n;
    union Bits86 x;
    x.scalar = 1.0;
    x.halves[1] = n;
    return x.halves[1];
}

unsigned integer_overlay86(unsigned n) {
    union { unsigned whole; unsigned short halves[2]; } x;
    x.whole = n;
    return x.halves[0] + 2u * x.halves[1];
}

unsigned copy_pair86(unsigned n) {
    unsigned x = 0;
    struct Pair86 source = {n, &x};
    struct Pair86 *p = &source;
    struct Pair86 copy = *p;
    source.data = 0;
    *copy.next = 2;
    return copy.data + x;
}

unsigned incomplete_pair86(unsigned n) {
    struct Pair86 source;
    source.data = n;
    struct Pair86 *p = &source;
    struct Pair86 copy = *p;
    return copy.data;
}

struct Large86 {
    unsigned *p[100];
    unsigned flags[100];
};

void store_large86(struct Large86 *ctx) {
    if (ctx->p[99])
        ctx->flags[99] = 42;
}
typedef unsigned (*Dispatch86)(unsigned);
static unsigned increment86(unsigned n) { return n + 1u; }
static unsigned twice86(unsigned n) { return 2u * n; }
static Dispatch86 select86(unsigned row, unsigned column) {
    static Dispatch86 targets[2][2] = {{increment86, twice86}, {&twice86, &increment86}};
    return targets[row][column];
}
unsigned dispatch86(unsigned row, unsigned column) {
    Dispatch86 fn = select86(row, column);
    return fn(21);
}
unsigned mutable86(unsigned row, unsigned column) {
    static Dispatch86 targets[2][2] = {{increment86, twice86}, {twice86, increment86}};
    if (row > 1) return 0;
    if (column > 1) targets[0][1] = increment86;
    return targets[row][column](21);
}
extern void *memcpy(void *, const void *, __SIZE_TYPE__);
struct Cache86 { unsigned short a[2], b[2]; };
struct Owner86 { unsigned id; struct Cache86 part; };
static unsigned read_record86(struct Owner86 *p) {
    struct Cache86 temp;
    memcpy(&temp, &p->part, sizeof(temp));
    p->part.a[1] = 0;
    return temp.a[1] + temp.b[0];
}
unsigned copy_record86(unsigned n) {
    struct Owner86 obj = {0, {{0, n}, {2, 0}}};
    return read_record86(&obj);
}
