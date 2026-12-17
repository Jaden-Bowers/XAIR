struct object { unsigned left, right; };
extern void *malloc(__SIZE_TYPE__);
extern void free(void *);
unsigned record_steps(unsigned n) {
    struct object *p = malloc(2 * sizeof(*p));
    unsigned distance = 0;
    if (p) {
        struct object *end = &p[n];
        distance = (unsigned)(end - p);
        free(p);
    }
    return distance;
}
unsigned table_view(unsigned n) {
    void *raw = n ? &n : (void *)0;
    unsigned **table = raw;
    return table == 0;
}
unsigned snapshot(unsigned n) {
    struct object first = {n, 2}, old;
    const struct object *cursor = &first;
    old = *(&cursor[0]);
    first.left = 100;
    return old.left + old.right;
}
unsigned matching(const unsigned char *s, const unsigned char *t) {
    do {
        if (*s++ != *t) return 0;
    } while (*t++);
    return 1;
}
unsigned equal_bytes(unsigned n) {
    return n + matching((const unsigned char *)"hello", (const unsigned char *)"hello");
}
static void set(unsigned *p, unsigned n) { *p = n; }
unsigned matrix(unsigned row, unsigned column) {
    unsigned cells[2][3];
    set(&cells[0][1], 2);
    set(&cells[row][column], 40);
    return cells[row][column] + cells[0][1];
}
void assign_members(struct object *p) {
    p->left = p->right = 42;
}
void assign_elements(unsigned *a) {
    a[0] = a[1] = a[2] = 42;
}
void ambiguous_chain(unsigned *a, unsigned *b) {
    *a = *b = 42;
}
unsigned scoped_jump(unsigned n) {
    unsigned result = 0;
again:
    {
        unsigned local = 7;
        result += local;
        if (--n) goto again;
        goto finish;
    }
    result = 0;
finish:
    return result;
}
unsigned duplicate_local(unsigned x) {
    enum { add = 20 };
    _Static_assert(sizeof(unsigned) >= 2, "C minimum width");
    { unsigned step = add; x += step; }
    { unsigned step = 22; x += step; }
    return x;
}
unsigned skipped_lifetime(unsigned n) {
    if (n) goto finish;
    unsigned local = 42;
finish:
    return local;
}
unsigned retained_lifetime(unsigned n) {
again:
    ;
    unsigned local = 42;
    if (n--) goto again;
    return local;
}
