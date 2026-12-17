typedef int (*Reader)(void *, int *, int);
typedef int (*OtherReader)(void *, int *, int);
struct Stream {
    Reader next;
};
struct Unrelated {
    Reader next;
};
struct Different {
    OtherReader next;
};
int register_stream(void) {
    return 1;
}
int read_and_clear(struct Stream *f, void *state, int n, int old) {
    int x = old;
    f->next(state, &x, n);
    f->next = 0;
    return x;
}
int other_record(struct Unrelated *f, void *state, int n) {
    int x = 0;
    return f->next(state, &x, n);
}
int wrong_typedef(struct Different *f, void *state, int n) {
    int x = 0;
    return f->next(state, &x, n);
}
int open_loop(struct Stream *f, void *state, int n, Reader user) {
    int x = 0;
    while (n--) {
        f->next(state, &x, n);
        f->next = user;
    }
    return x;
}
int unknown_rebind(struct Stream *f, void *state, int n, Reader user) {
    int x = 0;
    if (n)
        f->next = user;
    return f->next(state, &x, n);
}
int two_calls(struct Stream *f, void *state, int a, int b) {
    int x = 0;
    f->next(state, &x, a);
    return f->next(state, &x, b);
}
typedef void *(*Alloc)(unsigned);
struct Pool {
    Alloc alloc;
};
extern void *malloc(__SIZE_TYPE__);
static void *fallback(unsigned bytes) {
    return malloc(bytes);
}
void *with_default(struct Pool *p, unsigned bytes) {
    if (!p->alloc)
        p->alloc = fallback;
    return p->alloc(bytes);
}
void *unknown_default(struct Pool *p, unsigned bytes, Alloc custom) {
    if (!p->alloc)
        p->alloc = custom;
    return p->alloc(bytes);
}
static int first, second;
static void either(int *out, int value, unsigned count) {
    if (!count)
        *out = value;
    else
        either(out, value, count - 1);
}
static void propagate(int value, int *out) {
    either(out, value, 1);
}
int reordered(int value) {
    propagate(value, &second);
    return first++;
}
int matching(int value) {
    propagate(value, &first);
    return first++;
}
int direct_pointer(int *p, int value) {
    *p = value;
    return first++;
}
