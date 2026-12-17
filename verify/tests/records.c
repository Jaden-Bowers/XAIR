struct Pair {
    unsigned x, y;
};
struct Envelope {
    unsigned char kind;
    struct Pair payload;
};
static void update_pair(struct Pair *p, unsigned *alias, unsigned n) {
    p->x = n;
    *alias += 3u;
}
unsigned together(unsigned n) {
    struct Pair data = {1u, 7u};
    struct Pair *alias = &data;
    update_pair(alias, &data.x, n);
    return data.x + alias->y;
}
unsigned apart(unsigned n) {
    struct Pair a = {1u, 7u}, b = {2u, 8u};
    update_pair(&a, &b.x, n);
    return b.x;
}
unsigned nested(unsigned n) {
    struct Envelope msg = {3, {n, 6u}};
    struct Envelope *copy = &msg;
    copy->payload.y = 9u;
    return msg.payload.x + msg.payload.y + msg.kind;
}
unsigned bound(struct Pair *left, struct Pair *right, unsigned n) {
    struct Pair *q = left;
    q->x = n;
    return left->x + right->x;
}
unsigned stale(unsigned n) {
    struct Pair *p;
    {
        struct Pair a = {n, 2u};
        p = &a;
    }
    return p->x;
}
union Mix {
    unsigned a, b;
};
unsigned overlap(unsigned x) {
    union Mix m = {x};
    return m.b;
}
struct Flags {
    unsigned x : 3;
};
unsigned bits(struct Flags *p) {
    return p->x;
}
struct Link {
    unsigned value;
    struct Link *next;
};
struct Data {
    unsigned a[2];
    unsigned total;
};
unsigned array_member(unsigned n) {
    struct Data data = {{3, 5}, 7};
    struct Data *alias = &data;
    alias->a[n & 1u] = n;
    return data.a[1] + alias->total;
}
static void escape(struct Link *owner, unsigned n) {
    struct Link local = {n, 0};
    owner->next = &local;
}
unsigned dangling(unsigned n) {
    struct Link owner = {0, 0};
    escape(&owner, n);
    return owner.next->value;
}
unsigned read_link(struct Link *p) {
    if (!p)
        return 0;
    if (p->next)
        return 1;
    return p->value;
}
unsigned link_alias(unsigned n) {
    struct Link a = {n, 0}, b = {4, &a};
    b.next->value += 5u;
    return a.value;
}
