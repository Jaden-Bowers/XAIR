enum Stage { COLD = -2, READY = 3, DONE = 9 };
unsigned signed_view(int x) { return *(unsigned *)&x; }
int signed_store(unsigned x) {
    *(int *)&x = -1;
    return x == ~0u;
}
unsigned advance(enum Stage s) {
    return s == READY ? DONE : 0;
}
int negative(enum Stage s) {
    return s < 0;
}
float adjust(float x) {
    return (x + 1.25f) * 0.5f;
}
double widen(float x) {
    return (double)x + 0.25;
}
int truncation(double d) {
    return (int)d;
}
int ordered(double d) {
    return d >= 2.0;
}
int truth(double d) {
    return !!d;
}
float narrow(double d) {
    return (float)d;
}
struct Leaf {
    unsigned *value;
};
struct Root {
    struct Leaf *child;
};
unsigned mixed(struct Root *p) {
    return *p->child->value;
}
int isnan_test(double d) {
    return d != d;
}
float from_int(int n) {
    return (float)n;
}
static unsigned restore(void *p) {
    return *(unsigned *)p;
}
unsigned roundtrip(unsigned x) {
    return restore(&x);
}
unsigned invalid(float x) {
    return restore(&x);
}
unsigned aliasPair(unsigned *a, unsigned *b) {
    if (!a || !b)
        return 0;
    *a = 7;
    *b = 11;
    return *a;
}
struct List {
    unsigned value;
    struct List *next;
};
unsigned hop(struct List *p) {
    if (!p || !p->next)
        return 0;
    return p->next->value;
}
unsigned same(struct List *p, struct List *q) {
    if (!p || !q)
        return 0;
    p->value = 5;
    q->value = 9;
    return p->value;
}
unsigned twice_hop(struct List *p) {
    return p->next->next->value;
}
