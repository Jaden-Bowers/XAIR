typedef int (*Dispatch)(int, int, int);
static int left(int a, int b, int c) {
    return a;
}
static int right(int a, int b, int c) {
    return b;
}
static Dispatch const table[] = {left, right};
static Dispatch mutable_table[] = {left, right};
int table_fixed(int a, int b, int c) {
    return table[1](a, b, c);
}
int table_lookup(int a, int b, int c, unsigned i) {
    return table[i & 1](a, b, c);
}
int table_open(int a, int b, int c, unsigned i, Dispatch f) {
    mutable_table[1] = f;
    return mutable_table[i & 1](a, b, c);
}
int branch(int a, int b, int unused, int flag) {
    Dispatch f;
    if (flag)
        f = left;
    else
        f = right;
    return f(a, b, unused);
}
int loop(int a, int b, int unused, int count) {
    Dispatch f = left;
    while (count-- > 0)
        f = right;
    return f(a, b, unused);
}
int snapshot(int a, int b, int unused) {
    Dispatch f = left;
    Dispatch save = f;
    f = right;
    return save(a, b, unused);
}
int open_arm(int a, int b, int c, Dispatch incoming, int flag) {
    Dispatch f = left;
    if (flag)
        f = incoming;
    return f(a, b, c);
}
static Dispatch current;
int after_math(int a, int b, int c) {
    current = right;
    int next = b + 2;
    return current(a, next, c);
}
int overwrite(int *p, int *q, int x, int y) {
    *q = x;
    *p = y;
    return *p;
}
int maybe_write(int *p, int *q, int x, int flag) {
    if (flag)
        *p = x;
    return *q;
}
int two_writes(int *p, int *q, int *r, int x, int y) {
    *p = x;
    *q = y;
    return *r;
}
int delayed(int *p, int *q, int x) {
    int old = *q;
    *p = x;
    return old;
}
int memory_loop(int *p, int *q, int x, int count) {
    int result = 0;
    while (count-- > 0) {
        result = *q;
        *p = x;
    }
    return result;
}
struct Sample {
    int first;
    int second;
};
int disjoint(struct Sample *p, struct Sample *q, int x) {
    p->first = x;
    return q->second;
}
int volatile_alias(volatile int *p, volatile int *q, int x) {
    *p = x;
    return *q;
}
extern void *malloc(unsigned long);
extern void *memmove(void *, const void *, unsigned long);
unsigned move_tail(char *dst, const char *src, unsigned index, unsigned len) {
    memmove(dst, &src[index], len);
    return index;
}
static int counter;
static struct Sample slots[8];
int separate_global(int x) {
    slots[counter].first = x;
    return counter++;
}
void *allocate(unsigned long n) {
    return malloc(n);
}
