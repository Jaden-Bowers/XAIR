struct Record {
    int first;
    int second;
};
static int current;
static int sibling;
static void publish(int x) {
    sibling = x;
}
static void set(int *out, int x) {
    *out = x;
}
int different_global(int x) {
    int *probe = &current;
    publish(x);
    return *probe;
}
int possible_global(int *out, int x) {
    int *probe = &current;
    set(out, x);
    return *probe;
}
int direct_global(int *out, int x) {
    set(out, x);
    return current++;
}
int address_global(int x) {
    set(&current, x);
    return current++;
}
int different_argument(int x) {
    set(&sibling, x);
    return current++;
}
int branch_sibling(struct Record *p, struct Record *q, int x, int cond) {
    if (cond)
        p->first = x;
    return q->second;
}
int branch_overlap(struct Record *p, struct Record *q, int x, int cond) {
    if (cond)
        p->first = x;
    return q->first;
}
int mixed(struct Record *p, struct Record *q, int x, int y) {
    p->first = x;
    q->second = y;
    return p->second;
}
int array_branch(int x, int y, int cond) {
    int a[2];
    a[0] = x;
    if (cond)
        a[1] = y;
    return a[0];
}
int address_branch(int x, int y, int cond) {
    int *out = &sibling;
    if (cond)
        out = &current;
    *out = x;
    sibling = y;
    return current++;
}
int address_local(int x) {
    int *out = &sibling;
    *out = x;
    return current++;
}
static void forward(int *out, int x) {
    set(out, x);
}
int forward_other(int x) {
    forward(&sibling, x);
    return current++;
}
int forward_same(int x) {
    forward(&current, x);
    return current++;
}
int array_overlap(int x, int y, int cond) {
    int a[2];
    a[0] = x;
    if (cond)
        a[0] = y;
    return a[0];
}
