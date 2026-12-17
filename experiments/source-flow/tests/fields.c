struct Item {
    int value, other;
    struct Item *next;
};
int switched(struct Item *a, struct Item *b) {
    struct Item *p = a;
    int old = p->value;
    p = b;
    return p->value;
}
int frozen(struct Item *a, struct Item *b) {
    struct Item *p = a;
    struct Item *q = p;
    p = b;
    return q->value;
}
int conditional_field(struct Item *a, struct Item *b, int flag) {
    struct Item *p = a;
    int old = p->value;
    if (flag)
        p = b;
    return p->value;
}
int chase(struct Item *a) {
    struct Item *p = a;
    while (p->next)
        p = p->next;
    return p->value;
}
int through_copy(struct Item *a, int x) {
    struct Item *p = a;
    p->value = x;
    return a->value;
}
int from_copy(struct Item *a, int x) {
    struct Item *p = a;
    a->value = x;
    return p->value;
}
void write_field(struct Item *p, int x) {
    p->value = x;
}
int set_field(struct Item *p, int x) {
    write_field(p, x);
    return p->value;
}
int other_field(struct Item *p, int x) {
    write_field(p, x);
    return p->other;
}
int overlap_field(struct Item *p, struct Item *q, int x) {
    p->value = x;
    return q->value;
}
int overlap_call(struct Item *p, struct Item *q, int x) {
    write_field(p, x);
    return q->value;
}
int unrelated(struct Item *p, struct Item *q, int x) {
    p->value = x;
    return q->other;
}
