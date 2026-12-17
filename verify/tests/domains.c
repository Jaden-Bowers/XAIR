extern void log_event(int, ...);
extern void free(void *);
extern void *memset(void *, int, __SIZE_TYPE__);
unsigned pair_sum(unsigned a, unsigned b) { return a + b; }
unsigned visit_states(unsigned n) {
    unsigned total = 0;
    while (n > 0) {
    point:
        total += n;
        --n;
    }
    return total;
}
extern int missing_test(void);
void guarded_update(int *p, int flag) {
    if (flag && missing_test())
        return;
    *p = 42;
}
static void step(int *p) { ++*p; }
void apply_steps(int *p, unsigned n) {
    while (n--)
        step(p);
}
void maybe_release(int *p, int flag) {
    if (flag) free(p);
}
static void dispose_local(int **x) { free(*x); }
void via_cleanup(int *p) {
    int *local __attribute__((cleanup(dispose_local))) = p;
}
unsigned observe(unsigned n) {
    log_event(1, n);
    return n;
}
unsigned notify(unsigned n, void (*callback)(unsigned)) {
    callback(n);
    return n;
}
static const double fractions[] = {0.25, 0.5, 0.75};
int fraction(unsigned i) { return fractions[i] == 0.5; }
static const char *const words[] = {"blue", "gold", 0};
int initial(unsigned i) { return words[i][0]; }
struct Node { struct Node *next; };
struct List { struct Node *head; };
void release_ring(struct List *list) {
    struct Node *head = list->head;
    if (head->next != head && head->next->next == head)
        free(head->next);
}
void release_child(struct Node *p) { free(p->next); }
struct Item { unsigned value; };
unsigned set_index(struct Item *p, unsigned i) {
    p[i].value = 42;
    return p->value;
}
unsigned read_wiped(struct Item *p) {
    memset(p, -1, sizeof(*p));
    return p->value;
}
void wipe_node(struct Node *p) {
    if (p) {
        (void)p->next;
        memset(p, -1, sizeof(*p));
        free(p);
    }
}
unsigned chain(struct Node *p, unsigned length) {
    if (p)
        return chain(p->next, length + 1u);
    return length;
}
unsigned fetch(void *raw) {
    unsigned *p = raw;
    return *p;
}
unsigned forwarded(void *raw) { return fetch(raw); }
void release(void *p) { free(p); }
unsigned nested_link(struct Node *p) { return p->next->next == 0; }
static void accumulate(unsigned *p, unsigned n) {
    if (n) {
        accumulate(p, n - 1);
        *p += 3u;
    }
}
unsigned accumulated(unsigned *p, unsigned n) {
    accumulate(p, n);
    return *p;
}
