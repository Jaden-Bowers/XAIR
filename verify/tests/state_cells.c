struct Inner { unsigned n; };
struct Outer { struct Inner part; };
struct Link { struct Inner *target; };
static unsigned value(void) { return 42; }
static unsigned clear_target(struct Link *p) { p->target = 0; return 42; }
void indirect_store(struct Link *p) { p->target->n = value(); }
void rebound_store(struct Link *p) { p->target->n = clear_target(p); }
extern struct Outer shared;
extern struct Inner independent;
static unsigned separate(const struct Inner *a, const struct Inner *b) { return a != b; }
unsigned independent_field(struct Outer *p) { return separate(&p->part, &independent); }
extern unsigned counters[3];
extern double weight;
unsigned ordered_bytes(unsigned char *p) { return p < p + 1; }
unsigned null_cast(struct Inner *p) { return (struct Outer *)p == 0; }
static unsigned distinct(const char *a, const char *b) { return a != b; }
unsigned literal_names(unsigned n) { return n + distinct("left", "right"); }
static unsigned *take(unsigned **p) { return *p; }
unsigned assignment_test(unsigned **p) {
    unsigned *selected;
    unsigned result = 0;
    if ((selected = take(p)) != (void *)0) result = *selected;
    return result;
}
static void update(struct Inner *p) { p->n = 42; }
unsigned nested(struct Outer *o) { update(&o->part); return o->part.n; }
void nested_only(struct Outer *o) { update(&o->part); }
unsigned shared_field(void) { update(&shared.part); return shared.part.n; }
unsigned shared_alias(void) {
    struct Outer *p = &shared;
    p->part.n = 42;
    return shared.part.n;
}
static void advance(unsigned *p) { p[2] += 1; }
unsigned global_table(void) { advance(counters); return counters[2]; }
unsigned global_float(void) { weight = 42.0; return (unsigned)weight; }
struct PairOfRecords { struct Inner a, b; };
static void clear(struct Inner *p) { __builtin_memset(p, 0, sizeof(*p)); }
unsigned partial_clear(struct PairOfRecords *p) {
    clear(&p->a);
    return p->a.n + p->b.n;
}
unsigned reset_shared(void) {
    clear(&shared.part);
    return shared.part.n;
}
unsigned chained(unsigned n) {
    unsigned first, second;
    first = second = n;
    return first + second;
}
