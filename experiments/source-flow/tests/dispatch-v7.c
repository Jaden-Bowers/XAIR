typedef int (*Choice)(int, int);
typedef void (*Writer)(int *, int, int);
static int first(int a, int b) {
    return a;
}
static int second(int a, int b) {
    return b;
}
struct Rule {
    int code;
    Choice run;
};
static const struct Rule rules[] = {{1, first}, {2, second}};
static struct Rule mutable_rules[] = {{1, first}, {2, second}};
int fixed_rule(int a, int b) {
    return rules[1].run(a, b);
}
int dynamic_rule(int a, int b, unsigned index) {
    return (*rules[index & 1].run)(a, b);
}
int copied_rule(int a, int b, unsigned index) {
    Choice f = rules[index & 1].run;
    return f(a, b);
}
int choose_rule(int a, int b, int flag) {
    return (flag ? first : second)(a, b);
}
int deref_rule(int a, int b, int flag) {
    Choice f = first;
    if (flag)
        f = second;
    return (*f)(a, b);
}
static Choice const simple[] = {first, second};
int copied_simple(int a, int b, unsigned index) {
    Choice f = simple[index & 1];
    return f(a, b);
}
int open_rule(int a, int b, unsigned index, Choice f) {
    mutable_rules[1].run = f;
    return mutable_rules[index & 1].run(a, b);
}
static const struct Rule incomplete[] = {{1, first}, {2, 0}};
int incomplete_rule(int a, int b, unsigned index) {
    return incomplete[index & 1].run(a, b);
}
struct Pair {
    Choice first, second;
};
static const struct Pair pair[] = {{first, second}, {second, first}};
int ambiguous_rule(int a, int b, unsigned index) {
    return pair[index & 1].first(a, b);
}
int open_select(int a, int b, int flag, Choice unknown) {
    return (flag ? first : unknown)(a, b);
}
static void set_a(int *out, int a, int b) {
    *out = a;
}
static void set_b(int *out, int a, int b) {
    *out = b;
}
static const Writer writers[] = {set_a, set_b};
int selected_store(int old, int a, int b, unsigned index) {
    writers[index & 1](&old, a, b);
    return old;
}
int selected_branch(int old, int a, int b, int flag) {
    Writer write = set_a;
    if (flag)
        write = set_b;
    write(&old, a, b);
    return old;
}
int two_dispatches(int old, int a, int b, int c, int d, unsigned i, unsigned j) {
    writers[i & 1](&old, a, b);
    writers[j & 1](&old, c, d);
    return old;
}
static void skip(int *out, int a, int b) {
}
static const Writer sometimes[] = {set_a, skip};
int optional_store(int old, int a, int b, unsigned index) {
    sometimes[index & 1](&old, a, b);
    return old;
}
static void set_sum(int *out, int a, int b) {
    *out = a + b;
}
static const Writer four[] = {set_a, set_b, set_sum, skip};
int four_choices(int old, int a, int b, unsigned index) {
    four[index & 3](&old, a, b);
    return old;
}
int branch_after(int a, int b, unsigned i, int c, int d) {
    if (rules[i & 1].run(a, b))
        return c;
    return d;
}
int guarded_choice(int a, int b, int flag) {
    Choice f = 0;
    if (flag)
        f = first;
    if (f == 0)
        return 0;
    return f(a, b);
}
int unguarded_choice(int a, int b, int flag) {
    Choice f = 0;
    if (flag)
        f = first;
    return f(a, b);
}
int partial_check(int a, int b, int flag, int check) {
    Choice f = 0;
    if (flag)
        f = first;
    if (check && f == 0)
        return 0;
    return f(a, b);
}
int changed_after_check(int a, int b, int flag, int reset) {
    Choice f = 0;
    if (flag)
        f = first;
    if (f == 0)
        return 0;
    if (reset)
        f = 0;
    return f(a, b);
}
int cast_through_slot(int a, int b, int flag) {
    Choice f = 0;
    if (flag)
        f = (Choice)second;
    if (0 == f)
        return 0;
    return f(a, b);
}
