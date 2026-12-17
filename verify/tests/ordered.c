extern unsigned unresolved(unsigned);
static unsigned early(unsigned key) {
    if (key)
        return unresolved(key);
    return 42;
}
unsigned forwarded_early(unsigned key) { return early(key); }
static unsigned offset(unsigned x) { return x + 5u; }
unsigned guarded_arm(unsigned key) {
    return key ? unresolved(key) : 42u;
}
unsigned composite(unsigned x) {
    return 2u * offset(x) + (x + 2u);
}
struct Box { unsigned *value; };
static void *identity(void *p) { return p; }
unsigned install(struct Box *box, unsigned *p) {
    box->value = (unsigned *)identity(p);
    return *box->value;
}
unsigned cast_read(const unsigned char *p) {
    char *view = (char *)p;
    return *view;
}
unsigned cast_write(const unsigned char *p) {
    char *view = (char *)p;
    *view = 0;
    return *view;
}
static unsigned change(unsigned *p) { return ++*p; }
unsigned ambiguous(unsigned x) {
    return change(&x) + (x + 2u);
}
static unsigned maybe_log(unsigned flag, ...) {
    if (!flag) return 42;
    __builtin_va_list values;
    __builtin_va_start(values, flag);
    unsigned x = __builtin_va_arg(values, unsigned);
    __builtin_va_end(values);
    return x;
}
unsigned variadic_branch(unsigned flag) { return maybe_log(flag, 42u); }
extern unsigned *current_value;
extern void (*publish)(unsigned);
static void assign_current(unsigned *p) { current_value = p; }
unsigned round_trip(unsigned *p) {
    assign_current(p);
    return *current_value;
}
unsigned conditional_publish(unsigned n) {
    if (publish) publish(n);
    return n;
}
