typedef int (*Choice)(int, int);
static int first_value(int a, int b) {
    return a;
}
static int last_value(int a, int b) {
    return b;
}
Choice choice = first_value;
Choice const fixed_choice = last_value;
int fixed_call(int a, int b) {
    return fixed_choice(a, b);
}
int reassigned(int a, int b) {
    choice = last_value;
    return choice(a, b);
}
int configured(Choice f, int a, int b) {
    choice = f;
    return choice(a, b);
}
int open_call(int a, int b) {
    return choice(a, b);
}
int conditional_choice(int a, int b, int flag) {
    if (flag)
        choice = last_value;
    return choice(a, b);
}
extern void reset(void);
int interrupted(int a, int b) {
    choice = last_value;
    reset();
    return choice(a, b);
}
int state;
int store_global(int x) {
    state = x;
    return state;
}
int overwrite_global(int a, int b) {
    state = a;
    state = b;
    return state;
}
int branch_global(int a, int b, int c) {
    state = a;
    if (c)
        state = b;
    return state;
}
const int rates[] = {2, 7, 4};
int rate(unsigned i) {
    return rates[i];
}
void set_value(int *p, int x) {
    *p = x;
}
int read_value(const int *p) {
    return *p;
}
int *same_pointer(int *p) {
    return p;
}
