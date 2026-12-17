extern void set_value(int *, int);
extern int read_value(const int *);
extern int *same_pointer(int *);
void forward(int x, int *p) {
    set_value(p, x);
}
void forward_again(int *p, int x) {
    forward(x, p);
}
int via_formal(int *p, int x) {
    forward_again(p, x);
    return *p;
}
int via_local(int a, int b) {
    forward(b, &a);
    return a;
}
int via_alias(int *p, int x) {
    int *q = p;
    set_value(q, x);
    return *p;
}
int via_reader(int *p, int x) {
    set_value(p, x);
    return read_value(p);
}
int via_store(int *p, int x) {
    *p = x;
    return read_value(p);
}
int *unchanged_pointer(int *p, int x) {
    set_value(p, x);
    return same_pointer(p);
}
int conditional_set(int *p, int x, int flag) {
    if (flag)
        set_value(p, x);
    return *p;
}
int weak_set(int *p, int *q, int x) {
    set_value(p, x);
    return *q;
}
extern char *strncpy(char *, const char *, unsigned long);
extern void *memcpy(void *, const void *, unsigned long);
int copy_part(char *p, const char *q) {
    strncpy(p, q, 2);
    return p[1];
}
int zero_copy(char *p, const char *q) {
    memcpy(p, q, 0);
    return *p;
}
