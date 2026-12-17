static int setting;
static int current(void) {
    return setting;
}
static void set(int x) {
    setting = x;
}
int through_global(int old, int x) {
    set(old);
    set(x);
    return current();
}
int maybe_global(int a, int b, int t) {
    set(a);
    if (t)
        set(b);
    return current();
}
void send_value(int *out, int x) {
    *out = x;
}
void nested_send(int x, int ignored, int *out, int flag) {
    if (flag)
        send_value(out, x);
}
void recursive_send(int x, int *out, int n) {
    if (n > 0)
        recursive_send(x, out, n - 1);
    else
        *out = x;
}
void no_writes(int x) {
    (void)x;
}
void local_only(int x) {
    int a = 0;
    int *p = &a;
    *p = x;
}
struct Record {
    int x;
    int y;
};
void assign_field(struct Record *p, int x, int t) {
    if (t)
        p->y = x;
}
unsigned char *pack(unsigned char *dst, const unsigned short *src) {
    *dst++ = (unsigned char)src[0];
    *dst++ = (unsigned char)src[1];
    return dst;
}
const unsigned char *unpack(unsigned short *dst, const unsigned char *src) {
    dst[0] = *src++;
    dst[1] = *src++;
    return src;
}
int stream_overlap(unsigned char *dst, const unsigned char *src, int x) {
    *dst++ = (unsigned char)x;
    return src[1];
}
int observe(int *dst, int *other, int v) {
    *dst = v;
    return *other;
}
extern void change_state(int *);
int escaped_state(int x) {
    setting = x;
    change_state(&setting);
    return setting;
}
int multiple_exits(int a, int b, int c) {
    if (a && b)
        return c;
    if (!a || c)
        return b;
    return a;
}
