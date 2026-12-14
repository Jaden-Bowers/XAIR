#include <string.h>
unsigned branch_write(unsigned char *p, unsigned key) {
    if (key == 999)
        p[2] = 42;
    else
        p[2] = 7;
    return p[2];
}
unsigned switch_write(unsigned char *p, unsigned k) {
    switch (k) {
    case 0:
    case 1:
        p[1] = 10;
        break;
    case 2:
        p[1] = 19;
    default:
        p[1] += 1;
    }
    return p[1];
}
unsigned switch_loop(unsigned n) {
    unsigned y = 0;
    for (unsigned j = 0; j < n; j++) {
        switch (j) {
        case 0:
            continue;
        case 2:
            break;
        default:
            y += 2;
        }
        y++;
    }
    return y;
}
unsigned char *identity(unsigned char *p) {
    return p;
}
unsigned char *inside(unsigned char *p) {
    return p + 1;
}
unsigned at(unsigned char *p, unsigned i) {
    return p[i];
}
unsigned advance_buffer(unsigned char *p) {
    p++;
    p += 1;
    return *p;
}
unsigned load_void(unsigned x) {
    void *ptr = &x;
    return *(unsigned char *)ptr;
}
unsigned copy_overlap(unsigned char *p) {
    memmove(p + 1, p, 3);
    return p[3];
}
unsigned fill(unsigned char *p) {
    memset(p, 42, 4);
    return p[3];
}
unsigned copy_bad(unsigned char *p) {
    memcpy(p + 1, p, 3);
    return p[3];
}
unsigned length(char *p) {
    return strlen(p);
}
extern int outside(unsigned);
unsigned from_handle(void *p) {
    return *(unsigned *)p;
}
unsigned assert_arm(unsigned n) {
    n ? (void)0 : (void)outside(n);
    return 42;
}
int guarded(unsigned n) {
    if (!n)
        return 42;
    outside(n);
    return 7;
}
int external_branch(unsigned n) {
    if (n)
        outside(n);
    return 42;
}
