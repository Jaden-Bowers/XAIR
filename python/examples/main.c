#include "lifetime.h"
void *malloc(__SIZE_TYPE__);

void example(int enabled) {
    char *p = malloc(16);
    if (!p) return;
    char *q = p;
    observe(q);
    dispose(p);
    if (enabled) q[0] = 1;
}

struct Record { char name[8]; int flags; };
void fields(void) {
    struct Record r;
    r.name[7] = 0;
    r.name[8] = 0;
}
