/* The pinned archive provides the code, test operands and pass tolerances. */
#include "cmsplugin.c"
#include "fixed_checks.inc"

int upstream_fixed(unsigned n) {
    int passed = 0;
    switch (n) {
#define CASE(index, expression) case index: passed = (expression); break;
#include "operands.inc"
#undef CASE
    default: break;
    }
    return passed;
}

#ifdef NATIVE_REFERENCE
#include <stdio.h>
int main(void) {
    for (unsigned n = 1; n <= 17; ++n) {
        if (upstream_fixed(n) != 1) {
            fprintf(stderr, "Little CMS fixed-point fixture %u failed natively\n", n);
            return 1;
        }
    }
    return 0;
}
#endif
