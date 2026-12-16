#include "paths.c"
#include "sample.c"
#include "types.c"
#include "contracts.c"
#include "xair_verify.h"
#include <string.h>
int outside(unsigned n) {
    return n != 0;
}
unsigned reference_switch(unsigned key, unsigned initial) {
    unsigned char p[4] = {0, (unsigned char)initial, 0, 0};
    return switch_write(p, key);
}
uint32_t reference_adjust(uint32_t bits) {
    float x;
    memcpy(&x, &bits, sizeof x);
    float y = adjust(x);
    memcpy(&bits, &y, sizeof bits);
    return bits;
}
unsigned reference_alias(unsigned a, unsigned b) {
    unsigned v[2] = {0, 0};
    return aliasPair(a ? &v[a - 1] : 0, b ? &v[b - 1] : 0);
}

unsigned char reference_loop(unsigned char n) {
    return loop(n);
}
xv_result check_c(xair_verify_session *s, const xv_request *r) {
    return xair_verify_check(s, r);
}
