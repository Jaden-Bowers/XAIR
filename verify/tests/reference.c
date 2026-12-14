#include "sample.c"
#include "xair_verify.h"

unsigned char reference_loop(unsigned char n) {
    return loop(n);
}
xv_result check_c(xair_verify_session *s, const xv_request *r) {
    return xair_verify_check(s, r);
}
