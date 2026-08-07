#include "xair_sym/xair_sym.h"

int main(void) {
    return xair_sym_version_u32() == 0 ? 1 : 0;
}
