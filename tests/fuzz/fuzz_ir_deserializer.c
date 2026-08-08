#include "xair/xair.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    xair_module *module = NULL;
    xair_error error;

    (void)xair_module_deserialize(data, size, &module, &error);
    xair_module_destroy(module);
    return 0;
}
