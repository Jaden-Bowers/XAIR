#include "xair/xair.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    xair_module *module = NULL;
    xair_error error;
    xair_canonicalize_stats stats;

    if (xair_module_deserialize(data, size, &module, &error) == XAIR_OK &&
        xair_verify_module(module, &error) == XAIR_OK) {
        (void)xair_canonicalize_module(module, &stats, &error);
        (void)xair_verify_module(module, &error);
    }
    xair_module_destroy(module);
    return 0;
}
