#include "xair/xair.h"

#include <stdio.h>

int main(int argc, char **argv) {
    xair_module *module = NULL;
    xair_blob blob;
    xair_block_id entry;
    xair_value_id value;
    FILE *file = NULL;
    xair_status status;
    int exit_code = 1;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <output-seed>\n", argv[0]);
        return 2;
    }
    blob.data = NULL;
    blob.size = 0;
    status = xair_module_create(&module);
    if (status != XAIR_OK) goto done;
    status = xair_module_set_target(module, "x86_64", "win64");
    if (status != XAIR_OK) goto done;
    status = xair_block_create(module, "entry", &entry);
    if (status != XAIR_OK) goto done;
    status = xair_build_const_u64(module, entry, xair_type_i(64), UINT64_C(0x123456789abcdef0), "seed", &value);
    if (status != XAIR_OK) goto done;
    status = xair_set_return(module, entry, &value, 1u);
    if (status != XAIR_OK) goto done;
    status = xair_module_serialize(module, &blob);
    if (status != XAIR_OK) goto done;
    file = fopen(argv[1], "wb");
    if (file == NULL) goto done;
    if (fwrite(blob.data, 1u, blob.size, file) != blob.size) goto done;
    exit_code = 0;

done:
    if (file != NULL) fclose(file);
    xair_blob_destroy(&blob);
    xair_module_destroy(module);
    return exit_code;
}
