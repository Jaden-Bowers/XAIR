#include "xair/xair_binary.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    xair_binary_load_options options;
    xair_binary_view view;
    xair_status status;
    if (size < 4u || data[0] != 0x7fu || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return 0;
    xair_binary_load_options_init(&options);
    options.analysis.max_bytes = 16u * 1024u * 1024u;
    options.analysis.max_memory = 32u * 1024u * 1024u;
    options.analysis.max_segments = 4096u;
    options.analysis.max_symbols = 100000u;
    options.max_metadata_records = 200000u;
    options.max_directory_entries = 100000u;
    options.max_string_bytes = 65536u;
    status = xair_binary_view_load_bytes_ex(data, size, &options, &view, NULL, NULL);
    if (status == XAIR_OK) xair_binary_view_destroy(&view);
    return 0;
}
