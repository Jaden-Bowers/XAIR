#include "xair/xair_binary.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

static void exercise(uint8_t *bytes, size_t size) {
    size_t i;
    for (i = 0; i < 4096u; ++i) {
        size_t offset = i % size;
        uint8_t saved = bytes[offset];
        xair_binary_view view;
        xair_status status;
        bytes[offset] ^= (uint8_t)(i * 37u + 11u);
        status = xair_binary_view_load_bytes(bytes, size, &view);
        if (status == XAIR_OK) xair_binary_view_destroy(&view);
        bytes[offset] = saved;
    }
}

int main(void) {
    uint8_t pe[512];
    uint8_t elf32[128];
    uint8_t elf64[128];
    memset(pe, 0, sizeof(pe));
    pe[0] = 'M'; pe[1] = 'Z'; pe[0x3c] = 0x40; memcpy(pe + 0x40, "PE\0\0", 4u);
    memset(elf32, 0, sizeof(elf32));
    elf32[0] = 0x7f; elf32[1] = 'E'; elf32[2] = 'L'; elf32[3] = 'F'; elf32[4] = 1; elf32[5] = 1;
    memset(elf64, 0, sizeof(elf64));
    elf64[0] = 0x7f; elf64[1] = 'E'; elf64[2] = 'L'; elf64[3] = 'F'; elf64[4] = 2; elf64[5] = 1;
    exercise(pe, sizeof(pe));
    exercise(elf32, sizeof(elf32));
    exercise(elf64, sizeof(elf64));
    assert(xair_binary_view_load_bytes(NULL, 1u, NULL) == XAIR_ERR_BAD_ARG);
    return 0;
}
