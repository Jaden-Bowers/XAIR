#include "xair/xair_frontend.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

static void decode_stream(xair_arch arch, const uint8_t *data, size_t size) {
    size_t offset = 0;
    size_t decoded = 0;

    while (offset < size && decoded < 4096u) {
        xair_x86_decoded_inst instruction;
        xair_status status = xair_x86_decode_instruction(
            arch, data + offset, size - offset, (uint64_t)offset, &instruction);

        if (status == XAIR_OK) {
            if (instruction.length == 0 || instruction.length > 15u ||
                (size_t)instruction.length > size - offset) {
                abort();
            }
            offset += instruction.length;
        } else {
            ++offset;
        }
        ++decoded;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    decode_stream(XAIR_ARCH_X86_64, data, size);
    decode_stream(XAIR_ARCH_X86_32, data, size);
    return 0;
}
