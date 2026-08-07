#include "xair/xair_binary.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_size(const char *text, size_t *out) {
    char *end = NULL; unsigned long long value;
    errno = 0; value = strtoull(text, &end, 0);
    if (errno != 0 || end == text || *end != '\0' || value > (unsigned long long)SIZE_MAX) return 0;
    *out = (size_t)value; return 1;
}

int main(int argc, char **argv) {
    xair_binary_image binary; xair_image image; size_t code_size, offset = 0;
    size_t instructions = 0, exact = 0, opaque = 0, control = 0, control_exact = 0;
    uint64_t opaque_addresses[XAIR_LIFT_MAX_OPAQUE_ADDRESSES]; size_t opaque_count = 0;
    xair_status status;
    if (argc != 3 || !parse_size(argv[2], &code_size)) {
        fprintf(stderr, "usage: %s <pe64> <code-size>\n", argv[0]); return 2;
    }
    memset(&binary, 0, sizeof(binary));
    status = xair_binary_load_path(argv[1], &binary);
    if (status != XAIR_OK || binary.format != XAIR_BINARY_FORMAT_PE || binary.arch != XAIR_ARCH_X86_64 ||
        code_size > binary.segment_size) {
        fprintf(stderr, "invalid corpus PE64: %s\n", xair_status_name(status));
        xair_binary_image_destroy(&binary); return 3;
    }
    if (xair_image_init(&image, binary.segment_bytes, binary.segment_size, binary.segment_base) != XAIR_OK) return 4;
    while (offset < code_size) {
        xair_x86_decoded_inst decoded; xair_module *module = NULL; xair_lift_options options; xair_lift_result lift;
        uint64_t address = binary.entry + offset; size_t image_offset;
        if (address < binary.segment_base) return 5;
        image_offset = (size_t)(address - binary.segment_base);
        status = xair_x86_decode_instruction(XAIR_ARCH_X86_64, binary.segment_bytes + image_offset,
            code_size - offset, address, &decoded);
        if (status != XAIR_OK || decoded.length == 0 || decoded.length > code_size - offset) return 6;
        memset(&options, 0, sizeof(options)); options.arch = XAIR_ARCH_X86_64;
        options.address = address; options.max_instructions = 1;
        if (xair_module_create(&module) != XAIR_OK) return 7;
        status = xair_lift_basic_block(module, &image, &options, &lift);
        if (status != XAIR_OK) { xair_module_destroy(module); return 8; }
        ++instructions;
        if (decoded.flow != XAIR_X86_FLOW_NORMAL) ++control;
        if (lift.opaque_instruction_count == 0) {
            ++exact;
            if (decoded.flow != XAIR_X86_FLOW_NORMAL) ++control_exact;
        } else {
            ++opaque;
            if (opaque_count < XAIR_LIFT_MAX_OPAQUE_ADDRESSES) opaque_addresses[opaque_count++] = address;
        }
        xair_module_destroy(module);
        offset += decoded.length;
    }
    printf("{\"instructions\":%llu,\"exact\":%llu,\"opaque\":%llu,",
        (unsigned long long)instructions, (unsigned long long)exact, (unsigned long long)opaque);
    printf("\"control\":%llu,\"control_exact\":%llu,\"exact_percent\":%.4f,\"opaque_addresses\":[",
        (unsigned long long)control, (unsigned long long)control_exact,
        instructions == 0 ? 0.0 : 100.0 * (double)exact / (double)instructions);
    for (offset = 0; offset < opaque_count; ++offset)
        printf("%s%llu", offset == 0 ? "" : ",", (unsigned long long)opaque_addresses[offset]);
    printf("]}\n");
    xair_binary_image_destroy(&binary); return 0;
}
