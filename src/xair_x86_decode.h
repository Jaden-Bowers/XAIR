#ifndef XAIR_X86_DECODE_H
#define XAIR_X86_DECODE_H

#include "xair/xair_frontend.h"

#define XAIR_X86_DECODE_MAX_OPERANDS XAIR_X86_MAX_OPERANDS

/*
 * Zydis-inspired bootstrap decoder boundary.
 *
 * This private API mirrors the public concept of a decoded instruction with typed operands, but
 * contains original XAIR subset logic only. It does not vendor Zydis source or generated tables.
 * Zydis is MIT licensed by Florian Bernd, Joel Hoener, and contributors.
 */

struct xair_x86_decoder_backend {
    const char *name;
    xair_status (*decode32)(
        const uint8_t *bytes,
        size_t size,
        xair_x86_decoded_inst *out_inst);
    xair_status (*decode64)(
        const uint8_t *bytes,
        size_t size,
        xair_x86_decoded_inst *out_inst);
};

xair_status xair_x86_decode32(
    const uint8_t *bytes,
    size_t size,
    xair_x86_decoded_inst *out_inst);

xair_status xair_x86_decode64(
    const uint8_t *bytes,
    size_t size,
    xair_x86_decoded_inst *out_inst);

const xair_x86_decoder_backend *xair_x86_stub_decoder(void);

#endif
