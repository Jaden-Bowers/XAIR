#include "xair_cfg_internal.h"

#include <string.h>

static xair_status read_u8(const xair_binary_view *binary, uint64_t va, size_t offset, uint8_t *out_value) {
    return xair_binary_view_read(binary, va + (uint64_t)offset, out_value, 1u);
}

static xair_status read_le32_at(const xair_binary_view *binary, uint64_t va, size_t offset, uint32_t *out_value) {
    uint8_t bytes[4];
    xair_status status;

    status = xair_binary_view_read(binary, va + (uint64_t)offset, bytes, sizeof(bytes));
    if (status != XAIR_OK) {
        return status;
    }
    *out_value = ((uint32_t)bytes[0]) |
        ((uint32_t)bytes[1] << 8u) |
        ((uint32_t)bytes[2] << 16u) |
        ((uint32_t)bytes[3] << 24u);
    return XAIR_OK;
}

static int is_legacy_prefix(uint8_t byte) {
    switch (byte) {
    case 0x26u:
    case 0x2eu:
    case 0x36u:
    case 0x3eu:
    case 0x64u:
    case 0x65u:
    case 0x66u:
    case 0x67u:
    case 0xf0u:
    case 0xf2u:
    case 0xf3u:
        return 1;
    default:
        return 0;
    }
}

static uint64_t add_rel(uint64_t base, int64_t rel) {
    if (rel < 0) {
        return base - (uint64_t)(-rel);
    }
    return base + (uint64_t)rel;
}

static int64_t sx8(uint8_t value) {
    return (int64_t)(int8_t)value;
}

static int64_t sx32(uint32_t value) {
    return (int64_t)(int32_t)value;
}

static xair_status decode_modrm_size(
    const xair_binary_view *binary,
    xair_arch arch,
    uint64_t va,
    size_t offset,
    size_t *out_next,
    uint8_t *out_modrm) {
    uint8_t modrm;
    uint8_t mod;
    uint8_t rm;

    if (read_u8(binary, va, offset, &modrm) != XAIR_OK) {
        return XAIR_ERR_RANGE;
    }
    ++offset;
    mod = (uint8_t)(modrm >> 6u);
    rm = (uint8_t)(modrm & 7u);
    if (mod != 3u && rm == 4u) {
        uint8_t sib;
        uint8_t base;

        if (read_u8(binary, va, offset, &sib) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        ++offset;
        base = (uint8_t)(sib & 7u);
        if (mod == 0u && base == 5u) {
            offset += 4u;
        }
    } else if (mod != 3u && mod == 0u && rm == 5u) {
        offset += 4u;
    }
    if (mod == 1u) {
        offset += 1u;
    } else if (mod == 2u) {
        offset += 4u;
    }
    (void)arch;
    *out_next = offset;
    *out_modrm = modrm;
    return XAIR_OK;
}

static void set_decoded(
    xair_cfg_decoded_inst *out_inst,
    xair_cfg_decode_kind kind,
    size_t length,
    uint64_t va,
    int64_t rel,
    uint8_t opcode) {
    memset(out_inst, 0, sizeof(*out_inst));
    out_inst->kind = kind;
    out_inst->length = length;
    out_inst->fallthrough = va + (uint64_t)length;
    out_inst->target = add_rel(out_inst->fallthrough, rel);
    out_inst->opcode = opcode;
}

xair_status xair_cfg_decode_fast_x86(
    const xair_binary_view *binary,
    xair_arch arch,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst) {
    size_t offset = 0;
    size_t opcode_offset;
    uint8_t opcode;
    uint8_t rex = 0;

    if (binary == NULL || out_inst == NULL || (arch != XAIR_ARCH_X86_64 && arch != XAIR_ARCH_X86_32)) {
        return XAIR_ERR_BAD_ARG;
    }
    if (read_u8(binary, va, offset, &opcode) != XAIR_OK) {
        return XAIR_ERR_RANGE;
    }
    while (is_legacy_prefix(opcode)) {
        ++offset;
        if (read_u8(binary, va, offset, &opcode) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    while (arch == XAIR_ARCH_X86_64 && opcode >= 0x40u && opcode <= 0x4fu) {
        rex = opcode;
        ++offset;
        if (read_u8(binary, va, offset, &opcode) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    opcode_offset = offset;

    if (opcode == 0x90u) {
        set_decoded(out_inst, XAIR_CFG_DECODE_NORMAL, opcode_offset + 1u, va, 0, opcode);
        return XAIR_OK;
    }
    if (opcode == 0xccu || opcode == 0xf4u) {
        set_decoded(out_inst, XAIR_CFG_DECODE_TRAP, opcode_offset + 1u, va, 0, opcode);
        return XAIR_OK;
    }
    if (opcode == 0xc3u) {
        set_decoded(out_inst, XAIR_CFG_DECODE_RETURN, opcode_offset + 1u, va, 0, opcode);
        return XAIR_OK;
    }
    if (opcode == 0xc2u) {
        set_decoded(out_inst, XAIR_CFG_DECODE_RETURN, opcode_offset + 3u, va, 0, opcode);
        return XAIR_OK;
    }
    if (opcode == 0xebu) {
        uint8_t rel;

        if (read_u8(binary, va, opcode_offset + 1u, &rel) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        set_decoded(out_inst, XAIR_CFG_DECODE_DIRECT_JUMP, opcode_offset + 2u, va, sx8(rel), opcode);
        return XAIR_OK;
    }
    if (opcode == 0xe9u || opcode == 0xe8u) {
        uint32_t rel;
        xair_cfg_decode_kind kind = opcode == 0xe8u ? XAIR_CFG_DECODE_DIRECT_CALL : XAIR_CFG_DECODE_DIRECT_JUMP;

        if (read_le32_at(binary, va, opcode_offset + 1u, &rel) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        set_decoded(out_inst, kind, opcode_offset + 5u, va, sx32(rel), opcode);
        return XAIR_OK;
    }
    if (opcode == 0x74u || opcode == 0x75u) {
        uint8_t rel;

        if (read_u8(binary, va, opcode_offset + 1u, &rel) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        set_decoded(out_inst, XAIR_CFG_DECODE_DIRECT_CBRANCH, opcode_offset + 2u, va, sx8(rel), opcode);
        return XAIR_OK;
    }
    if (opcode == 0x0fu) {
        uint8_t op2;

        if (read_u8(binary, va, opcode_offset + 1u, &op2) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        if (op2 == 0x84u || op2 == 0x85u) {
            uint32_t rel;

            if (read_le32_at(binary, va, opcode_offset + 2u, &rel) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            set_decoded(out_inst, XAIR_CFG_DECODE_DIRECT_CBRANCH, opcode_offset + 6u, va, sx32(rel), opcode);
            return XAIR_OK;
        }
        if (op2 == 0x1eu) {
            uint8_t op3;

            if (read_u8(binary, va, opcode_offset + 2u, &op3) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            if (op3 == 0xfau) {
                set_decoded(out_inst, XAIR_CFG_DECODE_NORMAL, opcode_offset + 3u, va, 0, opcode);
                return XAIR_OK;
            }
        }
        if (op2 == 0x0bu) {
            set_decoded(out_inst, XAIR_CFG_DECODE_UNSUPPORTED, opcode_offset + 2u, va, 0, opcode);
            return XAIR_OK;
        }
    }
    if (opcode >= 0x50u && opcode <= 0x5fu) {
        set_decoded(out_inst, XAIR_CFG_DECODE_NORMAL, opcode_offset + 1u, va, 0, opcode);
        return XAIR_OK;
    }
    if (opcode >= 0xb8u && opcode <= 0xbfu) {
        size_t imm_size = arch == XAIR_ARCH_X86_64 && (rex & 8u) != 0 ? 8u : 4u;

        set_decoded(out_inst, XAIR_CFG_DECODE_NORMAL, opcode_offset + 1u + imm_size, va, 0, opcode);
        return XAIR_OK;
    }
    switch (opcode) {
    case 0x01u:
    case 0x03u:
    case 0x09u:
    case 0x0bu:
    case 0x21u:
    case 0x23u:
    case 0x29u:
    case 0x2bu:
    case 0x31u:
    case 0x33u:
    case 0x39u:
    case 0x3bu:
    case 0x85u:
    case 0x89u:
    case 0x8bu:
    case 0x8du: {
        uint8_t modrm;
        size_t next;

        if (decode_modrm_size(binary, arch, va, opcode_offset + 1u, &next, &modrm) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        (void)modrm;
        set_decoded(out_inst, XAIR_CFG_DECODE_NORMAL, next, va, 0, opcode);
        return XAIR_OK;
    }
    case 0x81u:
    case 0x83u: {
        uint8_t modrm;
        size_t next;

        if (decode_modrm_size(binary, arch, va, opcode_offset + 1u, &next, &modrm) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        next += opcode == 0x81u ? 4u : 1u;
        set_decoded(out_inst, XAIR_CFG_DECODE_NORMAL, next, va, 0, opcode);
        return XAIR_OK;
    }
    case 0xffu: {
        uint8_t modrm;
        uint8_t group;
        size_t next;

        if (decode_modrm_size(binary, arch, va, opcode_offset + 1u, &next, &modrm) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        group = (uint8_t)((modrm >> 3u) & 7u);
        if (group == 2u) {
            set_decoded(out_inst, XAIR_CFG_DECODE_INDIRECT_CALL, next, va, 0, opcode);
            return XAIR_OK;
        }
        if (group == 4u) {
            set_decoded(out_inst, XAIR_CFG_DECODE_INDIRECT_JUMP, next, va, 0, opcode);
            return XAIR_OK;
        }
        set_decoded(out_inst, XAIR_CFG_DECODE_NORMAL, next, va, 0, opcode);
        return XAIR_OK;
    }
    default:
        set_decoded(out_inst, XAIR_CFG_DECODE_UNSUPPORTED, opcode_offset + 1u, va, 0, opcode);
        return XAIR_OK;
    }
}
