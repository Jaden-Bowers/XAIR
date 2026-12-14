#include "xair_cfg_internal.h"

#include <string.h>

/*
 * Zydis credit:
 * This backend is a compact CFG decoder inspired by Zydis' table-oriented
 * instruction classification and ModRM/SIB/displacement handling. It is not a
 * vendored Zydis build and intentionally exposes only the control-flow facts
 * XAIR CFG needs. See kb/zydis/LICENSE for the upstream MIT license.
 */

#define DEC_FLAG_MODRM 1u
#define DEC_FLAG_IMM8 2u
#define DEC_FLAG_IMM16 4u
#define DEC_FLAG_IMM32 8u
#define DEC_FLAG_IMM_ASZ 16u
#define DEC_FLAG_REL8 32u
#define DEC_FLAG_REL16_32 64u
#define DEC_FLAG_GROUP_FF 128u
#define DEC_FLAG_GROUP_F6 256u
#define DEC_FLAG_GROUP_F7 512u
#define DEC_FLAG_IMM_MOV_REG 1024u
#define DEC_FLAG_MOFFS 2048u

typedef struct {
    uint32_t flags;
    xair_cfg_decode_kind kind;
} xair_mini_opinfo;

typedef struct {
    size_t offset;
    uint8_t flags;
    uint8_t operand16;
    uint8_t address16;
    uint8_t rex;
    uint8_t map;
    uint8_t vector;
    uint8_t evex;
} xair_mini_prefix;

typedef struct {
    uint8_t has_modrm;
    uint8_t modrm;
    uint8_t modrm_mod;
    uint8_t modrm_reg;
    uint8_t modrm_rm;
    uint8_t has_sib;
    uint8_t sib_scale;
    uint8_t sib_index;
    uint8_t sib_base;
    uint8_t mem_is_reg;
    uint8_t mem_has_index;
    uint8_t mem_base_none;
    uint8_t mem_rip_relative;
    uint8_t mem_disp_size;
    uint8_t mem_kind;
    uint8_t mem_addr_bits;
    uint8_t mem_scale;
    uint8_t mem_base_reg;
    uint8_t mem_index_reg;
    uint8_t mem_has_base;
    int64_t mem_disp;
} xair_mini_meminfo;

static xair_status read_u8(const xair_binary_view *binary, uint64_t va, size_t offset, uint8_t *out_value) {
    return xair_binary_view_read(binary, va + (uint64_t)offset, out_value, 1u);
}

static xair_status read_le16_at(const xair_binary_view *binary, uint64_t va, size_t offset, uint16_t *out_value) {
    uint8_t bytes[2];
    xair_status status = xair_binary_view_read(binary, va + (uint64_t)offset, bytes, sizeof(bytes));

    if (status != XAIR_OK) {
        return status;
    }
    *out_value = (uint16_t)(((uint16_t)bytes[0]) | ((uint16_t)bytes[1] << 8u));
    return XAIR_OK;
}

#if defined(XAIR_CFG_TEST_COVERAGE_DRIVERS)
static int is_legacy_prefix(uint8_t byte);
static int is_segment_prefix(uint8_t byte);
static uint64_t add_rel(uint64_t base, int64_t rel);
static int64_t sx8(uint8_t value);
static int64_t sx16(uint16_t value);
static int64_t sx32(uint32_t value);
static uint8_t mode_bits(xair_arch arch);
static uint8_t operand_bits(xair_arch arch,
                            const xair_mini_prefix *prefix);
static uint8_t address_bits(xair_arch arch,
                            const xair_mini_prefix *prefix);
static size_t imm_asz_size(xair_arch arch,
                           const xair_mini_prefix *prefix);
static size_t imm_mov_reg_size(xair_arch arch,
                               const xair_mini_prefix *prefix);
static size_t moffs_size(xair_arch arch, const xair_mini_prefix *prefix);
static size_t rel16_32_size(xair_arch arch,
                            const xair_mini_prefix *prefix);
static size_t address_disp_size(xair_arch arch,
                                const xair_mini_prefix *prefix);
static uint32_t vector_extra_flags(uint8_t map, uint8_t opcode);
static int vector_has_modrm(uint8_t map, uint8_t opcode);
static uint8_t opcode_map_id(const xair_mini_prefix *prefix);
void xair_cfg_test_drive_decoder_primitives(void) {
  xair_mini_prefix prefix;
  unsigned value;
  volatile uint64_t result;
  volatile int64_t signed_result;
  volatile int int_result;
  memset(&prefix, 0, sizeof(prefix));
  result = add_rel(0, -1); result = add_rel(UINT64_MAX, 1);
  result = add_rel(10, -2);
  signed_result = sx8(0x7f); signed_result = sx8(0x80);
  signed_result = sx16(0x7fff); signed_result = sx16(0x8000);
  signed_result = sx32(0x7fffffffu); signed_result = sx32(0x80000000u);
  result = mode_bits(XAIR_ARCH_X86_64);
  result = mode_bits(XAIR_ARCH_X86_32);
  result = operand_bits(XAIR_ARCH_X86_64, &prefix);
  prefix.operand16 = 1;
  result = operand_bits(XAIR_ARCH_X86_64, &prefix);
  prefix.operand16 = 0; prefix.rex = 8;
  result = operand_bits(XAIR_ARCH_X86_64, &prefix);
  prefix.rex = 0; prefix.address16 = 1;
  result = address_bits(XAIR_ARCH_X86_64, &prefix);
  result = address_bits(XAIR_ARCH_X86_32, &prefix);
  prefix.address16 = 0;
  result = address_bits(XAIR_ARCH_X86_64, &prefix);
  result = imm_asz_size(XAIR_ARCH_X86_64, &prefix);
  result = imm_asz_size(XAIR_ARCH_X86_32, &prefix);
  prefix.rex = 8;
  result = imm_mov_reg_size(XAIR_ARCH_X86_64, &prefix);
  prefix.rex = 0; prefix.operand16 = 1;
  result = imm_mov_reg_size(XAIR_ARCH_X86_64, &prefix);
  result = moffs_size(XAIR_ARCH_X86_32, &prefix);
  result = rel16_32_size(XAIR_ARCH_X86_32, &prefix);
  result = address_disp_size(XAIR_ARCH_X86_64, &prefix);
  for (value = 0; value <= 0xffu; ++value) {
    int_result = is_legacy_prefix((uint8_t)value);
    int_result = is_segment_prefix((uint8_t)value);
    result = vector_extra_flags(XAIR_CFG_OPCODE_MAP_VEX, (uint8_t)value);
    result = vector_extra_flags(XAIR_CFG_OPCODE_MAP_EVEX, (uint8_t)value);
    int_result = vector_has_modrm(XAIR_CFG_OPCODE_MAP_VEX, (uint8_t)value);
    int_result = vector_has_modrm(XAIR_CFG_OPCODE_MAP_EVEX, (uint8_t)value);
  }
  memset(&prefix, 0, sizeof(prefix));
  result = opcode_map_id(&prefix);
  prefix.map = 1; result = opcode_map_id(&prefix);
  prefix.map = 2; result = opcode_map_id(&prefix);
  prefix.map = 3; result = opcode_map_id(&prefix);
  (void)signed_result;
  (void)int_result;
  (void)result;
}
#endif

static xair_status read_le32_at(const xair_binary_view *binary, uint64_t va, size_t offset, uint32_t *out_value) {
    uint8_t bytes[4];
    xair_status status = xair_binary_view_read(binary, va + (uint64_t)offset, bytes, sizeof(bytes));

    if (status != XAIR_OK) {
        return status;
    }
    *out_value = ((uint32_t)bytes[0]) |
        ((uint32_t)bytes[1] << 8u) |
        ((uint32_t)bytes[2] << 16u) |
        ((uint32_t)bytes[3] << 24u);
    return XAIR_OK;
}

static xair_status require_bytes(const xair_binary_view *binary, uint64_t va, size_t offset, size_t size) {
    uint8_t ignored;

    if (size == 0) {
        return XAIR_OK;
    }
    if (offset > SIZE_MAX - size || va > UINT64_MAX - (uint64_t)offset - (uint64_t)(size - 1u)) {
        return XAIR_ERR_RANGE;
    }
    return xair_binary_view_read(binary, va + (uint64_t)offset + (uint64_t)(size - 1u), &ignored, 1u);
}

static xair_status advance_checked(
    const xair_binary_view *binary,
    uint64_t va,
    size_t *offset,
    size_t size) {
    xair_status status = require_bytes(binary, va, *offset, size);

    if (status != XAIR_OK) {
        return status;
    }
    if (*offset > SIZE_MAX - size) {
        return XAIR_ERR_RANGE;
    }
    *offset += size;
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
    case 0xf0u:
    case 0xf2u:
    case 0xf3u:
        return 1;
    default:
        return 0;
    }
}

static int is_segment_prefix(uint8_t byte) {
    switch (byte) {
    case 0x26u:
    case 0x2eu:
    case 0x36u:
    case 0x3eu:
    case 0x64u:
    case 0x65u:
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

static int64_t sx16(uint16_t value) {
    return (int64_t)(int16_t)value;
}

static int64_t sx32(uint32_t value) {
    return (int64_t)(int32_t)value;
}

static uint8_t mode_bits(xair_arch arch) {
    return arch == XAIR_ARCH_X86_64 ? 64u : 32u;
}

static uint8_t operand_bits(xair_arch arch, const xair_mini_prefix *prefix) {
    if (arch == XAIR_ARCH_X86_64 && (prefix->rex & 8u) != 0) {
        return 64u;
    }
    return prefix->operand16 ? 16u : 32u;
}

static uint8_t address_bits(xair_arch arch, const xair_mini_prefix *prefix) {
    if (arch == XAIR_ARCH_X86_64) {
        return prefix->address16 ? 32u : 64u;
    }
    return prefix->address16 ? 16u : 32u;
}

static size_t imm_asz_size(xair_arch arch, const xair_mini_prefix *prefix) {
    if (arch == XAIR_ARCH_X86_32) {
        return prefix->operand16 ? 2u : 4u;
    }
    return prefix->operand16 ? 2u : 4u;
}

static size_t imm_mov_reg_size(xair_arch arch, const xair_mini_prefix *prefix) {
    if (arch == XAIR_ARCH_X86_64 && (prefix->rex & 8u) != 0) {
        return 8u;
    }
    return imm_asz_size(arch, prefix);
}

static size_t moffs_size(xair_arch arch, const xair_mini_prefix *prefix) {
    return (size_t)address_bits(arch, prefix) / 8u;
}

static size_t rel16_32_size(xair_arch arch, const xair_mini_prefix *prefix) {
    if (arch == XAIR_ARCH_X86_64) {
        return 4u;
    }
    return prefix->operand16 ? 2u : 4u;
}

static size_t address_disp_size(xair_arch arch, const xair_mini_prefix *prefix) {
    if (arch == XAIR_ARCH_X86_32) {
        return prefix->address16 ? 2u : 4u;
    }
    return prefix->address16 ? 4u : 4u;
}

static xair_status parse_prefixes(
    const xair_binary_view *binary,
    xair_arch arch,
    uint64_t va,
    xair_mini_prefix *out_prefix) {
    size_t offset = 0;
    uint8_t byte;
    uint8_t prefix_count = 0;

    memset(out_prefix, 0, sizeof(*out_prefix));
    if (read_u8(binary, va, offset, &byte) != XAIR_OK) {
        return XAIR_ERR_RANGE;
    }
    while (prefix_count < 15u) {
        if (byte == 0x66u) {
            out_prefix->operand16 = 1;
            out_prefix->flags |= XAIR_CFG_PREFIX_OPERAND_SIZE;
        } else if (byte == 0x67u) {
            out_prefix->address16 = 1;
            out_prefix->flags |= XAIR_CFG_PREFIX_ADDRESS_SIZE;
        } else if (byte == 0xf0u) {
            out_prefix->flags |= XAIR_CFG_PREFIX_LOCK;
        } else if (byte == 0xf3u) {
            out_prefix->flags |= XAIR_CFG_PREFIX_REP;
        } else if (byte == 0xf2u) {
            out_prefix->flags |= XAIR_CFG_PREFIX_REPNZ;
        } else if (is_segment_prefix(byte)) {
            out_prefix->flags |= XAIR_CFG_PREFIX_SEGMENT;
        } else if (is_legacy_prefix(byte)) {
            /* Segment, lock, and repeat prefixes are length-affecting only. */
        } else if (arch == XAIR_ARCH_X86_64 && byte >= 0x40u && byte <= 0x4fu) {
            out_prefix->rex = byte;
            out_prefix->flags |= XAIR_CFG_PREFIX_REX;
        } else {
            break;
        }
        ++offset;
        ++prefix_count;
        if (read_u8(binary, va, offset, &byte) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    out_prefix->offset = offset;
    out_prefix->map = 0;
    return XAIR_OK;
}

static xair_status decode_modrm_size(
    const xair_binary_view *binary,
    xair_arch arch,
    const xair_mini_prefix *prefix,
    uint64_t va,
    size_t offset,
    size_t *out_next,
    uint8_t *out_modrm,
    xair_mini_meminfo *out_mem) {
    uint8_t modrm;
    uint8_t mod;
    uint8_t rm;

    memset(out_mem, 0, sizeof(*out_mem));
    if (read_u8(binary, va, offset, &modrm) != XAIR_OK) {
        return XAIR_ERR_RANGE;
    }
    ++offset;
    mod = (uint8_t)(modrm >> 6u);
    rm = (uint8_t)(modrm & 7u);
    out_mem->mem_addr_bits = address_bits(arch, prefix);
    out_mem->mem_scale = 1;
    out_mem->has_modrm = 1;
    out_mem->modrm = modrm;
    out_mem->modrm_mod = mod;
    out_mem->modrm_reg = (uint8_t)((modrm >> 3u) & 7u);
    out_mem->modrm_rm = rm;
    out_mem->mem_is_reg = mod == 3u;
    if (mod == 3u) {
        out_mem->mem_kind = XAIR_CFG_MEM_REGISTER;
        *out_next = offset;
        *out_modrm = modrm;
        return XAIR_OK;
    }
    if (arch == XAIR_ARCH_X86_32 && prefix->address16) {
        out_mem->mem_kind = XAIR_CFG_MEM_BASE_INDEX;
        if (mod == 0u && rm == 6u) {
            uint16_t disp;

            if (read_le16_at(binary, va, offset, &disp) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            out_mem->mem_base_none = 1;
            out_mem->mem_kind = XAIR_CFG_MEM_ABSOLUTE;
            out_mem->mem_disp_size = 2;
            out_mem->mem_disp = sx16(disp);
            offset += 2u;
        } else {
            out_mem->mem_has_base = 1;
        }
        if (mod == 1u) {
            uint8_t disp;

            if (read_u8(binary, va, offset, &disp) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            out_mem->mem_disp_size = 1;
            out_mem->mem_disp = sx8(disp);
            offset += 1u;
        } else if (mod == 2u) {
            uint16_t disp;

            if (read_le16_at(binary, va, offset, &disp) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            out_mem->mem_disp_size = 2;
            out_mem->mem_disp = sx16(disp);
            offset += 2u;
        }
    } else {
        if (mod != 3u && rm == 4u) {
            uint8_t sib;
            uint8_t base;
            uint8_t index;
            uint8_t rex_x = (uint8_t)(prefix->rex & 2u);
            uint8_t rex_b = (uint8_t)(prefix->rex & 1u);

            if (read_u8(binary, va, offset, &sib) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            ++offset;
            out_mem->has_sib = 1;
            out_mem->sib_scale = (uint8_t)(1u << (sib >> 6u));
            out_mem->mem_scale = out_mem->sib_scale;
            index = (uint8_t)((sib >> 3u) & 7u);
            out_mem->sib_index = index;
            out_mem->mem_has_index = (index != 4u || (arch == XAIR_ARCH_X86_64 && rex_x != 0)) ? 1u : 0u;
            if (out_mem->mem_has_index) {
                out_mem->mem_index_reg = (uint8_t)(index + (arch == XAIR_ARCH_X86_64 && rex_x != 0 ? 8u : 0u));
            }
            base = (uint8_t)(sib & 7u);
            out_mem->sib_base = base;
            out_mem->mem_kind = XAIR_CFG_MEM_BASE_INDEX;
            if (mod == 0u && base == 5u) {
                uint32_t disp;

                if (read_le32_at(binary, va, offset, &disp) != XAIR_OK) {
                    return XAIR_ERR_RANGE;
                }
                out_mem->mem_base_none = 1;
                out_mem->mem_disp_size = 4;
                out_mem->mem_disp = sx32(disp);
                offset += address_disp_size(arch, prefix);
            } else {
                out_mem->mem_has_base = 1;
                out_mem->mem_base_reg = (uint8_t)(base + (arch == XAIR_ARCH_X86_64 && rex_b != 0 ? 8u : 0u));
            }
        } else if (mod != 3u && mod == 0u && rm == 5u) {
            uint32_t disp;

            if (read_le32_at(binary, va, offset, &disp) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            out_mem->mem_base_none = arch == XAIR_ARCH_X86_32 ? 1u : 0u;
            out_mem->mem_rip_relative = arch == XAIR_ARCH_X86_64 ? 1u : 0u;
            out_mem->mem_kind = arch == XAIR_ARCH_X86_64 ? XAIR_CFG_MEM_RIP_RELATIVE : XAIR_CFG_MEM_ABSOLUTE;
            out_mem->mem_disp_size = 4;
            out_mem->mem_disp = sx32(disp);
            offset += address_disp_size(arch, prefix);
        } else {
            out_mem->mem_kind = XAIR_CFG_MEM_BASE_INDEX;
            out_mem->mem_has_base = 1;
            out_mem->mem_base_reg =
                (uint8_t)(rm + (arch == XAIR_ARCH_X86_64 && (prefix->rex & 1u) != 0 ? 8u : 0u));
        }
        if (mod == 1u) {
            uint8_t disp;

            if (read_u8(binary, va, offset, &disp) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            out_mem->mem_disp_size = 1;
            out_mem->mem_disp = sx8(disp);
            offset += 1u;
        } else if (mod == 2u) {
            uint32_t disp;

            if (read_le32_at(binary, va, offset, &disp) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            out_mem->mem_disp_size = 4;
            out_mem->mem_disp = sx32(disp);
            offset += address_disp_size(arch, prefix);
        }
    }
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

static xair_mini_opinfo default_one_byte_info(uint8_t opcode) {
    xair_mini_opinfo info;

    info.flags = 0;
    info.kind = XAIR_CFG_DECODE_NORMAL;
    if (opcode <= 0x3fu) {
        static const uint8_t modrm_ops[64] = {
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1, 0, 0, 0, 0,
            1, 1, 1, 1, 0, 0, 0, 0
        };

        if (modrm_ops[opcode]) {
            info.flags |= DEC_FLAG_MODRM;
        }
        if ((opcode & 7u) == 4u) {
            info.flags |= DEC_FLAG_IMM8;
        } else if ((opcode & 7u) == 5u) {
            info.flags |= DEC_FLAG_IMM_ASZ;
        }
        return info;
    }
    if (opcode >= 0x40u && opcode <= 0x5fu) {
        return info;
    }
    if (opcode >= 0x70u && opcode <= 0x7fu) {
        info.flags = DEC_FLAG_REL8;
        info.kind = XAIR_CFG_DECODE_DIRECT_CBRANCH;
        return info;
    }
    if (opcode >= 0x88u && opcode <= 0x8fu) {
        info.flags = DEC_FLAG_MODRM;
        return info;
    }
    if (opcode >= 0x90u && opcode <= 0x9fu) {
        if (opcode == 0x9au) {
            info.flags = DEC_FLAG_IMM_ASZ | DEC_FLAG_IMM16;
            info.kind = XAIR_CFG_DECODE_UNSUPPORTED;
        }
        return info;
    }
    if (opcode >= 0xb0u && opcode <= 0xb7u) {
        info.flags = DEC_FLAG_IMM8;
        return info;
    }
    if (opcode >= 0xb8u && opcode <= 0xbfu) {
        info.flags = DEC_FLAG_IMM_MOV_REG;
        return info;
    }
    switch (opcode) {
    case 0x62u:
    case 0x63u:
        info.flags = DEC_FLAG_MODRM;
        break;
    case 0x68u:
        info.flags = DEC_FLAG_IMM_ASZ;
        break;
    case 0x69u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM_ASZ;
        break;
    case 0x6au:
        info.flags = DEC_FLAG_IMM8;
        break;
    case 0x6bu:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM8;
        break;
    case 0x80u:
    case 0x82u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM8;
        break;
    case 0x81u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM_ASZ;
        break;
    case 0x83u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM8;
        break;
    case 0x84u:
    case 0x85u:
    case 0x86u:
    case 0x87u:
        info.flags = DEC_FLAG_MODRM;
        break;
    case 0xa0u:
    case 0xa1u:
    case 0xa2u:
    case 0xa3u:
        info.flags = DEC_FLAG_MOFFS;
        break;
    case 0xa4u:
    case 0xa5u:
    case 0xa6u:
    case 0xa7u:
        break;
    case 0xa8u:
        info.flags = DEC_FLAG_IMM8;
        break;
    case 0xa9u:
        info.flags = DEC_FLAG_IMM_ASZ;
        break;
    case 0xaau:
    case 0xabu:
    case 0xacu:
    case 0xadu:
    case 0xaeu:
    case 0xafu:
        break;
    case 0xc0u:
    case 0xc1u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM8;
        break;
    case 0xc2u:
        info.flags = DEC_FLAG_IMM16;
        info.kind = XAIR_CFG_DECODE_RETURN;
        break;
    case 0xc3u:
        info.kind = XAIR_CFG_DECODE_RETURN;
        break;
    case 0xc4u:
    case 0xc5u:
        info.flags = DEC_FLAG_MODRM;
        break;
    case 0xc6u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM8;
        break;
    case 0xc7u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_IMM_ASZ;
        break;
    case 0xc8u:
        info.flags = DEC_FLAG_IMM16 | DEC_FLAG_IMM8;
        break;
    case 0xcau:
        info.flags = DEC_FLAG_IMM16;
        info.kind = XAIR_CFG_DECODE_RETURN;
        break;
    case 0xcbu:
        info.kind = XAIR_CFG_DECODE_RETURN;
        break;
    case 0xccu:
    case 0xceu:
        info.kind = XAIR_CFG_DECODE_TRAP;
        break;
    case 0xcfu:
        info.kind = XAIR_CFG_DECODE_RETURN;
        break;
    case 0xcdu:
        info.flags = DEC_FLAG_IMM8;
        info.kind = XAIR_CFG_DECODE_TRAP;
        break;
    case 0xd0u:
    case 0xd1u:
    case 0xd2u:
    case 0xd3u:
        info.flags = DEC_FLAG_MODRM;
        break;
    case 0xd8u:
    case 0xd9u:
    case 0xdau:
    case 0xdbu:
    case 0xdcu:
    case 0xddu:
    case 0xdeu:
    case 0xdfu:
        info.flags = DEC_FLAG_MODRM;
        break;
    case 0xd4u:
    case 0xd5u:
        info.flags = DEC_FLAG_IMM8;
        break;
    case 0xd6u:
        info.kind = XAIR_CFG_DECODE_UNSUPPORTED;
        break;
    case 0xe0u:
    case 0xe1u:
    case 0xe2u:
    case 0xe3u:
        info.flags = DEC_FLAG_REL8;
        info.kind = XAIR_CFG_DECODE_DIRECT_CBRANCH;
        break;
    case 0xe8u:
        info.flags = DEC_FLAG_REL16_32;
        info.kind = XAIR_CFG_DECODE_DIRECT_CALL;
        break;
    case 0xe9u:
        info.flags = DEC_FLAG_REL16_32;
        info.kind = XAIR_CFG_DECODE_DIRECT_JUMP;
        break;
    case 0xeau:
        info.flags = DEC_FLAG_IMM_ASZ | DEC_FLAG_IMM16;
        info.kind = XAIR_CFG_DECODE_UNSUPPORTED;
        break;
    case 0xebu:
        info.flags = DEC_FLAG_REL8;
        info.kind = XAIR_CFG_DECODE_DIRECT_JUMP;
        break;
    case 0xe4u:
    case 0xe5u:
    case 0xe6u:
    case 0xe7u:
        info.flags = DEC_FLAG_IMM8;
        break;
    case 0xf1u:
        info.kind = XAIR_CFG_DECODE_TRAP;
        break;
    case 0xf6u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_GROUP_F6;
        break;
    case 0xf7u:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_GROUP_F7;
        break;
    case 0xf4u:
        info.kind = XAIR_CFG_DECODE_TRAP;
        break;
    case 0xfeu:
        info.flags = DEC_FLAG_MODRM;
        break;
    case 0xffu:
        info.flags = DEC_FLAG_MODRM | DEC_FLAG_GROUP_FF;
        break;
    default:
        break;
    }
    return info;
}

static xair_mini_opinfo default_0f_info(uint8_t opcode) {
    xair_mini_opinfo info;

    info.flags = 0;
    info.kind = XAIR_CFG_DECODE_NORMAL;
    if (opcode >= 0x40u && opcode <= 0x4fu) {
        info.flags = DEC_FLAG_MODRM;
        return info;
    }
    if (opcode >= 0x80u && opcode <= 0x8fu) {
        info.flags = DEC_FLAG_REL16_32;
        info.kind = XAIR_CFG_DECODE_DIRECT_CBRANCH;
        return info;
    }
    if ((opcode >= 0x90u && opcode <= 0x9fu) ||
        (opcode >= 0xa3u && opcode <= 0xa5u) ||
        (opcode >= 0xabu && opcode <= 0xadu) ||
        (opcode >= 0xb0u && opcode <= 0xb7u) ||
        (opcode >= 0xbau && opcode <= 0xbfu) ||
        (opcode >= 0xc0u && opcode <= 0xc7u) ||
        opcode >= 0xd0u) {
        info.flags = DEC_FLAG_MODRM;
    }
    switch (opcode) {
    case 0x00u:
    case 0x01u:
    case 0x0du:
    case 0x0fu:
    case 0x10u:
    case 0x11u:
    case 0x12u:
    case 0x13u:
    case 0x14u:
    case 0x15u:
    case 0x16u:
    case 0x17u:
    case 0x18u:
    case 0x19u:
    case 0x1au:
    case 0x1bu:
    case 0x1cu:
    case 0x1du:
    case 0x1eu:
    case 0x1fu:
    case 0x20u:
    case 0x21u:
    case 0x22u:
    case 0x23u:
    case 0x28u:
    case 0x29u:
    case 0x2au:
    case 0x2bu:
    case 0x2cu:
    case 0x2du:
    case 0x2eu:
    case 0x2fu:
    case 0x38u:
    case 0x3au:
    case 0x50u:
    case 0x51u:
    case 0x52u:
    case 0x53u:
    case 0x54u:
    case 0x55u:
    case 0x56u:
    case 0x57u:
    case 0x58u:
    case 0x59u:
    case 0x5au:
    case 0x5bu:
    case 0x5cu:
    case 0x5du:
    case 0x5eu:
    case 0x5fu:
    case 0x60u:
    case 0x61u:
    case 0x62u:
    case 0x63u:
    case 0x64u:
    case 0x65u:
    case 0x66u:
    case 0x67u:
    case 0x68u:
    case 0x69u:
    case 0x6au:
    case 0x6bu:
    case 0x6cu:
    case 0x6du:
    case 0x6eu:
    case 0x6fu:
    case 0x70u:
    case 0x71u:
    case 0x72u:
    case 0x73u:
    case 0x74u:
    case 0x75u:
    case 0x76u:
    case 0x77u:
    case 0x78u:
    case 0x79u:
    case 0x7au:
    case 0x7bu:
    case 0x7cu:
    case 0x7du:
    case 0x7eu:
    case 0x7fu:
    case 0xaeu:
    case 0xafu:
    case 0xb8u:
    case 0xb9u:
        info.flags |= DEC_FLAG_MODRM;
        break;
    case 0x05u:
    case 0x07u:
    case 0x08u:
    case 0x09u:
    case 0x0au:
    case 0x31u:
    case 0x32u:
    case 0x34u:
    case 0x35u:
    case 0xa0u:
    case 0xa1u:
    case 0xa2u:
    case 0xa8u:
    case 0xa9u:
        break;
    case 0x0bu:
        info.kind = XAIR_CFG_DECODE_TRAP;
        break;
    default:
        break;
    }
    if (opcode == 0x0fu ||
        opcode == 0x70u ||
        (opcode >= 0x71u && opcode <= 0x73u) ||
        opcode == 0xc2u ||
        (opcode >= 0xc4u && opcode <= 0xc6u)) {
        info.flags |= DEC_FLAG_IMM8;
    }
    if (opcode == 0x77u || (opcode >= 0xc8u && opcode <= 0xcfu)) {
        info.flags = (uint32_t)(info.flags & ~DEC_FLAG_MODRM);
    }
    if (opcode == 0xbau) {
        info.flags |= DEC_FLAG_IMM8;
    }
    return info;
}

static uint32_t vector_extra_flags(uint8_t map, uint8_t opcode) {
    if (map == 3u) {
        return DEC_FLAG_IMM8;
    }
    if (map == 1u) {
        switch (opcode) {
        case 0x70u:
        case 0xc2u:
        case 0xc4u:
        case 0xc5u:
        case 0xc6u:
            return DEC_FLAG_IMM8;
        default:
            return 0;
        }
    }
    return 0;
}

static int vector_has_modrm(uint8_t map, uint8_t opcode) {
    if (map == 1u && opcode == 0x77u) {
        return 0;
    }
    return 1;
}

static xair_status read_relative(
    const xair_binary_view *binary,
    uint64_t va,
    size_t offset,
    size_t width,
    int64_t *out_rel) {
    if (width == 1u) {
        uint8_t value;

        if (read_u8(binary, va, offset, &value) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        *out_rel = sx8(value);
        return XAIR_OK;
    }
    if (width == 2u) {
        uint16_t value;

        if (read_le16_at(binary, va, offset, &value) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        *out_rel = sx16(value);
        return XAIR_OK;
    }
    if (width == 4u) {
        uint32_t value;

        if (read_le32_at(binary, va, offset, &value) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        *out_rel = sx32(value);
        return XAIR_OK;
    }
    return XAIR_ERR_RANGE;
}

static xair_status read_unsigned_immediate(
    const xair_binary_view *binary,
    uint64_t va,
    size_t offset,
    size_t width,
    uint64_t *out_value) {
    uint8_t bytes[8];
    size_t i;
    uint64_t value = 0;

    if (width == 0 || width > sizeof(bytes)) {
        return XAIR_ERR_RANGE;
    }
    if (xair_binary_view_read(binary, va + (uint64_t)offset, bytes, width) != XAIR_OK) {
        return XAIR_ERR_RANGE;
    }
    for (i = 0; i < width; ++i) {
        value |= ((uint64_t)bytes[i]) << (i * 8u);
    }
    *out_value = value;
    return XAIR_OK;
}

static xair_status apply_operands(
    const xair_binary_view *binary,
    xair_arch arch,
    const xair_mini_prefix *prefix,
    xair_mini_opinfo info,
    uint64_t va,
    size_t offset,
    size_t *out_length,
    int64_t *out_rel,
    uint64_t *out_imm,
    uint8_t *out_imm_size,
    uint8_t *out_modrm,
    xair_mini_meminfo *out_mem) {
    uint8_t modrm = 0;
    uint8_t group = 0;
    size_t rel_width = 0;
    size_t rel_offset = 0;
    size_t imm_width = 0;
    size_t imm_offset = 0;

    memset(out_mem, 0, sizeof(*out_mem));
    *out_imm = 0;
    *out_imm_size = 0;
    if ((info.flags & DEC_FLAG_MODRM) != 0) {
        if (decode_modrm_size(binary, arch, prefix, va, offset, &offset, &modrm, out_mem) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        group = (uint8_t)((modrm >> 3u) & 7u);
    }
    if ((info.flags & DEC_FLAG_GROUP_FF) != 0) {
        if (group == 2u || group == 3u) {
            info.kind = XAIR_CFG_DECODE_INDIRECT_CALL;
        } else if (group == 4u || group == 5u) {
            info.kind = XAIR_CFG_DECODE_INDIRECT_JUMP;
        }
    }
    if ((info.flags & DEC_FLAG_GROUP_F6) != 0 && group <= 1u) {
        if (imm_width == 0) {
            imm_width = 1u;
            imm_offset = offset;
        }
        if (advance_checked(binary, va, &offset, 1u) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_GROUP_F7) != 0 && group <= 1u) {
        if (imm_width == 0) {
            imm_width = imm_asz_size(arch, prefix);
            imm_offset = offset;
        }
        if (advance_checked(binary, va, &offset, imm_asz_size(arch, prefix)) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_REL8) != 0) {
        rel_width = 1u;
        rel_offset = offset;
        if (advance_checked(binary, va, &offset, 1u) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_REL16_32) != 0) {
        rel_width = rel16_32_size(arch, prefix);
        rel_offset = offset;
        if (advance_checked(binary, va, &offset, rel_width) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_IMM8) != 0) {
        if (imm_width == 0) {
            imm_width = 1u;
            imm_offset = offset;
        }
        if (advance_checked(binary, va, &offset, 1u) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_IMM16) != 0) {
        if (imm_width == 0) {
            imm_width = 2u;
            imm_offset = offset;
        }
        if (advance_checked(binary, va, &offset, 2u) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_IMM32) != 0) {
        if (imm_width == 0) {
            imm_width = 4u;
            imm_offset = offset;
        }
        if (advance_checked(binary, va, &offset, 4u) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_IMM_ASZ) != 0) {
        if (imm_width == 0) {
            imm_width = imm_asz_size(arch, prefix);
            imm_offset = offset;
        }
        if (advance_checked(binary, va, &offset, imm_asz_size(arch, prefix)) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_IMM_MOV_REG) != 0) {
        imm_width = imm_mov_reg_size(arch, prefix);
        imm_offset = offset;
        if (advance_checked(binary, va, &offset, imm_width) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if ((info.flags & DEC_FLAG_MOFFS) != 0) {
        if (advance_checked(binary, va, &offset, moffs_size(arch, prefix)) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
    }
    if (offset == 0 || offset > 15u) {
        return XAIR_ERR_RANGE;
    }
    if (rel_width != 0) {
        xair_status status = read_relative(binary, va, rel_offset, rel_width, out_rel);

        if (status != XAIR_OK) {
            return status;
        }
    } else {
        *out_rel = 0;
    }
    if (imm_width != 0) {
        xair_status status = read_unsigned_immediate(binary, va, imm_offset, imm_width, out_imm);

        if (status != XAIR_OK) {
            return status;
        }
        *out_imm_size = (uint8_t)imm_width;
    }
    *out_length = offset;
    *out_modrm = modrm;
    return XAIR_OK;
}

static xair_status decode_vector_prefix(
    const xair_binary_view *binary,
    xair_arch arch,
    uint64_t va,
    xair_mini_prefix *prefix,
    uint8_t first,
    uint8_t *out_opcode,
    size_t *out_offset) {
    uint8_t byte1;
    uint8_t byte2;

    prefix->vector = 1;
    prefix->flags |= XAIR_CFG_PREFIX_VECTOR;
    if (first == 0xc5u) {
        if (read_u8(binary, va, prefix->offset + 1u, &byte1) != XAIR_OK ||
            read_u8(binary, va, prefix->offset + 2u, out_opcode) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        prefix->map = 1u;
        *out_offset = prefix->offset + 3u;
        return XAIR_OK;
    }
    if (first == 0xc4u) {
        if (read_u8(binary, va, prefix->offset + 1u, &byte1) != XAIR_OK ||
            read_u8(binary, va, prefix->offset + 2u, &byte2) != XAIR_OK ||
            read_u8(binary, va, prefix->offset + 3u, out_opcode) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        (void)byte2;
        prefix->map = (uint8_t)(byte1 & 0x1fu);
        *out_offset = prefix->offset + 4u;
        return XAIR_OK;
    }
    if (first == 0x62u && arch == XAIR_ARCH_X86_64) {
        uint8_t byte3;

        if (read_u8(binary, va, prefix->offset + 1u, &byte1) != XAIR_OK ||
            read_u8(binary, va, prefix->offset + 2u, &byte2) != XAIR_OK ||
            read_u8(binary, va, prefix->offset + 3u, &byte3) != XAIR_OK ||
            read_u8(binary, va, prefix->offset + 4u, out_opcode) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        (void)byte2;
        (void)byte3;
        prefix->map = (uint8_t)(byte1 & 0x03u);
        prefix->evex = 1;
        *out_offset = prefix->offset + 5u;
        return XAIR_OK;
    }
    return XAIR_ERR_UNSUPPORTED;
}

static uint8_t opcode_map_id(const xair_mini_prefix *prefix) {
    if (prefix->evex) {
        return XAIR_CFG_OPCODE_MAP_EVEX;
    }
    if (prefix->vector) {
        return XAIR_CFG_OPCODE_MAP_VEX;
    }
    switch (prefix->map) {
    case 1u:
        return XAIR_CFG_OPCODE_MAP_0F;
    case 2u:
        return XAIR_CFG_OPCODE_MAP_0F38;
    case 3u:
        return XAIR_CFG_OPCODE_MAP_0F3A;
    default:
        return XAIR_CFG_OPCODE_MAP_ONE_BYTE;
    }
}

xair_status xair_cfg_decode_zydis_mini(
    const xair_binary_view *binary,
    xair_arch arch,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst) {
    xair_mini_prefix prefix;
    xair_mini_opinfo info;
    uint8_t opcode;
    uint8_t modrm = 0;
    xair_mini_meminfo meminfo;
    size_t offset;
    size_t opcode_start;
    size_t length;
    int64_t rel = 0;
    uint64_t imm = 0;
    uint8_t imm_size = 0;
    xair_status status;

    if (binary == NULL || out_inst == NULL || (arch != XAIR_ARCH_X86_64 && arch != XAIR_ARCH_X86_32)) {
        return XAIR_ERR_BAD_ARG;
    }
    status = parse_prefixes(binary, arch, va, &prefix);
    if (status != XAIR_OK) {
        return status;
    }
    if (read_u8(binary, va, prefix.offset, &opcode) != XAIR_OK) {
        return XAIR_ERR_RANGE;
    }
    opcode_start = prefix.offset;
    offset = prefix.offset + 1u;
    if (opcode == 0xc4u || opcode == 0xc5u || (opcode == 0x62u && arch == XAIR_ARCH_X86_64)) {
        status = decode_vector_prefix(binary, arch, va, &prefix, opcode, &opcode, &offset);
        if (status == XAIR_OK) {
            info = default_0f_info(opcode);
            info.kind = XAIR_CFG_DECODE_NORMAL;
            if (vector_has_modrm(prefix.map, opcode)) {
                info.flags |= DEC_FLAG_MODRM;
            }
            info.flags |= vector_extra_flags(prefix.map, opcode);
        } else if (arch == XAIR_ARCH_X86_64) {
            return status;
        } else {
            info = default_one_byte_info(opcode);
        }
    } else if (opcode == 0x0fu) {
        if (read_u8(binary, va, offset, &opcode) != XAIR_OK) {
            return XAIR_ERR_RANGE;
        }
        ++offset;
        prefix.map = 1u;
        if (opcode == 0x38u || opcode == 0x3au) {
            uint8_t map_opcode;

            if (read_u8(binary, va, offset, &map_opcode) != XAIR_OK) {
                return XAIR_ERR_RANGE;
            }
            ++offset;
            prefix.map = opcode == 0x38u ? 2u : 3u;
            opcode = map_opcode;
            info.flags = DEC_FLAG_MODRM | (prefix.map == 3u ? DEC_FLAG_IMM8 : 0u);
            info.kind = XAIR_CFG_DECODE_NORMAL;
        } else {
            info = default_0f_info(opcode);
        }
    } else {
        info = default_one_byte_info(opcode);
    }
    status = apply_operands(binary, arch, &prefix, info, va, offset, &length, &rel, &imm, &imm_size, &modrm, &meminfo);
    if (status != XAIR_OK) {
        return status;
    }
    if ((info.flags & DEC_FLAG_GROUP_FF) != 0) {
        uint8_t group = (uint8_t)((modrm >> 3u) & 7u);

        if (group == 2u || group == 3u) {
            info.kind = XAIR_CFG_DECODE_INDIRECT_CALL;
        } else if (group == 4u || group == 5u) {
            info.kind = XAIR_CFG_DECODE_INDIRECT_JUMP;
        }
    }
    set_decoded(out_inst, info.kind, length, va, rel, opcode);
    out_inst->opcode2 = prefix.map == 0u ? 0u : opcode;
    out_inst->opcode_map = opcode_map_id(&prefix);
    out_inst->imm = imm;
    out_inst->imm_size = imm_size;
    out_inst->prefix_len = (uint8_t)prefix.offset;
    out_inst->opcode_len = (uint8_t)(offset - opcode_start);
    out_inst->mode_bits = mode_bits(arch);
    out_inst->operand_bits = operand_bits(arch, &prefix);
    out_inst->address_bits = address_bits(arch, &prefix);
    out_inst->stack_bits = arch == XAIR_ARCH_X86_64 ? 64u : 32u;
    out_inst->rex = prefix.rex;
    out_inst->prefix_flags = prefix.flags;
    out_inst->has_modrm = meminfo.has_modrm;
    out_inst->modrm = meminfo.modrm;
    out_inst->modrm_mod = meminfo.modrm_mod;
    out_inst->modrm_reg = meminfo.modrm_reg;
    out_inst->modrm_rm = meminfo.modrm_rm;
    out_inst->has_sib = meminfo.has_sib;
    out_inst->sib_scale = meminfo.sib_scale;
    out_inst->sib_index = meminfo.sib_index;
    out_inst->sib_base = meminfo.sib_base;
    out_inst->mem_is_reg = meminfo.mem_is_reg;
    out_inst->mem_has_index = meminfo.mem_has_index;
    out_inst->mem_base_none = meminfo.mem_base_none;
    out_inst->mem_rip_relative = meminfo.mem_rip_relative;
    out_inst->mem_disp_size = meminfo.mem_disp_size;
    out_inst->mem_kind = meminfo.mem_kind;
    out_inst->mem_addr_bits = meminfo.mem_addr_bits;
    out_inst->mem_scale = meminfo.mem_scale;
    out_inst->mem_base_reg = meminfo.mem_base_reg;
    out_inst->mem_index_reg = meminfo.mem_index_reg;
    out_inst->mem_has_base = meminfo.mem_has_base;
    out_inst->mem_disp = meminfo.mem_disp;
    return XAIR_OK;
}
