#include "xair_cfg_internal.h"

#include <string.h>

static int arch_supported_by_fast_x86(xair_arch arch) {
    return arch == XAIR_ARCH_X86_64 || arch == XAIR_ARCH_X86_32;
}

void xair_cfg_decoded_finalize(xair_arch arch, xair_cfg_decoded_inst *inst) {
    uint32_t flags = 0;

    if (inst == NULL) {
        return;
    }
    if (inst->mode_bits == 0) {
        inst->mode_bits = arch == XAIR_ARCH_X86_64 ? 64u : 32u;
    }
    if (inst->stack_bits == 0) {
        inst->stack_bits = arch == XAIR_ARCH_X86_64 ? 64u : 32u;
    }
    if (inst->address_bits == 0) {
        inst->address_bits = arch == XAIR_ARCH_X86_64 ? 64u : 32u;
    }
    if (inst->operand_bits == 0) {
        inst->operand_bits = arch == XAIR_ARCH_X86_64 ? 32u : 32u;
    }
    if (inst->mem_kind == XAIR_CFG_MEM_NONE && inst->has_modrm) {
        if (inst->mem_is_reg) {
            inst->mem_kind = XAIR_CFG_MEM_REGISTER;
        } else if (inst->mem_rip_relative) {
            inst->mem_kind = XAIR_CFG_MEM_RIP_RELATIVE;
        } else if (inst->mem_base_none && !inst->mem_has_index) {
            inst->mem_kind = XAIR_CFG_MEM_ABSOLUTE;
        } else {
            inst->mem_kind = XAIR_CFG_MEM_BASE_INDEX;
        }
    }
    if (inst->mem_kind != XAIR_CFG_MEM_NONE && inst->mem_kind != XAIR_CFG_MEM_REGISTER) {
        flags |= XAIR_CFG_INST_HAS_MEMORY;
    }
    switch (inst->kind) {
    case XAIR_CFG_DECODE_DIRECT_JUMP:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_DIRECT;
        break;
    case XAIR_CFG_DECODE_DIRECT_CBRANCH:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_DIRECT | XAIR_CFG_INST_CONDITIONAL;
        break;
    case XAIR_CFG_DECODE_DIRECT_CALL:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_DIRECT | XAIR_CFG_INST_CALL;
        break;
    case XAIR_CFG_DECODE_RETURN:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_RETURN;
        break;
    case XAIR_CFG_DECODE_INDIRECT_JUMP:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_INDIRECT;
        break;
    case XAIR_CFG_DECODE_INDIRECT_CALL:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_INDIRECT | XAIR_CFG_INST_CALL;
        break;
    case XAIR_CFG_DECODE_TRAP:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_EXCEPTION;
        break;
    case XAIR_CFG_DECODE_UNSUPPORTED:
        flags |= XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_UNSUPPORTED;
        if (inst->error == XAIR_CFG_DECODE_ERROR_NONE) {
            inst->error = XAIR_CFG_DECODE_ERROR_UNSUPPORTED;
        }
        break;
    case XAIR_CFG_DECODE_NORMAL:
    default:
        break;
    }
    inst->flags |= flags;
}

xair_status xair_cfg_decoder_init(
    xair_cfg_decoder *decoder,
    const xair_binary_view *binary,
    xair_cfg_decoder_backend requested_backend) {
    xair_cfg_decoder_backend backend = requested_backend;

    if (decoder == NULL || binary == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(decoder, 0, sizeof(*decoder));
    if (backend == XAIR_CFG_DECODER_AUTO) {
#if XAIR_CFG_HAVE_ZYDIS
        backend = XAIR_CFG_DECODER_ZYDIS;
#else
#if XAIR_CFG_ENABLE_LEGACY_DECODERS
        backend = XAIR_CFG_DECODER_ZYDIS_MINI;
#else
        return XAIR_ERR_UNSUPPORTED;
#endif
#endif
    }
    if (!arch_supported_by_fast_x86(binary->arch)) {
        return XAIR_ERR_UNSUPPORTED;
    }
#if !XAIR_CFG_ENABLE_LEGACY_DECODERS
    if (backend != XAIR_CFG_DECODER_ZYDIS) {
        return XAIR_ERR_UNSUPPORTED;
    }
#else
    if (backend != XAIR_CFG_DECODER_FAST_X86 &&
        backend != XAIR_CFG_DECODER_ZYDIS_MINI &&
        backend != XAIR_CFG_DECODER_ZYDIS) {
        return XAIR_ERR_UNSUPPORTED;
    }
#endif
    decoder->backend = backend;
    decoder->arch = binary->arch;
#if XAIR_CFG_HAVE_ZYDIS
    if (backend == XAIR_CFG_DECODER_ZYDIS) {
        return XAIR_OK;
    }
#else
    if (backend == XAIR_CFG_DECODER_ZYDIS) {
        return XAIR_ERR_UNSUPPORTED;
    }
#endif
    return XAIR_OK;
}

void xair_cfg_decoder_destroy(xair_cfg_decoder *decoder) {
    if (decoder != NULL) {
        memset(decoder, 0, sizeof(*decoder));
    }
}

xair_status xair_cfg_decoder_decode(
    const xair_cfg_decoder *decoder,
    const xair_binary_view *binary,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst) {
    xair_status status;

    if (decoder == NULL || binary == NULL || out_inst == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    switch (decoder->backend) {
#if XAIR_CFG_ENABLE_LEGACY_DECODERS
    case XAIR_CFG_DECODER_FAST_X86:
        status = xair_cfg_decode_fast_x86(binary, decoder->arch, va, out_inst);
        break;
    case XAIR_CFG_DECODER_ZYDIS_MINI:
        status = xair_cfg_decode_zydis_mini(binary, decoder->arch, va, out_inst);
        break;
#endif
    case XAIR_CFG_DECODER_ZYDIS:
        status = xair_cfg_decode_zydis(decoder, binary, va, out_inst);
        break;
    case XAIR_CFG_DECODER_AUTO:
    default:
        return XAIR_ERR_UNSUPPORTED;
    }
    if (status == XAIR_OK) {
        xair_cfg_decoded_finalize(decoder->arch, out_inst);
    } else if (status == XAIR_ERR_RANGE) {
        memset(out_inst, 0, sizeof(*out_inst));
        out_inst->error = XAIR_CFG_DECODE_ERROR_TRUNCATED;
    }
    return status;
}
