#include "xair_x86_decode.h"
#include "xair/xair_platform.h"

#include <string.h>

#if XAIR_HAVE_ZYDIS

#include <Zydis/Zydis.h>

static void zydis_init_inst(xair_x86_decoded_inst *inst) {
    size_t i;

    memset(inst, 0, sizeof(*inst));
    for (i = 0; i < XAIR_X86_DECODE_MAX_OPERANDS; ++i) {
        inst->operands[i].value.mem.base = XAIR_X86_REG_COUNT;
        inst->operands[i].value.mem.index = XAIR_X86_REG_COUNT;
    }
}

static int is_ip_register(ZydisRegister reg) {
    return reg == ZYDIS_REGISTER_IP || reg == ZYDIS_REGISTER_EIP || reg == ZYDIS_REGISTER_RIP;
}

static xair_x86_reg zydis_gpr_to_xair(ZydisRegister reg) {
    if (reg >= ZYDIS_REGISTER_EAX && reg <= ZYDIS_REGISTER_R15D) {
        return (xair_x86_reg)(reg - ZYDIS_REGISTER_EAX);
    }
    if (reg >= ZYDIS_REGISTER_RAX && reg <= ZYDIS_REGISTER_R15) {
        return (xair_x86_reg)(reg - ZYDIS_REGISTER_RAX);
    }
    return XAIR_X86_REG_COUNT;
}

static uint8_t raw_opcode_prefix(const ZydisDecodedInstruction *instruction) {
    switch (instruction->opcode_map) {
    case ZYDIS_OPCODE_MAP_0F:
    case ZYDIS_OPCODE_MAP_0F0F:
    case ZYDIS_OPCODE_MAP_0F38:
    case ZYDIS_OPCODE_MAP_0F3A:
        return 0x0f;
    default:
        return instruction->opcode;
    }
}

static uint8_t raw_opcode2(const ZydisDecodedInstruction *instruction) {
    switch (instruction->opcode_map) {
    case ZYDIS_OPCODE_MAP_0F:
    case ZYDIS_OPCODE_MAP_0F0F:
    case ZYDIS_OPCODE_MAP_0F38:
    case ZYDIS_OPCODE_MAP_0F3A:
        return instruction->opcode;
    default:
        return 0;
    }
}

static xair_status zydis_unsupported(
    xair_x86_decoded_inst *inst,
    const ZydisDecodedInstruction *instruction) {
    inst->mnemonic = XAIR_X86_MNEMONIC_INVALID;
    inst->length = instruction->length;
    inst->raw_opcode = raw_opcode_prefix(instruction);
    inst->raw_opcode2 = raw_opcode2(instruction);
    return XAIR_ERR_UNSUPPORTED;
}

static xair_x86_mnemonic zydis_mnemonic_to_xair(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_NOP:
        return XAIR_X86_MNEMONIC_NOP;
    case ZYDIS_MNEMONIC_MOV:
        return XAIR_X86_MNEMONIC_MOV;
    case ZYDIS_MNEMONIC_ADD:
        return XAIR_X86_MNEMONIC_ADD;
    case ZYDIS_MNEMONIC_SUB:
        return XAIR_X86_MNEMONIC_SUB;
    case ZYDIS_MNEMONIC_AND:
        return XAIR_X86_MNEMONIC_AND;
    case ZYDIS_MNEMONIC_OR:
        return XAIR_X86_MNEMONIC_OR;
    case ZYDIS_MNEMONIC_XOR:
        return XAIR_X86_MNEMONIC_XOR;
    case ZYDIS_MNEMONIC_CMP:
        return XAIR_X86_MNEMONIC_CMP;
    case ZYDIS_MNEMONIC_TEST:
        return XAIR_X86_MNEMONIC_TEST;
    case ZYDIS_MNEMONIC_LEA:
        return XAIR_X86_MNEMONIC_LEA;
    case ZYDIS_MNEMONIC_PUSH:
        return XAIR_X86_MNEMONIC_PUSH;
    case ZYDIS_MNEMONIC_POP:
        return XAIR_X86_MNEMONIC_POP;
    case ZYDIS_MNEMONIC_CALL:
        return XAIR_X86_MNEMONIC_CALL;
    case ZYDIS_MNEMONIC_JMP:
        return XAIR_X86_MNEMONIC_JMP;
    case ZYDIS_MNEMONIC_JZ:
        return XAIR_X86_MNEMONIC_JZ;
    case ZYDIS_MNEMONIC_JNZ:
        return XAIR_X86_MNEMONIC_JNZ;
    case ZYDIS_MNEMONIC_RET:
        return XAIR_X86_MNEMONIC_RET;
    default:
        return XAIR_X86_MNEMONIC_INVALID;
    }
}

static xair_status zydis_set_register_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand,
    uint16_t mode_bits) {
    xair_x86_reg reg = zydis_gpr_to_xair(operand->reg.value);

    if (reg == XAIR_X86_REG_COUNT || operand->size != mode_bits) {
        return XAIR_ERR_UNSUPPORTED;
    }
    memset(out_operand, 0, sizeof(*out_operand));
    out_operand->kind = XAIR_X86_OPERAND_REGISTER;
    out_operand->size_bits = operand->size;
    out_operand->value.reg = reg;
    return XAIR_OK;
}

static xair_status zydis_set_memory_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand,
    uint16_t mode_bits) {
    xair_x86_memory_operand mem;
    xair_x86_reg base;
    xair_x86_reg index;

    if (operand->size != mode_bits) {
        return XAIR_ERR_UNSUPPORTED;
    }
    memset(&mem, 0, sizeof(mem));
    mem.base = XAIR_X86_REG_COUNT;
    mem.index = XAIR_X86_REG_COUNT;
    mem.scale = operand->mem.scale == 0 ? 1u : operand->mem.scale;
    mem.displacement = (int64_t)operand->mem.disp.value;
    if (is_ip_register(operand->mem.base)) {
        mem.kind = XAIR_X86_MEM_RIP_REL;
    } else {
        base = zydis_gpr_to_xair(operand->mem.base);
        if (base != XAIR_X86_REG_COUNT) {
            mem.kind = XAIR_X86_MEM_BASE_INDEX;
            mem.has_base = 1;
            mem.base = base;
        }
    }
    index = zydis_gpr_to_xair(operand->mem.index);
    if (index != XAIR_X86_REG_COUNT) {
        mem.kind = XAIR_X86_MEM_BASE_INDEX;
        mem.has_index = 1;
        mem.index = index;
    }
    if (mem.kind == XAIR_X86_MEM_INVALID) {
        mem.kind = XAIR_X86_MEM_BASE_INDEX;
    }
    memset(out_operand, 0, sizeof(*out_operand));
    out_operand->kind = XAIR_X86_OPERAND_MEMORY;
    out_operand->size_bits = operand->size;
    out_operand->value.mem = mem;
    return XAIR_OK;
}

static xair_status zydis_set_immediate_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand) {
    memset(out_operand, 0, sizeof(*out_operand));
    out_operand->kind = XAIR_X86_OPERAND_IMMEDIATE;
    out_operand->size_bits = operand->imm.size;
    out_operand->value.imm = operand->imm.is_signed ? (int64_t)operand->imm.value.s : (int64_t)operand->imm.value.u;
    return XAIR_OK;
}

static xair_status zydis_set_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand,
    uint16_t mode_bits) {
    switch (operand->type) {
    case ZYDIS_OPERAND_TYPE_REGISTER:
        return zydis_set_register_operand(out_operand, operand, mode_bits);
    case ZYDIS_OPERAND_TYPE_MEMORY:
        return zydis_set_memory_operand(out_operand, operand, mode_bits);
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
        return zydis_set_immediate_operand(out_operand, operand);
    default:
        return XAIR_ERR_UNSUPPORTED;
    }
}

static xair_status zydis_decode_mode(
    const ZydisDecoder *decoder,
    const uint8_t *bytes,
    size_t size,
    uint16_t mode_bits,
    xair_x86_decoded_inst *out_inst) {
    ZydisDecodedInstruction instruction;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus zstatus;
    xair_x86_decoded_inst inst;
    ZyanU8 i;

    if (decoder == NULL || bytes == NULL || out_inst == NULL || size == 0) {
        return XAIR_ERR_BAD_ARG;
    }
    zstatus = ZydisDecoderDecodeFull(decoder, bytes, (ZyanUSize)size, &instruction, operands);
    if (!ZYAN_SUCCESS(zstatus)) {
        zydis_init_inst(out_inst);
        return XAIR_ERR_UNSUPPORTED;
    }
    zydis_init_inst(&inst);
    inst.mnemonic = zydis_mnemonic_to_xair(instruction.mnemonic);
    inst.length = instruction.length;
    inst.raw_opcode = raw_opcode_prefix(&instruction);
    inst.raw_opcode2 = raw_opcode2(&instruction);
    if (inst.mnemonic == XAIR_X86_MNEMONIC_INVALID ||
        instruction.operand_count_visible > XAIR_X86_DECODE_MAX_OPERANDS) {
        *out_inst = inst;
        return zydis_unsupported(out_inst, &instruction);
    }
    inst.operand_count = instruction.operand_count_visible;
    for (i = 0; i < instruction.operand_count_visible; ++i) {
        xair_status status = zydis_set_operand(&inst.operands[i], &operands[i], mode_bits);

        if (status != XAIR_OK) {
            *out_inst = inst;
            return zydis_unsupported(out_inst, &instruction);
        }
    }
    *out_inst = inst;
    return XAIR_OK;
}

static ZydisDecoder xair_zydis_decoder32;
static ZydisDecoder xair_zydis_decoder64;
static xair_once xair_zydis_once32 = XAIR_ONCE_INIT;
static xair_once xair_zydis_once64 = XAIR_ONCE_INIT;
static int xair_zydis_ready32;
static int xair_zydis_ready64;

static void zydis_init32_once(void) {
    xair_zydis_ready32 = ZYAN_SUCCESS(ZydisDecoderInit(
        &xair_zydis_decoder32, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32));
}

static void zydis_init64_once(void) {
    xair_zydis_ready64 = ZYAN_SUCCESS(ZydisDecoderInit(
        &xair_zydis_decoder64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64));
}

static xair_status zydis_decode32(
    const uint8_t *bytes,
    size_t size,
    xair_x86_decoded_inst *out_inst) {
    xair_call_once(&xair_zydis_once32, zydis_init32_once);
    if (!xair_zydis_ready32) return XAIR_ERR_INTERNAL;
    return zydis_decode_mode(&xair_zydis_decoder32, bytes, size, 32u, out_inst);
}

static xair_status zydis_decode64(
    const uint8_t *bytes,
    size_t size,
    xair_x86_decoded_inst *out_inst) {
    xair_call_once(&xair_zydis_once64, zydis_init64_once);
    if (!xair_zydis_ready64) return XAIR_ERR_INTERNAL;
    return zydis_decode_mode(&xair_zydis_decoder64, bytes, size, 64u, out_inst);
}

static const xair_x86_decoder_backend xair_x86_zydis_decoder_backend = {
    "zydis",
    zydis_decode32,
    zydis_decode64
};

const xair_x86_decoder_backend *xair_x86_zydis_decoder(void) {
    return &xair_x86_zydis_decoder_backend;
}

#endif
