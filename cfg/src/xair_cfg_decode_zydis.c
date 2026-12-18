#include "xair_cfg_internal.h"

#include <string.h>

static xair_cfg_decode_kind canonical_kind(xair_x86_flow_kind flow) {
    switch (flow) {
    case XAIR_X86_FLOW_DIRECT_JUMP: return XAIR_CFG_DECODE_DIRECT_JUMP;
    case XAIR_X86_FLOW_CONDITIONAL_JUMP: return XAIR_CFG_DECODE_DIRECT_CBRANCH;
    case XAIR_X86_FLOW_INDIRECT_JUMP: return XAIR_CFG_DECODE_INDIRECT_JUMP;
    case XAIR_X86_FLOW_DIRECT_CALL: return XAIR_CFG_DECODE_DIRECT_CALL;
    case XAIR_X86_FLOW_INDIRECT_CALL: return XAIR_CFG_DECODE_INDIRECT_CALL;
    case XAIR_X86_FLOW_RETURN: return XAIR_CFG_DECODE_RETURN;
    case XAIR_X86_FLOW_TRAP: return XAIR_CFG_DECODE_TRAP;
    default: return XAIR_CFG_DECODE_NORMAL;
    }
}

static uint8_t canonical_prefix_flags(uint64_t attributes) {
    uint8_t result = 0;
    if ((attributes & XAIR_X86_ATTR_LOCK) != 0) result |= XAIR_CFG_PREFIX_LOCK;
    if ((attributes & XAIR_X86_ATTR_REP) != 0) result |= XAIR_CFG_PREFIX_REP;
    if ((attributes & XAIR_X86_ATTR_REPNE) != 0) result |= XAIR_CFG_PREFIX_REPNZ;
    if ((attributes & XAIR_X86_ATTR_OPERAND_SIZE) != 0) result |= XAIR_CFG_PREFIX_OPERAND_SIZE;
    if ((attributes & XAIR_X86_ATTR_ADDRESS_SIZE) != 0) result |= XAIR_CFG_PREFIX_ADDRESS_SIZE;
    if ((attributes & XAIR_X86_ATTR_SEGMENT) != 0) result |= XAIR_CFG_PREFIX_SEGMENT;
    if ((attributes & XAIR_X86_ATTR_REX) != 0) result |= XAIR_CFG_PREFIX_REX;
    if ((attributes & XAIR_X86_ATTR_VECTOR_PREFIX) != 0) result |= XAIR_CFG_PREFIX_VECTOR;
    return result;
}

static void canonical_operand_metadata(const xair_x86_decoded_inst *decoded, xair_cfg_decoded_inst *out) {
    size_t i;
    for (i = 0; i < decoded->operand_count; ++i) {
        const xair_x86_operand *operand = &decoded->operands[i];
        if (operand->kind == XAIR_X86_OPERAND_REGISTER &&
            operand->value.reg.reg_class == XAIR_X86_REG_CLASS_GPR &&
            operand->value.reg.parent < 16u &&
            (operand->actions & (XAIR_X86_ACTION_WRITE | XAIR_X86_ACTION_COND_WRITE)) != 0)
            out->written_gpr_mask |= (uint16_t)(1u << operand->value.reg.parent);
    }
    for (i = 0; i < decoded->visible_operand_count && i < decoded->operand_count; ++i) {
        const xair_x86_operand *operand = &decoded->operands[i];
        if (operand->kind == XAIR_X86_OPERAND_IMMEDIATE) {
            if (out->imm_size == 0) {
                out->imm_size = (uint8_t)((operand->size_bits + 7u) / 8u);
            }
            out->imm = operand->value.imm;
        } else if (operand->kind == XAIR_X86_OPERAND_MEMORY && out->mem_kind == XAIR_CFG_MEM_NONE) {
            const xair_x86_memory_operand *mem = &operand->value.mem;
            out->has_modrm = 1;
            out->mem_is_reg = 0;
            out->mem_addr_bits = decoded->address_width;
            out->mem_scale = mem->scale;
            out->mem_disp = mem->displacement;
            out->mem_has_base = mem->has_base;
            out->mem_has_index = mem->has_index;
            out->mem_base_reg = mem->base.parent == XAIR_X86_REG_COUNT ? 0 : (uint8_t)mem->base.parent;
            out->mem_index_reg = mem->index.parent == XAIR_X86_REG_COUNT ? 0 : (uint8_t)mem->index.parent;
            out->mem_rip_relative = mem->kind == XAIR_X86_MEM_RIP_REL;
            out->mem_base_none = !mem->has_base && mem->kind != XAIR_X86_MEM_RIP_REL;
            out->mem_kind = mem->kind == XAIR_X86_MEM_RIP_REL ? XAIR_CFG_MEM_RIP_RELATIVE :
                mem->kind == XAIR_X86_MEM_ABSOLUTE ? XAIR_CFG_MEM_ABSOLUTE : XAIR_CFG_MEM_BASE_INDEX;
        }
    }
}

xair_status xair_cfg_decode_zydis(
    const xair_cfg_decoder *decoder,
    const xair_binary_view *binary,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst) {
    xair_x86_decoded_inst decoded;
    xair_status status;
    (void)decoder;
    if (binary == NULL || out_inst == NULL) return XAIR_ERR_BAD_ARG;
    status = xair_decode_instruction(binary, va, &decoded);
    if (status != XAIR_OK) {
        memset(out_inst, 0, sizeof(*out_inst));
        out_inst->error = decoded.error == XAIR_X86_DECODE_TRUNCATED ? XAIR_CFG_DECODE_ERROR_TRUNCATED : XAIR_CFG_DECODE_ERROR_INVALID;
        return status;
    }
    memset(out_inst, 0, sizeof(*out_inst));
    out_inst->kind = canonical_kind(decoded.flow);
    out_inst->length = decoded.length;
    out_inst->fallthrough = decoded.fallthrough;
    out_inst->target = decoded.branch_target;
    out_inst->opcode = decoded.raw_opcode;
    out_inst->opcode2 = decoded.raw_opcode2;
    out_inst->opcode_map = decoded.opcode_map == XAIR_X86_OPCODE_MAP_0F ? XAIR_CFG_OPCODE_MAP_0F :
        decoded.opcode_map == XAIR_X86_OPCODE_MAP_0F38 ? XAIR_CFG_OPCODE_MAP_0F38 :
        decoded.opcode_map == XAIR_X86_OPCODE_MAP_0F3A ? XAIR_CFG_OPCODE_MAP_0F3A :
        decoded.opcode_map == XAIR_X86_OPCODE_MAP_EVEX ? XAIR_CFG_OPCODE_MAP_EVEX :
        (decoded.opcode_map == XAIR_X86_OPCODE_MAP_VEX || decoded.opcode_map == XAIR_X86_OPCODE_MAP_XOP) ?
            XAIR_CFG_OPCODE_MAP_VEX : XAIR_CFG_OPCODE_MAP_ONE_BYTE;
    out_inst->mode_bits = binary->arch == XAIR_ARCH_X86_64 ? 64u : 32u;
    out_inst->operand_bits = decoded.operand_width;
    out_inst->address_bits = decoded.address_width;
    out_inst->stack_bits = decoded.stack_width;
    out_inst->prefix_flags = canonical_prefix_flags(decoded.attributes);
    out_inst->prefix_len = decoded.prefix_length;
    out_inst->opcode_len = decoded.opcode_length;
    out_inst->has_modrm = decoded.has_modrm;
    out_inst->modrm = decoded.modrm;
    out_inst->modrm_mod = decoded.modrm_mod;
    out_inst->modrm_reg = decoded.modrm_reg;
    out_inst->modrm_rm = decoded.modrm_rm;
    out_inst->has_sib = decoded.has_sib;
    out_inst->sib_scale = decoded.sib_scale;
    out_inst->sib_index = decoded.sib_index;
    out_inst->sib_base = decoded.sib_base;
    out_inst->mem_disp_size = decoded.displacement_size;
    out_inst->imm_size = decoded.immediate_size;
    out_inst->rex = decoded.rex;
    if (decoded.has_modrm && decoded.modrm_mod == 3u) {
        out_inst->mem_is_reg = 1u;
        out_inst->mem_kind = XAIR_CFG_MEM_REGISTER;
    }
    canonical_operand_metadata(&decoded, out_inst);
    return XAIR_OK;
}
