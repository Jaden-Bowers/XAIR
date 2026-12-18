#include "xair/xair_frontend.h"
#include "xair/xair_bits.h"
#include "xair/xair_platform.h"

#include "xair_x86_decode.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    xair_module *module;
    const xair_image *image;
    xair_lift_result *result;
    const xair_x86_decoder_backend *decoder;
    xair_arch arch;
    xair_block_id block;
    uint64_t pc;
    int emit_return_terminator;
    uint16_t reg_bits;
    uint16_t addr_bits;
    uint64_t stack_bytes;
    uint16_t memory_space;
    xair_calling_convention calling_convention;
    size_t instructions;
    xair_value_id regs[XAIR_X86_REG_COUNT];
    uint8_t written_regs[XAIR_X86_REG_COUNT];
    xair_value_id vectors[XAIR_LIFT_MAX_VECTOR_OUTPUTS];
    uint16_t vector_widths[XAIR_LIFT_MAX_VECTOR_OUTPUTS];
    uint8_t written_vectors[XAIR_LIFT_MAX_VECTOR_OUTPUTS];
    xair_value_id memory;
    int has_memory;
    xair_value_id zf;
    int has_zf;
    xair_value_id flag_values[6];
    uint8_t have_flag[6];
    uint8_t flag_undefined[6];
    xair_value_id segment_bases[2];
    uint8_t have_segment_base[2];
} x86_lift_state;

enum { X86_FLAG_CF = 0, X86_FLAG_PF, X86_FLAG_AF, X86_FLAG_ZF, X86_FLAG_SF, X86_FLAG_OF };

static const char *const x86_reg_names[XAIR_X86_REG_COUNT] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

static const char *const x86_reg_names32[XAIR_X86_R8] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"
};

static void lift_result_init(xair_lift_result *result) {
    size_t i;

    memset(result, 0, sizeof(*result));
    result->block = XAIR_INVALID_ID;
    result->memory_in = XAIR_INVALID_ID;
    result->memory_out = XAIR_INVALID_ID;
    result->branch_condition = XAIR_INVALID_ID;
    result->indirect_target = XAIR_INVALID_ID;
    for (i = 0; i < XAIR_LIFT_MAX_REG_OUTPUTS; ++i) {
        result->input_regs[i].value = XAIR_INVALID_ID;
        result->output_regs[i].value = XAIR_INVALID_ID;
    }
    for (i = 0; i < XAIR_LIFT_MAX_VECTOR_OUTPUTS; ++i) {
        result->input_vectors[i].value = XAIR_INVALID_ID;
        result->output_vectors[i].value = XAIR_INVALID_ID;
    }
    for (i = 0; i < 6; ++i) {
        result->input_flags[i].value = XAIR_INVALID_ID;
        result->output_flags[i].value = XAIR_INVALID_ID;
    }
    for (i = 0; i < XAIR_LIFT_MAX_RETURNS; ++i) {
        result->return_values[i] = XAIR_INVALID_ID;
    }
}

xair_status xair_image_init(
    xair_image *image,
    const uint8_t *bytes,
    size_t size,
    uint64_t base) {
    if (image == NULL || (bytes == NULL && size != 0)) {
        return XAIR_ERR_BAD_ARG;
    }
    image->bytes = bytes;
    image->size = size;
    image->base = base;
    return XAIR_OK;
}

const char *xair_arch_name(xair_arch arch) {
    switch (arch) {
    case XAIR_ARCH_X86_32:
        return "x86_32";
    case XAIR_ARCH_X86_64:
        return "x86_64";
    default:
        return "unknown";
    }
}

const char *xair_lift_end_kind_name(xair_lift_end_kind kind) {
    switch (kind) {
    case XAIR_LIFT_END_FALLTHROUGH:
        return "fallthrough";
    case XAIR_LIFT_END_DIRECT_JUMP:
        return "direct_jump";
    case XAIR_LIFT_END_DIRECT_CBRANCH:
        return "direct_cbranch";
    case XAIR_LIFT_END_RETURN:
        return "return";
    case XAIR_LIFT_END_TRAP:
        return "trap";
    case XAIR_LIFT_END_INDIRECT_JUMP:
        return "indirect_jump";
    case XAIR_LIFT_END_UNSUPPORTED:
        return "unsupported";
    default:
        return "unknown";
    }
}

const char *xair_x86_reg_name(xair_x86_reg reg) {
    if ((unsigned)reg >= (unsigned)XAIR_X86_REG_COUNT) {
        return "invalid";
    }
    return x86_reg_names[reg];
}

const char *xair_x86_mnemonic_name(xair_x86_mnemonic mnemonic) {
    static const char *const names[] = {
        "invalid", "other", "nop", "mov", "movzx", "movsx", "movsxd", "lea", "xchg",
        "push", "pop", "pushf", "popf", "leave", "add", "sub", "adc", "sbb", "inc",
        "dec", "neg", "cmp", "and", "or", "xor", "not", "test", "shl", "shr", "sar",
        "rol", "ror", "mul", "imul", "div", "idiv", "bt", "bts", "btr", "btc", "bsf",
        "bsr", "tzcnt", "lzcnt", "popcnt", "bswap", "cmpxchg", "xadd", "call", "jmp", "jcc",
        "loop", "loope", "loopne", "jcxz", "jecxz", "jrcxz", "setcc", "cmovcc", "ret", "ud2", "int", "int3", "syscall", "cpuid", "rdtsc",
        "rdtscp", "xgetbv", "endbr64", "lfence", "mfence", "sfence", "pause", "prefetch", "movnti",
        "string", "vector_move", "vector_xor",
        "vector_compare", "vector", "movbe", "cbw", "cwde", "cdqe", "cwd", "cdq", "cqo",
        "shlx", "shrx", "sarx", "rorx"
    };
    return (unsigned)mnemonic < sizeof(names) / sizeof(names[0]) ? names[mnemonic] : "invalid";
}

const char *xair_x86_condition_name(xair_x86_condition condition) {
    static const char *const names[] = {
        "none", "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np",
        "l", "ge", "le", "g"
    };
    return (unsigned)condition < sizeof(names) / sizeof(names[0]) ? names[condition] : "none";
}

const xair_x86_decoder_backend *xair_x86_default_decoder(void) {
    const xair_x86_decoder_backend *zydis = xair_x86_zydis_decoder();

#if XAIR_ENABLE_BOOTSTRAP_DECODER
    return zydis == NULL ? xair_x86_stub_decoder() : zydis;
#else
    return zydis;
#endif
}

const char *xair_x86_decoder_name(const xair_x86_decoder_backend *decoder) {
    if (decoder == NULL) {
        decoder = xair_x86_default_decoder();
    }
    return decoder == NULL || decoder->name == NULL ? "unavailable" : decoder->name;
}

xair_status xair_x86_decode_instruction(
    xair_arch arch,
    const uint8_t *bytes,
    size_t size,
    uint64_t address,
    xair_x86_decoded_inst *out_inst) {
    const xair_x86_decoder_backend *decoder;
    xair_status status;
    size_t i;

    if (bytes == NULL || out_inst == NULL || size == 0 ||
        (arch != XAIR_ARCH_X86_32 && arch != XAIR_ARCH_X86_64)) return XAIR_ERR_BAD_ARG;
    decoder = xair_x86_default_decoder();
    if (decoder == NULL) return XAIR_ERR_UNSUPPORTED;
    if (size > XAIR_X86_MAX_INSTRUCTION_LENGTH) size = XAIR_X86_MAX_INSTRUCTION_LENGTH;
    status = arch == XAIR_ARCH_X86_64 ? decoder->decode64(bytes, size, out_inst) : decoder->decode32(bytes, size, out_inst);
    if (status != XAIR_OK) return status;
    if (out_inst->length <= size) memcpy(out_inst->bytes, bytes, out_inst->length);
    out_inst->address = address;
    out_inst->fallthrough = address + out_inst->length;
    out_inst->control_flags = 0;
    switch (out_inst->flow) {
    case XAIR_X86_FLOW_NORMAL:
        out_inst->control_flags = XAIR_X86_CONTROL_FALLTHROUGH;
        break;
    case XAIR_X86_FLOW_DIRECT_JUMP:
        out_inst->control_flags = XAIR_X86_CONTROL_DIRECT;
        break;
    case XAIR_X86_FLOW_CONDITIONAL_JUMP:
        out_inst->control_flags = XAIR_X86_CONTROL_FALLTHROUGH |
            XAIR_X86_CONTROL_DIRECT | XAIR_X86_CONTROL_CONDITIONAL;
        break;
    case XAIR_X86_FLOW_INDIRECT_JUMP:
        out_inst->control_flags = XAIR_X86_CONTROL_INDIRECT;
        break;
    case XAIR_X86_FLOW_DIRECT_CALL:
        out_inst->control_flags = XAIR_X86_CONTROL_FALLTHROUGH |
            XAIR_X86_CONTROL_DIRECT | XAIR_X86_CONTROL_CALL;
        break;
    case XAIR_X86_FLOW_INDIRECT_CALL:
        out_inst->control_flags = XAIR_X86_CONTROL_FALLTHROUGH |
            XAIR_X86_CONTROL_INDIRECT | XAIR_X86_CONTROL_CALL;
        break;
    case XAIR_X86_FLOW_RETURN:
        out_inst->control_flags = XAIR_X86_CONTROL_RETURN;
        break;
    case XAIR_X86_FLOW_TRAP:
        out_inst->control_flags = XAIR_X86_CONTROL_TRAP;
        break;
    }
    for (i = 0; i < out_inst->visible_operand_count && i < out_inst->operand_count; ++i) {
        const xair_x86_operand *operand = &out_inst->operands[i];
        if (operand->kind == XAIR_X86_OPERAND_IMMEDIATE && operand->immediate_is_relative) {
            out_inst->branch_target = out_inst->fallthrough + (uint64_t)(int64_t)operand->value.imm;
            out_inst->branch_target_valid = 1;
            break;
        }
    }
    return XAIR_OK;
}

static int image_offset(const xair_image *image, uint64_t address, size_t *out_offset) {
    uint64_t delta;

    if (image == NULL || out_offset == NULL || address < image->base) {
        return 0;
    }
    delta = address - image->base;
    if (delta > (uint64_t)SIZE_MAX || (size_t)delta >= image->size) {
        return 0;
    }
    *out_offset = (size_t)delta;
    return 1;
}

static xair_type x86_reg_type(const x86_lift_state *state) {
    return xair_type_i(state->reg_bits);
}

static xair_type x86_addr_type(const x86_lift_state *state) {
    return xair_type_addr(state->addr_bits);
}

static int x86_reg_supported(const x86_lift_state *state, xair_x86_reg reg) {
    return (unsigned)reg < (unsigned)XAIR_X86_REG_COUNT &&
        (state->arch == XAIR_ARCH_X86_64 || reg < XAIR_X86_R8);
}

static const char *x86_reg_name_for_state(const x86_lift_state *state, xair_x86_reg reg) {
    if (state->arch == XAIR_ARCH_X86_32 && (unsigned)reg < (unsigned)XAIR_X86_R8) {
        return x86_reg_names32[reg];
    }
    return xair_x86_reg_name(reg);
}

static xair_status x86_ensure_reg(
    x86_lift_state *state,
    xair_x86_reg reg,
    xair_value_id *out_value) {
    xair_status status;

    if (!x86_reg_supported(state, reg) || out_value == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    if (state->regs[reg] != XAIR_INVALID_ID) {
        *out_value = state->regs[reg];
        return XAIR_OK;
    }
    status = xair_block_add_param(
        state->module,
        state->block,
        x86_reg_type(state),
        x86_reg_name_for_state(state, reg),
        &state->regs[reg]);
    if (status != XAIR_OK) {
        return status;
    }
    if (state->result->input_reg_count >= XAIR_LIFT_MAX_REG_OUTPUTS) {
        return XAIR_ERR_RANGE;
    }
    state->result->input_regs[state->result->input_reg_count].reg = reg;
    state->result->input_regs[state->result->input_reg_count].value = state->regs[reg];
    ++state->result->input_reg_count;
    *out_value = state->regs[reg];
    return XAIR_OK;
}

static xair_status x86_ensure_vector(
    x86_lift_state *state, const xair_x86_register *reg, xair_value_id *out_value) {
    char name[16];
    xair_status status;
    if (state == NULL || reg == NULL || out_value == NULL ||
        reg->reg_class != XAIR_X86_REG_CLASS_VECTOR || reg->index >= XAIR_LIFT_MAX_VECTOR_OUTPUTS ||
        reg->width != 128) return XAIR_ERR_UNSUPPORTED;
    if (state->vectors[reg->index] != XAIR_INVALID_ID) {
        if (state->vector_widths[reg->index] != reg->width) return XAIR_ERR_UNSUPPORTED;
        *out_value = state->vectors[reg->index];
        return XAIR_OK;
    }
    (void)snprintf(name, sizeof(name), "xmm%u", (unsigned)reg->index);
    status = xair_block_add_param(state->module, state->block, xair_type_i(reg->width), name,
        &state->vectors[reg->index]);
    if (status != XAIR_OK) return status;
    if (state->result->input_vector_count >= XAIR_LIFT_MAX_VECTOR_OUTPUTS) return XAIR_ERR_RANGE;
    state->vector_widths[reg->index] = reg->width;
    state->result->input_vectors[state->result->input_vector_count].index = reg->index;
    state->result->input_vectors[state->result->input_vector_count].width = reg->width;
    state->result->input_vectors[state->result->input_vector_count].value = state->vectors[reg->index];
    ++state->result->input_vector_count;
    *out_value = state->vectors[reg->index];
    return XAIR_OK;
}

static xair_status x86_read_vector(
    x86_lift_state *state, const xair_x86_register *reg, xair_value_id *out_value) {
    return x86_ensure_vector(state, reg, out_value);
}

static xair_status x86_write_vector(
    x86_lift_state *state, const xair_x86_register *reg, xair_value_id value) {
    if (state == NULL || reg == NULL || reg->reg_class != XAIR_X86_REG_CLASS_VECTOR ||
        reg->index >= XAIR_LIFT_MAX_VECTOR_OUTPUTS || reg->width != 128) return XAIR_ERR_UNSUPPORTED;
    state->vectors[reg->index] = value;
    state->vector_widths[reg->index] = reg->width;
    state->written_vectors[reg->index] = 1;
    return XAIR_OK;
}

static xair_status x86_ensure_memory(x86_lift_state *state, xair_value_id *out_value) {
    xair_status status;

    if (out_value == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    if (state->has_memory) {
        *out_value = state->memory;
        return XAIR_OK;
    }
    status = xair_block_add_param(
        state->module,
        state->block,
        xair_type_mem(state->memory_space, state->addr_bits),
        "mem",
        &state->memory);
    if (status != XAIR_OK) {
        return status;
    }
    state->has_memory = 1;
    state->result->memory_in = state->memory;
    *out_value = state->memory;
    return XAIR_OK;
}

static void x86_write_reg(x86_lift_state *state, xair_x86_reg reg, xair_value_id value) {
    state->regs[reg] = value;
    state->written_regs[reg] = 1;
}

static xair_status x86_read_register(
    x86_lift_state *state,
    const xair_x86_register *reg,
    xair_value_id *out_value) {
    xair_value_id parent;
    xair_status status;
    if (reg == NULL || out_value == NULL || reg->reg_class != XAIR_X86_REG_CLASS_GPR ||
        reg->parent == XAIR_X86_REG_COUNT || reg->width == 0 || reg->width > state->reg_bits ||
        reg->bit_offset + reg->width > state->reg_bits) return XAIR_ERR_UNSUPPORTED;
    status = x86_ensure_reg(state, reg->parent, &parent);
    if (status != XAIR_OK) return status;
    if (reg->width == state->reg_bits && reg->bit_offset == 0) {
        *out_value = parent;
        return XAIR_OK;
    }
    return xair_build_extract(state->module, state->block, xair_type_i(reg->width), parent,
        reg->bit_offset, "reg_extract", out_value);
}

static xair_status x86_resize_value(
    x86_lift_state *state,
    xair_value_id value,
    uint16_t from_bits,
    uint16_t to_bits,
    int sign_extend,
    xair_value_id *out_value) {
    if (from_bits == to_bits) { *out_value = value; return XAIR_OK; }
    if (from_bits > to_bits) return xair_build_unary(state->module, state->block, XAIR_OP_TRUNC,
        xair_type_i(to_bits), value, "truncate", out_value);
    return xair_build_unary(state->module, state->block, sign_extend ? XAIR_OP_SEXT : XAIR_OP_ZEXT,
        xair_type_i(to_bits), value, sign_extend ? "sign_extend" : "zero_extend", out_value);
}

static xair_status x86_write_register(
    x86_lift_state *state,
    const xair_x86_register *reg,
    xair_value_id value) {
    xair_value_id resized;
    xair_status status;
    if (reg == NULL || reg->reg_class != XAIR_X86_REG_CLASS_GPR || reg->parent == XAIR_X86_REG_COUNT ||
        reg->width == 0 || reg->width > state->reg_bits || reg->bit_offset + reg->width > state->reg_bits)
        return XAIR_ERR_UNSUPPORTED;
    if (reg->width == state->reg_bits && reg->bit_offset == 0) {
        x86_write_reg(state, reg->parent, value);
        return XAIR_OK;
    }
    /* Architectural x86-64 rule: every 32-bit GPR write clears the upper half. */
    if (state->reg_bits == 64 && reg->width == 32 && reg->bit_offset == 0) {
        status = x86_resize_value(state, value, 32, 64, 0, &resized);
        if (status == XAIR_OK) x86_write_reg(state, reg->parent, resized);
        return status;
    }
    {
        xair_value_id parent, widened, shifted = XAIR_INVALID_ID, mask_value, cleared, merged;
        uint64_t low_mask = xair_low_mask(reg->width);
        uint64_t field_mask = low_mask << reg->bit_offset;
        status = x86_ensure_reg(state, reg->parent, &parent);
        if (status != XAIR_OK) return status;
        status = x86_resize_value(state, value, reg->width, state->reg_bits, 0, &widened);
        if (status != XAIR_OK) return status;
        if (reg->bit_offset != 0) {
            xair_value_id shift;
            status = xair_build_const_u64(state->module, state->block, x86_reg_type(state), reg->bit_offset, "alias_shift", &shift);
            if (status != XAIR_OK) return status;
            status = xair_build_binary(state->module, state->block, XAIR_OP_SHL, x86_reg_type(state), widened, shift, "alias_insert", &shifted);
            if (status != XAIR_OK) return status;
        } else shifted = widened;
        status = xair_build_const_u64(state->module, state->block, x86_reg_type(state), ~field_mask, "alias_keep_mask", &mask_value);
        if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_AND, x86_reg_type(state), parent, mask_value, "alias_preserve", &cleared);
        if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_OR, x86_reg_type(state), cleared, shifted, "alias_merge", &merged);
        if (status == XAIR_OK) x86_write_reg(state, reg->parent, merged);
        return status;
    }
}

static xair_status x86_build_const_u64(
    x86_lift_state *state,
    xair_type type,
    uint64_t value,
    const char *name,
    xair_value_id *out_value) {
    return xair_build_const_u64(state->module, state->block, type, value, name, out_value);
}

static xair_status x86_set_zf_from_flags(x86_lift_state *state, xair_value_id flags) {
    static const xair_opcode extracts[6] = { XAIR_OP_FLAG_CF, XAIR_OP_FLAG_PF, XAIR_OP_FLAG_AF,
        XAIR_OP_FLAG_ZF, XAIR_OP_FLAG_SF, XAIR_OP_FLAG_OF };
    static const char *const names[6] = { "cf", "pf", "af", "zf", "sf", "of" };
    size_t i;
    for (i = 0; i < 6; ++i) {
        xair_status status = xair_build_unary(state->module, state->block, extracts[i], xair_type_i(1),
            flags, names[i], &state->flag_values[i]);
        if (status != XAIR_OK) return status;
        state->have_flag[i] = 1;
        state->flag_undefined[i] = 0;
    }
    state->zf = state->flag_values[X86_FLAG_ZF];
    state->has_zf = 1;
    return XAIR_OK;
}

static xair_status x86_const_int(x86_lift_state *state, int64_t value, const char *name, xair_value_id *out_value) {
    return x86_build_const_u64(state, x86_reg_type(state), (uint64_t)value, name, out_value);
}

static uint64_t x86_add_i64(uint64_t base, int64_t offset) {
    if (offset < 0) {
        return base - (uint64_t)(-offset);
    }
    return base + (uint64_t)offset;
}

static xair_status x86_int_to_addr(x86_lift_state *state, xair_value_id value, xair_value_id *out_addr) {
    return xair_build_unary(
        state->module,
        state->block,
        XAIR_OP_INT_TO_ADDR,
        x86_addr_type(state),
        value,
        "addr",
        out_addr);
}

static xair_status x86_addr_to_int(x86_lift_state *state, xair_value_id value, xair_value_id *out_int) {
    return xair_build_unary(
        state->module,
        state->block,
        XAIR_OP_ADDR_TO_INT,
        x86_reg_type(state),
        value,
        "lea",
        out_int);
}

static xair_status x86_addr_add_i64(
    x86_lift_state *state,
    xair_value_id base,
    int64_t offset,
    const char *name,
    xair_value_id *out_addr) {
    xair_value_id delta;
    xair_status status;

    status = x86_const_int(state, offset, "disp", &delta);
    if (status != XAIR_OK) {
        return status;
    }
    return xair_build_binary(
        state->module,
        state->block,
        XAIR_OP_ADDR_ADD,
        x86_addr_type(state),
        base,
        delta,
        name,
        out_addr);
}

static xair_status x86_build_linear_address(
    x86_lift_state *state,
    const xair_x86_memory_operand *mem,
    uint64_t next_pc,
    xair_value_id *out_addr) {
    xair_value_id addr = XAIR_INVALID_ID;
    xair_status status;

    if (state == NULL || mem == NULL || out_addr == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    if (mem->kind == XAIR_X86_MEM_RIP_REL) {
        return x86_build_const_u64(
            state,
            x86_addr_type(state),
            x86_add_i64(next_pc, mem->displacement),
            "rip_addr",
            out_addr);
    }
    if (mem->kind == XAIR_X86_MEM_ABSOLUTE) {
        return x86_build_const_u64(state, x86_addr_type(state), (uint64_t)mem->displacement,
            "absolute_addr", out_addr);
    }
    if (mem->kind != XAIR_X86_MEM_BASE_INDEX) {
        return XAIR_ERR_UNSUPPORTED;
    }
    if (mem->has_base) {
        xair_value_id base_value;

        status = x86_ensure_reg(state, mem->base.parent, &base_value);
        if (status != XAIR_OK) {
            return status;
        }
        status = x86_int_to_addr(state, base_value, &addr);
        if (status != XAIR_OK) {
            return status;
        }
    }
    if (mem->has_index) {
        xair_value_id index_value;
        xair_value_id scaled_value = XAIR_INVALID_ID;

        status = x86_ensure_reg(state, mem->index.parent, &index_value);
        if (status != XAIR_OK) {
            return status;
        }
        if (mem->scale != 1u) {
            xair_value_id scale_value;

            status = x86_const_int(state, (int64_t)mem->scale, "scale", &scale_value);
            if (status != XAIR_OK) {
                return status;
            }
            status = xair_build_binary(
                state->module,
                state->block,
                XAIR_OP_MUL,
                x86_reg_type(state),
                index_value,
                scale_value,
                "index",
                &scaled_value);
            if (status != XAIR_OK) {
                return status;
            }
        } else {
            scaled_value = index_value;
        }
        if (addr == XAIR_INVALID_ID) {
            status = x86_int_to_addr(state, scaled_value, &addr);
            if (status != XAIR_OK) {
                return status;
            }
        } else {
            status = xair_build_binary(
                state->module,
                state->block,
                XAIR_OP_ADDR_ADD,
                x86_addr_type(state),
                addr,
                scaled_value,
                "addr_index",
                &addr);
            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    if (addr == XAIR_INVALID_ID) {
        return x86_build_const_u64(
            state,
            x86_addr_type(state),
            (uint64_t)mem->displacement,
            "addr",
            out_addr);
    }
    if (mem->displacement != 0) {
        return x86_addr_add_i64(state, addr, mem->displacement, "addr_disp", out_addr);
    }
    *out_addr = addr;
    return XAIR_OK;
}

static xair_status x86_build_memory_address(
    x86_lift_state *state,
    const xair_x86_memory_operand *mem,
    uint64_t next_pc,
    xair_value_id *out_addr) {
    xair_value_id linear;
    xair_status status = x86_build_linear_address(state, mem, next_pc, &linear);
    if (status != XAIR_OK) return status;
    if (mem->has_segment && (mem->segment.index == 4u || mem->segment.index == 5u)) {
        unsigned index = mem->segment.index - 4u;
        xair_value_id offset;
        if (!state->have_segment_base[index]) {
            status = xair_block_add_param(state->module, state->block, x86_addr_type(state),
                index == 0 ? "fs_base" : "gs_base", &state->segment_bases[index]);
            if (status != XAIR_OK) return status;
            state->have_segment_base[index] = 1;
        }
        status = x86_addr_to_int(state, linear, &offset); if (status != XAIR_OK) return status;
        return xair_build_binary(state->module, state->block, XAIR_OP_ADDR_ADD, x86_addr_type(state),
            state->segment_bases[index], offset, index == 0 ? "fs_address" : "gs_address", out_addr);
    }
    *out_addr = linear;
    return XAIR_OK;
}

static xair_status x86_append_return(x86_lift_state *state, xair_value_id value) {
    if (state->result->return_count >= XAIR_LIFT_MAX_RETURNS) {
        return XAIR_ERR_RANGE;
    }
    state->result->return_values[state->result->return_count++] = value;
    return XAIR_OK;
}

static xair_status x86_finish_block(x86_lift_state *state) {
    size_t i;
    xair_status status;

    state->result->bytes_read = (size_t)(state->pc - state->result->start);
    state->result->next = state->pc;
    state->result->instructions = state->instructions;
    if (state->has_memory) {
        state->result->memory_out = state->memory;
        status = x86_append_return(state, state->memory);
        if (status != XAIR_OK) {
            return status;
        }
    }
    for (i = 0; i < XAIR_X86_REG_COUNT; ++i) {
        if (state->written_regs[i]) {
            if (state->result->output_reg_count >= XAIR_LIFT_MAX_REG_OUTPUTS) {
                return XAIR_ERR_RANGE;
            }
            state->result->output_regs[state->result->output_reg_count].reg = (xair_x86_reg)i;
            state->result->output_regs[state->result->output_reg_count].value = state->regs[i];
            ++state->result->output_reg_count;
            status = x86_append_return(state, state->regs[i]);
            if (status != XAIR_OK) {
                return status;
            }
        }
    }
    for (i = 0; i < XAIR_LIFT_MAX_VECTOR_OUTPUTS; ++i) {
        if (state->written_vectors[i]) {
            if (state->result->output_vector_count >= XAIR_LIFT_MAX_VECTOR_OUTPUTS) return XAIR_ERR_RANGE;
            state->result->output_vectors[state->result->output_vector_count].index = (uint16_t)i;
            state->result->output_vectors[state->result->output_vector_count].width = state->vector_widths[i];
            state->result->output_vectors[state->result->output_vector_count].value = state->vectors[i];
            ++state->result->output_vector_count;
            status = x86_append_return(state, state->vectors[i]);
            if (status != XAIR_OK) return status;
        }
    }
    for (i = 0; i < 6; ++i) {
        if (state->have_flag[i]) {
            state->result->output_flags[state->result->output_flag_count].bit = (uint8_t)i;
            state->result->output_flags[state->result->output_flag_count].value = state->flag_values[i];
            ++state->result->output_flag_count;
            if (!state->flag_undefined[i]) {
                status = x86_append_return(state, state->flag_values[i]);
                if (status != XAIR_OK) return status;
            }
        }
    }
    if (state->result->end_kind == XAIR_LIFT_END_DIRECT_CBRANCH &&
        state->result->branch_condition != XAIR_INVALID_ID) {
        status = x86_append_return(state, state->result->branch_condition);
        if (status != XAIR_OK) {
            return status;
        }
    }
    if (state->result->end_kind == XAIR_LIFT_END_INDIRECT_JUMP &&
        state->result->indirect_target != XAIR_INVALID_ID) {
        status = x86_append_return(state, state->result->indirect_target);
        if (status != XAIR_OK) return status;
    }
    if (!state->emit_return_terminator) {
        return XAIR_OK;
    }
    return xair_set_return(
        state->module,
        state->block,
        state->result->return_values,
        state->result->return_count);
}

static xair_status x86_emit_modeled_instruction(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, int intrinsic) {
    xair_op_attributes attributes;
    xair_value_id inputs[XAIR_X86_MAX_OPERANDS + 1];
    xair_type result_types[XAIR_X86_MAX_OPERANDS + 1];
    const char *result_names[XAIR_X86_MAX_OPERANDS + 1];
    xair_value_id results[XAIR_X86_MAX_OPERANDS + 1];
    xair_x86_register written_regs[XAIR_X86_MAX_OPERANDS];
    size_t written_result_indices[XAIR_X86_MAX_OPERANDS];
    size_t input_count = 0, result_count = 0, written_count = 0, i;
    size_t memory_result_index = SIZE_MAX;
    char semantic[64];
    const char *mnemonic = xair_x86_mnemonic_name(inst->mnemonic);
    xair_status status;
    memset(&attributes, 0, sizeof(attributes));
    if (inst->mnemonic == XAIR_X86_MNEMONIC_OTHER) {
        const char *decoded = xair_x86_decoder_mnemonic_name(inst->decoder_mnemonic);
        if (strcmp(decoded, "unknown") != 0) mnemonic = decoded;
    }
    (void)snprintf(semantic, sizeof(semantic), "x86.%s.%s", intrinsic ? "intrinsic" : "opaque",
        mnemonic);
    attributes.kind = intrinsic ? XAIR_ATTR_INTRINSIC : XAIR_ATTR_OPAQUE;
    attributes.flag_reads = inst->flags_read;
    attributes.flag_writes = inst->flags_written | inst->flags_undefined;
    if (inst->flags_read != 0) attributes.effects |= XAIR_EFFECT_READ_FLAGS;
    if ((inst->flags_written | inst->flags_undefined) != 0) attributes.effects |= XAIR_EFFECT_WRITE_FLAGS;
    if ((inst->attributes & XAIR_X86_ATTR_LOCK) != 0) attributes.effects |= XAIR_EFFECT_ATOMIC | XAIR_EFFECT_BARRIER;
    if (inst->mnemonic == XAIR_X86_MNEMONIC_DIV || inst->mnemonic == XAIR_X86_MNEMONIC_IDIV ||
        inst->mnemonic == XAIR_X86_MNEMONIC_SYSCALL) attributes.effects |= XAIR_EFFECT_MAY_FAULT;
    for (i = 0; i < inst->operand_count && i < XAIR_X86_MAX_OPERANDS; ++i) {
        const xair_x86_operand *operand = &inst->operands[i];
        if (operand->kind == XAIR_X86_OPERAND_REGISTER &&
            (operand->value.reg.reg_class == XAIR_X86_REG_CLASS_GPR ||
             operand->value.reg.reg_class == XAIR_X86_REG_CLASS_VECTOR)) {
            xair_x86_register modeled_reg = operand->value.reg;
            /* The Phase 3 architectural vector state is XMM-only.  Preserve the
             * low 128 bits conservatively when an opaque AVX instruction names
             * the corresponding YMM/ZMM register. */
            if (modeled_reg.reg_class == XAIR_X86_REG_CLASS_VECTOR && modeled_reg.width > 128)
                modeled_reg.width = 128;
            if ((operand->actions & (XAIR_X86_ACTION_READ | XAIR_X86_ACTION_COND_READ)) != 0) {
                status = modeled_reg.reg_class == XAIR_X86_REG_CLASS_VECTOR ?
                    x86_read_vector(state, &modeled_reg, &inputs[input_count]) :
                    x86_read_register(state, &modeled_reg, &inputs[input_count]);
                if (status != XAIR_OK) return status;
                ++input_count;
                if (operand->value.reg.reg_class == XAIR_X86_REG_CLASS_GPR)
                    attributes.register_reads |= UINT64_C(1) << operand->value.reg.parent;
            }
            if ((operand->actions & (XAIR_X86_ACTION_WRITE | XAIR_X86_ACTION_COND_WRITE)) != 0) {
                result_types[result_count] = xair_type_i(modeled_reg.width);
                result_names[result_count] = "opaque_register";
                written_regs[written_count] = modeled_reg;
                written_result_indices[written_count++] = result_count;
                ++result_count;
                if (operand->value.reg.reg_class == XAIR_X86_REG_CLASS_GPR)
                    attributes.register_writes |= UINT64_C(1) << operand->value.reg.parent;
            }
        } else if (operand->kind == XAIR_X86_OPERAND_MEMORY) {
            xair_value_id memory;
            status = x86_ensure_memory(state, &memory); if (status != XAIR_OK) return status;
            if (input_count == 0 || inputs[input_count - 1] != memory) inputs[input_count++] = memory;
            if ((operand->actions & (XAIR_X86_ACTION_READ | XAIR_X86_ACTION_COND_READ)) != 0)
                attributes.effects |= XAIR_EFFECT_READ_MEMORY;
            if ((operand->actions & (XAIR_X86_ACTION_WRITE | XAIR_X86_ACTION_COND_WRITE)) != 0) {
                attributes.effects |= XAIR_EFFECT_WRITE_MEMORY;
                memory_result_index = result_count;
                result_types[result_count] = xair_type_mem(state->memory_space, state->addr_bits);
                result_names[result_count++] = "opaque_memory";
            }
            attributes.effects |= XAIR_EFFECT_MAY_FAULT;
        }
    }
    attributes.semantic_id = semantic;
    attributes.confidence = XAIR_CONFIDENCE_EXACT;
    if (intrinsic) {
        xair_op_spec_v3 spec;
        memset(&spec, 0, sizeof(spec));
        spec.opcode = XAIR_OP_INTRINSIC; spec.inputs = inputs; spec.input_count = input_count;
        spec.result_types = result_types; spec.result_names = result_names; spec.result_count = result_count;
        spec.attributes = &attributes; spec.source = XAIR_INVALID_SOURCE_ID;
        status = xair_build_op_v3(state->module, state->block, &spec, results);
    } else {
        status = xair_build_opaque(state->module, state->block, attributes.effects != 0, inputs, input_count,
            result_types, result_names, result_count, &attributes, results);
    }
    if (status != XAIR_OK) return status;
    for (i = 0; i < written_count; ++i) {
        status = written_regs[i].reg_class == XAIR_X86_REG_CLASS_VECTOR ?
            x86_write_vector(state, &written_regs[i], results[written_result_indices[i]]) :
            x86_write_register(state, &written_regs[i], results[written_result_indices[i]]);
        if (status != XAIR_OK) return status;
    }
    if (memory_result_index != SIZE_MAX) {
        state->memory = results[memory_result_index]; state->result->memory_out = state->memory; state->has_memory = 1;
    }
    return XAIR_OK;
}

static xair_status x86_emit_opaque_instruction(
    x86_lift_state *state, const xair_x86_decoded_inst *inst) {
    ++state->result->opaque_instruction_count;
    if (state->result->opaque_address_count < XAIR_LIFT_MAX_OPAQUE_ADDRESSES)
        state->result->opaque_addresses[state->result->opaque_address_count++] = state->pc;
    else state->result->opaque_addresses_truncated = 1;
    return x86_emit_modeled_instruction(state, inst, 0);
}

static int x86_has_wide_vector_operand(const xair_x86_decoded_inst *inst) {
    size_t i;
    for (i = 0; i < inst->operand_count; ++i) {
        const xair_x86_operand *operand = &inst->operands[i];
        if (operand->size_bits > 128 ||
            (operand->kind == XAIR_X86_OPERAND_REGISTER &&
             operand->value.reg.reg_class == XAIR_X86_REG_CLASS_VECTOR &&
             operand->value.reg.width > 128)) return 1;
    }
    return 0;
}

static xair_status x86_lift_call(
    x86_lift_state *state, uint64_t target, xair_value_id indirect_target) {
    static const xair_x86_reg win64_saved[] = {
        XAIR_X86_RAX, XAIR_X86_RCX, XAIR_X86_RDX, XAIR_X86_R8,
        XAIR_X86_R9, XAIR_X86_R10, XAIR_X86_R11
    };
    static const xair_x86_reg sysv_saved[] = {
        XAIR_X86_RAX, XAIR_X86_RCX, XAIR_X86_RDX, XAIR_X86_RSI,
        XAIR_X86_RDI, XAIR_X86_R8, XAIR_X86_R9, XAIR_X86_R10, XAIR_X86_R11
    };
    static const xair_x86_reg x86_saved[] = {
        XAIR_X86_RAX, XAIR_X86_RCX, XAIR_X86_RDX
    };
    static const xair_x86_reg win64_args[] = {
        XAIR_X86_RCX, XAIR_X86_RDX, XAIR_X86_R8, XAIR_X86_R9
    };
    static const xair_x86_reg sysv_args[] = {
        XAIR_X86_RDI, XAIR_X86_RSI, XAIR_X86_RDX, XAIR_X86_RCX,
        XAIR_X86_R8, XAIR_X86_R9
    };
    const xair_x86_reg *caller_saved = x86_saved;
    const xair_x86_reg *argument_regs = NULL;
    size_t caller_saved_count = 3u, argument_count = 0;
    xair_value_id inputs[sizeof(sysv_args) / sizeof(sysv_args[0]) + 2u];
    xair_value_id results[10];
    xair_type result_types[10];
    static const char *const win64_names[] = {
        "call_rax", "call_rcx", "call_rdx", "call_r8", "call_r9",
        "call_r10", "call_r11", "call_memory"};
    static const char *const sysv_names[] = {
        "call_rax", "call_rcx", "call_rdx", "call_rsi", "call_rdi",
        "call_r8", "call_r9", "call_r10", "call_r11", "call_memory"};
    static const char *const x86_names[] = {
        "call_eax", "call_ecx", "call_edx", "call_memory"};
    const char *const *result_names = x86_names;
    xair_op_attributes attributes;
    xair_status status;
    size_t i;
    uint64_t register_reads = 0, register_writes = 0;
    if (state->calling_convention == XAIR_CC_WIN64) {
        caller_saved = win64_saved; caller_saved_count = 7u;
        argument_regs = win64_args; argument_count = 4u;
        result_names = win64_names;
    } else if (state->calling_convention == XAIR_CC_SYSV_X64) {
        caller_saved = sysv_saved; caller_saved_count = 9u;
        argument_regs = sysv_args; argument_count = 6u;
        result_names = sysv_names;
    }
    for (i = 0; i < argument_count; ++i) {
        status = x86_ensure_reg(state, argument_regs[i], &inputs[i]);
        if (status != XAIR_OK) return status;
        register_reads |= UINT64_C(1) << argument_regs[i];
    }
    status = x86_ensure_memory(state, &inputs[argument_count]);
    if (status != XAIR_OK) return status;
    if (indirect_target != XAIR_INVALID_ID) inputs[argument_count + 1u] = indirect_target;
    for (i = 0; i < caller_saved_count; ++i) {
        result_types[i] = x86_reg_type(state);
        register_writes |= UINT64_C(1) << caller_saved[i];
    }
    result_types[caller_saved_count] = xair_type_mem(state->memory_space, state->addr_bits);
    memset(&attributes, 0, sizeof(attributes));
    attributes.kind = XAIR_ATTR_CALL;
    attributes.effects = XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY |
        XAIR_EFFECT_WRITE_FLAGS | XAIR_EFFECT_MAY_FAULT;
    attributes.call_kind = indirect_target == XAIR_INVALID_ID ? XAIR_CALL_DIRECT_INTERNAL : XAIR_CALL_INDIRECT;
    attributes.calling_convention = state->calling_convention;
    attributes.direct_target = indirect_target == XAIR_INVALID_ID ? target : 0;
    attributes.register_reads = register_reads;
    attributes.register_writes = register_writes;
    attributes.confidence = XAIR_CONFIDENCE_HIGH;
    status = xair_build_call(state->module, state->block, inputs,
        argument_count + 1u + (indirect_target == XAIR_INVALID_ID ? 0u : 1u),
        result_types, result_names, caller_saved_count + 1u, &attributes, results);
    if (status != XAIR_OK) return status;
    for (i = 0; i < caller_saved_count; ++i) x86_write_reg(state, caller_saved[i], results[i]);
    state->memory = results[caller_saved_count];
    state->result->memory_out = results[caller_saved_count];
    state->has_memory = 1;
    return XAIR_OK;
}

static xair_status x86_lift_direct_call(x86_lift_state *state, uint64_t target) {
    return x86_lift_call(state, target, XAIR_INVALID_ID);
}

static xair_status x86_lift_indirect_call(x86_lift_state *state, xair_value_id target) {
    xair_status status = x86_lift_call(state, 0, target);
    if (status == XAIR_OK) state->result->indirect_target = target;
    return status;
}

static xair_status x86_finish_fallthrough(x86_lift_state *state) {
    state->result->end_kind = XAIR_LIFT_END_FALLTHROUGH;
    state->result->fallthrough = state->pc;
    return x86_finish_block(state);
}

static xair_status x86_finish_direct_jump(x86_lift_state *state, uint64_t target) {
    state->result->end_kind = XAIR_LIFT_END_DIRECT_JUMP;
    state->result->target = target;
    return x86_finish_block(state);
}

static xair_status x86_finish_indirect_jump(x86_lift_state *state, xair_value_id target) {
    state->result->end_kind = XAIR_LIFT_END_INDIRECT_JUMP;
    state->result->indirect_target = target;
    return x86_finish_block(state);
}

static xair_status x86_finish_return(x86_lift_state *state) {
    xair_value_id value;
    xair_status status = x86_ensure_reg(state, XAIR_X86_RAX, &value);
    if (status != XAIR_OK) return status;
    state->written_regs[XAIR_X86_RAX] = 1;
    /* The machine RET instruction has no explicit value operand, but the ABI
     * does. Preserve the live return registers so CFG stitching and semantic
     * consumers can recover a function result across basic-block boundaries. */
    state->result->end_kind = XAIR_LIFT_END_RETURN;
    return x86_finish_block(state);
}

static xair_status x86_finish_trap(x86_lift_state *state, uint32_t code) {
    int emit = state->emit_return_terminator;
    xair_status status;
    state->result->end_kind = XAIR_LIFT_END_TRAP;
    state->emit_return_terminator = 0;
    status = x86_finish_block(state);
    state->emit_return_terminator = emit;
    if (status != XAIR_OK || !emit) return status;
    return xair_set_trap(state->module, state->block, code);
}

static xair_status x86_finish_direct_cbranch(
    x86_lift_state *state,
    uint64_t target,
    uint64_t fallthrough,
    xair_value_id condition) {
    state->result->end_kind = XAIR_LIFT_END_DIRECT_CBRANCH;
    state->result->target = target;
    state->result->fallthrough = fallthrough;
    state->result->branch_condition = condition;
    return x86_finish_block(state);
}

static xair_status x86_get_flag(x86_lift_state *state, int flag, xair_value_id *out_value) {
    static const char *const names[6] = { "initial_cf", "initial_pf", "initial_af", "initial_zf", "initial_sf", "initial_of" };
    if (flag < 0 || flag >= 6 || out_value == NULL) return XAIR_ERR_BAD_ARG;
    if (!state->have_flag[flag]) {
        xair_status status = xair_block_add_param(state->module, state->block, xair_type_i(1), names[flag],
            &state->flag_values[flag]);
        if (status != XAIR_OK) return status;
        state->have_flag[flag] = 1;
        state->result->input_flags[state->result->input_flag_count].bit = (uint8_t)flag;
        state->result->input_flags[state->result->input_flag_count].value = state->flag_values[flag];
        ++state->result->input_flag_count;
        if (flag == X86_FLAG_ZF) { state->zf = state->flag_values[flag]; state->has_zf = 1; }
    }
    *out_value = state->flag_values[flag];
    return XAIR_OK;
}

static xair_status x86_bool_not(x86_lift_state *state, xair_value_id value, xair_value_id *out_value) {
    xair_value_id one;
    xair_status status = xair_build_const_u64(state->module, state->block, xair_type_i(1), 1, "true", &one);
    if (status != XAIR_OK) return status;
    return xair_build_binary(state->module, state->block, XAIR_OP_XOR, xair_type_i(1), value, one, "not", out_value);
}

static xair_status x86_condition_value(
    x86_lift_state *state,
    xair_x86_condition condition,
    xair_value_id *out_value) {
    xair_value_id cf, zf, sf, of, pf, a, b, t;
    xair_status status;
#define GET_FLAG(which, dst) do { status = x86_get_flag(state, (which), &(dst)); if (status != XAIR_OK) return status; } while (0)
    switch (condition) {
    case XAIR_X86_COND_O: GET_FLAG(X86_FLAG_OF, of); *out_value = of; return XAIR_OK;
    case XAIR_X86_COND_NO: GET_FLAG(X86_FLAG_OF, of); return x86_bool_not(state, of, out_value);
    case XAIR_X86_COND_B: GET_FLAG(X86_FLAG_CF, cf); *out_value = cf; return XAIR_OK;
    case XAIR_X86_COND_AE: GET_FLAG(X86_FLAG_CF, cf); return x86_bool_not(state, cf, out_value);
    case XAIR_X86_COND_E: GET_FLAG(X86_FLAG_ZF, zf); *out_value = zf; return XAIR_OK;
    case XAIR_X86_COND_NE: GET_FLAG(X86_FLAG_ZF, zf); return x86_bool_not(state, zf, out_value);
    case XAIR_X86_COND_BE:
        GET_FLAG(X86_FLAG_CF, cf); GET_FLAG(X86_FLAG_ZF, zf);
        return xair_build_binary(state->module, state->block, XAIR_OP_OR, xair_type_i(1), cf, zf, "cond_be", out_value);
    case XAIR_X86_COND_A:
        GET_FLAG(X86_FLAG_CF, cf); GET_FLAG(X86_FLAG_ZF, zf);
        status = x86_bool_not(state, cf, &a); if (status != XAIR_OK) return status;
        status = x86_bool_not(state, zf, &b); if (status != XAIR_OK) return status;
        return xair_build_binary(state->module, state->block, XAIR_OP_AND, xair_type_i(1), a, b, "cond_a", out_value);
    case XAIR_X86_COND_S: GET_FLAG(X86_FLAG_SF, sf); *out_value = sf; return XAIR_OK;
    case XAIR_X86_COND_NS: GET_FLAG(X86_FLAG_SF, sf); return x86_bool_not(state, sf, out_value);
    case XAIR_X86_COND_P: GET_FLAG(X86_FLAG_PF, pf); *out_value = pf; return XAIR_OK;
    case XAIR_X86_COND_NP: GET_FLAG(X86_FLAG_PF, pf); return x86_bool_not(state, pf, out_value);
    case XAIR_X86_COND_L: case XAIR_X86_COND_GE: case XAIR_X86_COND_LE: case XAIR_X86_COND_G:
        GET_FLAG(X86_FLAG_SF, sf); GET_FLAG(X86_FLAG_OF, of);
        status = xair_build_binary(state->module, state->block, XAIR_OP_XOR, xair_type_i(1), sf, of, "sf_xor_of", &t);
        if (status != XAIR_OK) return status;
        if (condition == XAIR_X86_COND_L) { *out_value = t; return XAIR_OK; }
        if (condition == XAIR_X86_COND_GE) return x86_bool_not(state, t, out_value);
        GET_FLAG(X86_FLAG_ZF, zf);
        if (condition == XAIR_X86_COND_LE)
            return xair_build_binary(state->module, state->block, XAIR_OP_OR, xair_type_i(1), zf, t, "cond_le", out_value);
        status = x86_bool_not(state, zf, &a); if (status != XAIR_OK) return status;
        status = x86_bool_not(state, t, &b); if (status != XAIR_OK) return status;
        return xair_build_binary(state->module, state->block, XAIR_OP_AND, xair_type_i(1), a, b, "cond_g", out_value);
    default: return XAIR_ERR_UNSUPPORTED;
    }
#undef GET_FLAG
}

static xair_status x86_loop_condition(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, xair_value_id *out_condition) {
    const xair_x86_register *counter = NULL;
    xair_value_id value, zero, condition;
    size_t i;
    xair_status status;
    for (i = 1; i < inst->operand_count; ++i) {
        const xair_x86_operand *operand = &inst->operands[i];
        if (operand->kind == XAIR_X86_OPERAND_REGISTER &&
            operand->value.reg.reg_class == XAIR_X86_REG_CLASS_GPR) {
            counter = &operand->value.reg;
            break;
        }
    }
    if (counter == NULL || counter->width == 0 || counter->width > 64) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_register(state, counter, &value); if (status != XAIR_OK) return status;
    status = xair_build_const_u64(state->module, state->block, xair_type_i(counter->width), 0, "counter_zero", &zero);
    if (status != XAIR_OK) return status;
    if (inst->mnemonic == XAIR_X86_MNEMONIC_JCXZ || inst->mnemonic == XAIR_X86_MNEMONIC_JECXZ ||
        inst->mnemonic == XAIR_X86_MNEMONIC_JRCXZ) {
        return xair_build_binary(state->module, state->block, XAIR_OP_EQ, xair_type_i(1), value, zero,
            "counter_is_zero", out_condition);
    }
    {
        xair_value_id one;
        status = xair_build_const_u64(state->module, state->block, xair_type_i(counter->width), 1, "counter_one", &one);
        if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_SUB, xair_type_i(counter->width), value, one,
            "loop_counter", &value); if (status != XAIR_OK) return status;
        status = x86_write_register(state, counter, value); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_NE, xair_type_i(1), value, zero,
            "loop_counter_nonzero", &condition); if (status != XAIR_OK) return status;
    }
    if (inst->mnemonic == XAIR_X86_MNEMONIC_LOOPE || inst->mnemonic == XAIR_X86_MNEMONIC_LOOPNE) {
        xair_value_id zf;
        status = x86_get_flag(state, X86_FLAG_ZF, &zf); if (status != XAIR_OK) return status;
        if (inst->mnemonic == XAIR_X86_MNEMONIC_LOOPNE) {
            status = x86_bool_not(state, zf, &zf); if (status != XAIR_OK) return status;
        }
        status = xair_build_binary(state->module, state->block, XAIR_OP_AND, xair_type_i(1), condition, zf,
            "loop_condition", &condition); if (status != XAIR_OK) return status;
    }
    *out_condition = condition;
    return XAIR_OK;
}

static xair_status x86_mark_undefined_flags(x86_lift_state *state, uint32_t undefined_mask) {
    static const uint32_t masks[6] = { 1u << 0, 1u << 2, 1u << 4, 1u << 6, 1u << 7, 1u << 11 };
    size_t i;
    for (i = 0; i < 6; ++i) {
        if ((undefined_mask & masks[i]) != 0) {
            xair_status status = xair_build_unknown(state->module, state->block, xair_type_i(1),
                "undefined_x86_flag", "undefined_flag", &state->flag_values[i]);
            if (status != XAIR_OK) return status;
            state->have_flag[i] = 1;
            state->flag_undefined[i] = 1;
        }
    }
    if (state->have_flag[X86_FLAG_ZF]) { state->zf = state->flag_values[X86_FLAG_ZF]; state->has_zf = 1; }
    return XAIR_OK;
}

static int x86_get_reg_alias(
    const xair_x86_decoded_inst *inst,
    size_t index,
    const xair_x86_register **out_reg) {
    if (inst == NULL || out_reg == NULL || index >= inst->operand_count ||
        inst->operands[index].kind != XAIR_X86_OPERAND_REGISTER ||
        inst->operands[index].value.reg.reg_class != XAIR_X86_REG_CLASS_GPR) return 0;
    *out_reg = &inst->operands[index].value.reg;
    return 1;
}

static int x86_get_imm_operand(
    const xair_x86_decoded_inst *inst,
    size_t index,
    int64_t *out_value) {
    if (inst == NULL || out_value == NULL || index >= inst->operand_count ||
        inst->operands[index].kind != XAIR_X86_OPERAND_IMMEDIATE) {
        return 0;
    }
    *out_value = (int64_t)inst->operands[index].value.imm;
    return 1;
}

static int x86_get_mem_operand(
    const xair_x86_decoded_inst *inst,
    size_t index,
    const xair_x86_memory_operand **out_mem) {
    if (inst == NULL || out_mem == NULL || index >= inst->operand_count ||
        inst->operands[index].kind != XAIR_X86_OPERAND_MEMORY) {
        return 0;
    }
    *out_mem = &inst->operands[index].value.mem;
    return 1;
}

static xair_status x86_read_operand(
    x86_lift_state *state,
    const xair_x86_operand *operand,
    uint64_t next_pc,
    xair_value_id *out_value) {
    if (operand == NULL || out_value == NULL || operand->size_bits == 0 || operand->size_bits > 128)
        return XAIR_ERR_UNSUPPORTED;
    if (operand->kind == XAIR_X86_OPERAND_REGISTER) {
        if (operand->value.reg.reg_class == XAIR_X86_REG_CLASS_VECTOR)
            return x86_read_vector(state, &operand->value.reg, out_value);
        return x86_read_register(state, &operand->value.reg, out_value);
    }
    if (operand->kind == XAIR_X86_OPERAND_IMMEDIATE) return xair_build_const_u64(state->module, state->block,
        xair_type_i(operand->size_bits), operand->value.imm, "imm", out_value);
    if (operand->kind == XAIR_X86_OPERAND_MEMORY) {
        xair_value_id memory, address;
        xair_status status = x86_ensure_memory(state, &memory);
        if (status != XAIR_OK) return status;
        status = x86_build_memory_address(state, &operand->value.mem, next_pc, &address);
        if (status != XAIR_OK) return status;
        return xair_build_load(state->module, state->block, xair_type_i(operand->size_bits), memory,
            address, XAIR_ENDIAN_LE, "load", out_value);
    }
    return XAIR_ERR_UNSUPPORTED;
}

static xair_status x86_write_operand(
    x86_lift_state *state,
    const xair_x86_operand *operand,
    uint64_t next_pc,
    xair_value_id value) {
    if (operand == NULL) return XAIR_ERR_BAD_ARG;
    if (operand->kind == XAIR_X86_OPERAND_REGISTER) {
        if (operand->value.reg.reg_class == XAIR_X86_REG_CLASS_VECTOR)
            return x86_write_vector(state, &operand->value.reg, value);
        return x86_write_register(state, &operand->value.reg, value);
    }
    if (operand->kind == XAIR_X86_OPERAND_MEMORY) {
        xair_value_id memory, address, next_memory;
        xair_status status = x86_ensure_memory(state, &memory);
        if (status != XAIR_OK) return status;
        status = x86_build_memory_address(state, &operand->value.mem, next_pc, &address);
        if (status != XAIR_OK) return status;
        status = xair_build_store(state->module, state->block, memory, address, value, XAIR_ENDIAN_LE,
            "store", &next_memory);
        if (status == XAIR_OK) { state->memory = next_memory; state->result->memory_out = next_memory; }
        return status;
    }
    return XAIR_ERR_UNSUPPORTED;
}

static xair_status x86_lift_mov_decoded(
    x86_lift_state *state,
    const xair_x86_decoded_inst *inst,
    uint64_t next_pc) {
    xair_value_id value;
    uint16_t source_bits;
    uint16_t destination_bits;
    xair_status status;
    if (inst->visible_operand_count < 2 || inst->operands[0].size_bits == 0 || inst->operands[1].size_bits == 0)
        return XAIR_ERR_UNSUPPORTED;
    source_bits = inst->operands[1].size_bits;
    destination_bits = inst->operands[0].size_bits;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &value);
    if (status != XAIR_OK) return status;
    status = x86_resize_value(state, value, source_bits, destination_bits,
        inst->mnemonic == XAIR_X86_MNEMONIC_MOVSX || inst->mnemonic == XAIR_X86_MNEMONIC_MOVSXD, &value);
    if (status != XAIR_OK) return status;
    return x86_write_operand(state, &inst->operands[0], next_pc, value);
}

static xair_status x86_low_bits(
    x86_lift_state *state, xair_value_id value, uint16_t bits,
    const char *name, xair_value_id *out_value) {
    xair_type type = xair_value_type(state->module, value);
    if (type.kind != XAIR_TYPE_INT || bits == 0 || bits > type.bits)
        return XAIR_ERR_UNSUPPORTED;
    if (bits == type.bits) {
        *out_value = value;
        return XAIR_OK;
    }
    return xair_build_extract(state->module, state->block, xair_type_i(bits),
        value, 0, name, out_value);
}

static xair_status x86_lift_vector_move_decoded(
    x86_lift_state *state, const xair_x86_decoded_inst *inst,
    uint64_t next_pc) {
    const xair_x86_operand *destination;
    const xair_x86_operand *source;
    int destination_vector;
    int source_vector;
    xair_value_id value;
    xair_status status;
    uint16_t bits;

    if (inst->visible_operand_count < 2) return XAIR_ERR_UNSUPPORTED;
    destination = &inst->operands[0];
    source = &inst->operands[inst->visible_operand_count >= 3 ? 2 : 1];
    destination_vector = destination->kind == XAIR_X86_OPERAND_REGISTER &&
        destination->value.reg.reg_class == XAIR_X86_REG_CLASS_VECTOR;
    source_vector = source->kind == XAIR_X86_OPERAND_REGISTER &&
        source->value.reg.reg_class == XAIR_X86_REG_CLASS_VECTOR;

    if (!destination_vector && !source_vector)
        return x86_lift_mov_decoded(state, inst, next_pc);
    if (destination->size_bits == 128 && source->size_bits == 128)
        return x86_lift_mov_decoded(state, inst, next_pc);

    bits = destination_vector ? source->size_bits : destination->size_bits;
    if (bits != 32 && bits != 64) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, source, next_pc, &value);
    if (status != XAIR_OK) return status;
    status = x86_low_bits(state, value, bits, "vector_move_low", &value);
    if (status != XAIR_OK) return status;

    if (!destination_vector)
        return x86_write_operand(state, destination, next_pc, value);

    {
        const char *mnemonic = xair_x86_decoder_mnemonic_name(
            inst->decoder_mnemonic);
        const int preserve_upper = source_vector &&
            (strcmp(mnemonic, "movss") == 0 || strcmp(mnemonic, "movsd") == 0);
        if (preserve_upper || inst->visible_operand_count >= 3) {
            const xair_x86_operand *upper_source = inst->visible_operand_count >= 3
                ? &inst->operands[1] : destination;
            xair_value_id upper_value;
            xair_value_id upper;
            xair_value_id combined;
            status = x86_read_operand(state, upper_source, next_pc, &upper_value);
            if (status != XAIR_OK) return status;
            status = xair_build_extract(state->module, state->block,
                xair_type_i((uint16_t)(128u - bits)), upper_value, bits,
                "vector_move_upper", &upper);
            if (status != XAIR_OK) return status;
            status = xair_build_binary(state->module, state->block,
                XAIR_OP_CONCAT, xair_type_i(128), upper, value,
                "vector_move", &combined);
            if (status != XAIR_OK) return status;
            value = combined;
        } else {
            status = x86_resize_value(state, value, bits, 128, 0, &value);
            if (status != XAIR_OK) return status;
        }
    }
    return x86_write_operand(state, destination, next_pc, value);
}

static xair_status x86_lift_xchg_decoded(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_value_id lhs, rhs;
    xair_status status;
    if (inst->visible_operand_count < 2 || inst->operands[0].size_bits != inst->operands[1].size_bits)
        return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, &inst->operands[0], next_pc, &lhs); if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &rhs); if (status != XAIR_OK) return status;
    status = x86_write_operand(state, &inst->operands[0], next_pc, rhs); if (status != XAIR_OK) return status;
    return x86_write_operand(state, &inst->operands[1], next_pc, lhs);
}

static xair_status x86_lift_setcc_decoded(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_value_id condition, value;
    xair_status status;
    if (inst->visible_operand_count < 1) return XAIR_ERR_UNSUPPORTED;
    status = x86_condition_value(state, inst->condition, &condition); if (status != XAIR_OK) return status;
    status = x86_resize_value(state, condition, 1, inst->operands[0].size_bits, 0, &value);
    if (status != XAIR_OK) return status;
    return x86_write_operand(state, &inst->operands[0], next_pc, value);
}

static xair_status x86_lift_cmovcc_decoded(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_value_id condition, old_value, new_value, selected;
    xair_status status;
    if (inst->visible_operand_count < 2 || inst->operands[0].size_bits != inst->operands[1].size_bits)
        return XAIR_ERR_UNSUPPORTED;
    status = x86_condition_value(state, inst->condition, &condition); if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &inst->operands[0], next_pc, &old_value); if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &new_value); if (status != XAIR_OK) return status;
    status = xair_build_select(state->module, state->block, condition, new_value, old_value, "cmov", &selected);
    if (status != XAIR_OK) return status;
    return x86_write_operand(state, &inst->operands[0], next_pc, selected);
}

static xair_status x86_lift_lea_decoded(
    x86_lift_state *state,
    const xair_x86_decoded_inst *inst,
    uint64_t next_pc) {
    const xair_x86_register *dst;
    const xair_x86_memory_operand *mem;
    xair_value_id addr;
    xair_value_id value;
    xair_status status;

    if (!x86_get_reg_alias(inst, 0, &dst) || !x86_get_mem_operand(inst, 1, &mem)) {
        return XAIR_ERR_UNSUPPORTED;
    }
    status = x86_build_memory_address(state, mem, next_pc, &addr);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_addr_to_int(state, addr, &value);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_resize_value(state, value, state->reg_bits, dst->width, 0, &value);
    if (status != XAIR_OK) return status;
    return x86_write_register(state, dst, value);
}

static xair_status x86_lift_alu_decoded(x86_lift_state *state, const xair_x86_decoded_inst *inst) {
    const xair_x86_operand *dst;
    xair_value_id lhs, rhs = XAIR_INVALID_ID, value = XAIR_INVALID_ID, flags, zero;
    xair_value_id carry = XAIR_INVALID_ID, widened = XAIR_INVALID_ID, original_rhs = XAIR_INVALID_ID;
    xair_value_id old_flags[6] = { XAIR_INVALID_ID, XAIR_INVALID_ID, XAIR_INVALID_ID,
        XAIR_INVALID_ID, XAIR_INVALID_ID, XAIR_INVALID_ID };
    xair_opcode value_opcode = XAIR_OP_ADD;
    xair_opcode flags_opcode = XAIR_OP_FLAGS_ADD;
    uint16_t bits;
    int writes_result = 1;
    xair_status status;
    if (inst->visible_operand_count == 0) return XAIR_ERR_UNSUPPORTED;
    dst = &inst->operands[0]; bits = dst->size_bits;
    if (bits == 0 || bits > 64) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, dst, state->pc + inst->length, &lhs);
    if (status != XAIR_OK) return status;
    if (inst->visible_operand_count > 1) {
        status = x86_read_operand(state, &inst->operands[1], state->pc + inst->length, &rhs);
        if (status != XAIR_OK) return status;
        status = x86_resize_value(state, rhs, inst->operands[1].size_bits, bits,
            inst->operands[1].kind == XAIR_X86_OPERAND_IMMEDIATE && inst->operands[1].immediate_is_signed, &rhs);
        if (status != XAIR_OK) return status;
    }
    switch (inst->mnemonic) {
    case XAIR_X86_MNEMONIC_ADD: value_opcode = XAIR_OP_ADD; flags_opcode = XAIR_OP_FLAGS_ADD; break;
    case XAIR_X86_MNEMONIC_SUB: value_opcode = XAIR_OP_SUB; flags_opcode = XAIR_OP_FLAGS_SUB; break;
    case XAIR_X86_MNEMONIC_CMP: value_opcode = XAIR_OP_SUB; flags_opcode = XAIR_OP_FLAGS_SUB; writes_result = 0; break;
    case XAIR_X86_MNEMONIC_ADC: case XAIR_X86_MNEMONIC_SBB:
        status = x86_get_flag(state, X86_FLAG_CF, &carry); if (status != XAIR_OK) return status;
        status = x86_resize_value(state, carry, 1, bits, 0, &widened); if (status != XAIR_OK) return status;
        original_rhs = rhs;
        value_opcode = inst->mnemonic == XAIR_X86_MNEMONIC_ADC ? XAIR_OP_ADD : XAIR_OP_SUB;
        flags_opcode = inst->mnemonic == XAIR_X86_MNEMONIC_ADC ? XAIR_OP_FLAGS_ADD : XAIR_OP_FLAGS_SUB;
        break;
    case XAIR_X86_MNEMONIC_INC: case XAIR_X86_MNEMONIC_DEC:
        status = x86_get_flag(state, X86_FLAG_CF, &carry); if (status != XAIR_OK) return status;
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), 1, "one", &rhs);
        if (status != XAIR_OK) return status;
        value_opcode = inst->mnemonic == XAIR_X86_MNEMONIC_INC ? XAIR_OP_ADD : XAIR_OP_SUB;
        flags_opcode = inst->mnemonic == XAIR_X86_MNEMONIC_INC ? XAIR_OP_FLAGS_ADD : XAIR_OP_FLAGS_SUB;
        break;
    case XAIR_X86_MNEMONIC_NEG:
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), 0, "zero", &zero);
        if (status != XAIR_OK) return status;
        rhs = lhs; lhs = zero; value_opcode = XAIR_OP_SUB; flags_opcode = XAIR_OP_FLAGS_SUB; break;
    case XAIR_X86_MNEMONIC_AND: value_opcode = XAIR_OP_AND; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    case XAIR_X86_MNEMONIC_OR: value_opcode = XAIR_OP_OR; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    case XAIR_X86_MNEMONIC_XOR: value_opcode = XAIR_OP_XOR; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    case XAIR_X86_MNEMONIC_TEST: value_opcode = XAIR_OP_AND; flags_opcode = XAIR_OP_FLAGS_LOGIC; writes_result = 0; break;
    case XAIR_X86_MNEMONIC_NOT:
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), UINT64_MAX, "ones", &rhs);
        if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_XOR, xair_type_i(bits), lhs, rhs, "not", &value);
        if (status != XAIR_OK) return status;
        return x86_write_operand(state, dst, state->pc + inst->length, value);
    case XAIR_X86_MNEMONIC_SHL: value_opcode = XAIR_OP_SHL; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    case XAIR_X86_MNEMONIC_SHR: value_opcode = XAIR_OP_LSHR; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    case XAIR_X86_MNEMONIC_SAR: value_opcode = XAIR_OP_ASHR; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    case XAIR_X86_MNEMONIC_ROL: value_opcode = XAIR_OP_ROL; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    case XAIR_X86_MNEMONIC_ROR: value_opcode = XAIR_OP_ROR; flags_opcode = XAIR_OP_FLAGS_LOGIC; break;
    default: return XAIR_ERR_UNSUPPORTED;
    }
    if (inst->mnemonic == XAIR_X86_MNEMONIC_SHL || inst->mnemonic == XAIR_X86_MNEMONIC_SHR ||
        inst->mnemonic == XAIR_X86_MNEMONIC_SAR || inst->mnemonic == XAIR_X86_MNEMONIC_ROL ||
        inst->mnemonic == XAIR_X86_MNEMONIC_ROR) {
        xair_value_id mask;
        size_t flag_i;
        for (flag_i = 0; flag_i < 6; ++flag_i) {
            status = x86_get_flag(state, (int)flag_i, &old_flags[flag_i]); if (status != XAIR_OK) return status;
        }
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), bits == 64 ? 0x3fu : 0x1fu,
            "x86_shift_mask", &mask); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_AND, xair_type_i(bits), rhs, mask,
            "masked_count", &rhs); if (status != XAIR_OK) return status;
    }
    if (inst->mnemonic == XAIR_X86_MNEMONIC_ADC || inst->mnemonic == XAIR_X86_MNEMONIC_SBB) {
        xair_value_id first, first_flags, carry_flags, logic_flags;
        xair_value_id first_cf, second_cf, first_of, second_of, first_af, second_af;
        status = xair_build_binary(state->module, state->block, value_opcode, xair_type_i(bits), lhs,
            original_rhs, "carry_stage0", &first); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, value_opcode, xair_type_i(bits), first,
            widened, xair_x86_mnemonic_name(inst->mnemonic), &value); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, flags_opcode, xair_type_flags(6), lhs,
            original_rhs, "carry_flags0", &first_flags); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, flags_opcode, xair_type_flags(6), first,
            widened, "carry_flags1", &carry_flags); if (status != XAIR_OK) return status;
        status = xair_build_unary(state->module, state->block, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), value,
            "carry_result_flags", &logic_flags); if (status != XAIR_OK) return status;
        status = x86_set_zf_from_flags(state, logic_flags); if (status != XAIR_OK) return status;
        /* The two stages can overflow in opposite signed directions.
           In that case their wraps cancel. CF and AF propagate instead. */
#define MERGE_CARRY_FLAG(flag_index, extract_opcode, merge_opcode, label) do { \
        status = xair_build_unary(state->module, state->block, (extract_opcode), xair_type_i(1), first_flags, #label "0", &first_##label); \
        if (status != XAIR_OK) return status; \
        status = xair_build_unary(state->module, state->block, (extract_opcode), xair_type_i(1), carry_flags, #label "1", &second_##label); \
        if (status != XAIR_OK) return status; \
        status = xair_build_binary(state->module, state->block, (merge_opcode), xair_type_i(1), first_##label, second_##label, #label, &state->flag_values[(flag_index)]); \
        if (status != XAIR_OK) return status; \
    } while (0)
        MERGE_CARRY_FLAG(X86_FLAG_CF, XAIR_OP_FLAG_CF, XAIR_OP_OR, cf);
        MERGE_CARRY_FLAG(X86_FLAG_OF, XAIR_OP_FLAG_OF, XAIR_OP_XOR, of);
        MERGE_CARRY_FLAG(X86_FLAG_AF, XAIR_OP_FLAG_AF, XAIR_OP_OR, af);
#undef MERGE_CARRY_FLAG
        return x86_write_operand(state, dst, state->pc + inst->length, value);
    }
    status = xair_build_binary(state->module, state->block, value_opcode, xair_type_i(bits), lhs, rhs,
        xair_x86_mnemonic_name(inst->mnemonic), &value);
    if (status != XAIR_OK) return status;
    if (flags_opcode == XAIR_OP_FLAGS_LOGIC) {
        status = xair_build_unary(state->module, state->block, XAIR_OP_FLAGS_LOGIC, xair_type_flags(6), value,
            "logic_flags", &flags);
    } else {
        status = xair_build_binary(state->module, state->block, flags_opcode, xair_type_flags(6), lhs, rhs,
            "flags", &flags);
    }
    if (status != XAIR_OK) return status;
    status = x86_set_zf_from_flags(state, flags); if (status != XAIR_OK) return status;
    {
        static const uint32_t flag_masks[6] = { 1u << 0, 1u << 2, 1u << 4, 1u << 6, 1u << 7, 1u << 11 };
        const int shift_or_rotate = inst->mnemonic == XAIR_X86_MNEMONIC_SHL || inst->mnemonic == XAIR_X86_MNEMONIC_SHR ||
            inst->mnemonic == XAIR_X86_MNEMONIC_SAR || inst->mnemonic == XAIR_X86_MNEMONIC_ROL ||
            inst->mnemonic == XAIR_X86_MNEMONIC_ROR;
        xair_value_id count_zero = XAIR_INVALID_ID;
        size_t flag_i;
        if (shift_or_rotate) {
            xair_value_id zero_count, one_count, count_one, cf, of, undefined_of;
            status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), 0, "zero_count", &zero_count);
            if (status != XAIR_OK) return status;
            status = xair_build_binary(state->module, state->block, XAIR_OP_EQ, xair_type_i(1), rhs, zero_count,
                "count_zero", &count_zero); if (status != XAIR_OK) return status;
            status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), 1, "one_count", &one_count);
            if (status != XAIR_OK) return status;
            status = xair_build_binary(state->module, state->block, XAIR_OP_EQ, xair_type_i(1), rhs, one_count,
                "count_one", &count_one); if (status != XAIR_OK) return status;
            if (inst->mnemonic == XAIR_X86_MNEMONIC_ROL) {
                status = xair_build_unary(state->module, state->block, XAIR_OP_TRUNC, xair_type_i(1), value, "rol_cf", &cf);
            } else if (inst->mnemonic == XAIR_X86_MNEMONIC_ROR) {
                status = xair_build_extract(state->module, state->block, xair_type_i(1), value,
                    (uint16_t)(bits - 1u), "ror_cf", &cf);
            } else {
                xair_value_id amount, shifted_cf;
                if (inst->mnemonic == XAIR_X86_MNEMONIC_SHL) {
                    xair_value_id width_value;
                    status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), bits, "width", &width_value);
                    if (status != XAIR_OK) return status;
                    status = xair_build_binary(state->module, state->block, XAIR_OP_SUB, xair_type_i(bits), width_value, rhs,
                        "cf_shift", &amount);
                } else {
                    status = xair_build_binary(state->module, state->block, XAIR_OP_SUB, xair_type_i(bits), rhs, one_count,
                        "cf_shift", &amount);
                }
                if (status != XAIR_OK) return status;
                status = xair_build_binary(state->module, state->block, XAIR_OP_LSHR, xair_type_i(bits), lhs, amount,
                    "cf_source", &shifted_cf); if (status != XAIR_OK) return status;
                status = xair_build_unary(state->module, state->block, XAIR_OP_TRUNC, xair_type_i(1), shifted_cf, "shift_cf", &cf);
            }
            if (status != XAIR_OK) return status;
            if (inst->mnemonic == XAIR_X86_MNEMONIC_SHR) {
                status = xair_build_extract(state->module, state->block, xair_type_i(1), lhs,
                    (uint16_t)(bits - 1u), "shr_of", &of);
            } else if (inst->mnemonic == XAIR_X86_MNEMONIC_SAR) {
                status = xair_build_const_u64(state->module, state->block, xair_type_i(1), 0, "sar_of", &of);
            } else if (inst->mnemonic == XAIR_X86_MNEMONIC_ROR) {
                xair_value_id next_sign;
                status = xair_build_extract(state->module, state->block, xair_type_i(1), value,
                    (uint16_t)(bits - 2u), "ror_next_sign", &next_sign);
                if (status == XAIR_OK) status = xair_build_binary(state->module, state->block, XAIR_OP_XOR, xair_type_i(1), cf,
                    next_sign, "ror_of", &of);
            } else {
                xair_value_id sign;
                status = xair_build_extract(state->module, state->block, xair_type_i(1), value,
                    (uint16_t)(bits - 1u), "result_sign", &sign);
                if (status == XAIR_OK) status = xair_build_binary(state->module, state->block, XAIR_OP_XOR, xair_type_i(1), sign,
                    cf, "shift_of", &of);
            }
            if (status != XAIR_OK) return status;
            status = xair_build_unknown(state->module, state->block, xair_type_i(1), "multi_bit_shift_of", "undefined_of", &undefined_of);
            if (status != XAIR_OK) return status;
            status = xair_build_select(state->module, state->block, count_one, of, undefined_of, "defined_of", &of);
            if (status != XAIR_OK) return status;
            state->flag_values[X86_FLAG_CF] = cf; state->flag_values[X86_FLAG_OF] = of;
        }
        for (flag_i = 0; flag_i < 6; ++flag_i) {
            const int written = (inst->flags_written & flag_masks[flag_i]) != 0;
            const int undefined = (inst->flags_undefined & flag_masks[flag_i]) != 0;
            const int conditionally_defined = shift_or_rotate && flag_i == X86_FLAG_OF;
            const int effective_undefined = undefined && !conditionally_defined;
            if (!written && !effective_undefined && shift_or_rotate && !conditionally_defined)
                state->flag_values[flag_i] = old_flags[flag_i];
            else if (effective_undefined) {
                xair_value_id unknown;
                status = xair_build_unknown(state->module, state->block, xair_type_i(1), "undefined_x86_flag",
                    "undefined_flag", &unknown); if (status != XAIR_OK) return status;
                state->flag_values[flag_i] = unknown;
                state->flag_undefined[flag_i] = 1;
            }
            else if (written) state->flag_undefined[flag_i] = 0;
            if (shift_or_rotate && !effective_undefined) {
                xair_value_id selected;
                status = xair_build_select(state->module, state->block, count_zero, old_flags[flag_i],
                    state->flag_values[flag_i], "count_zero_preserves_flag", &selected);
                if (status != XAIR_OK) return status;
                state->flag_values[flag_i] = selected;
            }
            state->have_flag[flag_i] = 1;
        }
        state->zf = state->flag_values[X86_FLAG_ZF]; state->has_zf = 1;
        if (shift_or_rotate) {
            state->flag_undefined[X86_FLAG_OF] = 1;
            if (inst->mnemonic != XAIR_X86_MNEMONIC_ROL && inst->mnemonic != XAIR_X86_MNEMONIC_ROR)
                state->flag_undefined[X86_FLAG_AF] = 1;
        }
    }
    if (inst->mnemonic == XAIR_X86_MNEMONIC_INC || inst->mnemonic == XAIR_X86_MNEMONIC_DEC) {
        state->flag_values[X86_FLAG_CF] = carry; state->have_flag[X86_FLAG_CF] = 1;
    }
    if (!writes_result) return XAIR_OK;
    return x86_write_operand(state, dst, state->pc + inst->length, value);
}

static xair_status x86_lift_bit_test(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_value_id value, count, mask_const, masked, shifted, bit, one, bit_mask, result;
    xair_value_id memory = XAIR_INVALID_ID, address = XAIR_INVALID_ID;
    uint16_t bits;
    xair_status status;
    if (inst->visible_operand_count < 2) return XAIR_ERR_UNSUPPORTED;
    bits = inst->operands[0].size_bits;
    if (bits == 0 || bits > 64) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &count); if (status != XAIR_OK) return status;
    status = x86_resize_value(state, count, inst->operands[1].size_bits, bits, 0, &count); if (status != XAIR_OK) return status;
    status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), bits - 1u, "bit_index_mask", &mask_const);
    if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_AND, xair_type_i(bits), count, mask_const,
        "bit_index", &masked); if (status != XAIR_OK) return status;
    if (inst->operands[0].kind == XAIR_X86_OPERAND_MEMORY) {
        xair_value_id shift_amount, unit_offset, byte_count;
        unsigned log2_bits = bits == 64 ? 6u : bits == 32 ? 5u : bits == 16 ? 4u : 3u;
        status = x86_ensure_memory(state, &memory); if (status != XAIR_OK) return status;
        status = x86_build_memory_address(state, &inst->operands[0].value.mem, next_pc, &address);
        if (status != XAIR_OK) return status;
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), log2_bits,
            "bit_unit_shift", &shift_amount); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_ASHR, xair_type_i(bits), count,
            shift_amount, "bit_unit_offset", &unit_offset); if (status != XAIR_OK) return status;
        status = x86_resize_value(state, unit_offset, bits, state->reg_bits, 1, &unit_offset);
        if (status != XAIR_OK) return status;
        status = xair_build_const_u64(state->module, state->block, x86_reg_type(state), bits / 8u,
            "bit_unit_bytes", &byte_count); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_MUL, x86_reg_type(state), unit_offset,
            byte_count, "bit_byte_offset", &unit_offset); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_ADDR_ADD, x86_addr_type(state), address,
            unit_offset, "bit_address", &address); if (status != XAIR_OK) return status;
        status = xair_build_load(state->module, state->block, xair_type_i(bits), memory, address,
            XAIR_ENDIAN_LE, "bit_load", &value); if (status != XAIR_OK) return status;
    } else {
        status = x86_read_operand(state, &inst->operands[0], next_pc, &value); if (status != XAIR_OK) return status;
    }
    status = xair_build_binary(state->module, state->block, XAIR_OP_LSHR, xair_type_i(bits), value, masked,
        "bit_shift", &shifted); if (status != XAIR_OK) return status;
    status = xair_build_unary(state->module, state->block, XAIR_OP_TRUNC, xair_type_i(1), shifted, "cf", &bit);
    if (status != XAIR_OK) return status;
    state->flag_values[X86_FLAG_CF] = bit; state->have_flag[X86_FLAG_CF] = 1;
    status = x86_mark_undefined_flags(state, inst->flags_undefined & ~(1u << 0));
    if (status != XAIR_OK) return status;
    if (inst->mnemonic == XAIR_X86_MNEMONIC_BT) return XAIR_OK;
    status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), 1, "one", &one); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_SHL, xair_type_i(bits), one, masked,
        "bit_mask", &bit_mask); if (status != XAIR_OK) return status;
    if (inst->mnemonic == XAIR_X86_MNEMONIC_BTS) {
        status = xair_build_binary(state->module, state->block, XAIR_OP_OR, xair_type_i(bits), value, bit_mask, "bts", &result);
    } else if (inst->mnemonic == XAIR_X86_MNEMONIC_BTC) {
        status = xair_build_binary(state->module, state->block, XAIR_OP_XOR, xair_type_i(bits), value, bit_mask, "btc", &result);
    } else {
        xair_value_id ones;
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), UINT64_MAX, "ones", &ones);
        if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_XOR, xair_type_i(bits), bit_mask, ones,
            "clear_mask", &bit_mask); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_AND, xair_type_i(bits), value, bit_mask, "btr", &result);
    }
    if (status != XAIR_OK) return status;
    if (inst->operands[0].kind == XAIR_X86_OPERAND_MEMORY) {
        xair_value_id next_memory;
        status = xair_build_store(state->module, state->block, memory, address, result, XAIR_ENDIAN_LE,
            "bit_store", &next_memory);
        if (status == XAIR_OK) { state->memory = next_memory; state->result->memory_out = next_memory; state->has_memory = 1; }
        return status;
    }
    return x86_write_operand(state, &inst->operands[0], next_pc, result);
}

static xair_x86_register x86_gpr_alias(xair_x86_reg parent, uint16_t width, uint16_t bit_offset) {
    xair_x86_register reg;
    memset(&reg, 0, sizeof(reg));
    reg.reg_class = XAIR_X86_REG_CLASS_GPR;
    reg.parent = parent;
    reg.width = width;
    reg.bit_offset = bit_offset;
    return reg;
}

static xair_status x86_set_multiply_flags(
    x86_lift_state *state, xair_value_id overflow, uint32_t undefined_mask) {
    xair_status status;
    state->flag_values[X86_FLAG_CF] = overflow;
    state->flag_values[X86_FLAG_OF] = overflow;
    state->have_flag[X86_FLAG_CF] = 1;
    state->have_flag[X86_FLAG_OF] = 1;
    status = x86_mark_undefined_flags(state, undefined_mask & ~((1u << 0) | (1u << 11)));
    return status;
}

static xair_status x86_emit_atomic_barrier(x86_lift_state *state, const char *semantic_id);

static xair_status x86_lift_multiply(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    const int is_signed = inst->mnemonic == XAIR_X86_MNEMONIC_IMUL;
    const xair_x86_operand *left_operand = NULL;
    const xair_x86_operand *right_operand = NULL;
    xair_value_id left, right, wide_left, wide_right, product, low, reconstructed, overflow;
    xair_value_id high = XAIR_INVALID_ID, zero = XAIR_INVALID_ID;
    uint16_t bits, wide_bits;
    xair_status status;

    if (inst->visible_operand_count == 0) return XAIR_ERR_UNSUPPORTED;
    /* IMUL's immediate may be encoded as imm8 while the arithmetic width is
     * defined by the destination. */
    bits = inst->operands[0].size_bits;
    if (bits == 0 || bits > 64) return XAIR_ERR_UNSUPPORTED;
    wide_bits = (uint16_t)(bits * 2u);

    if (inst->visible_operand_count == 1) {
        xair_x86_register accumulator = x86_gpr_alias(XAIR_X86_RAX, bits, 0);
        left_operand = &inst->operands[0];
        status = x86_read_register(state, &accumulator, &left); if (status != XAIR_OK) return status;
        status = x86_read_operand(state, left_operand, next_pc, &right); if (status != XAIR_OK) return status;
    } else {
        left_operand = inst->visible_operand_count == 2 ? &inst->operands[0] : &inst->operands[1];
        right_operand = inst->visible_operand_count == 2 ? &inst->operands[1] : &inst->operands[2];
        status = x86_read_operand(state, left_operand, next_pc, &left); if (status != XAIR_OK) return status;
        status = x86_read_operand(state, right_operand, next_pc, &right); if (status != XAIR_OK) return status;
    }
    if (inst->visible_operand_count > 1) {
        status = x86_resize_value(state, left, left_operand->size_bits, bits, is_signed, &left);
        if (status != XAIR_OK) return status;
        status = x86_resize_value(state, right, right_operand->size_bits, bits, is_signed, &right);
        if (status != XAIR_OK) return status;
    }
    status = x86_resize_value(state, left, bits, wide_bits, is_signed, &wide_left); if (status != XAIR_OK) return status;
    status = x86_resize_value(state, right, bits, wide_bits, is_signed, &wide_right); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_MUL, xair_type_i(wide_bits),
        wide_left, wide_right, is_signed ? "imul_wide" : "mul_wide", &product); if (status != XAIR_OK) return status;
    status = x86_resize_value(state, product, wide_bits, bits, 0, &low); if (status != XAIR_OK) return status;
    if (is_signed) {
        status = x86_resize_value(state, low, bits, wide_bits, 1, &reconstructed); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_NE, xair_type_i(1), product,
            reconstructed, "imul_overflow", &overflow); if (status != XAIR_OK) return status;
    } else {
        status = xair_build_extract(state->module, state->block, xair_type_i(bits), product, bits,
            "mul_high", &high); if (status != XAIR_OK) return status;
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), 0, "zero", &zero);
        if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_NE, xair_type_i(1), high, zero,
            "mul_overflow", &overflow); if (status != XAIR_OK) return status;
    }
    status = x86_set_multiply_flags(state, overflow, inst->flags_undefined); if (status != XAIR_OK) return status;

    if (inst->visible_operand_count > 1) {
        return x86_write_operand(state, &inst->operands[0], next_pc, low);
    }
    if (bits == 8) {
        xair_x86_register ax = x86_gpr_alias(XAIR_X86_RAX, 16, 0);
        return x86_write_register(state, &ax, product);
    }
    if (high == XAIR_INVALID_ID) {
        status = xair_build_extract(state->module, state->block, xair_type_i(bits), product, bits,
            "multiply_high", &high); if (status != XAIR_OK) return status;
    }
    {
        xair_x86_register accumulator = x86_gpr_alias(XAIR_X86_RAX, bits, 0);
        xair_x86_register extension = x86_gpr_alias(XAIR_X86_RDX, bits, 0);
        status = x86_write_register(state, &accumulator, low); if (status != XAIR_OK) return status;
        return x86_write_register(state, &extension, high);
    }
}

static xair_status x86_lift_divide(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    const int is_signed = inst->mnemonic == XAIR_X86_MNEMONIC_IDIV;
    xair_x86_register accumulator, extension;
    xair_value_id low, high, dividend, divisor, results[2], inputs[2];
    xair_type result_types[2];
    const char *result_names[2] = { "quotient", "remainder" };
    xair_op_attributes attributes;
    xair_op_spec_v3 spec;
    uint16_t bits;
    xair_status status;
    if (inst->visible_operand_count < 1) return XAIR_ERR_UNSUPPORTED;
    bits = inst->operands[0].size_bits;
    if (bits == 0 || bits > 64) return XAIR_ERR_UNSUPPORTED;
    accumulator = x86_gpr_alias(XAIR_X86_RAX, bits, 0);
    if (bits == 8) {
        xair_x86_register ax = x86_gpr_alias(XAIR_X86_RAX, 16, 0);
        status = x86_read_register(state, &ax, &dividend); if (status != XAIR_OK) return status;
    } else {
        extension = x86_gpr_alias(XAIR_X86_RDX, bits, 0);
        status = x86_read_register(state, &accumulator, &low); if (status != XAIR_OK) return status;
        status = x86_read_register(state, &extension, &high); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_CONCAT, xair_type_i((uint16_t)(bits * 2u)),
            high, low, "dividend", &dividend); if (status != XAIR_OK) return status;
    }
    status = x86_read_operand(state, &inst->operands[0], next_pc, &divisor); if (status != XAIR_OK) return status;
    inputs[0] = dividend; inputs[1] = divisor;
    result_types[0] = xair_type_i(bits); result_types[1] = xair_type_i(bits);
    memset(&attributes, 0, sizeof(attributes)); memset(&spec, 0, sizeof(spec));
    attributes.kind = XAIR_ATTR_INTRINSIC;
    attributes.effects = XAIR_EFFECT_MAY_FAULT;
    attributes.width_bits = bits;
    attributes.confidence = XAIR_CONFIDENCE_EXACT;
    attributes.semantic_id = is_signed ? "x86.idiv" : "x86.div";
    spec.opcode = XAIR_OP_INTRINSIC; spec.inputs = inputs; spec.input_count = 2;
    spec.result_types = result_types; spec.result_names = result_names; spec.result_count = 2;
    spec.attributes = &attributes; spec.source = XAIR_INVALID_SOURCE_ID;
    status = xair_build_op_v3(state->module, state->block, &spec, results); if (status != XAIR_OK) return status;
    if (bits == 8) {
        xair_x86_register al = accumulator, ah = x86_gpr_alias(XAIR_X86_RAX, 8, 8);
        status = x86_write_register(state, &al, results[0]); if (status != XAIR_OK) return status;
        status = x86_write_register(state, &ah, results[1]); if (status != XAIR_OK) return status;
    } else {
        status = x86_write_register(state, &accumulator, results[0]); if (status != XAIR_OK) return status;
        status = x86_write_register(state, &extension, results[1]); if (status != XAIR_OK) return status;
    }
    return x86_mark_undefined_flags(state, inst->flags_undefined);
}

static xair_status x86_lift_cmpxchg(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_x86_register accumulator;
    xair_value_id acc, destination, source, flags, equal, next_destination, next_accumulator;
    uint16_t bits;
    xair_status status;
    if (inst->visible_operand_count < 2) return XAIR_ERR_UNSUPPORTED;
    bits = inst->operands[0].size_bits;
    if (bits == 0 || bits > 64 || inst->operands[1].size_bits != bits) return XAIR_ERR_UNSUPPORTED;
    accumulator = x86_gpr_alias(XAIR_X86_RAX, bits, 0);
    if ((inst->attributes & XAIR_X86_ATTR_LOCK) != 0) {
        status = x86_emit_atomic_barrier(state, "x86.lock.begin"); if (status != XAIR_OK) return status;
    }
    status = x86_read_register(state, &accumulator, &acc); if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &inst->operands[0], next_pc, &destination); if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &source); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_FLAGS_SUB, xair_type_flags(6), acc,
        destination, "cmpxchg_flags", &flags); if (status != XAIR_OK) return status;
    status = x86_set_zf_from_flags(state, flags); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_EQ, xair_type_i(1), acc, destination,
        "cmpxchg_equal", &equal); if (status != XAIR_OK) return status;
    status = xair_build_select(state->module, state->block, equal, source, destination,
        "cmpxchg_destination", &next_destination); if (status != XAIR_OK) return status;
    status = xair_build_select(state->module, state->block, equal, acc, destination,
        "cmpxchg_accumulator", &next_accumulator); if (status != XAIR_OK) return status;
    status = x86_write_operand(state, &inst->operands[0], next_pc, next_destination); if (status != XAIR_OK) return status;
    status = x86_write_register(state, &accumulator, next_accumulator); if (status != XAIR_OK) return status;
    if ((inst->attributes & XAIR_X86_ATTR_LOCK) != 0)
        return x86_emit_atomic_barrier(state, "x86.lock.end");
    return XAIR_OK;
}

static xair_status x86_emit_atomic_barrier(x86_lift_state *state, const char *semantic_id) {
    xair_op_attributes attributes;
    xair_op_spec_v3 spec;
    memset(&attributes, 0, sizeof(attributes));
    memset(&spec, 0, sizeof(spec));
    attributes.kind = XAIR_ATTR_INTRINSIC;
    attributes.effects = XAIR_EFFECT_ATOMIC | XAIR_EFFECT_BARRIER;
    attributes.confidence = XAIR_CONFIDENCE_EXACT;
    attributes.semantic_id = semantic_id;
    spec.opcode = XAIR_OP_MEMORY_BARRIER;
    spec.attributes = &attributes;
    spec.source = XAIR_INVALID_SOURCE_ID;
    return xair_build_op_v3(state->module, state->block, &spec, NULL);
}

static xair_status x86_emit_fence(x86_lift_state *state, const char *semantic_id) {
    xair_op_attributes attributes;
    xair_op_spec_v3 spec;
    memset(&attributes, 0, sizeof(attributes));
    memset(&spec, 0, sizeof(spec));
    attributes.kind = XAIR_ATTR_INTRINSIC;
    attributes.effects = XAIR_EFFECT_BARRIER;
    attributes.confidence = XAIR_CONFIDENCE_EXACT;
    attributes.semantic_id = semantic_id;
    spec.opcode = XAIR_OP_MEMORY_BARRIER;
    spec.attributes = &attributes;
    spec.source = XAIR_INVALID_SOURCE_ID;
    return xair_build_op_v3(state->module, state->block, &spec, NULL);
}

static xair_status x86_lift_xadd(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_value_id destination, source, result, flags;
    uint16_t bits;
    xair_status status;
    if (inst->visible_operand_count < 2) return XAIR_ERR_UNSUPPORTED;
    bits = inst->operands[0].size_bits;
    if (bits == 0 || bits > 64 || inst->operands[1].size_bits != bits) return XAIR_ERR_UNSUPPORTED;
    if ((inst->attributes & XAIR_X86_ATTR_LOCK) != 0) {
        status = x86_emit_atomic_barrier(state, "x86.lock.begin"); if (status != XAIR_OK) return status;
    }
    status = x86_read_operand(state, &inst->operands[0], next_pc, &destination); if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &source); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_ADD, xair_type_i(bits), destination,
        source, "xadd", &result); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_FLAGS_ADD, xair_type_flags(6), destination,
        source, "xadd_flags", &flags); if (status != XAIR_OK) return status;
    status = x86_set_zf_from_flags(state, flags); if (status != XAIR_OK) return status;
    status = x86_write_operand(state, &inst->operands[1], next_pc, destination); if (status != XAIR_OK) return status;
    status = x86_write_operand(state, &inst->operands[0], next_pc, result); if (status != XAIR_OK) return status;
    if ((inst->attributes & XAIR_X86_ATTR_LOCK) != 0)
        return x86_emit_atomic_barrier(state, "x86.lock.end");
    return XAIR_OK;
}

static xair_status x86_lift_vector_binary(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc, xair_opcode opcode) {
    xair_value_id left, right, result;
    xair_status status;
    if (inst->visible_operand_count < 2 || inst->operands[0].size_bits != 128 ||
        inst->operands[1].size_bits != 128) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, &inst->operands[0], next_pc, &left); if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &right); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, opcode, xair_type_i(128), left, right,
        "vector_value", &result); if (status != XAIR_OK) return status;
    return x86_write_operand(state, &inst->operands[0], next_pc, result);
}

/* Accumulator widening writes only the destination alias. For the pair
 * forms, extend just the sign bit into DX/EDX/RDX and preserve the source. */
static xair_status x86_lift_accumulator_extension(
    x86_lift_state *state, const xair_x86_decoded_inst *inst) {
    xair_value_id source, result;
    xair_x86_register input, output;
    uint16_t bits;
    int pair = 0;
    xair_status status;
    if (inst->visible_operand_count) return XAIR_ERR_UNSUPPORTED;
    switch (inst->mnemonic) {
    case XAIR_X86_MNEMONIC_CBW: bits = 16; break;
    case XAIR_X86_MNEMONIC_CWDE: bits = 32; break;
    case XAIR_X86_MNEMONIC_CDQE: bits = 64; break;
    case XAIR_X86_MNEMONIC_CWD: bits = 16; pair = 1; break;
    case XAIR_X86_MNEMONIC_CDQ: bits = 32; pair = 1; break;
    case XAIR_X86_MNEMONIC_CQO: bits = 64; pair = 1; break;
    default: return XAIR_ERR_UNSUPPORTED;
    }
    if (bits > state->reg_bits) return XAIR_ERR_UNSUPPORTED;
    input = x86_gpr_alias(XAIR_X86_RAX, pair ? 1 : bits / 2, pair ? bits - 1 : 0);
    output = x86_gpr_alias(pair ? XAIR_X86_RDX : XAIR_X86_RAX, bits, 0);
    status = x86_read_register(state, &input, &source);
    if (status != XAIR_OK) return status;
    status = x86_resize_value(state, source, input.width, bits, 1, &result);
    if (status != XAIR_OK) return status;
    return x86_write_register(state, &output, result);
}

/* BMI2 shifts use a third operand for the count and do not modify flags. */
static xair_status x86_lift_flagless_shift(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    const xair_x86_operand *ops = inst->operands;
    const uint16_t bits = ops[0].size_bits;
    xair_value_id data, count, mask, result;
    xair_opcode opcode;
    xair_status status;
    if (inst->visible_operand_count != 3 || (bits != 32 && bits != 64) || bits > state->reg_bits ||
        ops[0].kind != XAIR_X86_OPERAND_REGISTER || ops[1].size_bits != bits ||
        (ops[1].kind != XAIR_X86_OPERAND_REGISTER && ops[1].kind != XAIR_X86_OPERAND_MEMORY))
        return XAIR_ERR_UNSUPPORTED;
    switch (inst->mnemonic) {
    case XAIR_X86_MNEMONIC_SHLX: opcode = XAIR_OP_SHL; break;
    case XAIR_X86_MNEMONIC_SHRX: opcode = XAIR_OP_LSHR; break;
    case XAIR_X86_MNEMONIC_SARX: opcode = XAIR_OP_ASHR; break;
    case XAIR_X86_MNEMONIC_RORX: opcode = XAIR_OP_ROR; break;
    default: return XAIR_ERR_UNSUPPORTED;
    }
    if (opcode == XAIR_OP_ROR) {
        if (ops[2].kind != XAIR_X86_OPERAND_IMMEDIATE || ops[2].size_bits != 8) return XAIR_ERR_UNSUPPORTED;
    } else if (ops[2].kind != XAIR_X86_OPERAND_REGISTER || ops[2].size_bits != bits)
        return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, &ops[1], next_pc, &data);
    if (status != XAIR_OK) return status;
    status = x86_read_operand(state, &ops[2], next_pc, &count);
    if (status != XAIR_OK) return status;
    status = x86_resize_value(state, count, ops[2].size_bits, bits, 0, &count);
    if (status != XAIR_OK) return status;
    status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), bits - 1u, "count_mask", &mask);
    if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_AND, xair_type_i(bits),
        count, mask, "masked_count", &count);
    if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, opcode, xair_type_i(bits),
        data, count, xair_x86_mnemonic_name(inst->mnemonic), &result);
    if (status != XAIR_OK) return status;
    return x86_write_operand(state, &ops[0], next_pc, result);
}

static xair_status x86_lift_bswap(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_value_id value, result = XAIR_INVALID_ID;
    uint16_t bits;
    unsigned i;
    xair_status status;
    const unsigned source = inst->mnemonic == XAIR_X86_MNEMONIC_MOVBE ? 1u : 0u;
    if (inst->visible_operand_count != source + 1u) return XAIR_ERR_UNSUPPORTED;
    bits = inst->operands[0].size_bits;
    if (bits != 32 && bits != 64 && !(source && bits == 16)) return XAIR_ERR_UNSUPPORTED;
    if (source && (inst->operands[1].size_bits != bits ||
        !((inst->operands[0].kind == XAIR_X86_OPERAND_REGISTER &&
           inst->operands[1].kind == XAIR_X86_OPERAND_MEMORY) ||
          (inst->operands[0].kind == XAIR_X86_OPERAND_MEMORY &&
           inst->operands[1].kind == XAIR_X86_OPERAND_REGISTER)))) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, &inst->operands[source], next_pc, &value); if (status != XAIR_OK) return status;
    for (i = 0; i < bits / 8u; ++i) {
        xair_value_id byte;
        status = xair_build_extract(state->module, state->block, xair_type_i(8), value,
            (uint16_t)xair_reverse_byte_shift(bits, i), "byte", &byte);
        if (status != XAIR_OK) return status;
        if (result == XAIR_INVALID_ID) result = byte;
        else {
            xair_value_id combined;
            status = xair_build_binary(state->module, state->block, XAIR_OP_CONCAT, xair_type_i((uint16_t)((i + 1u) * 8u)),
                byte, result, "bswap", &combined); if (status != XAIR_OK) return status;
            result = combined;
        }
    }
    return x86_write_operand(state, &inst->operands[0], next_pc, result);
}

static xair_status x86_lift_bit_count(
    x86_lift_state *state, const xair_x86_decoded_inst *inst, uint64_t next_pc) {
    xair_value_id source, result, zero, source_zero;
    uint16_t bits;
    unsigned i;
    xair_status status;
    if (inst->visible_operand_count < 2) return XAIR_ERR_UNSUPPORTED;
    bits = inst->operands[1].size_bits;
    if (bits == 0 || bits > 64 || inst->operands[0].size_bits != bits) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, &inst->operands[1], next_pc, &source); if (status != XAIR_OK) return status;
    status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), 0, "zero", &zero); if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_EQ, xair_type_i(1), source, zero, "source_zero", &source_zero);
    if (status != XAIR_OK) return status;
    if (inst->mnemonic == XAIR_X86_MNEMONIC_POPCNT) result = zero;
    else if (inst->mnemonic == XAIR_X86_MNEMONIC_TZCNT || inst->mnemonic == XAIR_X86_MNEMONIC_LZCNT) {
        status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), bits, "width", &result);
        if (status != XAIR_OK) return status;
    } else {
        status = xair_build_unknown(state->module, state->block, xair_type_i(bits), "zero_bit_scan", "undefined_scan", &result);
        if (status != XAIR_OK) return status;
    }
    for (i = 0; i < bits; ++i) {
        unsigned bit_index = (inst->mnemonic == XAIR_X86_MNEMONIC_BSF || inst->mnemonic == XAIR_X86_MNEMONIC_TZCNT) ?
            (bits - 1u - i) : i;
        xair_value_id bit, candidate, selected;
        status = xair_build_extract(state->module, state->block, xair_type_i(1), source, (uint16_t)bit_index, "bit", &bit);
        if (status != XAIR_OK) return status;
        if (inst->mnemonic == XAIR_X86_MNEMONIC_POPCNT) {
            xair_value_id wide_bit;
            status = x86_resize_value(state, bit, 1, bits, 0, &wide_bit); if (status != XAIR_OK) return status;
            status = xair_build_binary(state->module, state->block, XAIR_OP_ADD, xair_type_i(bits), result, wide_bit,
                "popcnt", &selected); if (status != XAIR_OK) return status;
        } else {
            uint64_t candidate_value = (inst->mnemonic == XAIR_X86_MNEMONIC_LZCNT) ? bits - 1u - bit_index : bit_index;
            status = xair_build_const_u64(state->module, state->block, xair_type_i(bits), candidate_value, "bit_index", &candidate);
            if (status != XAIR_OK) return status;
            status = xair_build_select(state->module, state->block, bit, candidate, result, "bit_scan", &selected);
            if (status != XAIR_OK) return status;
        }
        result = selected;
    }
    status = x86_write_operand(state, &inst->operands[0], next_pc, result); if (status != XAIR_OK) return status;
    state->flag_values[X86_FLAG_ZF] = inst->mnemonic == XAIR_X86_MNEMONIC_TZCNT || inst->mnemonic == XAIR_X86_MNEMONIC_LZCNT ?
        XAIR_INVALID_ID : source_zero;
    if (state->flag_values[X86_FLAG_ZF] == XAIR_INVALID_ID) {
        status = xair_build_binary(state->module, state->block, XAIR_OP_EQ, xair_type_i(1), result, zero, "count_zero",
            &state->flag_values[X86_FLAG_ZF]); if (status != XAIR_OK) return status;
    }
    state->have_flag[X86_FLAG_ZF] = 1; state->zf = state->flag_values[X86_FLAG_ZF]; state->has_zf = 1;
    if (inst->mnemonic == XAIR_X86_MNEMONIC_TZCNT || inst->mnemonic == XAIR_X86_MNEMONIC_LZCNT) {
        state->flag_values[X86_FLAG_CF] = source_zero; state->have_flag[X86_FLAG_CF] = 1;
    }
    if (inst->mnemonic == XAIR_X86_MNEMONIC_POPCNT) {
        for (i = 0; i < 6; ++i) {
            if (i == X86_FLAG_ZF) continue;
            status = xair_build_const_u64(state->module, state->block, xair_type_i(1), 0, "cleared_flag",
                &state->flag_values[i]); if (status != XAIR_OK) return status;
            state->have_flag[i] = 1;
        }
    } else {
        status = x86_mark_undefined_flags(state, inst->flags_undefined & ~((1u << 0) | (1u << 6)));
        if (status != XAIR_OK) return status;
    }
    return XAIR_OK;
}

static xair_status x86_push_value(x86_lift_state *state, xair_value_id data) {
    xair_value_id rsp;
    xair_value_id eight;
    xair_value_id next_rsp;
    xair_value_id addr;
    xair_value_id memory;
    xair_value_id next_memory;
    xair_status status;

    status = x86_ensure_reg(state, XAIR_X86_RSP, &rsp);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_build_const_u64(state, x86_reg_type(state), state->stack_bytes, "push_size", &eight);
    if (status != XAIR_OK) {
        return status;
    }
    status = xair_build_binary(state->module, state->block, XAIR_OP_SUB, x86_reg_type(state), rsp, eight, "push_rsp", &next_rsp);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_int_to_addr(state, next_rsp, &addr);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_ensure_memory(state, &memory);
    if (status != XAIR_OK) {
        return status;
    }
    status = xair_build_store(
        state->module,
        state->block,
        memory,
        addr,
        data,
        XAIR_ENDIAN_LE,
        "push",
        &next_memory);
    if (status != XAIR_OK) {
        return status;
    }
    state->memory = next_memory;
    state->result->memory_out = next_memory;
    x86_write_reg(state, XAIR_X86_RSP, next_rsp);
    return XAIR_OK;
}

static xair_status x86_lift_push_decoded(x86_lift_state *state, const xair_x86_decoded_inst *inst) {
    xair_value_id data;
    xair_status status;
    if (inst->visible_operand_count < 1) return XAIR_ERR_UNSUPPORTED;
    status = x86_read_operand(state, &inst->operands[0], state->pc + inst->length, &data);
    if (status != XAIR_OK) return status;
    status = x86_resize_value(state, data, inst->operands[0].size_bits, state->reg_bits,
        inst->operands[0].kind == XAIR_X86_OPERAND_IMMEDIATE && inst->operands[0].immediate_is_signed, &data);
    if (status != XAIR_OK) return status;
    return x86_push_value(state, data);
}

static xair_status x86_lift_pushf(x86_lift_state *state) {
    static const unsigned bit_positions[6] = { 0u, 2u, 4u, 6u, 7u, 11u };
    xair_value_id packed;
    size_t i;
    xair_status status = x86_build_const_u64(state, x86_reg_type(state), 2u, "rflags_reserved", &packed);
    if (status != XAIR_OK) return status;
    for (i = 0; i < 6; ++i) {
        xair_value_id flag, wide, shift, positioned;
        status = x86_get_flag(state, (int)i, &flag); if (status != XAIR_OK) return status;
        status = x86_resize_value(state, flag, 1u, state->reg_bits, 0, &wide); if (status != XAIR_OK) return status;
        status = x86_build_const_u64(state, x86_reg_type(state), bit_positions[i], "flag_bit", &shift);
        if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_SHL, x86_reg_type(state), wide, shift,
            "packed_flag", &positioned); if (status != XAIR_OK) return status;
        status = xair_build_binary(state->module, state->block, XAIR_OP_OR, x86_reg_type(state), packed, positioned,
            "rflags", &packed); if (status != XAIR_OK) return status;
    }
    return x86_push_value(state, packed);
}

static xair_status x86_lift_pop_decoded(x86_lift_state *state, const xair_x86_decoded_inst *inst) {
    xair_value_id rsp;
    xair_value_id addr;
    xair_value_id memory;
    xair_value_id loaded;
    xair_value_id eight;
    xair_value_id next_rsp;
    xair_status status;

    if (inst->visible_operand_count < 1) {
        return XAIR_ERR_UNSUPPORTED;
    }
    status = x86_ensure_reg(state, XAIR_X86_RSP, &rsp);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_int_to_addr(state, rsp, &addr);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_ensure_memory(state, &memory);
    if (status != XAIR_OK) {
        return status;
    }
    status = xair_build_load(
        state->module,
        state->block,
        x86_reg_type(state),
        memory,
        addr,
        XAIR_ENDIAN_LE,
        "pop",
        &loaded);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_build_const_u64(state, x86_reg_type(state), state->stack_bytes, "pop_size", &eight);
    if (status != XAIR_OK) {
        return status;
    }
    status = xair_build_binary(state->module, state->block, XAIR_OP_ADD, x86_reg_type(state), rsp, eight, "pop_rsp", &next_rsp);
    if (status != XAIR_OK) {
        return status;
    }
    status = x86_resize_value(state, loaded, state->reg_bits, inst->operands[0].size_bits, 0, &loaded);
    if (status != XAIR_OK) return status;
    status = x86_write_operand(state, &inst->operands[0], state->pc + inst->length, loaded);
    if (status != XAIR_OK) return status;
    x86_write_reg(state, XAIR_X86_RSP, next_rsp);
    return XAIR_OK;
}

static xair_status x86_lift_popf(x86_lift_state *state) {
    static const unsigned bit_positions[6] = { 0u, 2u, 4u, 6u, 7u, 11u };
    xair_value_id rsp, addr, memory, loaded, slot, next_rsp;
    size_t i;
    xair_status status = x86_ensure_reg(state, XAIR_X86_RSP, &rsp);
    if (status != XAIR_OK) return status;
    status = x86_int_to_addr(state, rsp, &addr); if (status != XAIR_OK) return status;
    status = x86_ensure_memory(state, &memory); if (status != XAIR_OK) return status;
    status = xair_build_load(state->module, state->block, x86_reg_type(state), memory, addr, XAIR_ENDIAN_LE,
        "popf", &loaded); if (status != XAIR_OK) return status;
    for (i = 0; i < 6; ++i) {
        status = xair_build_extract(state->module, state->block, xair_type_i(1), loaded, (uint16_t)bit_positions[i],
            "restored_flag", &state->flag_values[i]);
        if (status != XAIR_OK) return status;
        state->have_flag[i] = 1;
    }
    state->zf = state->flag_values[X86_FLAG_ZF]; state->has_zf = 1;
    status = x86_build_const_u64(state, x86_reg_type(state), state->stack_bytes, "popf_size", &slot);
    if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_ADD, x86_reg_type(state), rsp, slot,
        "popf_rsp", &next_rsp); if (status != XAIR_OK) return status;
    x86_write_reg(state, XAIR_X86_RSP, next_rsp);
    return XAIR_OK;
}

static xair_status x86_lift_leave(x86_lift_state *state) {
    xair_value_id rbp, address, memory, restored, slot, next_rsp;
    xair_status status = x86_ensure_reg(state, XAIR_X86_RBP, &rbp);
    if (status != XAIR_OK) return status;
    x86_write_reg(state, XAIR_X86_RSP, rbp);
    status = x86_int_to_addr(state, rbp, &address); if (status != XAIR_OK) return status;
    status = x86_ensure_memory(state, &memory); if (status != XAIR_OK) return status;
    status = xair_build_load(state->module, state->block, x86_reg_type(state), memory, address, XAIR_ENDIAN_LE,
        "leave_rbp", &restored); if (status != XAIR_OK) return status;
    status = x86_build_const_u64(state, x86_reg_type(state), state->stack_bytes, "stack_slot", &slot);
    if (status != XAIR_OK) return status;
    status = xair_build_binary(state->module, state->block, XAIR_OP_ADD, x86_reg_type(state), rbp, slot,
        "leave_rsp", &next_rsp); if (status != XAIR_OK) return status;
    x86_write_reg(state, XAIR_X86_RBP, restored); x86_write_reg(state, XAIR_X86_RSP, next_rsp);
    return XAIR_OK;
}

static xair_status x86_lift_one(x86_lift_state *state, int *out_done) {
    uint64_t inst_start = state->pc;
    uint64_t next_pc;
    size_t offset;
    xair_x86_decoded_inst inst;
    xair_status status;
    xair_source_record source;
    xair_source_id source_id;
    char semantic_id[40];

    *out_done = 0;
    if (!image_offset(state->image, inst_start, &offset)) {
        if (inst_start == state->image->base + state->image->size) {
            *out_done = 1;
            return x86_finish_fallthrough(state);
        }
        return XAIR_ERR_RANGE;
    }
    if (state->decoder == xair_x86_default_decoder()) {
        status = xair_x86_decode_instruction(
            state->arch, state->image->bytes + offset,
            state->image->size - offset, inst_start, &inst);
    } else {
        status = state->arch == XAIR_ARCH_X86_64 ?
            state->decoder->decode64(state->image->bytes + offset, state->image->size - offset, &inst) :
            state->decoder->decode32(state->image->bytes + offset, state->image->size - offset, &inst);
    }
    if (status == XAIR_ERR_UNSUPPORTED && inst.length == 0) inst.length = 1;
    if (status != XAIR_OK) {
        if (status != XAIR_ERR_UNSUPPORTED) return status;
    }
    memset(&source, 0, sizeof(source));
    (void)snprintf(semantic_id, sizeof(semantic_id), "x86.mnemonic.%u", (unsigned)inst.mnemonic);
    source.location.instruction_va = inst_start;
    source.location.instruction_length = inst.length;
    source.location.instruction_index = (uint16_t)(state->instructions > UINT16_MAX ? UINT16_MAX : state->instructions);
    source.location.section_id = UINT32_MAX;
    source.kind = XAIR_SOURCE_MACHINE;
    source.confidence = XAIR_CONFIDENCE_EXACT;
    source.decoder_instruction_id = inst.raw_opcode;
    source.decoder_name = state->decoder->name;
    source.decoder_version = strcmp(state->decoder->name, "zydis") == 0 ? "5.0.0" : "xair-bootstrap-1";
    source.semantic_id = semantic_id;
    status = xair_module_add_source(state->module, &source, &source_id);
    if (status != XAIR_OK) return status;
    status = xair_module_set_current_source(state->module, source_id);
    if (status != XAIR_OK) return status;
    next_pc = inst_start + inst.length;

    if (inst.mnemonic == XAIR_X86_MNEMONIC_INVALID) {
        status = x86_emit_opaque_instruction(state, &inst);
        if (status != XAIR_OK) return status;
        state->pc = next_pc;
        ++state->instructions;
        return XAIR_OK;
    }

    switch (inst.mnemonic) {
    case XAIR_X86_MNEMONIC_NOP:
    case XAIR_X86_MNEMONIC_PAUSE:
    case XAIR_X86_MNEMONIC_PREFETCH:
        status = XAIR_OK;
        break;
    case XAIR_X86_MNEMONIC_MOV:
    case XAIR_X86_MNEMONIC_MOVZX:
    case XAIR_X86_MNEMONIC_MOVSX:
    case XAIR_X86_MNEMONIC_MOVSXD:
        status = x86_lift_mov_decoded(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_MOVNTI:
        /* Store value and address exactly in the single-thread memory model.
         * The IR does not represent the non-temporal cache/ordering hint. */
        status = x86_lift_mov_decoded(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_XCHG:
        status = x86_lift_xchg_decoded(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_LEA:
        status = x86_lift_lea_decoded(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_ADD:
    case XAIR_X86_MNEMONIC_SUB:
    case XAIR_X86_MNEMONIC_ADC:
    case XAIR_X86_MNEMONIC_SBB:
    case XAIR_X86_MNEMONIC_INC:
    case XAIR_X86_MNEMONIC_DEC:
    case XAIR_X86_MNEMONIC_NEG:
    case XAIR_X86_MNEMONIC_AND:
    case XAIR_X86_MNEMONIC_OR:
    case XAIR_X86_MNEMONIC_XOR:
    case XAIR_X86_MNEMONIC_CMP:
    case XAIR_X86_MNEMONIC_TEST:
    case XAIR_X86_MNEMONIC_NOT:
    case XAIR_X86_MNEMONIC_SHL:
    case XAIR_X86_MNEMONIC_SHR:
    case XAIR_X86_MNEMONIC_SAR:
    case XAIR_X86_MNEMONIC_ROL:
    case XAIR_X86_MNEMONIC_ROR:
        status = x86_lift_alu_decoded(state, &inst);
        break;
    case XAIR_X86_MNEMONIC_BT:
    case XAIR_X86_MNEMONIC_BTS:
    case XAIR_X86_MNEMONIC_BTR:
    case XAIR_X86_MNEMONIC_BTC:
        status = x86_lift_bit_test(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_BSF:
    case XAIR_X86_MNEMONIC_BSR:
    case XAIR_X86_MNEMONIC_TZCNT:
    case XAIR_X86_MNEMONIC_LZCNT:
    case XAIR_X86_MNEMONIC_POPCNT:
        status = x86_lift_bit_count(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_CBW:
    case XAIR_X86_MNEMONIC_CWDE:
    case XAIR_X86_MNEMONIC_CDQE:
    case XAIR_X86_MNEMONIC_CWD:
    case XAIR_X86_MNEMONIC_CDQ:
    case XAIR_X86_MNEMONIC_CQO:
        status = x86_lift_accumulator_extension(state, &inst);
        break;
    case XAIR_X86_MNEMONIC_SHLX:
    case XAIR_X86_MNEMONIC_SHRX:
    case XAIR_X86_MNEMONIC_SARX:
    case XAIR_X86_MNEMONIC_RORX:
        status = x86_lift_flagless_shift(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_BSWAP:
    case XAIR_X86_MNEMONIC_MOVBE:
        status = x86_lift_bswap(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_MUL:
    case XAIR_X86_MNEMONIC_IMUL:
        status = x86_lift_multiply(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_DIV:
    case XAIR_X86_MNEMONIC_IDIV:
        status = x86_lift_divide(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_CMPXCHG:
        status = x86_lift_cmpxchg(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_XADD:
        status = x86_lift_xadd(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_VECTOR_MOVE:
        if (x86_has_wide_vector_operand(&inst)) {
            status = x86_emit_opaque_instruction(state, &inst);
        } else {
            status = x86_lift_vector_move_decoded(state, &inst, next_pc);
            if (status == XAIR_ERR_UNSUPPORTED)
                status = x86_emit_modeled_instruction(state, &inst, 1);
        }
        break;
    case XAIR_X86_MNEMONIC_VECTOR_XOR:
        if (x86_has_wide_vector_operand(&inst)) status = x86_emit_opaque_instruction(state, &inst);
        else {
            status = x86_lift_vector_binary(state, &inst, next_pc, XAIR_OP_XOR);
            if (status == XAIR_ERR_UNSUPPORTED) status = x86_emit_modeled_instruction(state, &inst, 1);
        }
        break;
    case XAIR_X86_MNEMONIC_VECTOR_COMPARE:
        status = x86_has_wide_vector_operand(&inst) ? x86_emit_opaque_instruction(state, &inst) :
            x86_emit_modeled_instruction(state, &inst, 1);
        break;
    case XAIR_X86_MNEMONIC_PUSH:
        status = x86_lift_push_decoded(state, &inst);
        break;
    case XAIR_X86_MNEMONIC_PUSHF:
        status = x86_lift_pushf(state);
        break;
    case XAIR_X86_MNEMONIC_POP:
        status = x86_lift_pop_decoded(state, &inst);
        break;
    case XAIR_X86_MNEMONIC_POPF:
        status = x86_lift_popf(state);
        break;
    case XAIR_X86_MNEMONIC_LEAVE:
        status = x86_lift_leave(state);
        break;
    case XAIR_X86_MNEMONIC_SETCC:
        status = x86_lift_setcc_decoded(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_CMOVCC:
        status = x86_lift_cmovcc_decoded(state, &inst, next_pc);
        break;
    case XAIR_X86_MNEMONIC_ENDBR64:
        status = XAIR_OK;
        break;
    case XAIR_X86_MNEMONIC_LFENCE:
        status = x86_emit_fence(state, "x86.lfence");
        break;
    case XAIR_X86_MNEMONIC_MFENCE:
        status = x86_emit_fence(state, "x86.mfence");
        break;
    case XAIR_X86_MNEMONIC_SFENCE:
        status = x86_emit_fence(state, "x86.sfence");
        break;
    case XAIR_X86_MNEMONIC_STRING:
    case XAIR_X86_MNEMONIC_CPUID:
    case XAIR_X86_MNEMONIC_RDTSC:
    case XAIR_X86_MNEMONIC_RDTSCP:
    case XAIR_X86_MNEMONIC_XGETBV:
    case XAIR_X86_MNEMONIC_SYSCALL:
        status = x86_emit_modeled_instruction(state, &inst, 1);
        break;
    case XAIR_X86_MNEMONIC_CALL: {
        int64_t rel;
        if (!x86_get_imm_operand(&inst, 0, &rel)) {
            xair_value_id target;
            if (inst.visible_operand_count == 0) return XAIR_ERR_UNSUPPORTED;
            status = x86_read_operand(state, &inst.operands[0], next_pc, &target);
            if (status == XAIR_OK) status = x86_lift_indirect_call(state, target);
            break;
        }
        status = x86_lift_direct_call(state, x86_add_i64(next_pc, rel));
        break;
    }
    case XAIR_X86_MNEMONIC_JMP: {
        int64_t rel;

        if (!x86_get_imm_operand(&inst, 0, &rel)) {
            xair_value_id target;
            if (inst.visible_operand_count == 0) return XAIR_ERR_UNSUPPORTED;
            status = x86_read_operand(state, &inst.operands[0], next_pc, &target);
            if (status != XAIR_OK) return status;
            state->pc = next_pc;
            ++state->instructions;
            *out_done = 1;
            return x86_finish_indirect_jump(state, target);
        }
        state->pc = next_pc;
        ++state->instructions;
        *out_done = 1;
        return x86_finish_direct_jump(state, x86_add_i64(next_pc, rel));
    }
    case XAIR_X86_MNEMONIC_JCC: {
        int64_t rel;
        xair_value_id condition;

        if (!x86_get_imm_operand(&inst, 0, &rel)) {
            status = x86_emit_opaque_instruction(state, &inst);
            break;
        }
        status = x86_condition_value(state, inst.condition, &condition);
        if (status != XAIR_OK) {
            return status;
        }
        state->pc = next_pc;
        ++state->instructions;
        *out_done = 1;
        return x86_finish_direct_cbranch(state, x86_add_i64(next_pc, rel), next_pc, condition);
    }
    case XAIR_X86_MNEMONIC_LOOP:
    case XAIR_X86_MNEMONIC_LOOPE:
    case XAIR_X86_MNEMONIC_LOOPNE:
    case XAIR_X86_MNEMONIC_JCXZ:
    case XAIR_X86_MNEMONIC_JECXZ:
    case XAIR_X86_MNEMONIC_JRCXZ: {
        int64_t rel;
        xair_value_id condition;
        if (!x86_get_imm_operand(&inst, 0, &rel)) return XAIR_ERR_UNSUPPORTED;
        status = x86_loop_condition(state, &inst, &condition);
        if (status != XAIR_OK) return status;
        state->pc = next_pc;
        ++state->instructions;
        *out_done = 1;
        return x86_finish_direct_cbranch(state, x86_add_i64(next_pc, rel), next_pc, condition);
    }
    case XAIR_X86_MNEMONIC_RET:
        state->pc = next_pc;
        ++state->instructions;
        *out_done = 1;
        return x86_finish_return(state);
    case XAIR_X86_MNEMONIC_UD2:
    case XAIR_X86_MNEMONIC_INT:
    case XAIR_X86_MNEMONIC_INT3:
        state->pc = next_pc;
        ++state->instructions;
        *out_done = 1;
        return x86_finish_trap(state, inst.mnemonic == XAIR_X86_MNEMONIC_UD2 ? 6u : 3u);
    default:
        status = x86_emit_opaque_instruction(state, &inst);
        break;
    }

    if (status == XAIR_ERR_UNSUPPORTED) status = x86_emit_opaque_instruction(state, &inst);
    if (status != XAIR_OK) {
        return status;
    }
    state->pc = next_pc;
    ++state->instructions;
    return XAIR_OK;
}

static xair_status lift_x86_basic_block(
    xair_module *module,
    const xair_image *image,
    const xair_lift_options *options,
    xair_block_id existing_block,
    int use_existing_block,
    int emit_return_terminator,
    xair_lift_result *out_result) {
    x86_lift_state state;
    char generated_name[40];
    size_t i;
    size_t max_instructions;
    xair_status status;
    uint64_t started = xair_monotonic_milliseconds();

    memset(&state, 0, sizeof(state));
    for (i = 0; i < XAIR_X86_REG_COUNT; ++i) {
        state.regs[i] = XAIR_INVALID_ID;
    }
    for (i = 0; i < XAIR_LIFT_MAX_VECTOR_OUTPUTS; ++i) state.vectors[i] = XAIR_INVALID_ID;
    state.module = module;
    state.image = image;
    state.result = out_result;
    state.arch = options->arch;
    state.decoder = options->decoder == NULL ? xair_x86_default_decoder() : options->decoder;
    state.pc = options->address;
    state.emit_return_terminator = emit_return_terminator;
    state.reg_bits = options->arch == XAIR_ARCH_X86_64 ? 64u : 32u;
    state.addr_bits = state.reg_bits;
    state.stack_bytes = options->arch == XAIR_ARCH_X86_64 ? 8u : 4u;
    state.memory_space = options->memory_space;
    state.calling_convention = options->calling_convention;
    if (state.calling_convention == XAIR_CC_UNKNOWN)
        state.calling_convention = options->arch == XAIR_ARCH_X86_64
            ? XAIR_CC_WIN64 : XAIR_CC_CDECL_X86;
    state.memory = XAIR_INVALID_ID;
    state.zf = XAIR_INVALID_ID;

    if (use_existing_block) {
        state.block = existing_block;
        status = XAIR_OK;
    } else if (options->block_name == NULL || options->block_name[0] == '\0') {
        (void)snprintf(
            generated_name,
            sizeof(generated_name),
            "bb_%llx",
            (unsigned long long)options->address);
        status = xair_block_create(module, generated_name, &state.block);
    } else {
        status = xair_block_create(module, options->block_name, &state.block);
    }
    if (status != XAIR_OK) {
        return status;
    }

    out_result->block = state.block;
    out_result->start = options->address;
    out_result->decoder_name = xair_x86_decoder_name(state.decoder);
    max_instructions = options->max_instructions == 0 ? 32u : options->max_instructions;

    while (state.instructions < max_instructions) {
        int done;

        if (xair_cancel_token_requested(options->analysis.cancel_token)) return XAIR_ERR_CANCELED;
        if (options->analysis.max_wall_time != 0 &&
            xair_monotonic_milliseconds() - started >= options->analysis.max_wall_time) return XAIR_ERR_RESOURCE_LIMIT;
        if (options->analysis.max_ir_values != 0 &&
            xair_module_value_count(module) >= options->analysis.max_ir_values) return XAIR_ERR_RESOURCE_LIMIT;

        status = x86_lift_one(&state, &done);
        if (status != XAIR_OK) {
            return status;
        }
        if (done || state.result->end_kind == XAIR_LIFT_END_UNSUPPORTED) {
            if (options->analysis.progress_callback != NULL) {
                options->analysis.progress_callback(XAIR_STAGE_LIFT, state.instructions,
                    max_instructions, options->analysis.progress_user);
            }
            return XAIR_OK;
        }
        if (options->analysis.progress_callback != NULL) {
            options->analysis.progress_callback(XAIR_STAGE_LIFT, state.instructions,
                max_instructions, options->analysis.progress_user);
        }
    }
    return x86_finish_fallthrough(&state);
}

xair_status xair_lift_basic_block_ex(
    xair_module *module,
    const xair_image *image,
    const xair_lift_options *options,
    xair_lift_result *out_result,
    xair_analysis_result *analysis_result,
    xair_diagnostic *diagnostic) {
    uint64_t started = xair_monotonic_milliseconds();
    xair_status status;
    if (analysis_result != NULL) { memset(analysis_result, 0, sizeof(*analysis_result)); analysis_result->state = XAIR_ANALYSIS_FAILED; }
    xair_diagnostic_init(diagnostic);
    status = xair_lift_basic_block(module, image, options, out_result);
    if (analysis_result != NULL) {
        analysis_result->elapsed_ms = xair_monotonic_milliseconds() - started;
        analysis_result->completed = out_result == NULL ? 0 : out_result->instructions;
        analysis_result->total = options == NULL ? 0 : options->max_instructions;
        analysis_result->state = status == XAIR_OK ?
            (out_result != NULL && out_result->end_kind == XAIR_LIFT_END_UNSUPPORTED ? XAIR_ANALYSIS_PARTIAL : XAIR_ANALYSIS_COMPLETE) :
            status == XAIR_ERR_CANCELED ? XAIR_ANALYSIS_CANCELED :
            status == XAIR_ERR_RESOURCE_LIMIT ? XAIR_ANALYSIS_LIMITED : XAIR_ANALYSIS_FAILED;
        analysis_result->reason = status == XAIR_OK && out_result != NULL &&
            out_result->end_kind == XAIR_LIFT_END_UNSUPPORTED ? XAIR_ERR_UNSUPPORTED_INSTRUCTION : status;
    }
    if (status != XAIR_OK || (out_result != NULL && out_result->end_kind == XAIR_LIFT_END_UNSUPPORTED)) {
        xair_status reason = status == XAIR_OK ? XAIR_ERR_UNSUPPORTED_INSTRUCTION : status;
        xair_diagnostic_set(diagnostic, reason,
            reason == XAIR_ERR_UNSUPPORTED_INSTRUCTION ? XAIR_STAGE_DECODE : XAIR_STAGE_LIFT,
            out_result == NULL ? (options == NULL ? 0 : options->address) :
                (reason == XAIR_ERR_UNSUPPORTED_INSTRUCTION ? out_result->unsupported_address :
                    (out_result->next != 0 ? out_result->next : (options == NULL ? 0 : options->address))),
            out_result == NULL ? 0 : (uint32_t)out_result->instructions,
            out_result == NULL ? XAIR_INVALID_ID : out_result->block,
            XAIR_INVALID_ID, xair_status_name(reason));
    }
    return status;
}

xair_status xair_lift_basic_block(
    xair_module *module,
    const xair_image *image,
    const xair_lift_options *options,
    xair_lift_result *out_result) {
    size_t offset;

    if (module == NULL || image == NULL || options == NULL || out_result == NULL ||
        image->bytes == NULL ||
        (options->arch != XAIR_ARCH_X86_64 && options->arch != XAIR_ARCH_X86_32)) {
        return XAIR_ERR_BAD_ARG;
    }
    if (options->decoder != NULL &&
        ((options->arch == XAIR_ARCH_X86_64 && options->decoder->decode64 == NULL) ||
            (options->arch == XAIR_ARCH_X86_32 && options->decoder->decode32 == NULL))) {
        return XAIR_ERR_BAD_ARG;
    }
    if (!image_offset(image, options->address, &offset)) {
        return XAIR_ERR_RANGE;
    }
    (void)offset;
    lift_result_init(out_result);
    return lift_x86_basic_block(module, image, options, XAIR_INVALID_ID, 0, 1, out_result);
}

xair_status xair_lift_block_body_into(
    xair_module *module,
    const xair_image *image,
    const xair_lift_options *options,
    xair_block_id block,
    xair_lift_result *out_result) {
    size_t offset;

    if (module == NULL || image == NULL || options == NULL || out_result == NULL ||
        image->bytes == NULL ||
        (options->arch != XAIR_ARCH_X86_64 && options->arch != XAIR_ARCH_X86_32) ||
        block >= xair_module_block_count(module)) {
        return XAIR_ERR_BAD_ARG;
    }
    if (options->decoder != NULL &&
        ((options->arch == XAIR_ARCH_X86_64 && options->decoder->decode64 == NULL) ||
            (options->arch == XAIR_ARCH_X86_32 && options->decoder->decode32 == NULL))) {
        return XAIR_ERR_BAD_ARG;
    }
    if (!image_offset(image, options->address, &offset)) {
        return XAIR_ERR_RANGE;
    }
    (void)offset;
    lift_result_init(out_result);
    return lift_x86_basic_block(module, image, options, block, 1, 0, out_result);
}
