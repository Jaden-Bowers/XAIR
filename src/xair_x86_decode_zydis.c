#include "xair_x86_decode.h"
#include "xair/xair_platform.h"

#include <string.h>

#if XAIR_HAVE_ZYDIS

#include <Zydis/Zydis.h>

static void zydis_init_inst(xair_x86_decoded_inst *inst) {
    size_t i;

    memset(inst, 0, sizeof(*inst));
    for (i = 0; i < XAIR_X86_MAX_OPERANDS; ++i) {
        inst->operands[i].value.mem.base.parent = XAIR_X86_REG_COUNT;
        inst->operands[i].value.mem.index.parent = XAIR_X86_REG_COUNT;
        inst->operands[i].value.reg.parent = XAIR_X86_REG_COUNT;
    }
}

static int is_ip_register(ZydisRegister reg) {
    return reg == ZYDIS_REGISTER_IP || reg == ZYDIS_REGISTER_EIP || reg == ZYDIS_REGISTER_RIP;
}

static xair_x86_register zydis_register_to_xair(ZydisRegister reg) {
    xair_x86_register out;
    memset(&out, 0, sizeof(out));
    out.parent = XAIR_X86_REG_COUNT;
    if (reg >= ZYDIS_REGISTER_AL && reg <= ZYDIS_REGISTER_BL) {
        out.reg_class = XAIR_X86_REG_CLASS_GPR; out.parent = (xair_x86_reg)(reg - ZYDIS_REGISTER_AL); out.width = 8;
    } else if (reg >= ZYDIS_REGISTER_AH && reg <= ZYDIS_REGISTER_BH) {
        static const xair_x86_reg high8[] = { XAIR_X86_RAX, XAIR_X86_RCX, XAIR_X86_RDX, XAIR_X86_RBX };
        out.reg_class = XAIR_X86_REG_CLASS_GPR; out.parent = high8[reg - ZYDIS_REGISTER_AH]; out.width = 8; out.bit_offset = 8;
    } else if (reg >= ZYDIS_REGISTER_SPL && reg <= ZYDIS_REGISTER_R15B) {
        out.reg_class = XAIR_X86_REG_CLASS_GPR; out.parent = (xair_x86_reg)(reg - ZYDIS_REGISTER_SPL + 4u); out.width = 8;
    } else if (reg >= ZYDIS_REGISTER_AX && reg <= ZYDIS_REGISTER_R15W) {
        out.reg_class = XAIR_X86_REG_CLASS_GPR; out.parent = (xair_x86_reg)(reg - ZYDIS_REGISTER_AX); out.width = 16;
    } else if (reg >= ZYDIS_REGISTER_EAX && reg <= ZYDIS_REGISTER_R15D) {
        out.reg_class = XAIR_X86_REG_CLASS_GPR; out.parent = (xair_x86_reg)(reg - ZYDIS_REGISTER_EAX); out.width = 32;
    } else if (reg >= ZYDIS_REGISTER_RAX && reg <= ZYDIS_REGISTER_R15) {
        out.reg_class = XAIR_X86_REG_CLASS_GPR; out.parent = (xair_x86_reg)(reg - ZYDIS_REGISTER_RAX); out.width = 64;
    } else if (is_ip_register(reg)) {
        out.reg_class = XAIR_X86_REG_CLASS_IP; out.width = reg == ZYDIS_REGISTER_RIP ? 64u : reg == ZYDIS_REGISTER_EIP ? 32u : 16u;
    } else if (reg == ZYDIS_REGISTER_FLAGS || reg == ZYDIS_REGISTER_EFLAGS || reg == ZYDIS_REGISTER_RFLAGS) {
        out.reg_class = XAIR_X86_REG_CLASS_FLAGS; out.width = reg == ZYDIS_REGISTER_RFLAGS ? 64u : reg == ZYDIS_REGISTER_EFLAGS ? 32u : 16u;
    } else if (reg >= ZYDIS_REGISTER_ES && reg <= ZYDIS_REGISTER_GS) {
        out.reg_class = XAIR_X86_REG_CLASS_SEGMENT; out.index = (uint16_t)(reg - ZYDIS_REGISTER_ES); out.width = 16;
    } else if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM31) {
        out.reg_class = XAIR_X86_REG_CLASS_VECTOR; out.index = (uint16_t)(reg - ZYDIS_REGISTER_XMM0); out.width = 128;
    } else if (reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM31) {
        out.reg_class = XAIR_X86_REG_CLASS_VECTOR; out.index = (uint16_t)(reg - ZYDIS_REGISTER_YMM0); out.width = 256;
    } else if (reg >= ZYDIS_REGISTER_ZMM0 && reg <= ZYDIS_REGISTER_ZMM31) {
        out.reg_class = XAIR_X86_REG_CLASS_VECTOR; out.index = (uint16_t)(reg - ZYDIS_REGISTER_ZMM0); out.width = 512;
    } else if (reg != ZYDIS_REGISTER_NONE) {
        out.reg_class = XAIR_X86_REG_CLASS_OTHER;
    }
    return out;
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

static uint8_t stable_opcode_map(const ZydisDecodedInstruction *instruction) {
    if (instruction->encoding == ZYDIS_INSTRUCTION_ENCODING_VEX) return XAIR_X86_OPCODE_MAP_VEX;
    if (instruction->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX ||
        instruction->encoding == ZYDIS_INSTRUCTION_ENCODING_MVEX) return XAIR_X86_OPCODE_MAP_EVEX;
    if (instruction->encoding == ZYDIS_INSTRUCTION_ENCODING_XOP) return XAIR_X86_OPCODE_MAP_XOP;
    switch (instruction->opcode_map) {
    case ZYDIS_OPCODE_MAP_0F: return XAIR_X86_OPCODE_MAP_0F;
    case ZYDIS_OPCODE_MAP_0F38: return XAIR_X86_OPCODE_MAP_0F38;
    case ZYDIS_OPCODE_MAP_0F3A: return XAIR_X86_OPCODE_MAP_0F3A;
    case ZYDIS_OPCODE_MAP_0F0F: return XAIR_X86_OPCODE_MAP_3DNOW;
    default: return XAIR_X86_OPCODE_MAP_DEFAULT;
    }
}

static xair_x86_mnemonic zydis_mnemonic_to_xair(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_NOP:
        return XAIR_X86_MNEMONIC_NOP;
    case ZYDIS_MNEMONIC_MOV:
        return XAIR_X86_MNEMONIC_MOV;
    case ZYDIS_MNEMONIC_MOVZX: return XAIR_X86_MNEMONIC_MOVZX;
    case ZYDIS_MNEMONIC_MOVSX: return XAIR_X86_MNEMONIC_MOVSX;
    case ZYDIS_MNEMONIC_MOVSXD: return XAIR_X86_MNEMONIC_MOVSXD;
    case ZYDIS_MNEMONIC_XCHG: return XAIR_X86_MNEMONIC_XCHG;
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
    case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHFQ: return XAIR_X86_MNEMONIC_PUSHF;
    case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ: return XAIR_X86_MNEMONIC_POPF;
    case ZYDIS_MNEMONIC_LEAVE: return XAIR_X86_MNEMONIC_LEAVE;
    case ZYDIS_MNEMONIC_ADC: return XAIR_X86_MNEMONIC_ADC;
    case ZYDIS_MNEMONIC_SBB: return XAIR_X86_MNEMONIC_SBB;
    case ZYDIS_MNEMONIC_INC: return XAIR_X86_MNEMONIC_INC;
    case ZYDIS_MNEMONIC_DEC: return XAIR_X86_MNEMONIC_DEC;
    case ZYDIS_MNEMONIC_NEG: return XAIR_X86_MNEMONIC_NEG;
    case ZYDIS_MNEMONIC_NOT: return XAIR_X86_MNEMONIC_NOT;
    case ZYDIS_MNEMONIC_SHL: return XAIR_X86_MNEMONIC_SHL;
    case ZYDIS_MNEMONIC_SHR: return XAIR_X86_MNEMONIC_SHR;
    case ZYDIS_MNEMONIC_SAR: return XAIR_X86_MNEMONIC_SAR;
    case ZYDIS_MNEMONIC_ROL: return XAIR_X86_MNEMONIC_ROL;
    case ZYDIS_MNEMONIC_ROR: return XAIR_X86_MNEMONIC_ROR;
    case ZYDIS_MNEMONIC_MUL: return XAIR_X86_MNEMONIC_MUL;
    case ZYDIS_MNEMONIC_IMUL: return XAIR_X86_MNEMONIC_IMUL;
    case ZYDIS_MNEMONIC_DIV: return XAIR_X86_MNEMONIC_DIV;
    case ZYDIS_MNEMONIC_IDIV: return XAIR_X86_MNEMONIC_IDIV;
    case ZYDIS_MNEMONIC_BT: return XAIR_X86_MNEMONIC_BT;
    case ZYDIS_MNEMONIC_BTS: return XAIR_X86_MNEMONIC_BTS;
    case ZYDIS_MNEMONIC_BTR: return XAIR_X86_MNEMONIC_BTR;
    case ZYDIS_MNEMONIC_BTC: return XAIR_X86_MNEMONIC_BTC;
    case ZYDIS_MNEMONIC_BSF: return XAIR_X86_MNEMONIC_BSF;
    case ZYDIS_MNEMONIC_BSR: return XAIR_X86_MNEMONIC_BSR;
    case ZYDIS_MNEMONIC_TZCNT: return XAIR_X86_MNEMONIC_TZCNT;
    case ZYDIS_MNEMONIC_LZCNT: return XAIR_X86_MNEMONIC_LZCNT;
    case ZYDIS_MNEMONIC_POPCNT: return XAIR_X86_MNEMONIC_POPCNT;
    case ZYDIS_MNEMONIC_BSWAP: return XAIR_X86_MNEMONIC_BSWAP;
    case ZYDIS_MNEMONIC_MOVBE: return XAIR_X86_MNEMONIC_MOVBE;
    case ZYDIS_MNEMONIC_CBW: return XAIR_X86_MNEMONIC_CBW;
    case ZYDIS_MNEMONIC_CWDE: return XAIR_X86_MNEMONIC_CWDE;
    case ZYDIS_MNEMONIC_CDQE: return XAIR_X86_MNEMONIC_CDQE;
    case ZYDIS_MNEMONIC_CWD: return XAIR_X86_MNEMONIC_CWD;
    case ZYDIS_MNEMONIC_CDQ: return XAIR_X86_MNEMONIC_CDQ;
    case ZYDIS_MNEMONIC_CQO: return XAIR_X86_MNEMONIC_CQO;
    case ZYDIS_MNEMONIC_SHLX: return XAIR_X86_MNEMONIC_SHLX;
    case ZYDIS_MNEMONIC_SHRX: return XAIR_X86_MNEMONIC_SHRX;
    case ZYDIS_MNEMONIC_SARX: return XAIR_X86_MNEMONIC_SARX;
    case ZYDIS_MNEMONIC_RORX: return XAIR_X86_MNEMONIC_RORX;
    case ZYDIS_MNEMONIC_CMPXCHG: return XAIR_X86_MNEMONIC_CMPXCHG;
    case ZYDIS_MNEMONIC_XADD: return XAIR_X86_MNEMONIC_XADD;
    case ZYDIS_MNEMONIC_CALL:
        return XAIR_X86_MNEMONIC_CALL;
    case ZYDIS_MNEMONIC_JMP:
        return XAIR_X86_MNEMONIC_JMP;
    case ZYDIS_MNEMONIC_LOOP: return XAIR_X86_MNEMONIC_LOOP;
    case ZYDIS_MNEMONIC_LOOPE: return XAIR_X86_MNEMONIC_LOOPE;
    case ZYDIS_MNEMONIC_LOOPNE: return XAIR_X86_MNEMONIC_LOOPNE;
    case ZYDIS_MNEMONIC_JCXZ: return XAIR_X86_MNEMONIC_JCXZ;
    case ZYDIS_MNEMONIC_JECXZ: return XAIR_X86_MNEMONIC_JECXZ;
    case ZYDIS_MNEMONIC_JRCXZ: return XAIR_X86_MNEMONIC_JRCXZ;
    case ZYDIS_MNEMONIC_RET:
        return XAIR_X86_MNEMONIC_RET;
    case ZYDIS_MNEMONIC_UD2: return XAIR_X86_MNEMONIC_UD2;
    case ZYDIS_MNEMONIC_INT: return XAIR_X86_MNEMONIC_INT;
    case ZYDIS_MNEMONIC_INT3: return XAIR_X86_MNEMONIC_INT3;
    case ZYDIS_MNEMONIC_SYSCALL: return XAIR_X86_MNEMONIC_SYSCALL;
    case ZYDIS_MNEMONIC_CPUID: return XAIR_X86_MNEMONIC_CPUID;
    case ZYDIS_MNEMONIC_RDTSC: return XAIR_X86_MNEMONIC_RDTSC;
    case ZYDIS_MNEMONIC_RDTSCP: return XAIR_X86_MNEMONIC_RDTSCP;
    case ZYDIS_MNEMONIC_XGETBV: return XAIR_X86_MNEMONIC_XGETBV;
    case ZYDIS_MNEMONIC_ENDBR64: return XAIR_X86_MNEMONIC_ENDBR64;
    case ZYDIS_MNEMONIC_LFENCE: return XAIR_X86_MNEMONIC_LFENCE;
    case ZYDIS_MNEMONIC_MFENCE: return XAIR_X86_MNEMONIC_MFENCE;
    case ZYDIS_MNEMONIC_SFENCE: return XAIR_X86_MNEMONIC_SFENCE;
    case ZYDIS_MNEMONIC_PAUSE: return XAIR_X86_MNEMONIC_PAUSE;
    case ZYDIS_MNEMONIC_PREFETCH:
    case ZYDIS_MNEMONIC_PREFETCHIT0:
    case ZYDIS_MNEMONIC_PREFETCHIT1:
    case ZYDIS_MNEMONIC_PREFETCHNTA:
    case ZYDIS_MNEMONIC_PREFETCHT0:
    case ZYDIS_MNEMONIC_PREFETCHT1:
    case ZYDIS_MNEMONIC_PREFETCHT2:
    case ZYDIS_MNEMONIC_PREFETCHW:
    case ZYDIS_MNEMONIC_PREFETCHWT1:
        return XAIR_X86_MNEMONIC_PREFETCH;
    case ZYDIS_MNEMONIC_MOVNTI: return XAIR_X86_MNEMONIC_MOVNTI;
    case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVAPD:
    case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_MOVUPD:
    case ZYDIS_MNEMONIC_MOVDQA: case ZYDIS_MNEMONIC_MOVDQU:
    case ZYDIS_MNEMONIC_MOVD: case ZYDIS_MNEMONIC_MOVQ:
    case ZYDIS_MNEMONIC_MOVSS: case ZYDIS_MNEMONIC_MOVSD:
        return XAIR_X86_MNEMONIC_VECTOR_MOVE;
    case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR:
        return XAIR_X86_MNEMONIC_VECTOR_XOR;
    case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_COMISD:
    case ZYDIS_MNEMONIC_UCOMISS: case ZYDIS_MNEMONIC_UCOMISD:
    case ZYDIS_MNEMONIC_CMPPS: case ZYDIS_MNEMONIC_CMPPD:
    case ZYDIS_MNEMONIC_CMPSS: case ZYDIS_MNEMONIC_CMPSD:
    case ZYDIS_MNEMONIC_PCMPEQB: case ZYDIS_MNEMONIC_PCMPEQW:
    case ZYDIS_MNEMONIC_PCMPEQD: case ZYDIS_MNEMONIC_PCMPEQQ:
        return XAIR_X86_MNEMONIC_VECTOR_COMPARE;
    default:
        return XAIR_X86_MNEMONIC_OTHER;
    }
}

static xair_x86_condition zydis_condition(ZydisMnemonic mnemonic) {
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_SETO: case ZYDIS_MNEMONIC_CMOVO: return XAIR_X86_COND_O;
    case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_SETNO: case ZYDIS_MNEMONIC_CMOVNO: return XAIR_X86_COND_NO;
    case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_CMOVB: return XAIR_X86_COND_B;
    case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_SETNB: case ZYDIS_MNEMONIC_CMOVNB: return XAIR_X86_COND_AE;
    case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_CMOVZ: return XAIR_X86_COND_E;
    case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_CMOVNZ: return XAIR_X86_COND_NE;
    case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_CMOVBE: return XAIR_X86_COND_BE;
    case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: return XAIR_X86_COND_A;
    case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_CMOVS: return XAIR_X86_COND_S;
    case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_SETNS: case ZYDIS_MNEMONIC_CMOVNS: return XAIR_X86_COND_NS;
    case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_CMOVP: return XAIR_X86_COND_P;
    case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_SETNP: case ZYDIS_MNEMONIC_CMOVNP: return XAIR_X86_COND_NP;
    case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_CMOVL: return XAIR_X86_COND_L;
    case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_SETNL: case ZYDIS_MNEMONIC_CMOVNL: return XAIR_X86_COND_GE;
    case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_CMOVLE: return XAIR_X86_COND_LE;
    case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_SETNLE: case ZYDIS_MNEMONIC_CMOVNLE: return XAIR_X86_COND_G;
    default: return XAIR_X86_COND_NONE;
    }
}

static xair_x86_flow_kind zydis_flow(const ZydisDecodedInstruction *instruction,
    const ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]) {
    const int direct = instruction->operand_count_visible != 0 &&
        operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
    switch (instruction->meta.category) {
    case ZYDIS_CATEGORY_COND_BR: return XAIR_X86_FLOW_CONDITIONAL_JUMP;
    case ZYDIS_CATEGORY_UNCOND_BR: return direct ? XAIR_X86_FLOW_DIRECT_JUMP : XAIR_X86_FLOW_INDIRECT_JUMP;
    case ZYDIS_CATEGORY_CALL: return direct ? XAIR_X86_FLOW_DIRECT_CALL : XAIR_X86_FLOW_INDIRECT_CALL;
    case ZYDIS_CATEGORY_RET: return XAIR_X86_FLOW_RETURN;
    case ZYDIS_CATEGORY_INTERRUPT: return XAIR_X86_FLOW_TRAP;
    default: break;
    }
    switch (instruction->mnemonic) {
    case ZYDIS_MNEMONIC_UD0: case ZYDIS_MNEMONIC_UD1: case ZYDIS_MNEMONIC_UD2:
    case ZYDIS_MNEMONIC_HLT: return XAIR_X86_FLOW_TRAP;
    default: return XAIR_X86_FLOW_NORMAL;
    }
}

static uint64_t zydis_attributes(const ZydisDecodedInstruction *instruction) {
    uint64_t result = 0;
    if ((instruction->attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0) result |= XAIR_X86_ATTR_LOCK;
    if ((instruction->attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE)) != 0) result |= XAIR_X86_ATTR_REP;
    if ((instruction->attributes & ZYDIS_ATTRIB_HAS_REPNE) != 0) result |= XAIR_X86_ATTR_REPNE;
    if ((instruction->attributes & ZYDIS_ATTRIB_HAS_OPERANDSIZE) != 0) result |= XAIR_X86_ATTR_OPERAND_SIZE;
    if ((instruction->attributes & ZYDIS_ATTRIB_HAS_ADDRESSSIZE) != 0) result |= XAIR_X86_ATTR_ADDRESS_SIZE;
    if ((instruction->attributes & ZYDIS_ATTRIB_HAS_SEGMENT) != 0) result |= XAIR_X86_ATTR_SEGMENT;
    if ((instruction->attributes & (ZYDIS_ATTRIB_HAS_REX | ZYDIS_ATTRIB_HAS_REX2)) != 0) result |= XAIR_X86_ATTR_REX;
    if ((instruction->attributes & (ZYDIS_ATTRIB_HAS_VEX | ZYDIS_ATTRIB_HAS_EVEX | ZYDIS_ATTRIB_HAS_MVEX)) != 0) result |= XAIR_X86_ATTR_VECTOR_PREFIX;
    return result;
}

static int16_t zydis_stack_adjustment(const ZydisDecodedInstruction *instruction,
    const ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]) {
    int16_t slot = (int16_t)(instruction->stack_width / 8u);
    switch (instruction->mnemonic) {
    case ZYDIS_MNEMONIC_PUSH: case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHFQ:
    case ZYDIS_MNEMONIC_CALL: return (int16_t)-slot;
    case ZYDIS_MNEMONIC_POP: case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ:
        return slot;
    case ZYDIS_MNEMONIC_RET:
        if (instruction->operand_count_visible != 0 && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            return (int16_t)(slot + (int16_t)operands[0].imm.value.u);
        }
        return slot;
    default: return 0;
    }
}

static xair_status zydis_set_register_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand) {
    xair_x86_register reg = zydis_register_to_xair(operand->reg.value);
    memset(out_operand, 0, sizeof(*out_operand));
    out_operand->kind = XAIR_X86_OPERAND_REGISTER;
    out_operand->size_bits = operand->size;
    out_operand->element_bits = (uint16_t)operand->element_size;
    out_operand->element_count = operand->element_count;
    out_operand->value.reg = reg;
    return XAIR_OK;
}

static xair_status zydis_set_memory_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand) {
    xair_x86_memory_operand mem;

    memset(&mem, 0, sizeof(mem));
    mem.base.parent = XAIR_X86_REG_COUNT;
    mem.index.parent = XAIR_X86_REG_COUNT;
    mem.scale = operand->mem.scale == 0 ? 1u : operand->mem.scale;
    mem.displacement = (int64_t)operand->mem.disp.value;
    mem.segment = zydis_register_to_xair(operand->mem.segment);
    mem.has_segment = mem.segment.reg_class == XAIR_X86_REG_CLASS_SEGMENT;
    if (is_ip_register(operand->mem.base)) {
        mem.kind = XAIR_X86_MEM_RIP_REL;
    } else {
        mem.base = zydis_register_to_xair(operand->mem.base);
        if (mem.base.reg_class == XAIR_X86_REG_CLASS_GPR) {
            mem.kind = XAIR_X86_MEM_BASE_INDEX;
            mem.has_base = 1;
        }
    }
    mem.index = zydis_register_to_xair(operand->mem.index);
    if (mem.index.reg_class == XAIR_X86_REG_CLASS_GPR) {
        mem.kind = XAIR_X86_MEM_BASE_INDEX;
        mem.has_index = 1;
    }
    if (mem.kind == XAIR_X86_MEM_INVALID) {
        mem.kind = XAIR_X86_MEM_ABSOLUTE;
    }
    memset(out_operand, 0, sizeof(*out_operand));
    out_operand->kind = XAIR_X86_OPERAND_MEMORY;
    out_operand->size_bits = operand->size;
    out_operand->element_bits = (uint16_t)operand->element_size;
    out_operand->element_count = operand->element_count;
    out_operand->value.mem = mem;
    return XAIR_OK;
}

static xair_status zydis_set_immediate_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand) {
    memset(out_operand, 0, sizeof(*out_operand));
    out_operand->kind = XAIR_X86_OPERAND_IMMEDIATE;
    out_operand->size_bits = operand->size;
    out_operand->immediate_is_signed = (uint8_t)operand->imm.is_signed;
    out_operand->immediate_is_relative = (uint8_t)operand->imm.is_relative;
    out_operand->value.imm = operand->imm.is_signed ? (uint64_t)operand->imm.value.s : operand->imm.value.u;
    return XAIR_OK;
}

static xair_status zydis_set_operand(
    xair_x86_operand *out_operand,
    const ZydisDecodedOperand *operand) {
    xair_status status;
    switch (operand->type) {
    case ZYDIS_OPERAND_TYPE_REGISTER:
        status = zydis_set_register_operand(out_operand, operand);
        break;
    case ZYDIS_OPERAND_TYPE_MEMORY:
        status = zydis_set_memory_operand(out_operand, operand);
        break;
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
        status = zydis_set_immediate_operand(out_operand, operand);
        break;
    case ZYDIS_OPERAND_TYPE_POINTER:
        memset(out_operand, 0, sizeof(*out_operand));
        out_operand->kind = XAIR_X86_OPERAND_POINTER;
        out_operand->size_bits = operand->size;
        out_operand->value.ptr.segment = operand->ptr.segment;
        out_operand->value.ptr.offset = operand->ptr.offset;
        status = XAIR_OK;
        break;
    default:
        memset(out_operand, 0, sizeof(*out_operand));
        return XAIR_OK;
    }
    out_operand->visibility = operand->visibility == ZYDIS_OPERAND_VISIBILITY_IMPLICIT ? XAIR_X86_VISIBILITY_IMPLICIT :
        operand->visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN ? XAIR_X86_VISIBILITY_HIDDEN : XAIR_X86_VISIBILITY_EXPLICIT;
    if ((operand->actions & ZYDIS_OPERAND_ACTION_READ) != 0) out_operand->actions |= XAIR_X86_ACTION_READ;
    if ((operand->actions & ZYDIS_OPERAND_ACTION_WRITE) != 0) out_operand->actions |= XAIR_X86_ACTION_WRITE;
    if ((operand->actions & ZYDIS_OPERAND_ACTION_CONDREAD) != 0) out_operand->actions |= XAIR_X86_ACTION_COND_READ;
    if ((operand->actions & ZYDIS_OPERAND_ACTION_CONDWRITE) != 0) out_operand->actions |= XAIR_X86_ACTION_COND_WRITE;
    return status;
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

    (void)mode_bits;

    if (decoder == NULL || bytes == NULL || out_inst == NULL || size == 0) {
        return XAIR_ERR_BAD_ARG;
    }
    zstatus = ZydisDecoderDecodeFull(decoder, bytes, (ZyanUSize)size, &instruction, operands);
    if (!ZYAN_SUCCESS(zstatus)) {
        zydis_init_inst(out_inst);
        out_inst->error = zstatus == ZYDIS_STATUS_NO_MORE_DATA ? XAIR_X86_DECODE_TRUNCATED : XAIR_X86_DECODE_MALFORMED;
        return zstatus == ZYDIS_STATUS_NO_MORE_DATA ? XAIR_ERR_RANGE : XAIR_ERR_UNSUPPORTED;
    }
    zydis_init_inst(&inst);
    inst.mnemonic = zydis_mnemonic_to_xair(instruction.mnemonic);
    inst.decoder_mnemonic = (uint32_t)instruction.mnemonic;
    inst.length = instruction.length;
    memcpy(inst.bytes, bytes, instruction.length);
    inst.raw_opcode = raw_opcode_prefix(&instruction);
    inst.raw_opcode2 = raw_opcode2(&instruction);
    inst.opcode_map = stable_opcode_map(&instruction);
    inst.operand_count = instruction.operand_count > XAIR_X86_MAX_OPERANDS ? XAIR_X86_MAX_OPERANDS : instruction.operand_count;
    inst.visible_operand_count = instruction.operand_count_visible;
    inst.operand_width = instruction.operand_width;
    inst.address_width = instruction.address_width;
    inst.stack_width = instruction.stack_width;
    inst.condition = zydis_condition(instruction.mnemonic);
    inst.flow = zydis_flow(&instruction, operands);
    if (inst.flow == XAIR_X86_FLOW_CONDITIONAL_JUMP && inst.condition != XAIR_X86_COND_NONE)
        inst.mnemonic = XAIR_X86_MNEMONIC_JCC;
    else if (inst.condition != XAIR_X86_COND_NONE && instruction.meta.category == ZYDIS_CATEGORY_SETCC)
        inst.mnemonic = XAIR_X86_MNEMONIC_SETCC;
    else if (inst.condition != XAIR_X86_COND_NONE && instruction.meta.category == ZYDIS_CATEGORY_CMOV)
        inst.mnemonic = XAIR_X86_MNEMONIC_CMOVCC;
    if (instruction.meta.category == ZYDIS_CATEGORY_STRINGOP) inst.mnemonic = XAIR_X86_MNEMONIC_STRING;
    if (instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX || instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX ||
        instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_MVEX || instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_XOP) {
        if (inst.mnemonic == XAIR_X86_MNEMONIC_OTHER) inst.mnemonic = XAIR_X86_MNEMONIC_VECTOR;
    }
    inst.attributes = zydis_attributes(&instruction);
    inst.prefix_length = instruction.raw.prefix_count;
    switch (instruction.opcode_map) {
    case ZYDIS_OPCODE_MAP_0F:
    case ZYDIS_OPCODE_MAP_0F0F:
        inst.opcode_length = 2u;
        break;
    case ZYDIS_OPCODE_MAP_0F38:
    case ZYDIS_OPCODE_MAP_0F3A:
        inst.opcode_length = 3u;
        break;
    default:
        inst.opcode_length = 1u;
        break;
    }
    if ((instruction.attributes & ZYDIS_ATTRIB_HAS_MODRM) != 0) {
        inst.has_modrm = 1u;
        inst.modrm = bytes[instruction.raw.modrm.offset];
        inst.modrm_mod = instruction.raw.modrm.mod;
        inst.modrm_reg = instruction.raw.modrm.reg;
        inst.modrm_rm = instruction.raw.modrm.rm;
    }
    if ((instruction.attributes & ZYDIS_ATTRIB_HAS_SIB) != 0) {
        inst.has_sib = 1u;
        inst.sib = bytes[instruction.raw.sib.offset];
        inst.sib_scale = instruction.raw.sib.scale;
        inst.sib_index = instruction.raw.sib.index;
        inst.sib_base = instruction.raw.sib.base;
    }
    inst.displacement_size = (uint8_t)(instruction.raw.disp.size / 8u);
    inst.immediate_size = (uint8_t)(
        (instruction.raw.imm[0].size + instruction.raw.imm[1].size) / 8u);
    if ((instruction.attributes & ZYDIS_ATTRIB_HAS_REX) != 0) {
        inst.rex = bytes[instruction.raw.rex.offset];
    }
    inst.stack_adjustment = zydis_stack_adjustment(&instruction, operands);
    if (instruction.cpu_flags != NULL) {
        inst.flags_read = instruction.cpu_flags->tested;
        inst.flags_written = instruction.cpu_flags->modified | instruction.cpu_flags->set_0 | instruction.cpu_flags->set_1;
        inst.flags_undefined = instruction.cpu_flags->undefined;
    }
    for (i = 0; i < inst.operand_count; ++i) {
        (void)zydis_set_operand(&inst.operands[i], &operands[i]);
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

#else

const xair_x86_decoder_backend *xair_x86_zydis_decoder(void) {
    return NULL;
}

#endif

const char *xair_x86_decoder_mnemonic_name(uint32_t decoder_mnemonic) {
#if XAIR_HAVE_ZYDIS
    const char *name = ZydisMnemonicGetString((ZydisMnemonic)decoder_mnemonic);
    return name != NULL ? name : "unknown";
#else
    (void)decoder_mnemonic;
    return "unknown";
#endif
}
