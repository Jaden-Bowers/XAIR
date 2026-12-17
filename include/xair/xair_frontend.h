#ifndef XAIR_XAIR_FRONTEND_H
#define XAIR_XAIR_FRONTEND_H

#include "xair/xair.h"

#ifndef XAIR_HAVE_ZYDIS
#define XAIR_HAVE_ZYDIS 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XAIR_LIFT_MAX_REG_OUTPUTS 16
#define XAIR_LIFT_MAX_VECTOR_OUTPUTS 32
#define XAIR_LIFT_MAX_OPAQUE_ADDRESSES 256
#define XAIR_LIFT_MAX_RETURNS 64
#define XAIR_X86_MAX_INSTRUCTION_LENGTH 15
#define XAIR_X86_MAX_OPERANDS 10

typedef enum {
    XAIR_ARCH_X86_32 = 1,
    XAIR_ARCH_X86_64 = 2
} xair_arch;

typedef enum {
    XAIR_LIFT_END_FALLTHROUGH = 0,
    XAIR_LIFT_END_DIRECT_JUMP,
    XAIR_LIFT_END_DIRECT_CBRANCH,
    XAIR_LIFT_END_RETURN,
    XAIR_LIFT_END_TRAP,
    XAIR_LIFT_END_UNSUPPORTED,
    XAIR_LIFT_END_INDIRECT_JUMP
} xair_lift_end_kind;

typedef enum {
    XAIR_X86_RAX = 0,
    XAIR_X86_RCX,
    XAIR_X86_RDX,
    XAIR_X86_RBX,
    XAIR_X86_RSP,
    XAIR_X86_RBP,
    XAIR_X86_RSI,
    XAIR_X86_RDI,
    XAIR_X86_R8,
    XAIR_X86_R9,
    XAIR_X86_R10,
    XAIR_X86_R11,
    XAIR_X86_R12,
    XAIR_X86_R13,
    XAIR_X86_R14,
    XAIR_X86_R15,
    XAIR_X86_REG_COUNT
} xair_x86_reg;

/* Stable, decoder-independent instruction vocabulary.  Values are deliberately
 * unrelated to Zydis so serialized analysis results do not inherit a third-party
 * enum ABI. */
typedef enum {
    XAIR_X86_MNEMONIC_INVALID = 0,
    XAIR_X86_MNEMONIC_OTHER,
    XAIR_X86_MNEMONIC_NOP,
    XAIR_X86_MNEMONIC_MOV,
    XAIR_X86_MNEMONIC_MOVZX,
    XAIR_X86_MNEMONIC_MOVSX,
    XAIR_X86_MNEMONIC_MOVSXD,
    XAIR_X86_MNEMONIC_LEA,
    XAIR_X86_MNEMONIC_XCHG,
    XAIR_X86_MNEMONIC_PUSH,
    XAIR_X86_MNEMONIC_POP,
    XAIR_X86_MNEMONIC_PUSHF,
    XAIR_X86_MNEMONIC_POPF,
    XAIR_X86_MNEMONIC_LEAVE,
    XAIR_X86_MNEMONIC_ADD,
    XAIR_X86_MNEMONIC_SUB,
    XAIR_X86_MNEMONIC_ADC,
    XAIR_X86_MNEMONIC_SBB,
    XAIR_X86_MNEMONIC_INC,
    XAIR_X86_MNEMONIC_DEC,
    XAIR_X86_MNEMONIC_NEG,
    XAIR_X86_MNEMONIC_CMP,
    XAIR_X86_MNEMONIC_AND,
    XAIR_X86_MNEMONIC_OR,
    XAIR_X86_MNEMONIC_XOR,
    XAIR_X86_MNEMONIC_NOT,
    XAIR_X86_MNEMONIC_TEST,
    XAIR_X86_MNEMONIC_SHL,
    XAIR_X86_MNEMONIC_SHR,
    XAIR_X86_MNEMONIC_SAR,
    XAIR_X86_MNEMONIC_ROL,
    XAIR_X86_MNEMONIC_ROR,
    XAIR_X86_MNEMONIC_MUL,
    XAIR_X86_MNEMONIC_IMUL,
    XAIR_X86_MNEMONIC_DIV,
    XAIR_X86_MNEMONIC_IDIV,
    XAIR_X86_MNEMONIC_BT,
    XAIR_X86_MNEMONIC_BTS,
    XAIR_X86_MNEMONIC_BTR,
    XAIR_X86_MNEMONIC_BTC,
    XAIR_X86_MNEMONIC_BSF,
    XAIR_X86_MNEMONIC_BSR,
    XAIR_X86_MNEMONIC_TZCNT,
    XAIR_X86_MNEMONIC_LZCNT,
    XAIR_X86_MNEMONIC_POPCNT,
    XAIR_X86_MNEMONIC_BSWAP,
    XAIR_X86_MNEMONIC_CMPXCHG,
    XAIR_X86_MNEMONIC_XADD,
    XAIR_X86_MNEMONIC_CALL,
    XAIR_X86_MNEMONIC_JMP,
    XAIR_X86_MNEMONIC_JCC,
    XAIR_X86_MNEMONIC_LOOP,
    XAIR_X86_MNEMONIC_LOOPE,
    XAIR_X86_MNEMONIC_LOOPNE,
    XAIR_X86_MNEMONIC_JCXZ,
    XAIR_X86_MNEMONIC_JECXZ,
    XAIR_X86_MNEMONIC_JRCXZ,
    XAIR_X86_MNEMONIC_SETCC,
    XAIR_X86_MNEMONIC_CMOVCC,
    XAIR_X86_MNEMONIC_RET,
    XAIR_X86_MNEMONIC_UD2,
    XAIR_X86_MNEMONIC_INT,
    XAIR_X86_MNEMONIC_INT3,
    XAIR_X86_MNEMONIC_SYSCALL,
    XAIR_X86_MNEMONIC_CPUID,
    XAIR_X86_MNEMONIC_RDTSC,
    XAIR_X86_MNEMONIC_RDTSCP,
    XAIR_X86_MNEMONIC_XGETBV,
    XAIR_X86_MNEMONIC_ENDBR64,
    XAIR_X86_MNEMONIC_LFENCE,
    XAIR_X86_MNEMONIC_MFENCE,
    XAIR_X86_MNEMONIC_SFENCE,
    XAIR_X86_MNEMONIC_PAUSE,
    XAIR_X86_MNEMONIC_PREFETCH,
    XAIR_X86_MNEMONIC_MOVNTI,
    XAIR_X86_MNEMONIC_STRING,
    XAIR_X86_MNEMONIC_VECTOR_MOVE,
    XAIR_X86_MNEMONIC_VECTOR_XOR,
    XAIR_X86_MNEMONIC_VECTOR_COMPARE,
    XAIR_X86_MNEMONIC_VECTOR,
    XAIR_X86_MNEMONIC_MOVBE,
    XAIR_X86_MNEMONIC_CBW,
    XAIR_X86_MNEMONIC_CWDE,
    XAIR_X86_MNEMONIC_CDQE,
    XAIR_X86_MNEMONIC_CWD,
    XAIR_X86_MNEMONIC_CDQ,
    XAIR_X86_MNEMONIC_CQO,
    XAIR_X86_MNEMONIC_SHLX,
    XAIR_X86_MNEMONIC_SHRX,
    XAIR_X86_MNEMONIC_SARX,
    XAIR_X86_MNEMONIC_RORX
} xair_x86_mnemonic;

typedef enum {
    XAIR_X86_COND_NONE = 0,
    XAIR_X86_COND_O, XAIR_X86_COND_NO,
    XAIR_X86_COND_B, XAIR_X86_COND_AE,
    XAIR_X86_COND_E, XAIR_X86_COND_NE,
    XAIR_X86_COND_BE, XAIR_X86_COND_A,
    XAIR_X86_COND_S, XAIR_X86_COND_NS,
    XAIR_X86_COND_P, XAIR_X86_COND_NP,
    XAIR_X86_COND_L, XAIR_X86_COND_GE,
    XAIR_X86_COND_LE, XAIR_X86_COND_G
} xair_x86_condition;

typedef enum {
    XAIR_X86_OPERAND_UNUSED = 0,
    XAIR_X86_OPERAND_REGISTER,
    XAIR_X86_OPERAND_MEMORY,
    XAIR_X86_OPERAND_IMMEDIATE,
    XAIR_X86_OPERAND_POINTER
} xair_x86_operand_kind;

typedef enum {
    XAIR_X86_VISIBILITY_EXPLICIT = 0,
    XAIR_X86_VISIBILITY_IMPLICIT,
    XAIR_X86_VISIBILITY_HIDDEN
} xair_x86_operand_visibility;

typedef enum {
    XAIR_X86_REG_CLASS_NONE = 0,
    XAIR_X86_REG_CLASS_GPR,
    XAIR_X86_REG_CLASS_IP,
    XAIR_X86_REG_CLASS_FLAGS,
    XAIR_X86_REG_CLASS_SEGMENT,
    XAIR_X86_REG_CLASS_VECTOR,
    XAIR_X86_REG_CLASS_OTHER
} xair_x86_register_class;

typedef struct {
    xair_x86_register_class reg_class;
    xair_x86_reg parent;
    uint16_t width;
    uint16_t bit_offset;
    uint16_t index;
} xair_x86_register;

typedef enum {
    XAIR_X86_MEM_INVALID = 0,
    XAIR_X86_MEM_RIP_REL,
    XAIR_X86_MEM_BASE_INDEX,
    XAIR_X86_MEM_ABSOLUTE
} xair_x86_memory_kind;

typedef struct {
    xair_x86_memory_kind kind;
    xair_x86_register segment;
    xair_x86_register base;
    xair_x86_register index;
    uint8_t scale;
    uint8_t has_segment;
    uint8_t has_base;
    uint8_t has_index;
    int64_t displacement;
} xair_x86_memory_operand;

#define XAIR_X86_ACTION_READ       (1u << 0)
#define XAIR_X86_ACTION_WRITE      (1u << 1)
#define XAIR_X86_ACTION_COND_READ  (1u << 2)
#define XAIR_X86_ACTION_COND_WRITE (1u << 3)

typedef struct {
    xair_x86_operand_kind kind;
    xair_x86_operand_visibility visibility;
    uint16_t size_bits;
    uint16_t element_bits;
    uint16_t element_count;
    uint8_t actions;
    uint8_t immediate_is_signed;
    uint8_t immediate_is_relative;
    union {
        xair_x86_register reg;
        xair_x86_memory_operand mem;
        uint64_t imm;
        struct { uint16_t segment; uint32_t offset; } ptr;
    } value;
} xair_x86_operand;

typedef enum {
    XAIR_X86_FLOW_NORMAL = 0,
    XAIR_X86_FLOW_DIRECT_JUMP,
    XAIR_X86_FLOW_CONDITIONAL_JUMP,
    XAIR_X86_FLOW_INDIRECT_JUMP,
    XAIR_X86_FLOW_DIRECT_CALL,
    XAIR_X86_FLOW_INDIRECT_CALL,
    XAIR_X86_FLOW_RETURN,
    XAIR_X86_FLOW_TRAP
} xair_x86_flow_kind;

typedef enum {
    XAIR_X86_OPCODE_MAP_DEFAULT = 0,
    XAIR_X86_OPCODE_MAP_0F,
    XAIR_X86_OPCODE_MAP_0F38,
    XAIR_X86_OPCODE_MAP_0F3A,
    XAIR_X86_OPCODE_MAP_3DNOW,
    XAIR_X86_OPCODE_MAP_XOP,
    XAIR_X86_OPCODE_MAP_VEX,
    XAIR_X86_OPCODE_MAP_EVEX
} xair_x86_opcode_map;

#define XAIR_X86_ATTR_LOCK          (UINT64_C(1) << 0)
#define XAIR_X86_ATTR_REP           (UINT64_C(1) << 1)
#define XAIR_X86_ATTR_REPNE         (UINT64_C(1) << 2)
#define XAIR_X86_ATTR_OPERAND_SIZE  (UINT64_C(1) << 3)
#define XAIR_X86_ATTR_ADDRESS_SIZE  (UINT64_C(1) << 4)
#define XAIR_X86_ATTR_SEGMENT       (UINT64_C(1) << 5)
#define XAIR_X86_ATTR_REX           (UINT64_C(1) << 6)
#define XAIR_X86_ATTR_VECTOR_PREFIX (UINT64_C(1) << 7)

#define XAIR_X86_CONTROL_FALLTHROUGH (1u << 0)
#define XAIR_X86_CONTROL_DIRECT      (1u << 1)
#define XAIR_X86_CONTROL_INDIRECT    (1u << 2)
#define XAIR_X86_CONTROL_CONDITIONAL (1u << 3)
#define XAIR_X86_CONTROL_CALL        (1u << 4)
#define XAIR_X86_CONTROL_RETURN      (1u << 5)
#define XAIR_X86_CONTROL_TRAP        (1u << 6)

typedef enum {
    XAIR_X86_DECODE_OK = 0,
    XAIR_X86_DECODE_TRUNCATED,
    XAIR_X86_DECODE_MALFORMED
} xair_x86_decode_error;

typedef struct {
    xair_x86_mnemonic mnemonic;
    xair_x86_condition condition;
    xair_x86_flow_kind flow;
    xair_x86_decode_error error;
    uint32_t decoder_mnemonic;
    uint8_t length;
    uint8_t bytes[XAIR_X86_MAX_INSTRUCTION_LENGTH];
    uint8_t raw_opcode;
    uint8_t raw_opcode2;
    uint8_t opcode_map;
    uint8_t operand_count;
    uint8_t visible_operand_count;
    uint8_t operand_width;
    uint8_t address_width;
    uint8_t stack_width;
    int16_t stack_adjustment;
    uint64_t attributes;
    uint32_t flags_read;
    uint32_t flags_written;
    uint32_t flags_undefined;
    uint64_t branch_target;
    uint8_t branch_target_valid;
    xair_x86_operand operands[XAIR_X86_MAX_OPERANDS];
    /* Canonical control-flow and provenance fields populated by the public
     * XAIR decoder boundary. Decoder backends do not own these values. */
    uint64_t address;
    uint64_t fallthrough;
    uint32_t control_flags;
    /* Stable raw encoding facts needed by both CFG discovery and lifting. */
    uint8_t prefix_length;
    uint8_t opcode_length;
    uint8_t has_modrm;
    uint8_t modrm;
    uint8_t modrm_mod;
    uint8_t modrm_reg;
    uint8_t modrm_rm;
    uint8_t has_sib;
    uint8_t sib;
    uint8_t sib_scale;
    uint8_t sib_index;
    uint8_t sib_base;
    uint8_t displacement_size;
    uint8_t immediate_size;
    uint8_t rex;
} xair_x86_decoded_inst;

typedef struct {
    const uint8_t *bytes;
    size_t size;
    uint64_t base;
} xair_image;

typedef struct xair_x86_decoder_backend xair_x86_decoder_backend;

typedef struct {
    xair_analysis_options analysis;
    xair_arch arch;
    uint64_t address;
    uint16_t memory_space;
    xair_calling_convention calling_convention;
    size_t max_instructions;
    const char *block_name;
    const xair_x86_decoder_backend *decoder;
} xair_lift_options;

typedef struct {
    xair_x86_reg reg;
    xair_value_id value;
} xair_lift_reg_value;

typedef struct {
    uint16_t index;
    uint16_t width;
    xair_value_id value;
} xair_lift_vector_value;

typedef struct {
    uint8_t bit;
    xair_value_id value;
} xair_lift_flag_value;

typedef struct {
    xair_lift_end_kind end_kind;
    xair_block_id block;
    uint64_t start;
    uint64_t next;
    uint64_t target;
    uint64_t fallthrough;
    uint64_t unsupported_address;
    uint8_t unsupported_opcode;
    size_t opaque_instruction_count;
    size_t opaque_address_count;
    uint8_t opaque_addresses_truncated;
    uint64_t opaque_addresses[XAIR_LIFT_MAX_OPAQUE_ADDRESSES];
    const char *decoder_name;
    size_t bytes_read;
    size_t instructions;
    xair_value_id memory_in;
    xair_value_id memory_out;
    xair_value_id branch_condition;
    xair_value_id indirect_target;
    size_t input_reg_count;
    xair_lift_reg_value input_regs[XAIR_LIFT_MAX_REG_OUTPUTS];
    size_t output_reg_count;
    xair_lift_reg_value output_regs[XAIR_LIFT_MAX_REG_OUTPUTS];
    size_t input_vector_count;
    xair_lift_vector_value input_vectors[XAIR_LIFT_MAX_VECTOR_OUTPUTS];
    size_t output_vector_count;
    xair_lift_vector_value output_vectors[XAIR_LIFT_MAX_VECTOR_OUTPUTS];
    size_t input_flag_count;
    xair_lift_flag_value input_flags[6];
    size_t output_flag_count;
    xair_lift_flag_value output_flags[6];
    size_t return_count;
    xair_value_id return_values[XAIR_LIFT_MAX_RETURNS];
} xair_lift_result;

xair_status xair_image_init(
    xair_image *image,
    const uint8_t *bytes,
    size_t size,
    uint64_t base);

const char *xair_arch_name(xair_arch arch);
const char *xair_lift_end_kind_name(xair_lift_end_kind kind);
const char *xair_x86_reg_name(xair_x86_reg reg);
const char *xair_x86_mnemonic_name(xair_x86_mnemonic mnemonic);
/* Human-readable name for the canonical decoder's native mnemonic id. The
 * returned storage is static and owned by the decoder backend. */
const char *xair_x86_decoder_mnemonic_name(uint32_t decoder_mnemonic);
const char *xair_x86_condition_name(xair_x86_condition condition);
const xair_x86_decoder_backend *xair_x86_default_decoder(void);
const xair_x86_decoder_backend *xair_x86_zydis_decoder(void);
const char *xair_x86_decoder_name(const xair_x86_decoder_backend *decoder);

/* Canonical, thread-safe decoder boundary used by the lifter and CFG.  A
 * successfully decoded instruction is returned even when its semantics are
 * XAIR_X86_MNEMONIC_OTHER; malformed/truncated byte streams remain distinct. */
xair_status xair_x86_decode_instruction(
    xair_arch arch,
    const uint8_t *bytes,
    size_t size,
    uint64_t address,
    xair_x86_decoded_inst *out_inst);

xair_status xair_lift_basic_block(
    xair_module *module,
    const xair_image *image,
    const xair_lift_options *options,
    xair_lift_result *out_result);
xair_status xair_lift_basic_block_ex(
    xair_module *module,
    const xair_image *image,
    const xair_lift_options *options,
    xair_lift_result *out_result,
    xair_analysis_result *analysis_result,
    xair_diagnostic *diagnostic);

xair_status xair_lift_block_body_into(
    xair_module *module,
    const xair_image *image,
    const xair_lift_options *options,
    xair_block_id block,
    xair_lift_result *out_result);

#ifdef __cplusplus
}
#endif

#endif
