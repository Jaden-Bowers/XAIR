#ifndef XAIR_XAIR_H
#define XAIR_XAIR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XAIR_INVALID_ID UINT32_MAX
#define XAIR_IR_VERSION_MAJOR 0u
#define XAIR_IR_VERSION_MINOR 3u
#define XAIR_IR_VERSION_PATCH 0u

typedef uint32_t xair_value_id;
typedef uint32_t xair_block_id;
typedef uint32_t xair_op_id;
typedef uint32_t xair_source_id;
typedef uint32_t xair_attribute_id;

#define XAIR_INVALID_SOURCE_ID UINT32_MAX
#define XAIR_INVALID_ATTRIBUTE_ID UINT32_MAX

typedef enum {
    XAIR_OK = 0,
    XAIR_ERR_OOM,
    XAIR_ERR_BAD_ARG,
    XAIR_ERR_RANGE,
    XAIR_ERR_VERIFY,
    XAIR_ERR_UNSUPPORTED,
    XAIR_ERR_MALFORMED_BINARY,
    XAIR_ERR_RESOURCE_LIMIT,
    XAIR_ERR_UNSUPPORTED_ARCH,
    XAIR_ERR_UNSUPPORTED_INSTRUCTION,
    XAIR_ERR_INCOMPLETE,
    XAIR_ERR_SOLVER_TIMEOUT,
    XAIR_ERR_SOLVER_UNKNOWN,
    XAIR_ERR_CANCELED,
    XAIR_ERR_INTERNAL,
    XAIR_ERR_UNKNOWN_VALUE_REQUIRED,
    XAIR_ERR_SCHEMA_MISMATCH,
    XAIR_ERR_EXEC_FAULT
} xair_status;

typedef enum {
    XAIR_STAGE_NONE = 0,
    XAIR_STAGE_INPUT,
    XAIR_STAGE_LOADER,
    XAIR_STAGE_DECODE,
    XAIR_STAGE_LIFT,
    XAIR_STAGE_CFG,
    XAIR_STAGE_VERIFY,
    XAIR_STAGE_SYMBOLIC,
    XAIR_STAGE_SOLVER,
    XAIR_STAGE_EXECUTION
} xair_stage;

typedef enum {
    XAIR_ANALYSIS_COMPLETE = 0,
    XAIR_ANALYSIS_PARTIAL,
    XAIR_ANALYSIS_LIMITED,
    XAIR_ANALYSIS_CANCELED,
    XAIR_ANALYSIS_FAILED
} xair_analysis_state;

typedef struct xair_cancel_token xair_cancel_token;

typedef struct {
    xair_status status;
    xair_stage stage;
    uint64_t address;
    uint32_t instruction_id;
    xair_block_id block;
    xair_op_id op;
    const char *message;
    char message_storage[256];
} xair_diagnostic;

typedef void (*xair_progress_callback)(
    xair_stage stage,
    uint64_t completed,
    uint64_t total,
    void *user);

typedef struct {
    uint64_t max_bytes;
    size_t max_segments;
    size_t max_symbols;
    size_t max_functions;
    size_t max_blocks;
    size_t max_edges;
    size_t max_ir_values;
    size_t max_memory;
    uint64_t max_wall_time;
    const xair_cancel_token *cancel_token;
    xair_progress_callback progress_callback;
    void *progress_user;
} xair_analysis_options;

typedef struct {
    xair_analysis_state state;
    xair_status reason;
    uint64_t elapsed_ms;
    uint64_t completed;
    uint64_t total;
} xair_analysis_result;

typedef enum {
    XAIR_TYPE_INVALID = 0,
    XAIR_TYPE_VOID,
    XAIR_TYPE_INT,
    XAIR_TYPE_ADDR,
    XAIR_TYPE_FLAGS,
    XAIR_TYPE_MEM,
    XAIR_TYPE_LABEL8,
    XAIR_TYPE_LABELSET
} xair_type_kind;

typedef struct {
    xair_type_kind kind;
    uint16_t bits;
    uint16_t aux;
} xair_type;

typedef enum {
    XAIR_ENDIAN_LE = 0,
    XAIR_ENDIAN_BE = 1
} xair_endian;

typedef enum {
    XAIR_OP_CONST_U64 = 0,
    XAIR_OP_ADD,
    XAIR_OP_SUB,
    XAIR_OP_MUL,
    XAIR_OP_UDIV,
    XAIR_OP_SDIV,
    XAIR_OP_UREM,
    XAIR_OP_SREM,
    XAIR_OP_AND,
    XAIR_OP_OR,
    XAIR_OP_XOR,
    XAIR_OP_SHL,
    XAIR_OP_LSHR,
    XAIR_OP_ASHR,
    XAIR_OP_ROL,
    XAIR_OP_ROR,
    XAIR_OP_EQ,
    XAIR_OP_NE,
    XAIR_OP_ULT,
    XAIR_OP_ULE,
    XAIR_OP_SLT,
    XAIR_OP_SLE,
    XAIR_OP_ZEXT,
    XAIR_OP_SEXT,
    XAIR_OP_TRUNC,
    XAIR_OP_EXTRACT,
    XAIR_OP_CONCAT,
    XAIR_OP_SELECT,
    XAIR_OP_ADDR_ADD,
    XAIR_OP_ADDR_SUB,
    XAIR_OP_INT_TO_ADDR,
    XAIR_OP_ADDR_TO_INT,
    XAIR_OP_FLAGS_ADD,
    XAIR_OP_FLAGS_SUB,
    XAIR_OP_FLAGS_LOGIC,
    XAIR_OP_FLAGS_SHL,
    XAIR_OP_FLAG_ZF,
    XAIR_OP_FLAG_CF,
    XAIR_OP_FLAG_OF,
    XAIR_OP_FLAG_SF,
    XAIR_OP_FLAG_PF,
    XAIR_OP_FLAG_AF,
    XAIR_OP_LOAD,
    XAIR_OP_STORE,
    XAIR_OP_CONST_WIDE,
    XAIR_OP_UNKNOWN,
    XAIR_OP_UNDEF,
    XAIR_OP_OPAQUE_PURE,
    XAIR_OP_OPAQUE_EFFECT,
    XAIR_OP_CALL,
    XAIR_OP_INTRINSIC,
    XAIR_OP_MEMORY_BARRIER
} xair_opcode;

typedef enum {
    XAIR_SOURCE_MACHINE = 0,
    XAIR_SOURCE_SYNTHETIC,
    XAIR_SOURCE_LOADER,
    XAIR_SOURCE_INFERENCE
} xair_source_kind;

typedef enum {
    XAIR_CONFIDENCE_UNKNOWN = 0,
    XAIR_CONFIDENCE_LOW,
    XAIR_CONFIDENCE_MEDIUM,
    XAIR_CONFIDENCE_HIGH,
    XAIR_CONFIDENCE_EXACT
} xair_confidence;

typedef enum {
    XAIR_SOURCE_FLAG_NONE = 0,
    XAIR_SOURCE_FLAG_SYNTHETIC = 1u << 0,
    XAIR_SOURCE_FLAG_LOADER_DERIVED = 1u << 1,
    XAIR_SOURCE_FLAG_INFERRED = 1u << 2
} xair_source_flags;

typedef struct {
    uint64_t instruction_va;
    uint8_t instruction_length;
    uint16_t instruction_index;
    uint16_t micro_op_index;
    uint32_t section_id;
    uint32_t flags;
} xair_source_location;

typedef struct {
    xair_source_location location;
    xair_source_kind kind;
    xair_confidence confidence;
    uint32_t decoder_instruction_id;
    const char *decoder_name;
    const char *decoder_version;
    const char *semantic_id;
} xair_source_record;

typedef enum {
    XAIR_ACCESS_UNKNOWN = 0,
    XAIR_ACCESS_STACK,
    XAIR_ACCESS_HEAP,
    XAIR_ACCESS_GLOBAL,
    XAIR_ACCESS_TLS,
    XAIR_ACCESS_MMIO
} xair_access_category;

typedef enum {
    XAIR_CALL_DIRECT_INTERNAL = 0,
    XAIR_CALL_DIRECT_EXTERNAL,
    XAIR_CALL_INDIRECT,
    XAIR_CALL_TAIL,
    XAIR_CALL_INTRINSIC,
    XAIR_CALL_UNKNOWN_EXTERNAL
} xair_call_kind;

typedef enum {
    XAIR_CC_UNKNOWN = 0,
    XAIR_CC_WIN64,
    XAIR_CC_SYSV_X64,
    XAIR_CC_CDECL_X86,
    XAIR_CC_STDCALL_X86
} xair_calling_convention;

typedef enum {
    XAIR_ATTR_NONE = 0,
    XAIR_ATTR_MEMORY,
    XAIR_ATTR_OPAQUE,
    XAIR_ATTR_CALL,
    XAIR_ATTR_INTRINSIC
} xair_attribute_kind;

enum {
    XAIR_EFFECT_READ_MEMORY = 1u << 0,
    XAIR_EFFECT_WRITE_MEMORY = 1u << 1,
    XAIR_EFFECT_READ_FLAGS = 1u << 2,
    XAIR_EFFECT_WRITE_FLAGS = 1u << 3,
    XAIR_EFFECT_MAY_FAULT = 1u << 4,
    XAIR_EFFECT_VOLATILE = 1u << 5,
    XAIR_EFFECT_ATOMIC = 1u << 6,
    XAIR_EFFECT_BARRIER = 1u << 7,
    XAIR_EFFECT_MAY_THROW = 1u << 8,
    XAIR_EFFECT_NORETURN = 1u << 9,
    XAIR_EFFECT_READ_ONLY = 1u << 10,
    XAIR_EFFECT_PURE = 1u << 11
};

typedef struct {
    xair_attribute_kind kind;
    uint32_t effects;
    uint16_t width_bits;
    uint16_t alignment;
    uint16_t address_space;
    xair_endian endian;
    xair_access_category access_category;
    xair_call_kind call_kind;
    xair_calling_convention calling_convention;
    int32_t stack_delta;
    uint64_t direct_target;
    uint64_t register_reads;
    uint64_t register_writes;
    uint64_t flag_reads;
    uint64_t flag_writes;
    xair_confidence confidence;
    const char *semantic_id;
    const char *import_module;
    const char *import_name;
    uint32_t import_ordinal;
} xair_op_attributes;

typedef struct {
    xair_status status;
    xair_block_id block;
    xair_value_id value;
    char message[192];
} xair_error;

typedef struct {
    size_t blocks;
    size_t values;
    size_t operations;
    size_t block_parameters;
    size_t terminator_arguments;
} xair_module_metrics;

typedef struct {
    size_t values_before;
    size_t values_after;
    size_t operations_before;
    size_t operations_after;
    size_t value_number_entries_before;
    size_t value_number_entries_after;
    size_t operands_reordered;
    size_t constants_folded;
    size_t dead_values_removed;
    size_t dead_operations_removed;
} xair_canonicalize_stats;

typedef struct {
    size_t entries;
    size_t created;
    size_t reused;
    size_t collisions;
} xair_value_numbering_stats;

typedef struct xair_module xair_module;
typedef struct xair_builder xair_builder;
typedef struct xair_exec_state xair_exec_state;

typedef enum {
    XAIR_TERM_VIEW_NONE = 0,
    XAIR_TERM_VIEW_JUMP,
    XAIR_TERM_VIEW_CBRANCH,
    XAIR_TERM_VIEW_RETURN,
    XAIR_TERM_VIEW_TRAP,
    XAIR_TERM_VIEW_FAULT
} xair_term_kind_view;

typedef struct {
    xair_opcode opcode;
    xair_value_id dst;
    xair_value_id src[3];
    uint8_t src_count;
    xair_endian endian;
    uint64_t immediate;
} xair_op_view;

typedef struct {
    xair_opcode opcode;
    uint32_t input_offset;
    uint16_t input_count;
    uint32_t result_offset;
    uint16_t result_count;
    uint32_t attribute_offset;
    xair_source_id source;
} xair_op_view_v3;

typedef struct {
    xair_opcode opcode;
    const xair_value_id *inputs;
    size_t input_count;
    const xair_type *result_types;
    const char *const *result_names;
    size_t result_count;
    const xair_op_attributes *attributes;
    xair_source_id source;
} xair_op_spec_v3;

typedef struct {
    xair_term_kind_view kind;
    xair_value_id condition;
    xair_block_id true_target;
    xair_block_id false_target;
    const xair_value_id *true_args;
    size_t true_arg_count;
    const xair_value_id *false_args;
    size_t false_arg_count;
    uint32_t code;
    xair_source_id source;
} xair_term_view;

#define XAIR_EXEC_MAX_RETURNS 64

typedef enum {
    XAIR_EXEC_HALTED_RETURN = 0,
    XAIR_EXEC_HALTED_TRAP,
    XAIR_EXEC_HALTED_FAULT,
    XAIR_EXEC_HALTED_STEP_LIMIT,
    XAIR_EXEC_HALTED_UNSUPPORTED,
    XAIR_EXEC_HALTED_UNKNOWN_VALUE_REQUIRED
} xair_exec_halt_kind;

typedef struct {
    xair_type type;
    uint64_t lo;
    uint64_t hi;
} xair_exec_value;

typedef struct {
    xair_exec_halt_kind kind;
    xair_block_id block;
    uint32_t code;
    size_t return_count;
    xair_exec_value returns[XAIR_EXEC_MAX_RETURNS];
} xair_exec_result;

xair_type xair_type_void(void);
xair_type xair_type_i(uint16_t bits);
xair_type xair_type_addr(uint16_t bits);
xair_type xair_type_flags(uint16_t count);
xair_type xair_type_mem(uint16_t space, uint16_t addr_bits);
xair_type xair_type_label8(void);
xair_type xair_type_labelset(void);
int xair_type_equal(xair_type lhs, xair_type rhs);
int xair_type_is_valid(xair_type type);

const char *xair_status_name(xair_status status);
const char *xair_stage_name(xair_stage stage);
const char *xair_analysis_state_name(xair_analysis_state state);
void xair_diagnostic_init(xair_diagnostic *diagnostic);
void xair_diagnostic_set(
    xair_diagnostic *diagnostic,
    xair_status status,
    xair_stage stage,
    uint64_t address,
    uint32_t instruction_id,
    xair_block_id block,
    xair_op_id op,
    const char *message);
void xair_analysis_options_init(xair_analysis_options *options);
xair_status xair_cancel_token_create(xair_cancel_token **out_token);
void xair_cancel_token_destroy(xair_cancel_token *token);
void xair_cancel_token_request(xair_cancel_token *token);
void xair_cancel_token_reset(xair_cancel_token *token);
int xair_cancel_token_requested(const xair_cancel_token *token);
const char *xair_opcode_name(xair_opcode opcode);
const char *xair_ir_version_string(void);
uint32_t xair_ir_version_u32(void);

xair_status xair_module_create(xair_module **out_module);
void xair_module_destroy(xair_module *module);
xair_status xair_module_freeze(xair_module *module);
int xair_module_is_frozen(const xair_module *module);

xair_status xair_builder_create(xair_builder **out_builder);
void xair_builder_destroy(xair_builder *builder);
xair_module *xair_builder_module(xair_builder *builder);
xair_status xair_builder_freeze(xair_builder *builder, xair_module **out_module);

size_t xair_module_block_count(const xair_module *module);
size_t xair_module_value_count(const xair_module *module);
size_t xair_module_op_count(const xair_module *module);
xair_status xair_module_get_op(const xair_module *module, xair_op_id op, xair_op_view *out_op);
xair_status xair_module_get_op_v3(const xair_module *module, xair_op_id op, xair_op_view_v3 *out_op);
xair_status xair_op_inputs(
    const xair_module *module, xair_op_id op, const xair_value_id **out_inputs, size_t *out_count);
xair_status xair_op_results(
    const xair_module *module, xair_op_id op, const xair_value_id **out_results, size_t *out_count);
xair_status xair_op_attributes_get(
    const xair_module *module, xair_op_id op, xair_op_attributes *out_attributes);
xair_status xair_op_immediate_wide(
    const xair_module *module, xair_op_id op, uint64_t *out_lo, uint64_t *out_hi);
xair_status xair_op_sources(
    const xair_module *module, xair_op_id op, const xair_source_id **out_sources, size_t *out_count);
xair_status xair_source_operations(
    const xair_module *module, xair_source_id source,
    xair_op_id *out_ops, size_t capacity, size_t *out_count);
xair_status xair_module_add_source(
    xair_module *module, const xair_source_record *record, xair_source_id *out_source);
xair_status xair_module_get_source(
    const xair_module *module, xair_source_id source, xair_source_record *out_record);
xair_status xair_module_set_current_source(xair_module *module, xair_source_id source);
xair_source_id xair_module_current_source(const xair_module *module);
xair_status xair_terminator_sources(
    const xair_module *module, xair_block_id block,
    const xair_source_id **out_sources, size_t *out_count);
xair_status xair_block_ops(
    const xair_module *module,
    xair_block_id block,
    const xair_op_id **out_ops,
    size_t *out_count);
xair_status xair_block_terminator(
    const xair_module *module,
    xair_block_id block,
    xair_term_view *out_term);

xair_status xair_block_create(
    xair_module *module,
    const char *name,
    xair_block_id *out_block);

xair_status xair_block_add_param(
    xair_module *module,
    xair_block_id block,
    xair_type type,
    const char *name,
    xair_value_id *out_value);

size_t xair_block_param_count(const xair_module *module, xair_block_id block);
xair_status xair_block_param_value(
    const xair_module *module,
    xair_block_id block,
    size_t index,
    xair_value_id *out_value);

xair_status xair_build_const_u64(
    xair_module *module,
    xair_block_id block,
    xair_type type,
    uint64_t value,
    const char *name,
    xair_value_id *out_value);

xair_status xair_build_unary(
    xair_module *module,
    xair_block_id block,
    xair_opcode opcode,
    xair_type result_type,
    xair_value_id src,
    const char *name,
    xair_value_id *out_value);

xair_status xair_build_binary(
    xair_module *module,
    xair_block_id block,
    xair_opcode opcode,
    xair_type result_type,
    xair_value_id lhs,
    xair_value_id rhs,
    const char *name,
    xair_value_id *out_value);

/* FLAGS_SHL has an explicit third dependency because a masked count of zero
 * preserves the incoming architectural flags. */
xair_status xair_build_shift_flags(
    xair_module *module,
    xair_block_id block,
    xair_value_id value,
    xair_value_id count,
    xair_value_id prior_flags,
    const char *name,
    xair_value_id *out_value);

xair_status xair_build_extract(
    xair_module *module,
    xair_block_id block,
    xair_type result_type,
    xair_value_id src,
    uint16_t lsb,
    const char *name,
    xair_value_id *out_value);

xair_status xair_build_select(
    xair_module *module,
    xair_block_id block,
    xair_value_id condition,
    xair_value_id true_value,
    xair_value_id false_value,
    const char *name,
    xair_value_id *out_value);

xair_status xair_build_load(
    xair_module *module,
    xair_block_id block,
    xair_type result_type,
    xair_value_id memory,
    xair_value_id address,
    xair_endian endian,
    const char *name,
    xair_value_id *out_value);

xair_status xair_build_store(
    xair_module *module,
    xair_block_id block,
    xair_value_id memory,
    xair_value_id address,
    xair_value_id data,
    xair_endian endian,
    const char *name,
    xair_value_id *out_memory);

xair_status xair_build_op_v3(
    xair_module *module,
    xair_block_id block,
    const xair_op_spec_v3 *spec,
    xair_value_id *out_results);
xair_status xair_build_const_wide(
    xair_module *module, xair_block_id block, xair_type type,
    const uint8_t *little_endian_bytes, size_t byte_count,
    const char *name, xair_value_id *out_value);
xair_status xair_build_unknown(
    xair_module *module, xair_block_id block, xair_type type,
    const char *origin, const char *name, xair_value_id *out_value);
xair_status xair_build_undef(
    xair_module *module, xair_block_id block, xair_type type,
    const char *origin, const char *name, xair_value_id *out_value);
xair_status xair_build_opaque(
    xair_module *module, xair_block_id block, int effectful,
    const xair_value_id *inputs, size_t input_count,
    const xair_type *result_types, const char *const *result_names, size_t result_count,
    const xair_op_attributes *attributes, xair_value_id *out_results);
xair_status xair_build_call(
    xair_module *module, xair_block_id block,
    const xair_value_id *inputs, size_t input_count,
    const xair_type *result_types, const char *const *result_names, size_t result_count,
    const xair_op_attributes *attributes, xair_value_id *out_results);

xair_status xair_set_jump(
    xair_module *module,
    xair_block_id block,
    xair_block_id target,
    const xair_value_id *args,
    size_t arg_count);

/* Reopen an unfrozen builder block for CFG stitching; instructions/values
 * remain unchanged. The caller must install a new terminator before use. */
xair_status xair_block_reopen(xair_module *module, xair_block_id block);

xair_status xair_set_cbranch(
    xair_module *module,
    xair_block_id block,
    xair_value_id condition,
    xair_block_id true_target,
    const xair_value_id *true_args,
    size_t true_arg_count,
    xair_block_id false_target,
    const xair_value_id *false_args,
    size_t false_arg_count);

xair_status xair_set_return(
    xair_module *module,
    xair_block_id block,
    const xair_value_id *values,
    size_t value_count);

xair_status xair_set_trap(xair_module *module, xair_block_id block, uint32_t code);
xair_status xair_set_fault(xair_module *module, xair_block_id block, uint32_t code);

xair_type xair_value_type(const xair_module *module, xair_value_id value);
const char *xair_value_name(const xair_module *module, xair_value_id value);

xair_status xair_get_module_metrics(const xair_module *module, xair_module_metrics *out_metrics);
xair_status xair_get_value_numbering_stats(
    const xair_module *module,
    xair_value_numbering_stats *out_stats);
xair_status xair_module_fingerprint(const xair_module *module, uint64_t *out_hash);
xair_status xair_value_definition(
    const xair_module *module, xair_value_id value, xair_op_id *out_op);
xair_status xair_value_uses(
    const xair_module *module, xair_value_id value,
    xair_op_id *out_ops, size_t capacity, size_t *out_count);
xair_status xair_block_predecessors(
    const xair_module *module, xair_block_id block,
    xair_block_id *out_blocks, size_t capacity, size_t *out_count);
xair_status xair_block_successors(
    const xair_module *module, xair_block_id block,
    xair_block_id *out_blocks, size_t capacity, size_t *out_count);
xair_status xair_module_set_target(
    xair_module *module, const char *architecture, const char *abi);
xair_status xair_module_get_target(
    const xair_module *module, const char **out_architecture, const char **out_abi);
xair_status xair_module_set_analysis_fingerprint(xair_module *module, const char *fingerprint);
const char *xair_module_analysis_fingerprint(const xair_module *module);
xair_status xair_ops_per_instruction(
    const xair_module *module,
    size_t machine_instruction_count,
    double *out_ratio);
xair_status xair_canonicalize_module(
    xair_module *module,
    xair_canonicalize_stats *out_stats,
    xair_error *error);

xair_status xair_verify_module(const xair_module *module, xair_error *error);
xair_status xair_format_module(const xair_module *module, char *buffer, size_t buffer_size);
xair_status xair_format_module_json(const xair_module *module, char *buffer, size_t buffer_size);

#define XAIR_SERIALIZATION_MAGIC UINT32_C(0x52494158)
#define XAIR_SERIALIZATION_SCHEMA 4u
typedef struct {
    uint8_t *data;
    size_t size;
} xair_blob;
xair_status xair_module_serialize(const xair_module *module, xair_blob *out_blob);
xair_status xair_module_deserialize(
    const uint8_t *data, size_t size, xair_module **out_module, xair_error *error);
void xair_blob_destroy(xair_blob *blob);

typedef struct {
    const char *name;
    int verify_before;
    int verify_after;
    int collect_statistics;
    void (*debug_dump)(const char *pass_name, const xair_module *module, void *user);
    void *debug_user;
} xair_pass_options;
typedef struct {
    size_t passes_run;
    xair_canonicalize_stats canonicalize;
} xair_pass_statistics;
xair_status xair_run_passes(
    xair_module *module, const xair_pass_options *passes, size_t pass_count,
    xair_pass_statistics *out_statistics, xair_error *error);

xair_exec_value xair_exec_i(uint16_t bits, uint64_t value);
xair_exec_value xair_exec_addr(uint16_t bits, uint64_t value);
xair_exec_value xair_exec_mem(uint16_t space, uint16_t addr_bits);

xair_status xair_exec_state_create(const xair_module *module, xair_exec_state **out_state);
void xair_exec_state_destroy(xair_exec_state *state);
xair_status xair_exec_set_param(
    xair_exec_state *state,
    xair_value_id value,
    xair_exec_value concrete);
xair_status xair_exec_get_value(
    const xair_exec_state *state,
    xair_value_id value,
    xair_exec_value *out_value);
xair_status xair_exec_store_bytes(
    xair_exec_state *state,
    uint16_t space,
    uint64_t address,
    const uint8_t *data,
    size_t size);
xair_status xair_exec_load_bytes(
    const xair_exec_state *state,
    uint16_t space,
    uint64_t address,
    uint8_t *out_data,
    size_t size);
xair_status xair_exec_run(
    const xair_module *module,
    xair_block_id entry,
    xair_exec_state *state,
    size_t step_limit,
    xair_exec_result *out_result);

#ifdef __cplusplus
}
#endif

#endif
