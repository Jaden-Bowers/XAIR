#ifndef XAIR_CFG_INTERNAL_H
#define XAIR_CFG_INTERNAL_H

#include "xair_cfg/xair_cfg.h"
#include "xair/xair_platform.h"

#include <stddef.h>
#include <stdint.h>

#if defined(XAIR_CFG_TEST_HOOK_CONTROL)
void xair_cfg_test_fail_allocation(size_t ordinal);
void xair_cfg_test_disable_allocation_failure(void);
void xair_cfg_test_set_clock(uint64_t initial, uint64_t increment);
void xair_cfg_test_disable_clock(void);
void xair_cfg_test_drive_cache_primitives(void);
void xair_cfg_test_drive_root_matchers(void);
void xair_cfg_test_drive_indirect_primitives(void);
void xair_cfg_test_drive_builder_primitives(void);
void xair_cfg_test_drive_decoder_primitives(void);
void xair_cfg_test_drive_verify_primitives(void);
#endif

#ifndef XAIR_CFG_HAVE_ZYDIS
#define XAIR_CFG_HAVE_ZYDIS 0
#endif

typedef struct {
    xair_cfg_edge edge;
    uint8_t active;
} xair_cfg_mut_edge;

typedef struct {
    uint64_t start;
    uint64_t end;
    xair_cfg_node_id node;
} xair_cfg_interval;

typedef struct {
    uint64_t start;
    uint64_t end;
} xair_cfg_reserved_range;

typedef struct {
    uint64_t key;
    xair_cfg_node_id value;
    uint8_t used;
} xair_cfg_start_entry;

typedef struct {
    uint64_t key;
    uint32_t head;
    uint8_t used;
} xair_cfg_interval_bucket;

typedef struct {
    uint64_t hash;
    xair_cfg_edge_id edge;
    uint8_t used;
} xair_cfg_edge_entry;

typedef struct {
    uint32_t interval;
    uint32_t next;
} xair_cfg_interval_link;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint32_t flags;
} xair_cfg_import_slot;

typedef struct {
    xair_cfg_import_slot *slots;
    size_t count;
} xair_cfg_import_index;

typedef struct {
    xair_cfg_decoder_backend backend;
    xair_arch arch;
} xair_cfg_decoder;

struct xair_cfg_builder {
    const xair_binary_view *binary;
    xair_cfg_options options;
    xair_cfg_stats stats;
    xair_cfg_decoder decoder;
    uint64_t started_ms;
    uint8_t limited;
    xair_status limited_status;
    uint64_t limited_skipped_items;

    xair_cfg_node *nodes;
    size_t node_count;
    size_t node_cap;

    xair_cfg_mut_edge *edges;
    size_t edge_count;
    size_t edge_cap;
    xair_cfg_edge_entry *edge_map;
    size_t edge_map_cap;
    size_t edge_map_count;

    uint32_t *worklist;
    size_t worklist_count;
    size_t worklist_cap;

    xair_cfg_start_entry *start_map;
    size_t start_map_cap;
    size_t start_map_count;

    xair_cfg_start_entry *root_map;
    size_t root_map_cap;
    size_t root_map_count;

    xair_cfg_interval *intervals;
    size_t interval_count;
    size_t interval_cap;
    uint32_t *node_interval;
    xair_cfg_interval_bucket *interval_map;
    size_t interval_map_cap;
    size_t interval_map_count;
    xair_cfg_interval_link *interval_links;
    size_t interval_link_count;
    size_t interval_link_cap;

    xair_cfg_reserved_range *reserved_ranges;
    size_t reserved_count;
    size_t reserved_cap;

    uint64_t *roots;
    uint32_t *root_flags;
    size_t root_count;
    size_t root_cap;

    xair_cfg_import_index import_index;
};

struct xair_cfg {
    xair_module *module;
    xair_cfg_node *nodes;
    xair_cfg_edge *edges;
    xair_cfg_interval *intervals;
    xair_function *functions;
    xair_cfg_node_id *function_nodes;
    xair_cfg_edge_id *function_call_edges;
    xair_function_evidence *function_evidence;
    xair_function_chunk *function_chunks;
    xair_cfg_node_id *function_chunk_nodes;
    xair_indirect_resolution *indirects;
    uint64_t *indirect_candidates;
    xair_cfg_call_site *call_sites;
    size_t node_count;
    size_t edge_count;
    size_t interval_count;
    size_t function_count;
    size_t function_node_count;
    size_t function_call_edge_count;
    size_t function_evidence_count;
    size_t function_chunk_count;
    size_t function_chunk_node_count;
    size_t indirect_count;
    size_t indirect_candidate_count;
    size_t call_site_count;
    uint64_t fingerprint;
    uint64_t binary_hash;
    uint64_t options_fingerprint;
    xair_cfg_completeness completeness;
    int frozen;
};

typedef struct {
    xair_lift_result lift;
    xair_value_id pass_regs[XAIR_X86_REG_COUNT];
    xair_value_id pass_vectors[XAIR_LIFT_MAX_VECTOR_OUTPUTS];
    xair_value_id pass_flags[6];
    xair_value_id pass_memory;
    uint8_t have_pass_reg[XAIR_X86_REG_COUNT];
    uint8_t have_pass_vector[XAIR_LIFT_MAX_VECTOR_OUTPUTS];
    uint8_t have_pass_flag[6];
    uint8_t have_pass_memory;
    uint8_t lifted;
} xair_cfg_lift_state;

typedef enum {
    XAIR_CFG_DECODE_NORMAL = 0,
    XAIR_CFG_DECODE_DIRECT_JUMP,
    XAIR_CFG_DECODE_DIRECT_CBRANCH,
    XAIR_CFG_DECODE_DIRECT_CALL,
    XAIR_CFG_DECODE_RETURN,
    XAIR_CFG_DECODE_INDIRECT_JUMP,
    XAIR_CFG_DECODE_INDIRECT_CALL,
    XAIR_CFG_DECODE_TRAP,
    XAIR_CFG_DECODE_UNSUPPORTED
} xair_cfg_decode_kind;

typedef enum {
    XAIR_CFG_DECODE_ERROR_NONE = 0,
    XAIR_CFG_DECODE_ERROR_TRUNCATED,
    XAIR_CFG_DECODE_ERROR_TOO_LONG,
    XAIR_CFG_DECODE_ERROR_INVALID,
    XAIR_CFG_DECODE_ERROR_UNSUPPORTED
} xair_cfg_decode_error;

typedef enum {
    XAIR_CFG_OPCODE_MAP_ONE_BYTE = 0,
    XAIR_CFG_OPCODE_MAP_0F,
    XAIR_CFG_OPCODE_MAP_0F38,
    XAIR_CFG_OPCODE_MAP_0F3A,
    XAIR_CFG_OPCODE_MAP_VEX,
    XAIR_CFG_OPCODE_MAP_EVEX
} xair_cfg_opcode_map;

typedef enum {
    XAIR_CFG_MEM_NONE = 0,
    XAIR_CFG_MEM_REGISTER,
    XAIR_CFG_MEM_BASE_INDEX,
    XAIR_CFG_MEM_RIP_RELATIVE,
    XAIR_CFG_MEM_ABSOLUTE
} xair_cfg_memory_kind;

#define XAIR_CFG_INST_TERMINATOR 1u
#define XAIR_CFG_INST_DIRECT 2u
#define XAIR_CFG_INST_INDIRECT 4u
#define XAIR_CFG_INST_CONDITIONAL 8u
#define XAIR_CFG_INST_CALL 16u
#define XAIR_CFG_INST_RETURN 32u
#define XAIR_CFG_INST_EXCEPTION 64u
#define XAIR_CFG_INST_UNSUPPORTED 128u
#define XAIR_CFG_INST_HAS_MEMORY 256u

#define XAIR_CFG_PREFIX_LOCK 1u
#define XAIR_CFG_PREFIX_REP 2u
#define XAIR_CFG_PREFIX_REPNZ 4u
#define XAIR_CFG_PREFIX_OPERAND_SIZE 8u
#define XAIR_CFG_PREFIX_ADDRESS_SIZE 16u
#define XAIR_CFG_PREFIX_SEGMENT 32u
#define XAIR_CFG_PREFIX_REX 64u
#define XAIR_CFG_PREFIX_VECTOR 128u

#define XAIR_CFG_ROOT_DETAIL_EXPORT 0x00010000u
#define XAIR_CFG_ROOT_DETAIL_UNWIND 0x00020000u
#define XAIR_CFG_ROOT_DETAIL_INIT 0x00040000u
#define XAIR_CFG_ROOT_DETAIL_NORETURN 0x00080000u
#define XAIR_CFG_ROOT_DETAIL_GUARD_CF 0x00100000u
#define XAIR_CFG_ROOT_DETAIL_TLS_CALLBACK 0x00200000u
#define XAIR_CFG_ROOT_DETAIL_USER 0x00400000u
#define XAIR_CFG_ROOT_DETAIL_SYMBOL 0x00800000u

typedef struct {
    xair_cfg_decode_kind kind;
    xair_cfg_decode_error error;
    uint32_t flags;
    size_t length;
    uint64_t target;
    uint64_t fallthrough;
    uint64_t imm;
    uint8_t opcode;
    uint8_t opcode2;
    uint8_t opcode_map;
    uint8_t imm_size;
    uint8_t prefix_len;
    uint8_t opcode_len;
    uint8_t mode_bits;
    uint8_t operand_bits;
    uint8_t address_bits;
    uint8_t stack_bits;
    uint8_t rex;
    uint8_t prefix_flags;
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
    uint16_t written_gpr_mask;
} xair_cfg_decoded_inst;

void xair_cfg_set_error(
    xair_error *error,
    xair_status status,
    xair_block_id block,
    xair_value_id value,
    const char *message);

xair_status xair_cfg_decoder_init(
    xair_cfg_decoder *decoder,
    const xair_binary_view *binary,
    xair_cfg_decoder_backend requested_backend);

void xair_cfg_decoder_destroy(xair_cfg_decoder *decoder);

xair_status xair_cfg_decoder_decode(
    const xair_cfg_decoder *decoder,
    const xair_binary_view *binary,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst);

void xair_cfg_decoded_finalize(xair_arch arch, xair_cfg_decoded_inst *inst);

xair_status xair_cfg_add_root_kind(xair_cfg_builder *builder, uint64_t va, uint32_t root_flag);
xair_status xair_cfg_reserve_data_range(xair_cfg_builder *builder, uint64_t start, uint64_t size);
int xair_cfg_reserved_range_containing(const xair_cfg_builder *builder, uint64_t va, uint64_t *out_end);

xair_status xair_cfg_decode_fast_x86(
    const xair_binary_view *binary,
    xair_arch arch,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst);

xair_status xair_cfg_decode_zydis_mini(
    const xair_binary_view *binary,
    xair_arch arch,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst);

xair_status xair_cfg_decode_zydis(
    const xair_cfg_decoder *decoder,
    const xair_binary_view *binary,
    uint64_t va,
    xair_cfg_decoded_inst *out_inst);

xair_status xair_cfg_integrate_ir(
    const xair_binary_view *binary,
    xair_arch arch,
    xair_cfg *cfg,
    const xair_analysis_options *analysis,
    xair_error *error);

xair_status xair_cfg_recover_functions(xair_cfg *cfg, uint64_t root, xair_error *error);
xair_status xair_cfg_recover_functions_from_roots(
    xair_cfg *cfg,
    const uint64_t *roots,
    const uint32_t *root_flags,
    size_t root_count,
    const xair_analysis_options *analysis,
    xair_error *error);
xair_status xair_cfg_resolve_indirects(
    const xair_cfg_builder *builder,
    xair_cfg *cfg,
    xair_error *error);
xair_status xair_cfg_record_indirects_only(xair_cfg *cfg, xair_error *error);
xair_status xair_cfg_recover_call_sites(
    const xair_binary_view *binary, xair_cfg *cfg,
    const xair_analysis_options *analysis, xair_error *error);
xair_status xair_cfg_apply_late_noreturn(const xair_binary_view *binary,
                                         xair_cfg *cfg, xair_error *error);
xair_status xair_cfg_import_index_init(
    const xair_binary_view *binary,
    xair_cfg_import_index *index);
void xair_cfg_import_index_destroy(xair_cfg_import_index *index);
uint32_t xair_cfg_import_flags_at(const xair_cfg_import_index *index, uint64_t va);

#endif
