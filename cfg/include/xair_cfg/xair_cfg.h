#ifndef XAIR_CFG_XAIR_CFG_H
#define XAIR_CFG_XAIR_CFG_H

#include "xair/xair_binary.h"

#ifdef __cplusplus
extern "C" {
#endif

#define XAIR_CFG_INVALID_ID UINT32_MAX
#define XAIR_CFG_INVALID_FUNCTION UINT32_MAX
#define XAIR_CFG_SCHEMA_VERSION "xair.cfg.v1"

#define XAIR_CFG_NODE_DISCOVERED 1u
#define XAIR_CFG_NODE_UNSUPPORTED 2u
#define XAIR_CFG_NODE_EXTERNAL 4u
#define XAIR_CFG_NODE_RESERVED_RANGE 8u
#define XAIR_CFG_NODE_IR_LIFTED 16u
#define XAIR_CFG_NODE_SEMANTIC_PARTIAL 32u

#define XAIR_FUNCTION_ENTRY_ROOT 1u
#define XAIR_FUNCTION_ENTRY_CALL_TARGET 2u
#define XAIR_FUNCTION_ENTRY_EXTERNAL 4u
#define XAIR_FUNCTION_ENTRY_METADATA 8u
#define XAIR_FUNCTION_ENTRY_PROLOGUE 16u
#define XAIR_FUNCTION_ENTRY_UNWIND 32u
#define XAIR_FUNCTION_ENTRY_INIT 64u
#define XAIR_FUNCTION_ENTRY_EXPORT 128u
#define XAIR_FUNCTION_ENTRY_IMPORT_STUB 256u
#define XAIR_FUNCTION_THUNK 512u
#define XAIR_FUNCTION_NO_RETURN 1024u
#define XAIR_FUNCTION_ENTRY_USER_ROOT 2048u
#define XAIR_FUNCTION_ENTRY_INDIRECT_TARGET 4096u
#define XAIR_FUNCTION_ENTRY_GUARD_CF 8192u
#define XAIR_FUNCTION_ENTRY_TLS_CALLBACK 16384u
#define XAIR_FUNCTION_ENTRY_POINT 32768u
#define XAIR_FUNCTION_ENTRY_SYMBOL 65536u
#define XAIR_FUNCTION_ENTRY_EXEC_SEGMENT 131072u
#define XAIR_FUNCTION_ENTRY_DISCOVERED 262144u

#define XAIR_CFG_BUILD_FAST_DIRECT 1u
#define XAIR_CFG_BUILD_ROOT_ENTRY 2u
#define XAIR_CFG_BUILD_ROOT_EXEC_SEGMENTS 4u
#define XAIR_CFG_BUILD_ROOT_DIRECT_CALLS 8u
#define XAIR_CFG_BUILD_ROOT_METADATA 16u
#define XAIR_CFG_BUILD_ROOT_PROLOGUES 32u
#define XAIR_CFG_BUILD_ROOT_IMPORT_STUBS 64u
#define XAIR_CFG_BUILD_SKIP_IR 128u
#define XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION 256u
#define XAIR_CFG_BUILD_SKIP_INDIRECT_ANALYSIS 512u
#define XAIR_CFG_BUILD_BINARY_WIDE_RECURSIVE                                   \
  (XAIR_CFG_BUILD_ROOT_ENTRY | XAIR_CFG_BUILD_ROOT_METADATA |                  \
   XAIR_CFG_BUILD_ROOT_IMPORT_STUBS)
#define XAIR_CFG_BUILD_BINARY_WIDE_FULL                                        \
  (XAIR_CFG_BUILD_ROOT_ENTRY | XAIR_CFG_BUILD_ROOT_EXEC_SEGMENTS |             \
   XAIR_CFG_BUILD_ROOT_DIRECT_CALLS | XAIR_CFG_BUILD_ROOT_METADATA |           \
   XAIR_CFG_BUILD_ROOT_PROLOGUES | XAIR_CFG_BUILD_ROOT_IMPORT_STUBS)
#define XAIR_CFG_BUILD_BINARY_WIDE XAIR_CFG_BUILD_BINARY_WIDE_FULL

typedef uint32_t xair_cfg_node_id;
typedef uint32_t xair_cfg_edge_id;
typedef uint32_t xair_function_id;
typedef uint64_t xair_va;

typedef enum {
  XAIR_EDGE_FALLTHROUGH = 0,
  XAIR_EDGE_JUMP,
  XAIR_EDGE_CBRANCH_TRUE,
  XAIR_EDGE_CBRANCH_FALSE,
  XAIR_EDGE_CALL,
  XAIR_EDGE_CALL_RETURN,
  XAIR_EDGE_RETURN,
  XAIR_EDGE_INDIRECT_JUMP,
  XAIR_EDGE_INDIRECT_CALL,
  XAIR_EDGE_EXCEPTION,
  XAIR_EDGE_UNRESOLVED,
  XAIR_EDGE_EXTERNAL,
  XAIR_EDGE_TAILCALL
} xair_cfg_edge_kind;

typedef enum {
  XAIR_EDGE_EXACT = 0,
  XAIR_EDGE_RELOCATION,
  XAIR_EDGE_SYMBOL,
  XAIR_EDGE_JUMPTABLE,
  XAIR_EDGE_ABSTRACT_INTERP,
  XAIR_EDGE_HEURISTIC,
  XAIR_EDGE_SPECULATIVE
} xair_edge_confidence;

#define XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED UINT32_MAX
#define XAIR_CFG_DEFAULT_MAX_INDIRECT_CANDIDATES_PER_EDGE 4096u
#define XAIR_CFG_DEFAULT_MAX_INDIRECT_CANDIDATE_EDGES 250000u
#define XAIR_CFG_INDIRECT_CONFIDENCE_EXACT (UINT32_C(1) << XAIR_EDGE_EXACT)
#define XAIR_CFG_INDIRECT_CONFIDENCE_RELOCATION                                \
  (UINT32_C(1) << XAIR_EDGE_RELOCATION)
#define XAIR_CFG_INDIRECT_CONFIDENCE_SYMBOL (UINT32_C(1) << XAIR_EDGE_SYMBOL)
#define XAIR_CFG_INDIRECT_CONFIDENCE_JUMPTABLE                                 \
  (UINT32_C(1) << XAIR_EDGE_JUMPTABLE)
#define XAIR_CFG_INDIRECT_CONFIDENCE_ABSTRACT_INTERP                           \
  (UINT32_C(1) << XAIR_EDGE_ABSTRACT_INTERP)
#define XAIR_CFG_INDIRECT_CONFIDENCE_HEURISTIC                                 \
  (UINT32_C(1) << XAIR_EDGE_HEURISTIC)
#define XAIR_CFG_INDIRECT_CONFIDENCE_SPECULATIVE                               \
  (UINT32_C(1) << XAIR_EDGE_SPECULATIVE)
#define XAIR_CFG_INDIRECT_CONFIDENCE_HIGH                                      \
  (XAIR_CFG_INDIRECT_CONFIDENCE_EXACT |                                        \
   XAIR_CFG_INDIRECT_CONFIDENCE_RELOCATION |                                   \
   XAIR_CFG_INDIRECT_CONFIDENCE_SYMBOL |                                       \
   XAIR_CFG_INDIRECT_CONFIDENCE_JUMPTABLE)
#define XAIR_CFG_INDIRECT_CONFIDENCE_ALL                                       \
  (XAIR_CFG_INDIRECT_CONFIDENCE_HIGH |                                         \
   XAIR_CFG_INDIRECT_CONFIDENCE_ABSTRACT_INTERP |                              \
   XAIR_CFG_INDIRECT_CONFIDENCE_HEURISTIC |                                    \
   XAIR_CFG_INDIRECT_CONFIDENCE_SPECULATIVE)
#define XAIR_CFG_INDIRECT_CONFIDENCE_DEFAULT                                   \
  (XAIR_CFG_INDIRECT_CONFIDENCE_ALL & ~XAIR_CFG_INDIRECT_CONFIDENCE_SPECULATIVE)

typedef enum {
  XAIR_ABS_BOTTOM = 0,
  XAIR_ABS_TOP,
  XAIR_ABS_CONST,
  XAIR_ABS_INTERVAL,
  XAIR_ABS_STRIDED_INTERVAL,
  XAIR_ABS_FINITE_SET,
  XAIR_ABS_MEM_TABLE,
  XAIR_ABS_EXTERNAL
} xair_abs_kind;

typedef enum {
  XAIR_CFG_DECODER_AUTO = 0,
  XAIR_CFG_DECODER_FAST_X86,
  XAIR_CFG_DECODER_ZYDIS_MINI,
  XAIR_CFG_DECODER_ZYDIS
} xair_cfg_decoder_backend;

typedef enum {
  XAIR_CFG_PROFILE_FAST = 1,
  XAIR_CFG_PROFILE_BALANCED,
  XAIR_CFG_PROFILE_EXHAUSTIVE
} xair_cfg_profile;

typedef enum {
  XAIR_CFG_SEMANTICS_EXACT = 0,
  XAIR_CFG_SEMANTICS_PARTIAL,
  XAIR_CFG_SEMANTICS_OPAQUE
} xair_cfg_semantic_coverage;

typedef enum {
  XAIR_FUNCTION_EVIDENCE_ENTRY_POINT = 0,
  XAIR_FUNCTION_EVIDENCE_EXPORT,
  XAIR_FUNCTION_EVIDENCE_UNWIND,
  XAIR_FUNCTION_EVIDENCE_GUARD_CF,
  XAIR_FUNCTION_EVIDENCE_DIRECT_CALL,
  XAIR_FUNCTION_EVIDENCE_TLS_CALLBACK,
  XAIR_FUNCTION_EVIDENCE_INITIALIZER,
  XAIR_FUNCTION_EVIDENCE_PROLOGUE,
  XAIR_FUNCTION_EVIDENCE_USER_ROOT,
  XAIR_FUNCTION_EVIDENCE_INDIRECT_TARGET,
  XAIR_FUNCTION_EVIDENCE_IMPORT_STUB,
  XAIR_FUNCTION_EVIDENCE_SYMBOL,
  XAIR_FUNCTION_EVIDENCE_EXEC_SEGMENT,
  XAIR_FUNCTION_EVIDENCE_DISCOVERED
} xair_function_evidence_kind;

typedef enum {
  XAIR_INDIRECT_GENERIC = 0,
  XAIR_INDIRECT_SWITCH
} xair_indirect_kind;

typedef enum {
  XAIR_INDIRECT_METHOD_NONE = 0,
  XAIR_INDIRECT_METHOD_RELOCATION,
  XAIR_INDIRECT_METHOD_IMPORT_SLOT,
  XAIR_INDIRECT_METHOD_CONSTANT_PROPAGATION,
  XAIR_INDIRECT_METHOD_ABSTRACT_INTERPRETATION,
  XAIR_INDIRECT_METHOD_POINTER_TABLE,
  XAIR_INDIRECT_METHOD_RELATIVE_TABLE
} xair_indirect_method;

#define XAIR_INDIRECT_RESOLUTION_TRUNCATED 1u
#define XAIR_INDIRECT_RESOLUTION_BUDGET_LIMITED 2u
#define XAIR_INDIRECT_RESOLUTION_INVALID_READ 4u
#define XAIR_INDIRECT_RESOLUTION_HAS_DEFAULT 8u
#define XAIR_INDIRECT_RESOLUTION_HAS_RELOCATION 16u
/* Candidate addresses are known possibilities, but other targets may exist. */
#define XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET 32u

typedef struct {
  xair_va start;
  xair_va end;
  xair_block_id ir_block;
  uint32_t edge_offset;
  uint32_t instruction_count;
  uint16_t edge_count;
  uint16_t flags;
  xair_cfg_semantic_coverage semantic_coverage;
  uint32_t opaque_instruction_count;
  uint64_t incomplete_address;
} xair_cfg_node;

typedef struct {
  xair_cfg_node_id src;
  xair_cfg_node_id dst;
  xair_cfg_edge_kind kind;
  xair_edge_confidence confidence;
  xair_value_id condition;
  xair_value_id target_expr;
  uint64_t raw_target;
} xair_cfg_edge;

typedef struct {
  xair_va entry;
  uint32_t node_offset;
  uint32_t node_count;
  uint32_t call_edge_offset;
  uint32_t call_edge_count;
  uint32_t flags;
  xair_edge_confidence confidence;
  const char *name;
  uint32_t evidence_offset;
  uint32_t chunk_offset;
  uint16_t evidence_count;
  uint16_t chunk_count;
  xair_cfg_semantic_coverage semantic_coverage;
} xair_function;

typedef struct {
  xair_function_evidence_kind kind;
  xair_edge_confidence confidence;
  uint64_t address;
  uint32_t source_flags;
} xair_function_evidence;

typedef struct {
  xair_cfg_node_id first_node;
  uint32_t node_offset;
  uint32_t node_count;
  xair_va start;
  xair_va end;
} xair_function_chunk;

typedef struct {
  xair_abs_kind kind;
  uint64_t lo;
  uint64_t hi;
  uint64_t stride;
  uint32_t candidate_offset;
  uint32_t candidate_count;
} xair_abs_value;

typedef struct {
  xair_cfg_edge_id edge;
  xair_value_id target_expr;
  xair_abs_value abstract_target;
  uint32_t candidate_offset;
  uint32_t candidate_count;
  xair_indirect_kind kind;
  xair_indirect_method method;
  xair_edge_confidence confidence;
  uint32_t flags;
  uint64_t table_address;
  uint8_t entry_width;
  uint8_t index_register;
  uint8_t reserved[6];
  xair_value_id index_expr;
  int64_t lower_bound;
  int64_t upper_bound;
  uint64_t default_target;
  uint64_t relocation_address;
  xair_value_id constraint_expr;
} xair_indirect_resolution;

typedef struct {
  uint64_t nodes_total;
  uint64_t nodes_exact;
  uint64_t nodes_partial;
  uint64_t nodes_opaque;
  uint64_t edges_total;
  uint64_t functions_total;
  uint64_t functions_partial;
  uint64_t unresolved_indirects;
  uint64_t skipped_items;
  uint32_t complete;
} xair_cfg_completeness;

#define XAIR_CALL_SITE_NORETURN 1u
#define XAIR_CALL_SITE_TAIL 2u
#define XAIR_CALL_SITE_INDIRECT 4u
#define XAIR_CALL_SITE_IMPORT 8u

typedef struct {
  xair_cfg_node_id node;
  xair_cfg_edge_id edge;
  xair_op_id ir_op;
  xair_call_kind kind;
  xair_edge_confidence confidence;
  uint32_t flags;
  uint64_t target;
  uint64_t continuation;
  xair_calling_convention calling_convention;
  uint8_t register_argument_count;
  uint8_t reserved[3];
  uint32_t stack_argument_base;
  uint32_t shadow_space_size;
  const char *import_module;
  const char *import_name;
  uint32_t import_ordinal;
} xair_cfg_call_site;

typedef struct {
  xair_analysis_options analysis;
  xair_arch arch;
  uint64_t entry;
  uint32_t max_blocks;
  uint32_t max_block_bytes;
  uint32_t max_roots;
  uint32_t max_indirect_candidates_per_edge;
  uint32_t max_indirect_candidate_edges;
  uint32_t indirect_expansion_confidence_mask;
  uint32_t flags;
  xair_cfg_decoder_backend decoder;
} xair_cfg_options;

typedef struct {
  uint64_t blocks_created;
  uint64_t blocks_split;
  uint64_t edges_created;
  uint64_t direct_edges;
  uint64_t indirect_edges;
  uint64_t unresolved_edges;
  uint64_t indirect_candidate_edges;
  uint64_t indirect_expansion_passes;
  uint64_t indirect_expansion_skipped_edges;
  uint64_t indirect_expansion_skipped_candidates;
  uint64_t unsupported_blocks;
  uint64_t bytes_decoded;
  uint64_t instructions_decoded;
  uint64_t abstract_interp_iterations;
  uint64_t roots_added;
  uint64_t root_entry;
  uint64_t root_exec_segment;
  uint64_t root_direct_call;
  uint64_t root_metadata;
  uint64_t root_prologue;
  uint64_t root_import_stub;
  uint64_t root_manual;
  uint64_t root_duplicates;
  uint64_t root_scan_bytes;
  uint64_t root_scan_instructions;
  uint64_t root_scan_decode_errors;
  uint64_t final_blocks;
  uint64_t final_edges;
  uint64_t final_functions;
  uint64_t exact_blocks;
  uint64_t partial_blocks;
  uint64_t opaque_blocks;
  uint64_t call_sites;
  uint64_t memory_bytes;
  uint64_t peak_memory_bytes;
  uint64_t canceled_checks;
} xair_cfg_stats;

typedef struct {
  xair_cfg_node_id src;
  xair_cfg_node_id dst;
} xair_cfg_node_pair;

typedef struct {
  uint32_t node_offset;
  uint32_t node_count;
  xair_cfg_node_id header;
  uint8_t irreducible;
} xair_cfg_loop;

typedef struct {
  xair_cfg_node_id entry;
  xair_cfg_node_id exit;
} xair_cfg_sese_region;

typedef struct xair_cfg_builder xair_cfg_builder;
typedef struct xair_cfg xair_cfg;
typedef struct xair_cfg_function_analysis xair_cfg_function_analysis;

const char *xair_cfg_edge_kind_name(xair_cfg_edge_kind kind);
const char *xair_cfg_edge_confidence_name(xair_edge_confidence confidence);
const char *xair_abs_kind_name(xair_abs_kind kind);
const char *xair_cfg_decoder_backend_name(xair_cfg_decoder_backend backend);
const char *xair_cfg_profile_name(xair_cfg_profile profile);
void xair_cfg_options_init(xair_cfg_options *options, xair_cfg_profile profile);

xair_status xair_cfg_builder_create(const xair_binary_view *binary,
                                    const xair_cfg_options *options,
                                    xair_cfg_builder **out_builder);

void xair_cfg_builder_destroy(xair_cfg_builder *builder);

xair_status xair_cfg_add_root(xair_cfg_builder *builder, uint64_t va);
xair_status xair_cfg_add_binary_roots(xair_cfg_builder *builder,
                                      xair_error *error);

xair_status xair_cfg_build(xair_cfg_builder *builder, xair_cfg **out_cfg,
                           xair_cfg_stats *out_stats, xair_error *error);
xair_status xair_cfg_build_ex(xair_cfg_builder *builder, xair_cfg **out_cfg,
                              xair_cfg_stats *out_stats,
                              xair_analysis_result *result,
                              xair_diagnostic *diagnostic);

void xair_cfg_destroy(xair_cfg *cfg);
int xair_cfg_is_frozen(const xair_cfg *cfg);
const xair_module *xair_cfg_module(const xair_cfg *cfg);
uint64_t xair_cfg_stored_fingerprint(const xair_cfg *cfg);

size_t xair_cfg_node_count(const xair_cfg *cfg);
size_t xair_cfg_edge_count(const xair_cfg *cfg);

xair_cfg_node_id xair_cfg_find_node_start(const xair_cfg *cfg, uint64_t va);
xair_cfg_node_id xair_cfg_find_node_containing(const xair_cfg *cfg,
                                               uint64_t va);

const xair_cfg_node *xair_cfg_get_node(const xair_cfg *cfg,
                                       xair_cfg_node_id id);
const xair_cfg_edge *xair_cfg_get_edge(const xair_cfg *cfg,
                                       xair_cfg_edge_id id);
const xair_cfg_edge *xair_cfg_node_edges(const xair_cfg *cfg,
                                         xair_cfg_node_id id,
                                         size_t *out_count);

size_t xair_cfg_function_count(const xair_cfg *cfg);
const xair_function *xair_cfg_get_function(const xair_cfg *cfg,
                                           xair_function_id id);
const xair_cfg_node_id *xair_cfg_function_nodes(const xair_cfg *cfg,
                                                xair_function_id id,
                                                size_t *out_count);
const xair_cfg_edge_id *xair_cfg_function_call_edges(const xair_cfg *cfg,
                                                     xair_function_id id,
                                                     size_t *out_count);
const xair_function_evidence *xair_cfg_function_evidence(const xair_cfg *cfg,
                                                         xair_function_id id,
                                                         size_t *out_count);
const xair_function_chunk *xair_cfg_function_chunks(const xair_cfg *cfg,
                                                    xair_function_id id,
                                                    size_t *out_count);
const xair_cfg_node_id *xair_cfg_function_chunk_nodes(
    const xair_cfg *cfg, xair_function_id id, size_t chunk_index,
    size_t *out_count);
size_t xair_cfg_node_function_owners(const xair_cfg *cfg, xair_cfg_node_id node,
                                     xair_function_id *out_ids,
                                     size_t capacity);

size_t xair_cfg_indirect_count(const xair_cfg *cfg);
const xair_indirect_resolution *xair_cfg_get_indirect(const xair_cfg *cfg,
                                                      size_t index);
const uint64_t *xair_cfg_indirect_candidates(const xair_cfg *cfg, size_t index,
                                             size_t *out_count);
/* Describes the terminal operand of an indirect x86 transfer. Register
 * indices use xair_x86_reg. A memory operand reads a pointer at the computed
 * effective address; it does not make a writable slot globally constant. */
typedef struct {
  uint8_t is_memory;
  uint8_t has_base;
  uint8_t base_register;
  uint8_t has_index;
  uint8_t index_register;
  uint8_t scale;
  uint8_t address_bits;
  uint8_t pointer_bytes;
  uint8_t rip_relative;
  int64_t displacement;
  uint64_t instruction_end;
} xair_cfg_indirect_operand;

typedef xair_status (*xair_cfg_read_snapshot_memory)(
    void *user, uint64_t address, uint8_t *out_bytes, size_t count);

typedef struct {
  uint32_t known_register_mask;
  uint64_t registers[XAIR_X86_REG_COUNT];
  xair_cfg_read_snapshot_memory read_memory;
  void *user;
} xair_cfg_indirect_bindings;

xair_status xair_cfg_indirect_operand_get(
    const xair_cfg *cfg, const xair_binary_view *binary, size_t index,
    xair_cfg_indirect_operand *out_operand);
/* Resolve one transfer under caller-supplied state. Memory is read only through
 * the callback, including module globals. The result is exact for that state,
 * not an assertion about all possible executions. */
xair_status xair_cfg_indirect_resolve_bound(
    const xair_cfg *cfg, const xair_binary_view *binary, size_t index,
    const xair_cfg_indirect_bindings *bindings, uint64_t *out_target,
    uint64_t *out_memory_address);
size_t xair_cfg_call_site_count(const xair_cfg *cfg);
const xair_cfg_call_site *xair_cfg_get_call_site(const xair_cfg *cfg,
                                                 size_t index);

const xair_cfg_completeness *xair_cfg_completeness_summary(const xair_cfg *cfg);
uint64_t xair_cfg_binary_hash(const xair_cfg *cfg);
uint64_t xair_cfg_options_fingerprint(const xair_cfg *cfg);
uint64_t xair_cfg_binary_view_hash(const xair_binary_view *binary);
uint64_t xair_cfg_options_hash(const xair_cfg_options *options);

xair_status
xair_cfg_analyze_function(const xair_cfg *cfg, xair_function_id function,
                          xair_cfg_function_analysis **out_analysis);
xair_status xair_cfg_analyze_function_ex(
    const xair_cfg *cfg, xair_function_id function,
    const xair_analysis_options *options,
    xair_cfg_function_analysis **out_analysis);
void xair_cfg_function_analysis_destroy(xair_cfg_function_analysis *analysis);
size_t
xair_cfg_analysis_reverse_postorder(const xair_cfg_function_analysis *analysis,
                                    const xair_cfg_node_id **out_nodes);
int xair_cfg_analysis_is_reachable(const xair_cfg_function_analysis *analysis,
                                   xair_cfg_node_id node);
xair_cfg_node_id xair_cfg_analysis_immediate_dominator(
    const xair_cfg_function_analysis *analysis, xair_cfg_node_id node);
xair_cfg_node_id xair_cfg_analysis_immediate_postdominator(
    const xair_cfg_function_analysis *analysis, xair_cfg_node_id node);
int xair_cfg_analysis_dominates(const xair_cfg_function_analysis *analysis,
                                xair_cfg_node_id dominator,
                                xair_cfg_node_id node);
int xair_cfg_analysis_postdominates(const xair_cfg_function_analysis *analysis,
                                    xair_cfg_node_id postdominator,
                                    xair_cfg_node_id node);
size_t
xair_cfg_analysis_dominance_frontier(const xair_cfg_function_analysis *analysis,
                                     xair_cfg_node_id node,
                                     const xair_cfg_node_id **out_nodes);
size_t
xair_cfg_analysis_control_dependents(const xair_cfg_function_analysis *analysis,
                                     xair_cfg_node_id controller,
                                     const xair_cfg_node_id **out_nodes);
size_t xair_cfg_analysis_back_edges(const xair_cfg_function_analysis *analysis,
                                    const xair_cfg_node_pair **out_edges);
size_t xair_cfg_analysis_loops(const xair_cfg_function_analysis *analysis,
                               const xair_cfg_loop **out_loops,
                               const xair_cfg_node_id **out_loop_nodes);
size_t xair_cfg_analysis_scc_count(const xair_cfg_function_analysis *analysis);
uint32_t
xair_cfg_analysis_scc_for_node(const xair_cfg_function_analysis *analysis,
                               xair_cfg_node_id node);
int xair_cfg_analysis_is_irreducible(
    const xair_cfg_function_analysis *analysis);
size_t
xair_cfg_analysis_sese_regions(const xair_cfg_function_analysis *analysis,
                               const xair_cfg_sese_region **out_regions);

xair_status xair_cfg_verify(const xair_cfg *cfg, xair_error *error);
xair_status xair_cfg_fingerprint(const xair_cfg *cfg, uint64_t *out_hash);
xair_status xair_cfg_serialize_json(const xair_cfg *cfg, xair_blob *out_blob);
#define XAIR_CFG_CACHE_MAGIC UINT32_C(0x47464358)
#define XAIR_CFG_CACHE_SCHEMA 2u
#define XAIR_CFG_CACHE_DEFAULT_MAX_BYTES (UINT64_C(256) * 1024u * 1024u)
#define XAIR_CFG_CACHE_DEFAULT_MAX_MEMORY (UINT64_C(512) * 1024u * 1024u)
#define XAIR_CFG_CACHE_DEFAULT_MAX_MODULE_BYTES                            \
  (UINT64_C(128) * 1024u * 1024u)
#define XAIR_CFG_CACHE_DEFAULT_MAX_STRING_BYTES                            \
  (UINT64_C(32) * 1024u * 1024u)

typedef struct {
  uint64_t max_bytes;
  uint64_t max_memory;
  uint64_t max_module_bytes;
  uint64_t max_string_bytes;
  uint32_t max_nodes;
  uint32_t max_edges;
  uint32_t max_functions;
  uint32_t max_function_nodes;
  uint32_t max_function_call_edges;
  uint32_t max_function_evidence;
  uint32_t max_function_chunks;
  uint32_t max_function_chunk_nodes;
  uint32_t max_call_sites;
  uint32_t max_indirects;
  uint32_t max_indirect_candidates;
} xair_cfg_cache_options;

void xair_cfg_cache_options_init(xair_cfg_cache_options *options);
xair_status xair_cfg_serialize(const xair_cfg *cfg, xair_blob *out_blob);
xair_status xair_cfg_deserialize_ex(
    const uint8_t *data, size_t size, uint64_t expected_binary_hash,
    uint64_t expected_options_fingerprint,
    const xair_cfg_cache_options *cache_options, xair_cfg **out_cfg,
    xair_error *error);
xair_status xair_cfg_deserialize(const uint8_t *data, size_t size,
                                 uint64_t expected_binary_hash,
                                 uint64_t expected_options_fingerprint,
                                 xair_cfg **out_cfg, xair_error *error);

#ifdef __cplusplus
}
#endif

#endif
