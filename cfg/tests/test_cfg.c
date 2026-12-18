#include "../src/xair_cfg_internal.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require_ok(xair_status status) {
  if (status != XAIR_OK) {
    fprintf(stderr, "unexpected status: %s\n", xair_status_name(status));
    assert(status == XAIR_OK);
  }
}

static const xair_cfg_edge *find_edge(const xair_cfg *cfg, xair_cfg_node_id src,
                                      xair_cfg_edge_kind kind);
static size_t count_ir_opcode(const xair_module *module, xair_opcode opcode);

static void init_view(xair_binary_view *view, xair_binary_segment *segment,
                      uint8_t *bytes, size_t size, uint64_t base,
                      uint64_t entry) {
  memset(view, 0, sizeof(*view));
  memset(segment, 0, sizeof(*segment));
  segment->va = base;
  segment->mem_size = size;
  segment->file_size = size;
  segment->perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment->bytes = bytes;
  view->format = XAIR_BINARY_FORMAT_ELF;
  view->arch = XAIR_ARCH_X86_64;
  view->entry = entry;
  view->segments = segment;
  view->segment_count = 1;
}

static void put_le64(uint8_t *bytes, size_t offset, uint64_t value) {
  bytes[offset + 0u] = (uint8_t)(value & 0xffu);
  bytes[offset + 1u] = (uint8_t)((value >> 8u) & 0xffu);
  bytes[offset + 2u] = (uint8_t)((value >> 16u) & 0xffu);
  bytes[offset + 3u] = (uint8_t)((value >> 24u) & 0xffu);
  bytes[offset + 4u] = (uint8_t)((value >> 32u) & 0xffu);
  bytes[offset + 5u] = (uint8_t)((value >> 40u) & 0xffu);
  bytes[offset + 6u] = (uint8_t)((value >> 48u) & 0xffu);
  bytes[offset + 7u] = (uint8_t)((value >> 56u) & 0xffu);
}

static void put_le32(uint8_t *bytes, size_t offset, uint32_t value) {
  bytes[offset + 0u] = (uint8_t)(value & 0xffu);
  bytes[offset + 1u] = (uint8_t)((value >> 8u) & 0xffu);
  bytes[offset + 2u] = (uint8_t)((value >> 16u) & 0xffu);
  bytes[offset + 3u] = (uint8_t)((value >> 24u) & 0xffu);
}

static xair_cfg *build_from_roots(const xair_binary_view *view,
                                  const uint64_t *roots, size_t root_count,
                                  uint32_t flags, xair_cfg_stats *stats) {
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg_options options;
  xair_error error;
  size_t i;

  memset(&error, 0, sizeof(error));
  memset(&options, 0, sizeof(options));
  options.arch = view->arch;
  options.entry = view->entry;
  options.max_block_bytes = 32;
  options.flags = flags;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  {
    xair_status s = xair_cfg_builder_create(view, &options, &builder);
    if (s != XAIR_OK) fprintf(stderr, "builder_create failed\n");
    require_ok(s);
  }
  for (i = 0; i < root_count; ++i) {
    xair_status s = xair_cfg_add_root(builder, roots[i]);
    if (s != XAIR_OK) fprintf(stderr, "add_root failed\n");
    require_ok(s);
  }
  {
    xair_status build_status = xair_cfg_build(builder, &cfg, stats, &error);
    if (build_status != XAIR_OK)
      fprintf(stderr, "CFG build failed at 0x%llx block=%u: %s (%s)\n",
              (unsigned long long)view->entry,
              (unsigned)error.block,
              xair_status_name(build_status), error.message);
    require_ok(build_status);
  }
  {
    xair_status verify_status = xair_cfg_verify(cfg, &error);
    if (verify_status != XAIR_OK)
      fprintf(stderr, "CFG verify failed: %s\n", error.message);
    require_ok(verify_status);
  }
  assert(xair_cfg_is_frozen(cfg));
  assert(xair_cfg_module(cfg) != NULL);
  assert(xair_module_is_frozen(xair_cfg_module(cfg)));
  {
    size_t cfg_calls = xair_cfg_call_site_count(cfg);
    size_t ir_calls = count_ir_opcode(xair_cfg_module(cfg), XAIR_OP_CALL);
    if (cfg_calls != ir_calls)
      fprintf(stderr, "call-site mismatch at 0x%llx: CFG=%llu IR=%llu\n",
              (unsigned long long)view->entry,
              (unsigned long long)cfg_calls, (unsigned long long)ir_calls);
    assert(cfg_calls == ir_calls);
  }
  xair_cfg_builder_destroy(builder);
  return cfg;
}

static xair_cfg *build_default_from_roots(const xair_binary_view *view,
                                          const uint64_t *roots,
                                          size_t root_count,
                                          xair_cfg_stats *stats) {
  return build_from_roots(view, roots, root_count, XAIR_CFG_BUILD_FAST_DIRECT,
                          stats);
}

static void test_profile_defaults_are_tunable(void) {
  xair_cfg_options options;

  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  assert(strcmp(xair_cfg_profile_name(XAIR_CFG_PROFILE_FAST), "fast") == 0);
  assert((options.flags & XAIR_CFG_BUILD_ROOT_ENTRY) != 0);
  assert((options.flags & XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION) != 0);
  assert((options.flags & XAIR_CFG_BUILD_ROOT_PROLOGUES) == 0);
  assert(options.max_blocks == 250000u);
  assert(options.max_roots == 250000u);
  assert(options.analysis.max_wall_time == 30000u);

  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  assert(strcmp(xair_cfg_profile_name(XAIR_CFG_PROFILE_BALANCED), "balanced") ==
         0);
  assert((options.flags & XAIR_CFG_BUILD_BINARY_WIDE_RECURSIVE) ==
         XAIR_CFG_BUILD_BINARY_WIDE_RECURSIVE);
  assert((options.flags & XAIR_CFG_BUILD_ROOT_PROLOGUES) == 0);
  assert(options.max_indirect_candidates_per_edge ==
         XAIR_CFG_DEFAULT_MAX_INDIRECT_CANDIDATES_PER_EDGE);
  assert(options.analysis.max_wall_time == 120000u);

  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_EXHAUSTIVE);
  assert(strcmp(xair_cfg_profile_name(XAIR_CFG_PROFILE_EXHAUSTIVE),
                "exhaustive") == 0);
  assert((options.flags & XAIR_CFG_BUILD_BINARY_WIDE_FULL) ==
         XAIR_CFG_BUILD_BINARY_WIDE_FULL);
  assert(options.indirect_expansion_confidence_mask ==
         XAIR_CFG_INDIRECT_CONFIDENCE_ALL);
  assert(options.max_indirect_candidates_per_edge ==
         XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED);
  assert(options.max_blocks == 4000000u);
  assert(options.max_roots == 4000000u);
  assert(options.analysis.max_wall_time == 600000u);
}

static void test_graph_only_cfg_freezes_without_ir_module(void) {
  uint8_t bytes[] = {0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg_options options;
  xair_error error;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x1000, 0x1000);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  options.arch = view.arch;
  options.entry = view.entry;
  options.max_block_bytes = 32;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_SKIP_IR;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_add_root(builder, view.entry));
  require_ok(xair_cfg_build(builder, &cfg, NULL, &error));
  {
    xair_status verify_status = xair_cfg_verify(cfg, &error);
    if (verify_status != XAIR_OK)
      fprintf(stderr, "CFG verify failed at 0x%llx: %s\n",
              (unsigned long long)view.entry, error.message);
    require_ok(verify_status);
  }
  assert(xair_cfg_is_frozen(cfg));
  assert(xair_cfg_module(cfg) == NULL);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_stored_fingerprint_matches_recomputed_value(void) {
  uint8_t bytes[] = {0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  uint64_t recomputed = 0;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x2400, 0x2400);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(strcmp(XAIR_CFG_SCHEMA_VERSION, "xair.cfg.v1") == 0);
  assert(xair_cfg_stored_fingerprint(cfg) != 0);
  require_ok(xair_cfg_fingerprint(cfg, &recomputed));
  assert(xair_cfg_stored_fingerprint(cfg) == recomputed);
  xair_cfg_destroy(cfg);
}

static size_t count_ir_opcode(const xair_module *module, xair_opcode opcode) {
  size_t count = 0;
  size_t i;
  for (i = 0; i < xair_module_op_count(module); ++i) {
    xair_op_view op;
    require_ok(xair_module_get_op(module, (xair_op_id)i, &op));
    if (op.opcode == opcode)
      ++count;
  }
  return count;
}

static void test_phase5_opaque_semantics_preserve_continuation(void) {
  uint8_t bytes[] = {0xc5, 0xf8, 0x77, 0x31, 0xc0, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_cfg_node *node;
  const xair_cfg_completeness *summary;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7800, 0x7800);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  node = xair_cfg_get_node(cfg, xair_cfg_find_node_start(cfg, 0x7800));
  assert(node != NULL);
  assert(node->instruction_count == 3);
  assert(node->semantic_coverage == XAIR_CFG_SEMANTICS_PARTIAL);
  assert(node->opaque_instruction_count == 1);
  assert(find_edge(cfg, xair_cfg_find_node_start(cfg, 0x7800),
                   XAIR_EDGE_RETURN) != NULL);
  summary = xair_cfg_completeness_summary(cfg);
  assert(summary != NULL && summary->nodes_partial == 1 && !summary->complete);
  xair_cfg_destroy(cfg);
}

static void test_phase5_noreturn_call_has_no_continuation(void) {
  uint8_t bytes[] = {0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xcc};
  xair_binary_symbol symbol;
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  memset(&symbol, 0, sizeof(symbol));
  symbol.va = 0x7906;
  symbol.size = 1;
  symbol.flags = XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_NO_RETURN;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7900, 0x7900);
  view.symbols = &symbol;
  view.symbol_count = 1;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x7900);
  assert(find_edge(cfg, entry, XAIR_EDGE_CALL) != NULL);
  assert(find_edge(cfg, entry, XAIR_EDGE_CALL_RETURN) == NULL);
  assert(xair_cfg_find_node_start(cfg, 0x7905) == XAIR_CFG_INVALID_ID);
  assert(count_ir_opcode(xair_cfg_module(cfg), XAIR_OP_CALL) == 1);
  xair_cfg_destroy(cfg);
}

static void test_phase5_function_evidence_and_shared_tail_owners(void) {
  uint8_t bytes[0x21];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  uint64_t roots[] = {0x7a00, 0x7a10};
  xair_cfg_node_id shared;
  xair_function_id owners[2];
  size_t evidence_count = 0;
  size_t chunk_count = 0, chunk_i;
  const xair_function_chunk *chunks;
  int saw_shared_chunk_member = 0;
  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xe9;
  put_le32(bytes, 1, 0x1b);
  bytes[0x10] = 0xe9;
  put_le32(bytes, 0x11, 0x0b);
  bytes[0x20] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7a00, 0x7a00);
  cfg = build_default_from_roots(&view, roots, 2, &stats);
  shared = xair_cfg_find_node_start(cfg, 0x7a20);
  assert(shared != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_node_function_owners(cfg, shared, owners, 2) == 2);
  assert(xair_cfg_function_evidence(cfg, 0, &evidence_count) != NULL &&
         evidence_count != 0);
  chunks = xair_cfg_function_chunks(cfg, 0, &chunk_count);
  assert(chunks != NULL && chunk_count != 0);
  for (chunk_i = 0; chunk_i < chunk_count; ++chunk_i) {
    const xair_cfg_node_id *nodes;
    size_t node_count = 0, node_i;
    nodes = xair_cfg_function_chunk_nodes(cfg, 0, chunk_i, &node_count);
    assert(nodes != NULL && node_count == chunks[chunk_i].node_count);
    for (node_i = 0; node_i < node_count; ++node_i)
      if (nodes[node_i] == shared)
        saw_shared_chunk_member = 1;
  }
  assert(saw_shared_chunk_member);
  xair_cfg_destroy(cfg);
}

static void test_function_budget_returns_bounded_partial_cfg(void) {
  uint8_t bytes[0x11];
  uint64_t roots[] = {0x7a80, 0x7a90};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_options options;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_analysis_result result;
  xair_diagnostic diagnostic;
  const xair_cfg_completeness *summary;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xc3;
  bytes[0x10] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7a80, 0x7a80);
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  options.arch = view.arch;
  options.entry = view.entry;
  options.decoder = XAIR_CFG_DECODER_ZYDIS;
  options.analysis.max_functions = 1;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_add_root(builder, roots[0]));
  require_ok(xair_cfg_add_root(builder, roots[1]));
  require_ok(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic));
  assert(cfg != NULL);
  assert(xair_cfg_function_count(cfg) == 1);
  summary = xair_cfg_completeness_summary(cfg);
  assert(summary != NULL && !summary->complete && summary->skipped_items == 1);
  assert(result.state == XAIR_ANALYSIS_LIMITED);
  assert(result.reason == XAIR_ERR_RESOURCE_LIMIT);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_block_budget_repairs_partial_conditional(void) {
  uint8_t bytes[] = {0x75, 0x02, 0x90, 0xc3, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_options options;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_analysis_result result;
  xair_diagnostic diagnostic;
  xair_error error;
  const xair_cfg_node *entry;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x7ac0, 0x7ac0);
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  options.arch = view.arch;
  options.entry = view.entry;
  options.decoder = XAIR_CFG_DECODER_ZYDIS;
  options.max_blocks = 2;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic));
  assert(cfg != NULL && result.state == XAIR_ANALYSIS_LIMITED);
  entry = xair_cfg_get_node(cfg, xair_cfg_find_node_start(cfg, view.entry));
  assert(entry != NULL && (entry->flags & XAIR_CFG_NODE_UNSUPPORTED) != 0);
  assert(entry->edge_count == 0);
  require_ok(xair_cfg_verify(cfg, &error));
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_phase5_deep_diamond(void) {
  /* Both arms have a private successor, in forward and reverse DFS. */
  uint8_t bytes[] = {0x75, 0x04, 0xeb, 0x00, 0xeb, 0x04,
                     0xeb, 0x00, 0xeb, 0x00, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg_function_analysis *analysis = NULL;
  xair_cfg *cfg;
  xair_cfg_node_id nodes[6];
  size_t i;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7a00, 0x7a00);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  for (i = 0; i < 6; ++i) {
    nodes[i] = xair_cfg_find_node_start(cfg, 0x7a00 + i * 2);
    assert(nodes[i] != XAIR_CFG_INVALID_ID);
  }
  require_ok(xair_cfg_analyze_function(cfg, 0, &analysis));
  assert(xair_cfg_analysis_reverse_postorder(analysis, NULL) == 6);
  assert(xair_cfg_analysis_scc_count(analysis) == 6);
  for (i = 1; i <= 3; i += 2) {
    assert(xair_cfg_analysis_immediate_dominator(analysis, nodes[i + 1]) ==
           nodes[i]);
    assert(xair_cfg_analysis_immediate_postdominator(analysis, nodes[i]) ==
           nodes[i + 1]);
  }
  assert(xair_cfg_analysis_immediate_postdominator(analysis, nodes[0]) ==
         nodes[5]);
  assert(xair_cfg_analysis_control_dependents(analysis, nodes[0], NULL) == 4);
  xair_cfg_function_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
}

static void test_phase5_graph_algorithms_and_deterministic_serialization(void) {
  static const size_t adversarial_offsets[] = {32u, 36u, 40u, 44u, 48u,
                                                52u, 56u, 60u, 64u, 68u,
                                                72u, 76u, 84u, 92u, 152u};
  uint8_t bytes[] = {0x75, 0x04, 0x90, 0xeb, 0x04,
                     0xcc, 0x90, 0xeb, 0x00, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_function_analysis *analysis = NULL;
  xair_cfg_node_id entry, join;
  const xair_cfg_node_id *rpo = NULL;
  const xair_cfg_node_id *controlled = NULL;
  xair_blob first, second;
  xair_blob cache;
  xair_cfg *cached = NULL;
  xair_error error;
  xair_cfg_cache_options cache_options;
  uint8_t *extended_cache;
  size_t mutation_count, mutation;
  uint64_t started;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7b00, 0x7b00);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x7b00);
  join = xair_cfg_find_node_start(cfg, 0x7b09);
  {
    xair_status s = xair_cfg_analyze_function(cfg, 0, &analysis);
    if (s != XAIR_OK) fprintf(stderr, "diamond analysis failed\n");
    require_ok(s);
  }
  assert(xair_cfg_analysis_reverse_postorder(analysis, &rpo) == 4 &&
         rpo[0] == entry);
  assert(xair_cfg_analysis_immediate_dominator(analysis, join) == entry);
  assert(xair_cfg_analysis_immediate_postdominator(analysis, entry) == join);
  assert(xair_cfg_analysis_control_dependents(analysis, entry, &controlled) ==
         2);
  assert(controlled != NULL);
  require_ok(xair_cfg_serialize_json(cfg, &first));
  require_ok(xair_cfg_serialize_json(cfg, &second));
  assert(first.size == second.size &&
         memcmp(first.data, second.data, first.size) == 0);
  assert(xair_cfg_binary_hash(cfg) != 0 &&
         xair_cfg_options_fingerprint(cfg) != 0);
  assert(stats.final_blocks == xair_cfg_node_count(cfg));
  assert(stats.final_edges == xair_cfg_edge_count(cfg));
  memset(&error, 0, sizeof(error));
  require_ok(xair_cfg_serialize(cfg, &cache));
  started = xair_monotonic_milliseconds();
  {
    xair_status s = xair_cfg_deserialize(
        cache.data, cache.size, xair_cfg_binary_view_hash(&view),
        xair_cfg_options_fingerprint(cfg), &cached, &error);
    if (s != XAIR_OK)
      fprintf(stderr, "roundtrip deserialize failed: %s\n", error.message);
    require_ok(s);
  }
  /* Allow for Debug builds and busy CI workers when checking for hangs. */
  assert(xair_monotonic_milliseconds() - started <= 5000);
  assert(xair_cfg_stored_fingerprint(cached) ==
         xair_cfg_stored_fingerprint(cfg));
  assert(xair_cfg_module(cached) != NULL);
  require_ok(xair_cfg_verify(cached, &error));
  xair_cfg_destroy(cached);
  cached = NULL;
  assert(xair_cfg_deserialize(cache.data, cache.size,
                              xair_cfg_binary_view_hash(&view) ^ 1u,
                              xair_cfg_options_fingerprint(cfg), &cached,
                              &error) == XAIR_ERR_VERIFY);
  assert(cached == NULL);
  xair_cfg_cache_options_init(&cache_options);
  cache_options.max_bytes = cache.size - 1u;
  assert(xair_cfg_deserialize_ex(
             cache.data, cache.size, xair_cfg_binary_view_hash(&view),
             xair_cfg_options_fingerprint(cfg), &cache_options, &cached,
             &error) == XAIR_ERR_RESOURCE_LIMIT);
  assert(cached == NULL);
  xair_cfg_cache_options_init(&cache_options);
  cache_options.max_nodes = 0;
  assert(xair_cfg_deserialize_ex(
             cache.data, cache.size, xair_cfg_binary_view_hash(&view),
             xair_cfg_options_fingerprint(cfg), &cache_options, &cached,
             &error) == XAIR_ERR_RESOURCE_LIMIT);
  assert(cached == NULL);
#define CHECK_CACHE_COUNT_LIMIT(option_field, count_field)                     \
  do {                                                                          \
    if (cfg->count_field != 0) {                                                \
      xair_cfg_cache_options_init(&cache_options);                              \
      cache_options.option_field = (uint32_t)(cfg->count_field - 1u);           \
      assert(xair_cfg_deserialize_ex(                                           \
                 cache.data, cache.size, xair_cfg_binary_view_hash(&view),      \
                 xair_cfg_options_fingerprint(cfg), &cache_options, &cached,    \
                 &error) == XAIR_ERR_RESOURCE_LIMIT);                          \
      assert(cached == NULL);                                                   \
    }                                                                           \
  } while (0)
  CHECK_CACHE_COUNT_LIMIT(max_nodes, node_count);
  CHECK_CACHE_COUNT_LIMIT(max_edges, edge_count);
  CHECK_CACHE_COUNT_LIMIT(max_functions, function_count);
  CHECK_CACHE_COUNT_LIMIT(max_function_nodes, function_node_count);
  CHECK_CACHE_COUNT_LIMIT(max_function_call_edges, function_call_edge_count);
  CHECK_CACHE_COUNT_LIMIT(max_function_evidence, function_evidence_count);
  CHECK_CACHE_COUNT_LIMIT(max_function_chunks, function_chunk_count);
  CHECK_CACHE_COUNT_LIMIT(max_function_chunk_nodes, function_chunk_node_count);
  CHECK_CACHE_COUNT_LIMIT(max_call_sites, call_site_count);
  CHECK_CACHE_COUNT_LIMIT(max_indirects, indirect_count);
  CHECK_CACHE_COUNT_LIMIT(max_indirect_candidates, indirect_candidate_count);
#undef CHECK_CACHE_COUNT_LIMIT
  xair_cfg_cache_options_init(&cache_options);
  cache_options.max_memory = sizeof(*cfg);
  assert(xair_cfg_deserialize_ex(
             cache.data, cache.size, xair_cfg_binary_view_hash(&view),
             xair_cfg_options_fingerprint(cfg), &cache_options, &cached,
             &error) == XAIR_ERR_RESOURCE_LIMIT);
  assert(cached == NULL);
  xair_cfg_cache_options_init(&cache_options);
  cache_options.max_module_bytes = 0;
  assert(xair_cfg_deserialize_ex(
             cache.data, cache.size, xair_cfg_binary_view_hash(&view),
             xair_cfg_options_fingerprint(cfg), &cache_options, &cached,
             &error) == XAIR_ERR_RESOURCE_LIMIT);
  assert(cached == NULL);
  mutation_count = cache.size < 4096u ? cache.size : 4096u;
  for (mutation = 0; mutation < mutation_count; ++mutation) {
    assert(xair_cfg_deserialize(
               cache.data, mutation, xair_cfg_binary_view_hash(&view),
               xair_cfg_options_fingerprint(cfg), &cached, &error) != XAIR_OK);
    assert(cached == NULL);
  }
  mutation_count = cache.size < 32u ? cache.size : 32u;
  for (mutation = 0; mutation < mutation_count; ++mutation) {
    xair_status corrupted_status;
    cache.data[mutation] ^= UINT8_C(0x80);
    corrupted_status = xair_cfg_deserialize(
        cache.data, cache.size, xair_cfg_binary_view_hash(&view),
        xair_cfg_options_fingerprint(cfg), &cached, &error);
    cache.data[mutation] ^= UINT8_C(0x80);
    assert(corrupted_status != XAIR_OK);
    assert(cached == NULL);
  }
  for (mutation = 0;
       mutation < sizeof(adversarial_offsets) / sizeof(adversarial_offsets[0]);
       ++mutation) {
    size_t offset = adversarial_offsets[mutation];
    xair_status corrupted_status;
    if (offset >= cache.size)
      continue;
    cache.data[offset] ^= UINT8_C(0x80);
    corrupted_status = xair_cfg_deserialize(
        cache.data, cache.size, xair_cfg_binary_view_hash(&view),
        xair_cfg_options_fingerprint(cfg), &cached, &error);
    cache.data[offset] ^= UINT8_C(0x80);
    assert(corrupted_status != XAIR_OK);
    assert(cached == NULL);
  }
  cache.data[cache.size - 1u] ^= UINT8_C(1);
  assert(xair_cfg_deserialize(
             cache.data, cache.size, xair_cfg_binary_view_hash(&view),
             xair_cfg_options_fingerprint(cfg), &cached,
             &error) != XAIR_OK);
  cache.data[cache.size - 1u] ^= UINT8_C(1);
  assert(cached == NULL);
  extended_cache = (uint8_t *)malloc(cache.size + 1u);
  assert(extended_cache != NULL);
  memcpy(extended_cache, cache.data, cache.size);
  extended_cache[cache.size] = 0;
  assert(xair_cfg_deserialize(
             extended_cache, cache.size + 1u,
             xair_cfg_binary_view_hash(&view),
             xair_cfg_options_fingerprint(cfg), &cached,
             &error) == XAIR_ERR_VERIFY);
  assert(cached == NULL);
  free(extended_cache);
  xair_blob_destroy(&cache);
  xair_blob_destroy(&first);
  xair_blob_destroy(&second);
  xair_cfg_function_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
}

static void test_phase5_cache_identity_is_framed_and_complete(void) {
  uint8_t bytes[] = {0xc3};
  xair_binary_segment segment;
  xair_binary_symbol symbol;
  xair_binary_metadata metadata;
  xair_binary_view view;
  xair_cfg_options options;
  uint64_t baseline, framed;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x7b80, 0x7b80);
  baseline = xair_cfg_binary_view_hash(&view);
  segment.file_offset = 1;
  assert(xair_cfg_binary_view_hash(&view) != baseline);
  segment.file_offset = 0;
  view.flags = XAIR_BINARY_FLAG_POSITION_INDEPENDENT;
  assert(xair_cfg_binary_view_hash(&view) != baseline);
  view.flags = 0;

  memset(&symbol, 0, sizeof(symbol));
  symbol.va = 0x9000;
  symbol.name = "ab";
  symbol.library = "c";
  view.symbols = &symbol;
  view.symbol_count = 1;
  framed = xair_cfg_binary_view_hash(&view);
  symbol.name = "a";
  symbol.library = "bc";
  assert(xair_cfg_binary_view_hash(&view) != framed);

  memset(&metadata, 0, sizeof(metadata));
  metadata.kind = XAIR_BINARY_META_IMPORT;
  metadata.name = "target";
  metadata.module = "library";
  view.symbols = NULL;
  view.symbol_count = 0;
  view.metadata = &metadata;
  view.metadata_count = 1;
  framed = xair_cfg_binary_view_hash(&view);
  metadata.id = 1;
  assert(xair_cfg_binary_view_hash(&view) != framed);
  metadata.id = 0;
  metadata.forwarder = "other.target";
  assert(xair_cfg_binary_view_hash(&view) != framed);

  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  baseline = xair_cfg_options_hash(&options);
  ++options.analysis.max_edges;
  assert(xair_cfg_options_hash(&options) != baseline);
  --options.analysis.max_edges;
  ++options.max_indirect_candidate_edges;
  assert(xair_cfg_options_hash(&options) != baseline);
}

static void test_phase5_loop_and_scc_queries(void) {
  uint8_t bytes[] = {0x90, 0x75, 0xfd, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_function_analysis *analysis = NULL;
  const xair_cfg_node_pair *backs = NULL;
  const xair_cfg_loop *loops = NULL;
  const xair_cfg_node_id *loop_nodes = NULL;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7c00, 0x7c00);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  require_ok(xair_cfg_analyze_function(cfg, 0, &analysis));
  assert(xair_cfg_analysis_back_edges(analysis, &backs) == 1 && backs != NULL);
  assert(xair_cfg_analysis_loops(analysis, &loops, &loop_nodes) == 1);
  assert(loops != NULL && loop_nodes != NULL && loops[0].node_count != 0);
  assert(xair_cfg_analysis_scc_count(analysis) != 0);
  assert(!xair_cfg_analysis_is_irreducible(analysis));
  xair_cfg_function_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
}

static void test_phase5_graph_self_loop_is_single_node_natural_loop(void) {
  uint8_t bytes[] = {0xeb, 0xfe};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_function_analysis *analysis = NULL;
  const xair_cfg_node_pair *backs = NULL;
  const xair_cfg_loop *loops = NULL;
  const xair_cfg_node_id *nodes = NULL;
  xair_cfg_node_id entry;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7c10, 0x7c10);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x7c10);
  require_ok(xair_cfg_analyze_function(cfg, 0, &analysis));
  assert(xair_cfg_analysis_back_edges(analysis, &backs) == 1);
  assert(backs[0].src == entry && backs[0].dst == entry);
  assert(xair_cfg_analysis_loops(analysis, &loops, &nodes) == 1);
  assert(loops[0].header == entry && loops[0].node_count == 1);
  assert(nodes[loops[0].node_offset] == entry);
  xair_cfg_function_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
}

static void test_phase5_graph_merges_multiple_latches(void) {
  uint8_t bytes[] = {0x75, 0x03, 0xeb, 0xfc, 0xcc, 0xeb, 0xf9};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_function_analysis *analysis = NULL;
  const xair_cfg_node_pair *backs = NULL;
  const xair_cfg_loop *loops = NULL;
  const xair_cfg_node_id *nodes = NULL;
  xair_cfg_node_id header;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7c20, 0x7c20);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  header = xair_cfg_find_node_start(cfg, 0x7c20);
  require_ok(xair_cfg_analyze_function(cfg, 0, &analysis));
  assert(xair_cfg_analysis_back_edges(analysis, &backs) == 2);
  assert(backs[0].dst == header && backs[1].dst == header);
  assert(xair_cfg_analysis_loops(analysis, &loops, &nodes) == 1);
  assert(loops[0].header == header && loops[0].node_count == 3);
  assert(nodes != NULL);
  xair_cfg_function_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
}

static void test_phase5_graph_detects_irreducible_two_entry_scc(void) {
  uint8_t bytes[] = {0x75, 0x03, 0xeb, 0x01, 0xcc, 0xeb, 0xfb};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_function_analysis *analysis = NULL;
  xair_cfg_node_id a, b;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7c30, 0x7c30);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  a = xair_cfg_find_node_start(cfg, 0x7c32);
  b = xair_cfg_find_node_start(cfg, 0x7c35);
  require_ok(xair_cfg_analyze_function(cfg, 0, &analysis));
  assert(xair_cfg_analysis_is_irreducible(analysis));
  assert(xair_cfg_analysis_scc_for_node(analysis, a) ==
         xair_cfg_analysis_scc_for_node(analysis, b));
  xair_cfg_function_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
}

static void test_phase5_graph_multiple_exits_and_analysis_limits(void) {
  uint8_t bytes[] = {0x75, 0x01, 0xc3, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_function_analysis *analysis = NULL;
  xair_analysis_options options;
  xair_cancel_token *token = NULL;
  const xair_cfg_node_id *dependents = NULL;
  xair_cfg_node_id entry, low_exit, high_exit;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x7c40, 0x7c40);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x7c40);
  low_exit = xair_cfg_find_node_start(cfg, 0x7c42);
  high_exit = xair_cfg_find_node_start(cfg, 0x7c43);
  require_ok(xair_cfg_analyze_function(cfg, 0, &analysis));
  assert(xair_cfg_analysis_immediate_postdominator(analysis, entry) ==
         XAIR_CFG_INVALID_ID);
  assert(xair_cfg_analysis_control_dependents(analysis, entry, &dependents) ==
         2);
  assert(dependents[0] == low_exit && dependents[1] == high_exit);
  xair_cfg_function_analysis_destroy(analysis);
  analysis = NULL;

  xair_analysis_options_init(&options);
  options.max_blocks = 1;
  assert(xair_cfg_analyze_function_ex(cfg, 0, &options, &analysis) ==
         XAIR_ERR_RESOURCE_LIMIT);
  assert(analysis == NULL);
  xair_analysis_options_init(&options);
  options.max_memory = 1;
  assert(xair_cfg_analyze_function_ex(cfg, 0, &options, &analysis) ==
         XAIR_ERR_RESOURCE_LIMIT);
  require_ok(xair_cancel_token_create(&token));
  xair_cancel_token_request(token);
  xair_analysis_options_init(&options);
  options.cancel_token = token;
  assert(xair_cfg_analyze_function_ex(cfg, 0, &options, &analysis) ==
         XAIR_ERR_CANCELED);
  assert(analysis == NULL);
  xair_cancel_token_destroy(token);
  xair_cfg_destroy(cfg);
}

static void test_max_block_cap_stops_growth(void) {
  uint8_t bytes[] = {0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg_options options;
  xair_error error;
  xair_analysis_result result;
  xair_diagnostic diagnostic;
  const xair_cfg_completeness *summary;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x2200, 0x2200);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  memset(&result, 0, sizeof(result));
  memset(&diagnostic, 0, sizeof(diagnostic));
  options.arch = view.arch;
  options.entry = view.entry;
  options.max_blocks = 1;
  options.max_block_bytes = 32;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_SKIP_IR;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_add_root(builder, view.entry));
  require_ok(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic));
  assert(cfg != NULL);
  assert(result.state == XAIR_ANALYSIS_LIMITED);
  assert(result.reason == XAIR_ERR_RESOURCE_LIMIT);
  summary = xair_cfg_completeness_summary(cfg);
  assert(summary != NULL && !summary->complete && summary->skipped_items != 0);
  require_ok(xair_cfg_verify(cfg, &error));
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static xair_status decode_one_status(const uint8_t *bytes, size_t size,
                                     uint64_t base, xair_arch arch,
                                     xair_cfg_decoded_inst *out_inst);

static void decode_one(const uint8_t *bytes, size_t size, uint64_t base,
                       xair_arch arch, xair_cfg_decoded_inst *out_inst) {
  require_ok(decode_one_status(bytes, size, base, arch, out_inst));
}

static xair_status decode_one_status(const uint8_t *bytes, size_t size,
                                     uint64_t base, xair_arch arch,
                                     xair_cfg_decoded_inst *out_inst) {
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_decoder decoder;
  xair_status status;

  memset(&view, 0, sizeof(view));
  memset(&segment, 0, sizeof(segment));
  segment.va = base;
  segment.mem_size = size;
  segment.file_size = size;
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = (uint8_t *)bytes;
  view.format = XAIR_BINARY_FORMAT_ELF;
  view.arch = arch;
  view.entry = base;
  view.segments = &segment;
  view.segment_count = 1;
  require_ok(
      xair_cfg_decoder_init(&decoder, &view, XAIR_CFG_DECODER_ZYDIS_MINI));
  status = xair_cfg_decoder_decode(&decoder, &view, base, out_inst);
  xair_cfg_decoder_destroy(&decoder);
  return status;
}

static const xair_cfg_edge *find_edge(const xair_cfg *cfg, xair_cfg_node_id src,
                                      xair_cfg_edge_kind kind) {
  const xair_cfg_edge *edges;
  size_t count;
  size_t i;

  edges = xair_cfg_node_edges(cfg, src, &count);
  assert(edges != NULL);
  for (i = 0; i < count; ++i) {
    if (edges[i].kind == kind) {
      return &edges[i];
    }
  }
  return NULL;
}

static const xair_cfg_edge *find_edge_to(const xair_cfg *cfg,
                                         xair_cfg_node_id src,
                                         xair_cfg_node_id dst,
                                         xair_cfg_edge_kind kind) {
  const xair_cfg_edge *edges;
  size_t count;
  size_t i;

  edges = xair_cfg_node_edges(cfg, src, &count);
  assert(edges != NULL);
  for (i = 0; i < count; ++i) {
    if (edges[i].kind == kind && edges[i].dst == dst) {
      return &edges[i];
    }
  }
  return NULL;
}

static const xair_function *find_function(const xair_cfg *cfg, uint64_t entry) {
  size_t i;

  for (i = 0; i < xair_cfg_function_count(cfg); ++i) {
    const xair_function *function =
        xair_cfg_get_function(cfg, (xair_function_id)i);

    if (function != NULL && function->entry == entry) {
      return function;
    }
  }
  return NULL;
}

static void test_direct_cbranch_discovers_true_and_false(void) {
  uint8_t bytes[] = {0x48, 0x31, 0xc0, 0x74, 0x01, 0x90, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id fallthrough;
  xair_cfg_node_id target;
  const xair_cfg_edge *edge;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x1000, 0x1000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_node_count(cfg) == 3);
  entry = xair_cfg_find_node_start(cfg, 0x1000);
  fallthrough = xair_cfg_find_node_start(cfg, 0x1005);
  target = xair_cfg_find_node_start(cfg, 0x1006);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(fallthrough != XAIR_CFG_INVALID_ID);
  assert(target != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_CBRANCH_TRUE);
  assert(edge != NULL && edge->dst == target);
  edge = find_edge(cfg, entry, XAIR_EDGE_CBRANCH_FALSE);
  assert(edge != NULL && edge->dst == fallthrough);
  edge = find_edge(cfg, fallthrough, XAIR_EDGE_FALLTHROUGH);
  assert(edge != NULL && edge->dst == target);
  edge = find_edge(cfg, target, XAIR_EDGE_RETURN);
  assert(edge != NULL);
  xair_cfg_destroy(cfg);
}

static void test_direct_call_has_call_and_return_site_edges(void) {
  uint8_t bytes[] = {0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id return_site;
  xair_cfg_node_id callee;
  const xair_cfg_edge *edge;
  const xair_cfg_call_site *site;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x2000, 0x2000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x2000);
  return_site = xair_cfg_find_node_start(cfg, 0x2005);
  callee = xair_cfg_find_node_start(cfg, 0x2006);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(return_site != XAIR_CFG_INVALID_ID);
  assert(callee != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_CALL);
  assert(edge != NULL && edge->dst == callee);
  edge = find_edge(cfg, entry, XAIR_EDGE_CALL_RETURN);
  assert(edge != NULL && edge->dst == return_site);
  assert(xair_cfg_function_count(cfg) == 2);
  assert(find_function(cfg, 0x2000) != NULL);
  assert(find_function(cfg, 0x2006) != NULL);
  assert((find_function(cfg, 0x2000)->flags & XAIR_FUNCTION_ENTRY_ROOT) != 0);
  assert((find_function(cfg, 0x2006)->flags &
          XAIR_FUNCTION_ENTRY_CALL_TARGET) != 0);
  assert(find_function(cfg, 0x2000)->call_edge_count == 1);
  assert(xair_cfg_call_site_count(cfg) == 1);
  site = xair_cfg_get_call_site(cfg, 0);
  assert(site != NULL && site->calling_convention == XAIR_CC_SYSV_X64);
  assert(site->register_argument_count == 6);
  assert(site->stack_argument_base == 8 && site->shadow_space_size == 0);
  xair_cfg_destroy(cfg);
}

static void test_phase5_external_call_target_has_point_chunk(void) {
  uint8_t bytes[] = {0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg *cached = NULL;
  xair_cfg_node_id external_node;
  xair_function_id external_function = XAIR_CFG_INVALID_FUNCTION;
  const xair_cfg_node *node;
  const xair_function *function;
  const xair_function_chunk *chunks;
  const xair_cfg_node_id *chunk_nodes;
  size_t chunk_count = 0, chunk_node_count = 0, i;
  xair_blob cache = {0};
  xair_error error;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x2700, 0x2700);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  external_node = xair_cfg_find_node_start(cfg, 0x3700);
  node = xair_cfg_get_node(cfg, external_node);
  assert(node != NULL && (node->flags & XAIR_CFG_NODE_EXTERNAL) != 0);
  assert(node->start == 0x3700 && node->end == node->start);
  for (i = 0; i < xair_cfg_function_count(cfg); ++i) {
    function = xair_cfg_get_function(cfg, (xair_function_id)i);
    if (function != NULL && function->entry == node->start) {
      external_function = (xair_function_id)i;
      break;
    }
  }
  assert(external_function != XAIR_CFG_INVALID_FUNCTION);
  function = xair_cfg_get_function(cfg, external_function);
  assert(function != NULL &&
         (function->flags & XAIR_FUNCTION_ENTRY_EXTERNAL) != 0);
  chunks = xair_cfg_function_chunks(cfg, external_function, &chunk_count);
  assert(chunks != NULL && chunk_count == 1);
  assert(chunks[0].start == node->start && chunks[0].end == node->end);
  chunk_nodes = xair_cfg_function_chunk_nodes(
      cfg, external_function, 0, &chunk_node_count);
  assert(chunk_nodes != NULL && chunk_node_count == 1);
  assert(chunk_nodes[0] == external_node &&
         chunks[0].first_node == external_node);

  memset(&error, 0, sizeof(error));
  require_ok(xair_cfg_serialize(cfg, &cache));
  require_ok(xair_cfg_deserialize(
      cache.data, cache.size, xair_cfg_binary_view_hash(&view),
      xair_cfg_options_fingerprint(cfg), &cached, &error));
  require_ok(xair_cfg_verify(cached, &error));
  node = xair_cfg_get_node(cached, external_node);
  chunks = xair_cfg_function_chunks(cached, external_function, &chunk_count);
  chunk_nodes = xair_cfg_function_chunk_nodes(
      cached, external_function, 0, &chunk_node_count);
  assert(node != NULL && node->start == node->end);
  assert(chunks != NULL && chunk_count == 1 &&
         chunks[0].start == chunks[0].end);
  assert(chunk_nodes != NULL && chunk_node_count == 1 &&
         chunk_nodes[0] == external_node);
  xair_cfg_destroy(cached);
  xair_blob_destroy(&cache);
  xair_cfg_destroy(cfg);
}

static void test_phase5_win64_callsite_abi_contract(void) {
  uint8_t bytes[] = {0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3};
  const uint64_t argument_registers =
      (UINT64_C(1) << XAIR_X86_RCX) | (UINT64_C(1) << XAIR_X86_RDX) |
      (UINT64_C(1) << XAIR_X86_R8) | (UINT64_C(1) << XAIR_X86_R9);
  const uint64_t caller_saved_registers =
      (UINT64_C(1) << XAIR_X86_RAX) | argument_registers |
      (UINT64_C(1) << XAIR_X86_R10) | (UINT64_C(1) << XAIR_X86_R11);
  const uint64_t callee_saved_registers =
      (UINT64_C(1) << XAIR_X86_RBX) | (UINT64_C(1) << XAIR_X86_RBP) |
      (UINT64_C(1) << XAIR_X86_RSI) | (UINT64_C(1) << XAIR_X86_RDI) |
      (UINT64_C(1) << XAIR_X86_RSP) | (UINT64_C(1) << XAIR_X86_R12) |
      (UINT64_C(1) << XAIR_X86_R13) | (UINT64_C(1) << XAIR_X86_R14) |
      (UINT64_C(1) << XAIR_X86_R15);
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_module *module;
  const xair_cfg_call_site *site;
  const xair_cfg_edge *call_edge;
  const xair_cfg_edge *return_edge;
  const xair_value_id *results = NULL;
  size_t result_count = 0;
  xair_op_view_v3 call;
  xair_op_attributes attributes;
  xair_type return_type;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x2600, 0x2600);
  view.format = XAIR_BINARY_FORMAT_PE;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_call_site_count(cfg) == 1);
  site = xair_cfg_get_call_site(cfg, 0);
  assert(site != NULL);
  assert(site->node == xair_cfg_find_node_start(cfg, 0x2600));
  assert(site->kind == XAIR_CALL_DIRECT_INTERNAL);
  assert(site->target == 0x2606 && site->continuation == 0x2605);
  call_edge = xair_cfg_get_edge(cfg, site->edge);
  return_edge = find_edge(cfg, site->node, XAIR_EDGE_CALL_RETURN);
  assert(call_edge != NULL && call_edge->kind == XAIR_EDGE_CALL);
  assert(call_edge->dst == xair_cfg_find_node_start(cfg, site->target));
  assert(return_edge != NULL &&
         return_edge->dst == xair_cfg_find_node_start(cfg, site->continuation));
  assert((site->flags & (XAIR_CALL_SITE_NORETURN | XAIR_CALL_SITE_TAIL |
                         XAIR_CALL_SITE_INDIRECT | XAIR_CALL_SITE_IMPORT)) ==
         0);
  assert(site->calling_convention == XAIR_CC_WIN64);
  assert(site->register_argument_count == 4);
  assert(site->shadow_space_size == 32);
  assert(site->stack_argument_base == 40);

  module = xair_cfg_module(cfg);
  assert(module != NULL && site->ir_op != XAIR_INVALID_ID);
  require_ok(xair_module_get_op_v3(module, site->ir_op, &call));
  require_ok(xair_op_attributes_get(module, site->ir_op, &attributes));
  require_ok(xair_op_results(module, site->ir_op, &results, &result_count));
  assert(call.opcode == XAIR_OP_CALL);
  assert(call.input_count == 5 && call.result_count == 8);
  assert(attributes.kind == XAIR_ATTR_CALL);
  assert(attributes.call_kind == XAIR_CALL_DIRECT_INTERNAL);
  assert(attributes.calling_convention == XAIR_CC_WIN64);
  assert(attributes.direct_target == site->target);
  assert(attributes.register_reads == argument_registers);
  assert(attributes.register_writes == caller_saved_registers);
  assert((attributes.register_writes & callee_saved_registers) == 0);
  assert((attributes.effects &
          (XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY)) ==
         (XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY));
  assert(result_count == 8 && results != NULL);
  assert(strcmp(xair_value_name(module, results[0]), "call_rax") == 0);
  return_type = xair_value_type(module, results[0]);
  assert(return_type.kind == XAIR_TYPE_INT && return_type.bits == 64);
  assert(strcmp(xair_value_name(module, results[result_count - 1u]),
                "call_memory") == 0);
  assert(xair_value_type(module, results[result_count - 1u]).kind ==
         XAIR_TYPE_MEM);
  xair_cfg_destroy(cfg);
}

static void test_verify_rejects_mispacked_edge_source(void) {
  uint8_t bytes[] = {0xeb, 0x01, 0x90, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_error error;
  xair_cfg *cfg;
  xair_cfg_node_id entry;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x2300, 0x2300);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x2300);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(cfg->nodes[entry].edge_count != 0);
  cfg->edges[cfg->nodes[entry].edge_offset].src = entry + 1u;
  memset(&error, 0, sizeof(error));
  assert(xair_cfg_verify(cfg, &error) == XAIR_ERR_VERIFY);
  xair_cfg_destroy(cfg);
}

static void test_near_cbranch_uses_zydis_mini_decoder(void) {
  uint8_t bytes[] = {0x0f, 0x8c, 0x01, 0x00, 0x00, 0x00, 0x90, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id fallthrough;
  xair_cfg_node_id target;
  const xair_cfg_edge *edge;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x2100, 0x2100);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x2100);
  fallthrough = xair_cfg_find_node_start(cfg, 0x2106);
  target = xair_cfg_find_node_start(cfg, 0x2107);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(fallthrough != XAIR_CFG_INVALID_ID);
  assert(target != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_CBRANCH_TRUE);
  assert(edge != NULL && edge->dst == target);
  edge = find_edge(cfg, entry, XAIR_EDGE_CBRANCH_FALSE);
  assert(edge != NULL && edge->dst == fallthrough);
  xair_cfg_destroy(cfg);
}

static void test_decoder_boundary_handles_movabs_length_and_metadata(void) {
  uint8_t bytes[] = {0x48, 0xb8, 0x88, 0x77, 0x66,
                     0x55, 0x44, 0x33, 0x22, 0x11};
  xair_cfg_decoded_inst inst;

  decode_one(bytes, sizeof(bytes), 0x8000, XAIR_ARCH_X86_64, &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 10);
  assert(inst.mode_bits == 64);
  assert(inst.operand_bits == 64);
  assert(inst.address_bits == 64);
  assert((inst.prefix_flags & XAIR_CFG_PREFIX_REX) != 0);
  assert(inst.rex == 0x48);
  assert((inst.flags & XAIR_CFG_INST_TERMINATOR) == 0);
}

static void test_decoder_boundary_classifies_special_terminals(void) {
  uint8_t ud2[] = {0x0f, 0x0b};
  uint8_t retf[] = {0xca, 0x04, 0x00};
  uint8_t syscall_bytes[] = {0x0f, 0x05};
  xair_cfg_decoded_inst inst;

  decode_one(ud2, sizeof(ud2), 0x8100, XAIR_ARCH_X86_64, &inst);
  assert(inst.kind == XAIR_CFG_DECODE_TRAP);
  assert(inst.error == XAIR_CFG_DECODE_ERROR_NONE);
  assert(inst.length == 2);
  assert((inst.flags & XAIR_CFG_INST_EXCEPTION) != 0);

  decode_one(retf, sizeof(retf), 0x8200, XAIR_ARCH_X86_64, &inst);
  assert(inst.kind == XAIR_CFG_DECODE_RETURN);
  assert(inst.length == 3);
  assert((inst.flags & XAIR_CFG_INST_RETURN) != 0);

  decode_one(syscall_bytes, sizeof(syscall_bytes), 0x8300, XAIR_ARCH_X86_64,
             &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 2);
  assert((inst.flags & XAIR_CFG_INST_TERMINATOR) == 0);
}

static void test_decoder_table_expansion_covers_common_lengths(void) {
  uint8_t add_eax_imm32[] = {0x05, 0x78, 0x56, 0x34, 0x12};
  uint8_t test_al_imm8[] = {0xa8, 0x7f};
  uint8_t sse_load[] = {0x0f, 0x10, 0x05, 0x78, 0x56, 0x34, 0x12};
  uint8_t sse_shuffle[] = {0x0f, 0x70, 0xc0, 0x1b};
  uint8_t sse_shift[] = {0x0f, 0x71, 0xf0, 0x04};
  uint8_t emms[] = {0x0f, 0x77};
  uint8_t vex_vzeroupper[] = {0xc5, 0xf8, 0x77};
  xair_cfg_decoded_inst inst;

  decode_one(add_eax_imm32, sizeof(add_eax_imm32), 0x8500, XAIR_ARCH_X86_64,
             &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 5);

  decode_one(test_al_imm8, sizeof(test_al_imm8), 0x8510, XAIR_ARCH_X86_64,
             &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 2);

  decode_one(sse_load, sizeof(sse_load), 0x8520, XAIR_ARCH_X86_64, &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 7);
  assert((inst.flags & XAIR_CFG_INST_HAS_MEMORY) != 0);

  decode_one(sse_shuffle, sizeof(sse_shuffle), 0x8530, XAIR_ARCH_X86_64, &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 4);

  decode_one(sse_shift, sizeof(sse_shift), 0x8540, XAIR_ARCH_X86_64, &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 4);

  decode_one(emms, sizeof(emms), 0x8550, XAIR_ARCH_X86_64, &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 2);
  assert((inst.flags & XAIR_CFG_INST_HAS_MEMORY) == 0);

  decode_one(vex_vzeroupper, sizeof(vex_vzeroupper), 0x8560, XAIR_ARCH_X86_64,
             &inst);
  assert(inst.kind == XAIR_CFG_DECODE_NORMAL);
  assert(inst.length == 3);
  assert(inst.opcode_map == XAIR_CFG_OPCODE_MAP_VEX);
  assert((inst.flags & XAIR_CFG_INST_HAS_MEMORY) == 0);
}

static void test_decoder_rejects_truncated_x64_vector_prefix(void) {
  uint8_t evex_prefix[] = {0x62, 0xf1};
  xair_cfg_decoded_inst inst;
  xair_status status;

  status = decode_one_status(evex_prefix, sizeof(evex_prefix), 0x8570,
                             XAIR_ARCH_X86_64, &inst);
  assert(status == XAIR_ERR_RANGE);
  assert(inst.error == XAIR_CFG_DECODE_ERROR_TRUNCATED);
}

static void test_trap_instruction_emits_exception_edge(void) {
  uint8_t bytes[] = {0xcc, 0x90, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  const xair_cfg_edge *edge;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8400, 0x8400);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x8400);
  assert(entry != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_EXCEPTION);
  assert(edge != NULL && edge->dst == XAIR_CFG_INVALID_ID);
  xair_cfg_destroy(cfg);
}

static void
test_binary_wide_sweep_handles_expanded_decoder_table_before_call(void) {
  uint8_t bytes[] = {0x05, 0x78, 0x56, 0x34, 0x12, 0x0f, 0x10, 0x05,
                     0x30, 0x93, 0x00, 0x00, 0x0f, 0x70, 0xc0, 0x1b,
                     0x0f, 0x77, 0xc5, 0xf8, 0x77, 0xe8, 0x01, 0x00,
                     0x00, 0x00, 0xc3, 0xc3, 0x00, 0x00, 0x00, 0x00};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id call_target;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x9300, 0x9300);
  cfg = build_from_roots(
      &view, NULL, 0, XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_BINARY_WIDE,
      &stats);
  call_target = xair_cfg_find_node_start(cfg, 0x931b);
  assert(call_target != XAIR_CFG_INVALID_ID);
  assert(stats.root_direct_call == 1);
  assert(stats.root_scan_decode_errors == 0);
  xair_cfg_destroy(cfg);
}

static void test_binary_wide_prologue_scan_skips_referenced_code_data(void) {
  uint8_t bytes[0x30];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x48;
  bytes[0x01] = 0x8b;
  bytes[0x02] = 0x05;
  put_le32(bytes, 0x03, 0x19);
  bytes[0x07] = 0xc3;
  bytes[0x20] = 0x55;
  bytes[0x21] = 0x48;
  bytes[0x22] = 0x89;
  bytes[0x23] = 0xe5;
  bytes[0x24] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xa000, 0xa000);
  cfg = build_from_roots(&view, NULL, 0,
                         XAIR_CFG_BUILD_ROOT_ENTRY |
                             XAIR_CFG_BUILD_ROOT_EXEC_SEGMENTS |
                             XAIR_CFG_BUILD_ROOT_PROLOGUES,
                         &stats);
  assert(find_function(cfg, 0xa020) == NULL);
  assert(stats.root_prologue == 0);
  xair_cfg_destroy(cfg);
}

static void test_function_repair_marks_tailcall_thunk(void) {
  uint8_t bytes[0x20];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  uint64_t roots[] = {0xb000, 0xb010};
  xair_cfg_node_id thunk;
  xair_cfg_node_id target;
  const xair_cfg_edge *edge;
  const xair_function *function;
  const xair_cfg_call_site *site;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0xe9;
  put_le32(bytes, 0x01, 0x0b);
  bytes[0x10] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xb000, 0xb000);
  cfg = build_default_from_roots(&view, roots, 2, &stats);
  thunk = xair_cfg_find_node_start(cfg, 0xb000);
  target = xair_cfg_find_node_start(cfg, 0xb010);
  assert(thunk != XAIR_CFG_INVALID_ID);
  assert(target != XAIR_CFG_INVALID_ID);
  edge = find_edge_to(cfg, thunk, target, XAIR_EDGE_TAILCALL);
  assert(edge != NULL);
  function = find_function(cfg, 0xb000);
  assert(function != NULL);
  assert((function->flags & XAIR_FUNCTION_THUNK) != 0);
  assert((function->flags & XAIR_FUNCTION_NO_RETURN) == 0);
  assert(function->call_edge_count == 1);
  assert(xair_cfg_call_site_count(cfg) == 1);
  site = xair_cfg_get_call_site(cfg, 0);
  assert(site != NULL && site->kind == XAIR_CALL_TAIL);
  assert(site->calling_convention == XAIR_CC_SYSV_X64);
  assert(site->register_argument_count == 6);
  xair_cfg_destroy(cfg);
}

static void test_target_inside_discovered_block_splits_interval(void) {
  uint8_t bytes[0x1005];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  uint64_t roots[] = {0x2000, 0x1000};
  xair_cfg_node_id first;
  xair_cfg_node_id split;
  xair_cfg_node_id jumper;
  const xair_cfg_node *node;
  const xair_cfg_edge *edge;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x90;
  bytes[1] = 0x90;
  bytes[2] = 0xc3;
  bytes[0x1000] = 0xe9;
  bytes[0x1001] = 0xfc;
  bytes[0x1002] = 0xef;
  bytes[0x1003] = 0xff;
  bytes[0x1004] = 0xff;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x1000, 0x1000);
  cfg = build_default_from_roots(&view, roots, 2, &stats);
  assert(stats.blocks_split == 1);
  first = xair_cfg_find_node_start(cfg, 0x1000);
  split = xair_cfg_find_node_start(cfg, 0x1001);
  jumper = xair_cfg_find_node_start(cfg, 0x2000);
  assert(first != XAIR_CFG_INVALID_ID);
  assert(split != XAIR_CFG_INVALID_ID);
  assert(jumper != XAIR_CFG_INVALID_ID);
  node = xair_cfg_get_node(cfg, first);
  assert(node != NULL && node->end == 0x1001);
  node = xair_cfg_get_node(cfg, split);
  assert(node != NULL && node->end == 0x1003);
  edge = find_edge(cfg, first, XAIR_EDGE_FALLTHROUGH);
  assert(edge != NULL && edge->dst == split);
  edge = find_edge(cfg, jumper, XAIR_EDGE_JUMP);
  assert(edge != NULL && edge->dst == split);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_records_resolution_metadata(void) {
  uint8_t bytes[] = {0xff, 0xe0};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  size_t candidate_count = 99;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x3000, 0x3000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x3000);
  assert(entry != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_INDIRECT_JUMP);
  assert(edge != NULL && edge->dst == XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  assert(resolution->candidate_count == 0);
  assert(xair_cfg_indirect_candidates(cfg, 0, &candidate_count) == NULL);
  assert(candidate_count == 0);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_resolves_rip_relative_memory_slot(void) {
  uint8_t bytes[0x40];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id target;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xff;
  bytes[1] = 0x25;
  bytes[2] = 0x02;
  bytes[3] = 0x00;
  bytes[4] = 0x00;
  bytes[5] = 0x00;
  put_le64(bytes, 0x08, 0x6020);
  bytes[0x20] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x6000, 0x6000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x6000);
  target = xair_cfg_find_node_start(cfg, 0x6020);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(target != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_CONST);
  assert(resolution->abstract_target.lo == 0x6020);
  assert(resolution->abstract_target.hi == 0x6020);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 1);
  assert(candidates[0] == 0x6020);
  edge = find_edge_to(cfg, entry, target, XAIR_EDGE_TAILCALL);
  assert(edge != NULL && edge->raw_target == 0x6020);
  assert(stats.indirect_candidate_edges == 1);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_resolves_external_import_slot(void) {
  uint8_t bytes[0x20];
  xair_binary_symbol symbols[2];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  const xair_cfg_call_site *site;
  const uint64_t *candidates;
  size_t candidate_count = 99;

  memset(bytes, 0, sizeof(bytes));
  memset(symbols, 0, sizeof(symbols));
  bytes[0] = 0xff;
  bytes[1] = 0x15;
  bytes[2] = 0x02;
  bytes[3] = 0x00;
  bytes[4] = 0x00;
  bytes[5] = 0x00;
  bytes[6] = 0xc3;
  symbols[0].va = 0xd008;
  symbols[0].size = 8;
  symbols[0].name = "local_alias";
  symbols[1].va = 0xd008;
  symbols[1].size = 8;
  symbols[1].flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  symbols[1].name = "extern_func";

  init_view(&view, &segment, bytes, sizeof(bytes), 0xd000, 0xd000);
  view.symbols = symbols;
  view.symbol_count = 2;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0xd000);
  assert(entry != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_INDIRECT_CALL);
  assert(edge != NULL && edge->dst == XAIR_CFG_INVALID_ID);
  assert(edge->confidence == XAIR_EDGE_SYMBOL);
  assert(find_edge(cfg, entry, XAIR_EDGE_CALL_RETURN) != NULL);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_EXTERNAL);
  assert(resolution->abstract_target.lo == 0xd008);
  assert(resolution->abstract_target.hi == 0xd008);
  assert(resolution->candidate_count == 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates == NULL);
  assert(candidate_count == 0);
  assert(stats.indirect_candidate_edges == 0);
  assert(xair_cfg_call_site_count(cfg) == 1);
  site = xair_cfg_get_call_site(cfg, 0);
  assert(site != NULL && (site->flags & XAIR_CALL_SITE_IMPORT) != 0);
  assert(site->import_name != NULL && strcmp(site->import_name, "extern_func") == 0);
  xair_cfg_destroy(cfg);
}

typedef struct {
  uint64_t global_slot;
  uint64_t global_target;
  uint64_t table_slot;
  uint64_t table_target;
} indirect_snapshot;

static xair_status read_indirect_snapshot(void *user, uint64_t address,
                                          uint8_t *out_bytes, size_t count) {
  const indirect_snapshot *snapshot = (const indirect_snapshot *)user;
  uint64_t value;
  size_t i;
  if (count != 8u || snapshot == NULL || out_bytes == NULL)
    return XAIR_ERR_BAD_ARG;
  if (address == snapshot->global_slot)
    value = snapshot->global_target;
  else if (address == snapshot->table_slot)
    value = snapshot->table_target;
  else
    return XAIR_ERR_INCOMPLETE;
  for (i = 0; i < count; ++i)
    out_bytes[i] = (uint8_t)(value >> (i * 8u));
  return XAIR_OK;
}

static void test_indirect_snapshot_resolves_runtime_and_object_slots(void) {
  uint8_t bytes[0x40];
  uint64_t roots[4] = {0xe000, 0xe010, 0xe030, 0xe038};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_indirect_bindings bindings;
  xair_cfg_indirect_operand operand;
  indirect_snapshot snapshot;
  uint64_t target, address;
  size_t global_i = SIZE_MAX, table_i = SIZE_MAX;
  size_t indexed_i = SIZE_MAX, register_i = SIZE_MAX, i;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xff; bytes[1] = 0x15;
  put_le32(bytes, 2, 0x1a); /* call qword ptr [rip+0x1a] */
  bytes[6] = 0xc3;
  bytes[0x10] = 0xff; bytes[0x11] = 0x50; bytes[0x12] = 0x18;
  bytes[0x13] = 0xc3; /* call qword ptr [rax+0x18] */
  bytes[0x30] = 0xff; bytes[0x31] = 0x54; bytes[0x32] = 0xd0;
  bytes[0x33] = 0x18; bytes[0x34] = 0xc3;
  bytes[0x38] = 0xff; bytes[0x39] = 0xd0; bytes[0x3a] = 0xc3;
  memset(bytes + 0x20, 0, 8);
  init_view(&view, &segment, bytes, sizeof(bytes), 0xe000, 0xe000);
  cfg = build_default_from_roots(&view, roots, 4, &stats);
  for (i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const xair_indirect_resolution *resolution = xair_cfg_get_indirect(cfg, i);
    uint64_t start = cfg->nodes[cfg->edges[resolution->edge].src].start;
    if (start == 0xe000) global_i = i;
    if (start == 0xe010) table_i = i;
    if (start == 0xe030) indexed_i = i;
    if (start == 0xe038) register_i = i;
  }
  assert(global_i != SIZE_MAX && table_i != SIZE_MAX &&
         indexed_i != SIZE_MAX && register_i != SIZE_MAX);
  require_ok(xair_cfg_indirect_operand_get(cfg, &view, global_i, &operand));
  assert(operand.is_memory && operand.rip_relative &&
         operand.instruction_end == 0xe006 && operand.displacement == 0x1a);
  require_ok(xair_cfg_indirect_operand_get(cfg, &view, table_i, &operand));
  assert(operand.is_memory && operand.has_base &&
         operand.base_register == XAIR_X86_RAX &&
         operand.displacement == 0x18 && operand.pointer_bytes == 8);
  require_ok(xair_cfg_indirect_operand_get(cfg, &view, indexed_i, &operand));
  assert(operand.is_memory && operand.has_base && operand.has_index &&
         operand.base_register == XAIR_X86_RAX &&
         operand.index_register == XAIR_X86_RDX && operand.scale == 8);
  require_ok(xair_cfg_indirect_operand_get(cfg, &view, register_i, &operand));
  assert(!operand.is_memory && operand.base_register == XAIR_X86_RAX);

  memset(&bindings, 0, sizeof(bindings));
  memset(&snapshot, 0, sizeof(snapshot));
  snapshot.global_slot = 0xe020;
  snapshot.global_target = UINT64_C(0x1234567812345678);
  snapshot.table_slot = 0x2018;
  snapshot.table_target = UINT64_C(0x8765432187654321);
  bindings.read_memory = read_indirect_snapshot;
  bindings.user = &snapshot;
  require_ok(xair_cfg_indirect_resolve_bound(cfg, &view, global_i, &bindings,
                                             &target, &address));
  assert(target == snapshot.global_target && address == snapshot.global_slot);
  snapshot.global_target = UINT64_C(0x1111222233334444);
  require_ok(xair_cfg_indirect_resolve_bound(cfg, &view, global_i, &bindings,
                                             &target, &address));
  assert(target == snapshot.global_target);
  assert(xair_cfg_indirect_resolve_bound(cfg, &view, table_i, &bindings,
                                         &target, &address) ==
         XAIR_ERR_UNKNOWN_VALUE_REQUIRED);
  bindings.known_register_mask = UINT32_C(1) << XAIR_X86_RAX;
  bindings.registers[XAIR_X86_RAX] = 0x2000;
  require_ok(xair_cfg_indirect_resolve_bound(cfg, &view, table_i, &bindings,
                                             &target, &address));
  assert(target == snapshot.table_target && address == snapshot.table_slot);
  bindings.registers[XAIR_X86_RAX] = 0x3000;
  assert(xair_cfg_indirect_resolve_bound(cfg, &view, table_i, &bindings,
                                         &target, &address) == XAIR_ERR_INCOMPLETE);
  bindings.registers[XAIR_X86_RAX] = 0x1ff0;
  assert(xair_cfg_indirect_resolve_bound(cfg, &view, indexed_i, &bindings,
                                         &target, &address) ==
         XAIR_ERR_UNKNOWN_VALUE_REQUIRED);
  bindings.known_register_mask |= UINT32_C(1) << XAIR_X86_RDX;
  bindings.registers[XAIR_X86_RDX] = 2;
  require_ok(xair_cfg_indirect_resolve_bound(cfg, &view, indexed_i,
                                             &bindings, &target, &address));
  assert(target == snapshot.table_target && address == snapshot.table_slot);
  bindings.registers[XAIR_X86_RAX] = UINT64_C(0xfeedcafe);
  bindings.read_memory = NULL;
  require_ok(xair_cfg_indirect_resolve_bound(cfg, &view, register_i,
                                             &bindings, &target, &address));
  assert(target == bindings.registers[XAIR_X86_RAX] && address == 0);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_uses_single_predecessor_register_state(void) {
  uint8_t bytes[0x30];
  xair_binary_symbol symbols[1];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id call_block;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  size_t candidate_count = 99;

  memset(bytes, 0, sizeof(bytes));
  memset(symbols, 0, sizeof(symbols));
  bytes[0x00] = 0x48;
  bytes[0x01] = 0x8b;
  bytes[0x02] = 0x05;
  put_le32(bytes, 0x03, 0x19);
  bytes[0x07] = 0x48;
  bytes[0x08] = 0x85;
  bytes[0x09] = 0xc0;
  bytes[0x0a] = 0x74;
  bytes[0x0b] = 0x02;
  bytes[0x0c] = 0xff;
  bytes[0x0d] = 0xd0;
  bytes[0x0e] = 0xc3;
  symbols[0].va = 0xe020;
  symbols[0].size = 8;
  symbols[0].flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  symbols[0].name = "optional_hook";

  init_view(&view, &segment, bytes, sizeof(bytes), 0xe000, 0xe000);
  view.symbols = symbols;
  view.symbol_count = 1;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  call_block = xair_cfg_find_node_start(cfg, 0xe00c);
  assert(call_block != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, call_block, XAIR_EDGE_INDIRECT_CALL);
  assert(edge != NULL && edge->dst == XAIR_CFG_INVALID_ID);
  assert(edge->confidence == XAIR_EDGE_SYMBOL);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_EXTERNAL);
  assert(resolution->abstract_target.lo == 0xe020);
  assert(resolution->candidate_count == 0);
  assert(xair_cfg_indirect_candidates(cfg, 0, &candidate_count) == NULL);
  assert(candidate_count == 0);
  assert(stats.indirect_candidate_edges == 0);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_uses_sparse_multiblock_register_state(void) {
  uint8_t bytes[0x30];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id branch_block;
  xair_cfg_node_id target;
  const xair_indirect_resolution *resolution;
  const xair_cfg_edge *edge;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x48;
  bytes[0x01] = 0xb8;
  put_le64(bytes, 0x02, 0xc020);
  bytes[0x0a] = 0xeb;
  bytes[0x0b] = 0x04;
  bytes[0x10] = 0x90;
  bytes[0x11] = 0xeb;
  bytes[0x12] = 0x00;
  bytes[0x13] = 0xff;
  bytes[0x14] = 0xe0;
  bytes[0x20] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xc000, 0xc000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  branch_block = xair_cfg_find_node_start(cfg, 0xc013);
  target = xair_cfg_find_node_start(cfg, 0xc020);
  assert(branch_block != XAIR_CFG_INVALID_ID);
  assert(target != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_CONST);
  assert(resolution->abstract_target.lo == 0xc020);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 1);
  assert(candidates[0] == 0xc020);
  edge = find_edge_to(cfg, branch_block, target, XAIR_EDGE_TAILCALL);
  assert(edge != NULL);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_rejects_ambiguous_predecessor_state(void) {
  uint8_t bytes[0x40];
  uint64_t roots[1];
  xair_binary_symbol symbols[1];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id call_block;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;

  memset(bytes, 0xcc, sizeof(bytes));
  memset(symbols, 0, sizeof(symbols));
  bytes[0x00] = 0x48;
  bytes[0x01] = 0x8b;
  bytes[0x02] = 0x05;
  put_le32(bytes, 0x03, 0x29);
  bytes[0x07] = 0xe9;
  put_le32(bytes, 0x08, 0x14);
  bytes[0x10] = 0x31;
  bytes[0x11] = 0xc0;
  bytes[0x12] = 0xe9;
  put_le32(bytes, 0x13, 0x09);
  bytes[0x20] = 0xff;
  bytes[0x21] = 0xd0;
  bytes[0x22] = 0xc3;
  memset(&bytes[0x30], 0, 8);
  symbols[0].va = 0xf030;
  symbols[0].size = 8;
  symbols[0].flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  symbols[0].name = "ambiguous_hook";
  roots[0] = 0xf010;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xf000, 0xf000);
  view.symbols = symbols;
  view.symbol_count = 1;
  cfg = build_default_from_roots(&view, roots, 1, &stats);
  call_block = xair_cfg_find_node_start(cfg, 0xf020);
  assert(call_block != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, call_block, XAIR_EDGE_INDIRECT_CALL);
  assert(edge != NULL && edge->dst == XAIR_CFG_INVALID_ID);
  assert(edge->confidence != XAIR_EDGE_SYMBOL);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  assert(resolution->candidate_count == 0);
  assert(stats.indirect_candidate_edges == 0);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_keeps_two_branch_targets(void) {
  uint8_t bytes[0x90];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_error error;
  xair_cfg_node_id call_block;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  /* Two paths set rax to distinct executable targets before a shared call. */
  bytes[0] = 0x83; bytes[1] = 0xf9; bytes[2] = 0;
  bytes[3] = 0x75; bytes[4] = 0x13;
  bytes[5] = 0x48; bytes[6] = 0xb8;
  put_le64(bytes, 7, 0x8060);
  bytes[15] = 0xeb; bytes[16] = 0x1f;
  bytes[0x18] = 0x48; bytes[0x19] = 0xb8;
  put_le64(bytes, 0x1a, 0x8070);
  bytes[0x22] = 0xeb; bytes[0x23] = 0x0c;
  bytes[0x30] = 0xff; bytes[0x31] = 0xd0; bytes[0x32] = 0xc3;
  bytes[0x60] = 0xc3; bytes[0x70] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  call_block = xair_cfg_find_node_start(cfg, 0x8030);
  assert(call_block != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL && resolution->abstract_target.kind == XAIR_ABS_FINITE_SET);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 2);
  assert(candidates[0] == 0x8060 && candidates[1] == 0x8070);
  assert(find_edge_to(cfg, call_block, xair_cfg_find_node_start(cfg, 0x8060),
                      XAIR_EDGE_CALL) != NULL);
  assert(find_edge_to(cfg, call_block, xair_cfg_find_node_start(cfg, 0x8070),
                      XAIR_EDGE_CALL) != NULL);
  cfg->indirects[0].flags |= XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET;
  cfg->indirects[0].abstract_target.kind = XAIR_ABS_TOP;
  cfg->indirects[0].abstract_target.lo = 0;
  cfg->indirects[0].abstract_target.hi = UINT64_MAX;
  cfg->indirects[0].abstract_target.stride = 1;
  ++cfg->completeness.unresolved_indirects;
  cfg->completeness.complete = 0;
  require_ok(xair_cfg_verify(cfg, &error));
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_keeps_known_join_path_open(void) {
  uint8_t bytes[0x90];
  xair_binary_symbol symbol;
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  memset(&symbol, 0, sizeof(symbol));
  bytes[0] = 0x83; bytes[1] = 0xf9; bytes[2] = 0;
  bytes[3] = 0x75; bytes[4] = 0x13;
  bytes[5] = 0x48; bytes[6] = 0xb8;
  put_le64(bytes, 7, 0xd060);
  bytes[15] = 0xeb; bytes[16] = 0x1f;
  bytes[0x18] = 0x48; bytes[0x19] = 0x8b; bytes[0x1a] = 0x05;
  put_le32(bytes, 0x1b, 0x61);
  bytes[0x1f] = 0xeb; bytes[0x20] = 0x0f;
  bytes[0x30] = 0xff; bytes[0x31] = 0xd0; bytes[0x32] = 0xc3;
  bytes[0x60] = 0xc3;
  memset(bytes + 0x80, 0, 8);
  init_view(&view, &segment, bytes, sizeof(bytes), 0xd000, 0xd000);
  symbol.va = 0xd080;
  symbol.size = 8;
  symbol.flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  symbol.name = "external_callback";
  view.symbols = &symbol;
  view.symbol_count = 1;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 1 && candidates[0] == 0xd060);
  xair_cfg_destroy(cfg);

  /* The known arm is three predecessor edges before the call. A global meet
   * loses it because the other arm loads an external pointer. */
  bytes[0x30] = 0xeb; bytes[0x31] = 0x0e;
  bytes[0x40] = 0xeb; bytes[0x41] = 0x0e;
  bytes[0x50] = 0xff; bytes[0x51] = 0xd0; bytes[0x52] = 0xc3;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 1 && candidates[0] == 0xd060);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_resolves_absolute_indexed_pointer_table(void) {
  uint8_t bytes[0x140];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id target0;
  xair_cfg_node_id target1;
  xair_cfg_node_id target2;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xff;
  bytes[1] = 0x24;
  bytes[2] = 0xc5;
  bytes[3] = 0x40;
  bytes[4] = 0x70;
  bytes[5] = 0x00;
  bytes[6] = 0x00;
  put_le64(bytes, 0x40, 0x7100);
  put_le64(bytes, 0x48, 0x7110);
  put_le64(bytes, 0x50, 0x7120);
  put_le64(bytes, 0x58, 0);
  bytes[0x100] = 0xc3;
  bytes[0x110] = 0xc3;
  bytes[0x120] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x7000, 0x7000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x7000);
  target0 = xair_cfg_find_node_start(cfg, 0x7100);
  target1 = xair_cfg_find_node_start(cfg, 0x7110);
  target2 = xair_cfg_find_node_start(cfg, 0x7120);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(target0 != XAIR_CFG_INVALID_ID);
  assert(target1 != XAIR_CFG_INVALID_ID);
  assert(target2 != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 3);
  assert(candidates[0] == 0x7100);
  assert(candidates[1] == 0x7110);
  assert(candidates[2] == 0x7120);
  assert(find_edge_to(cfg, entry, target0, XAIR_EDGE_TAILCALL) != NULL);
  assert(find_edge_to(cfg, entry, target1, XAIR_EDGE_TAILCALL) != NULL);
  assert(find_edge_to(cfg, entry, target2, XAIR_EDGE_TAILCALL) != NULL);
  assert(stats.indirect_candidate_edges == 3);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_uses_observed_global_table_write(void) {
  uint8_t bytes[0x200];
  uint64_t roots[] = {0x8000, 0x8040, 0x8080};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  /* Initializer: global slot 0x8180 receives table 0x8100. */
  bytes[0x00] = 0x48; bytes[0x01] = 0x8d; bytes[0x02] = 0x05;
  put_le32(bytes, 0x03, 0xf9);
  bytes[0x07] = 0x48; bytes[0x08] = 0x89; bytes[0x09] = 0x05;
  put_le32(bytes, 0x0a, 0x172);
  bytes[0x0e] = 0xc3;
  /* Separate function: load the slot, then call table entry +0x18. */
  bytes[0x40] = 0x48; bytes[0x41] = 0x8b; bytes[0x42] = 0x05;
  put_le32(bytes, 0x43, 0x139);
  bytes[0x47] = 0xff; bytes[0x48] = 0x50; bytes[0x49] = 0x18;
  bytes[0x4a] = 0xc3;
  bytes[0x70] = 0xc3;
  put_le64(bytes, 0x118, 0x8070);
  memset(bytes + 0x180, 0, 8);

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  segment.perms |= XAIR_BINARY_PERM_WRITE;
  segment.file_size = 0x180; /* The slot is zero-filled virtual memory. */
  cfg = build_default_from_roots(&view, roots, 2, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 1);
  assert(candidates[0] == 0x8070);
  assert(cfg->completeness.unresolved_indirects == 1);
  xair_cfg_destroy(cfg);

  /* The loaded pointer can flow through a separate predecessor block. */
  bytes[0x47] = 0xeb; bytes[0x48] = 0x02;
  bytes[0x49] = 0xcc; bytes[0x4a] = 0xcc;
  bytes[0x4b] = 0xff; bytes[0x4c] = 0x50; bytes[0x4d] = 0x18;
  bytes[0x4e] = 0xc3;
  cfg = build_default_from_roots(&view, roots, 2, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 1 &&
         candidates[0] == 0x8070);
  xair_cfg_destroy(cfg);

  /* Distinct table writes retain both local targets in an open set. */
  bytes[0x80] = 0x48; bytes[0x81] = 0x8d; bytes[0x82] = 0x05;
  put_le32(bytes, 0x83, 0x99);
  bytes[0x87] = 0x48; bytes[0x88] = 0x89; bytes[0x89] = 0x05;
  put_le32(bytes, 0x8a, 0xf2);
  bytes[0x8e] = 0xc3;
  bytes[0x71] = 0xc3;
  put_le64(bytes, 0x138, 0x8071);
  cfg = build_default_from_roots(&view, roots, 3, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL && resolution->candidate_count == 2);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 2);
  assert((candidates[0] == 0x8070 && candidates[1] == 0x8071) ||
         (candidates[0] == 0x8071 && candidates[1] == 0x8070));
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_uses_observed_global_callback_write(void) {
  uint8_t bytes[0x100];
  uint64_t roots[] = {0x9000, 0x9040, 0x9020};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x48; bytes[0x01] = 0x8d; bytes[0x02] = 0x05;
  put_le32(bytes, 0x03, 0x69);
  bytes[0x07] = 0x48; bytes[0x08] = 0x89; bytes[0x09] = 0x05;
  put_le32(bytes, 0x0a, 0x72);
  bytes[0x0e] = 0xc3;
  bytes[0x40] = 0xff; bytes[0x41] = 0x15;
  put_le32(bytes, 0x42, 0x3a);
  bytes[0x46] = 0xc3;
  bytes[0x70] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x9000, 0x9000);
  segment.perms |= XAIR_BINARY_PERM_WRITE;
  segment.file_size = 0x80;

  cfg = build_default_from_roots(&view, roots, 2, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 1 && candidates[0] == 0x9070);
  xair_cfg_destroy(cfg);

  /* Different observed callback writes are retained as an open set. */
  bytes[0x20] = 0x48; bytes[0x21] = 0x8d; bytes[0x22] = 0x05;
  put_le32(bytes, 0x23, 0x39);
  bytes[0x27] = 0x48; bytes[0x28] = 0x89; bytes[0x29] = 0x05;
  put_le32(bytes, 0x2a, 0x52);
  bytes[0x2e] = 0xc3;
  bytes[0x60] = 0xc3;
  cfg = build_default_from_roots(&view, roots, 3, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 2);
  assert((candidates[0] == 0x9060 && candidates[1] == 0x9070) ||
         (candidates[0] == 0x9070 && candidates[1] == 0x9060));
  xair_cfg_destroy(cfg);

  /* The equivalent C7 immediate store also contributes a callback hint. */
  memset(bytes, 0xcc, 0x0f);
  bytes[0x00] = 0x48; bytes[0x01] = 0xc7; bytes[0x02] = 0x05;
  put_le32(bytes, 0x03, 0x75);
  put_le32(bytes, 0x07, 0x9070);
  bytes[0x0b] = 0xc3;
  cfg = build_default_from_roots(&view, roots, 2, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 1 && candidates[0] == 0x9070);
  xair_cfg_destroy(cfg);
}

static void assert_indexed_table_expansion_policy_skips(
    uint32_t max_indirect_candidates_per_edge,
    uint32_t max_indirect_candidate_edges,
    uint32_t indirect_expansion_confidence_mask) {
  uint8_t bytes[0x140];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg_options options;
  xair_cfg_stats stats;
  xair_error error;
  xair_cfg_node_id entry;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xff;
  bytes[1] = 0x24;
  bytes[2] = 0xc5;
  put_le32(bytes, 3, 0x7240);
  put_le64(bytes, 0x40, 0x7300);
  put_le64(bytes, 0x48, 0x7310);
  put_le64(bytes, 0x50, 0x7320);
  put_le64(bytes, 0x58, 0);
  bytes[0x100] = 0xc3;
  bytes[0x110] = 0xc3;
  bytes[0x120] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x7200, 0x7200);
  memset(&options, 0, sizeof(options));
  memset(&stats, 0, sizeof(stats));
  memset(&error, 0, sizeof(error));
  options.arch = view.arch;
  options.entry = view.entry;
  options.max_block_bytes = 32;
  options.max_indirect_candidates_per_edge = max_indirect_candidates_per_edge;
  options.max_indirect_candidate_edges = max_indirect_candidate_edges;
  options.indirect_expansion_confidence_mask =
      indirect_expansion_confidence_mask;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_add_root(builder, view.entry));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  require_ok(xair_cfg_verify(cfg, &error));
  entry = xair_cfg_find_node_start(cfg, 0x7200);
  assert(entry != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_INDIRECT_JUMP);
  assert(edge != NULL);
  assert(edge->confidence == XAIR_EDGE_JUMPTABLE);
  assert(find_edge(cfg, entry, XAIR_EDGE_TAILCALL) == NULL);
  assert(xair_cfg_find_node_start(cfg, 0x7300) == XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 3);
  assert(candidates[0] == 0x7300);
  assert(candidates[1] == 0x7310);
  assert(candidates[2] == 0x7320);
  assert(stats.indirect_candidate_edges == 0);
  assert(stats.indirect_expansion_skipped_edges == 1);
  assert(stats.indirect_expansion_skipped_candidates == 3);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_indirect_expansion_skips_large_per_edge_candidate_set(void) {
  assert_indexed_table_expansion_policy_skips(2, 0, 0);
}

static void
test_indirect_expansion_skips_when_global_budget_would_be_exceeded(void) {
  assert_indexed_table_expansion_policy_skips(0, 2, 0);
}

static void test_indirect_expansion_respects_confidence_mask(void) {
  assert_indexed_table_expansion_policy_skips(
      0, 0, XAIR_CFG_INDIRECT_CONFIDENCE_RELOCATION);
}

static void test_indirect_jump_uses_branch_bound_for_pointer_table(void) {
  uint8_t bytes[0x60];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x83;
  bytes[0x01] = 0xf8;
  bytes[0x02] = 0x01;
  bytes[0x03] = 0x77;
  bytes[0x04] = 0x13;
  bytes[0x05] = 0xff;
  bytes[0x06] = 0x24;
  bytes[0x07] = 0xc5;
  put_le32(bytes, 0x08, 0xd020);
  bytes[0x18] = 0xc3;
  put_le64(bytes, 0x20, 0xd040);
  put_le64(bytes, 0x28, 0xd044);
  put_le64(bytes, 0x30, 0xd048);
  bytes[0x40] = 0xc3;
  bytes[0x44] = 0xc3;
  bytes[0x48] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xd000, 0xd000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_MEM_TABLE);
  assert(resolution->kind == XAIR_INDIRECT_SWITCH);
  assert(resolution->lower_bound == 0 && resolution->upper_bound == 1);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_HAS_DEFAULT) != 0);
  assert(resolution->default_target == 0xd018);
  assert(resolution->constraint_expr != XAIR_INVALID_ID);
  assert(resolution->index_expr != XAIR_INVALID_ID);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 2);
  assert(candidates[0] == 0xd040);
  assert(candidates[1] == 0xd044);
  xair_cfg_destroy(cfg);
}

static void assert_indirect_jump_uses_branch_bound_for_relative_table(
    xair_cfg_decoder_backend decoder) {
  uint8_t bytes[0x80];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_error error;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  /* and edi,7; cmp edi,1; ja default */
  bytes[0x00] = 0x83; bytes[0x01] = 0xe7; bytes[0x02] = 0x07;
  bytes[0x03] = 0x83; bytes[0x04] = 0xff; bytes[0x05] = 0x01;
  bytes[0x06] = 0x77; bytes[0x07] = 0x28;
  /* lea rdx,[rip+0x51]; movsxd rax,[rdx+rdi*4]; add rax,rdx; jmp rax */
  bytes[0x08] = 0x48; bytes[0x09] = 0x8d; bytes[0x0a] = 0x15;
  put_le32(bytes, 0x0b, 0x51);
  bytes[0x0f] = 0x48; bytes[0x10] = 0x63; bytes[0x11] = 0x04;
  bytes[0x12] = 0xba;
  bytes[0x13] = 0x48; bytes[0x14] = 0x01; bytes[0x15] = 0xd0;
  bytes[0x16] = 0xff; bytes[0x17] = 0xe0;
  bytes[0x30] = 0xc3;
  bytes[0x40] = 0xc3;
  bytes[0x44] = 0xc3;
  bytes[0x48] = 0xc3;
  put_le32(bytes, 0x60, UINT32_C(0xffffffe0));
  put_le32(bytes, 0x64, UINT32_C(0xffffffe4));
  /* A valid-looking adjacent entry must not leak past the proven case bound. */
  put_le32(bytes, 0x68, UINT32_C(0xffffffe8));

  init_view(&view, &segment, bytes, sizeof(bytes), 0xe000, 0xe000);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  memset(&stats, 0, sizeof(stats));
  options.arch = view.arch;
  options.entry = view.entry;
  options.max_block_bytes = 64;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = decoder;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  require_ok(xair_cfg_verify(cfg, &error));
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->method == XAIR_INDIRECT_METHOD_RELATIVE_TABLE);
  assert(resolution->lower_bound == 0 && resolution->upper_bound == 1);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 2);
  assert(candidates[0] == 0xe040);
  assert(candidates[1] == 0xe044);
  assert(stats.indirect_candidate_edges == 2);
  assert(!(resolution->flags & XAIR_INDIRECT_RESOLUTION_TRUNCATED));
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);

  /* The second offset is outside the image. The first candidate alone
   * does not cover the two entries permitted by the branch. */
  put_le32(bytes, 0x64, 0x1000u);
  builder = NULL;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  require_ok(xair_cfg_verify(cfg, &error));
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL && resolution->candidate_count == 1);
  assert(resolution->upper_bound == 1);
  assert(resolution->flags & XAIR_INDIRECT_RESOLUTION_TRUNCATED);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_indirect_jump_uses_branch_bound_for_relative_table(void) {
  assert_indirect_jump_uses_branch_bound_for_relative_table(
      XAIR_CFG_DECODER_ZYDIS_MINI);
#if XAIR_CFG_HAVE_ZYDIS
  assert_indirect_jump_uses_branch_bound_for_relative_table(
      XAIR_CFG_DECODER_ZYDIS);
#endif
}

static void assert_indirect_jump_uses_zero_extended_lea_table_base(
    xair_cfg_decoder_backend decoder) {
  uint8_t bytes[0x80];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_error error;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x83; bytes[1] = 0xe7; bytes[2] = 1; /* and edi, 1 */
  bytes[3] = 0x8d; bytes[4] = 0x0d;              /* lea ecx, [rip+0x37] */
  put_le32(bytes, 5, 0x37);
  bytes[9] = 0x48; bytes[10] = 0x63; bytes[11] = 0x04; bytes[12] = 0xb9;
  bytes[13] = 0x48; bytes[14] = 0x8d; bytes[15] = 0x0d;
  put_le32(bytes, 16, 0x0c);                     /* lea rcx, [rip+0xc] */
  bytes[20] = 0x48; bytes[21] = 0x01; bytes[22] = 0xc8;
  bytes[23] = 0xff; bytes[24] = 0xe0;
  bytes[0x30] = 0xc3; bytes[0x34] = 0xc3;
  put_le32(bytes, 0x40, 0x10);
  put_le32(bytes, 0x44, 0x14);
  init_view(&view, &segment, bytes, sizeof(bytes), 0xe100, 0xe100);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  options.arch = view.arch;
  options.entry = view.entry;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = decoder;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  require_ok(xair_cfg_verify(cfg, &error));
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         resolution->method == XAIR_INDIRECT_METHOD_RELATIVE_TABLE);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 2);
  assert(candidates[0] == 0xe130 && candidates[1] == 0xe134);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_indirect_jump_uses_zero_extended_lea_table_base(void) {
  assert_indirect_jump_uses_zero_extended_lea_table_base(
      XAIR_CFG_DECODER_ZYDIS_MINI);
#if XAIR_CFG_HAVE_ZYDIS
  assert_indirect_jump_uses_zero_extended_lea_table_base(
      XAIR_CFG_DECODER_ZYDIS);
#endif
}

static void assert_indirect_jump_reads_concrete_signed_table_entry(
    xair_cfg_decoder_backend decoder) {
  uint8_t bytes[0x80];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_error error;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xb8; put_le32(bytes, 1, 1);        /* mov eax, 1 */
  bytes[5] = 0x48; bytes[6] = 0x8d; bytes[7] = 0x0d;
  put_le32(bytes, 8, 0x34);                    /* lea rcx, [rip+0x34] */
  bytes[12] = 0x48; bytes[13] = 0x63; bytes[14] = 0x04; bytes[15] = 0x81;
  bytes[16] = 0x48; bytes[17] = 0x8d; bytes[18] = 0x0d;
  put_le32(bytes, 19, 0x49);                   /* lea rcx, [rip+0x49] */
  bytes[23] = 0x48; bytes[24] = 0x01; bytes[25] = 0xc8;
  bytes[26] = 0xff; bytes[27] = 0xe0;
  bytes[0x30] = 0xc3;
  put_le32(bytes, 0x40, 0);
  put_le32(bytes, 0x44, UINT32_C(0xffffffd0));
  init_view(&view, &segment, bytes, sizeof(bytes), 0xe200, 0xe200);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  options.arch = view.arch;
  options.entry = view.entry;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = decoder;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  require_ok(xair_cfg_verify(cfg, &error));
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL && resolution->candidate_count == 1);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 1 && candidates[0] == 0xe230);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_indirect_jump_reads_concrete_signed_table_entry(void) {
  assert_indirect_jump_reads_concrete_signed_table_entry(
      XAIR_CFG_DECODER_ZYDIS_MINI);
#if XAIR_CFG_HAVE_ZYDIS
  assert_indirect_jump_reads_concrete_signed_table_entry(
      XAIR_CFG_DECODER_ZYDIS);
#endif
}

static void assert_indirect_jump_uses_mask_bound_for_pointer_table(
    xair_cfg_decoder_backend decoder) {
  uint8_t bytes[0x60];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_error error;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x83;
  bytes[0x01] = 0xe0;
  bytes[0x02] = 0x01;
  bytes[0x03] = 0x89;
  bytes[0x04] = 0xc1;
  bytes[0x05] = 0xff;
  bytes[0x06] = 0x24;
  bytes[0x07] = 0xcd;
  put_le32(bytes, 0x08, 0xd820);
  put_le64(bytes, 0x20, 0xd840);
  put_le64(bytes, 0x28, 0xd844);
  put_le64(bytes, 0x30, 0xd848);
  bytes[0x40] = 0xc3;
  bytes[0x44] = 0xc3;
  bytes[0x48] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xd800, 0xd800);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  memset(&stats, 0, sizeof(stats));
  options.arch = view.arch;
  options.entry = view.entry;
  options.max_block_bytes = 32;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = decoder;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  require_ok(xair_cfg_verify(cfg, &error));
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_MEM_TABLE);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 2);
  assert(candidates[0] == 0xd840);
  assert(candidates[1] == 0xd844);
  assert(stats.indirect_candidate_edges == 2);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_indirect_jump_uses_mask_bound_for_pointer_table(void) {
  assert_indirect_jump_uses_mask_bound_for_pointer_table(
      XAIR_CFG_DECODER_ZYDIS_MINI);
#if XAIR_CFG_HAVE_ZYDIS
  assert_indirect_jump_uses_mask_bound_for_pointer_table(
      XAIR_CFG_DECODER_ZYDIS);
#endif
}

static void assert_indirect_jump_invalidates_modified_index(
    xair_cfg_decoder_backend decoder) {
  uint8_t bytes[0x60];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_error error;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const uint64_t *candidates;
  size_t count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x83; bytes[1] = 0xe0; bytes[2] = 1; /* and eax, 1 */
  bytes[3] = 0x89; bytes[4] = 0xc1;              /* mov ecx, eax */
  bytes[5] = 0x83; bytes[6] = 0xc1; bytes[7] = 1; /* add ecx, 1 */
  bytes[8] = 0xff; bytes[9] = 0x24; bytes[10] = 0xcd;
  put_le32(bytes, 11, 0xd920);
  put_le64(bytes, 0x20, 0xd940);
  put_le64(bytes, 0x28, 0xd944);
  put_le64(bytes, 0x30, 0xd948);
  bytes[0x40] = 0xc3; bytes[0x44] = 0xc3; bytes[0x48] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0xd900, 0xd900);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  options.arch = view.arch;
  options.entry = view.entry;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = decoder;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  /* The old index limit of two must not survive the addition. */
  assert(candidates != NULL && count == 3);
  assert((xair_cfg_get_indirect(cfg, 0)->flags &
          XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_indirect_jump_invalidates_modified_index(void) {
  assert_indirect_jump_invalidates_modified_index(
      XAIR_CFG_DECODER_ZYDIS_MINI);
#if XAIR_CFG_HAVE_ZYDIS
  assert_indirect_jump_invalidates_modified_index(XAIR_CFG_DECODER_ZYDIS);
#endif
}

static void assert_indirect_jump_recovers_strided_range(
    xair_cfg_decoder_backend decoder) {
  uint8_t bytes[0x60];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_error error;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t count = 0;
  size_t i;
  const uint8_t code[] = {
      0x49, 0x83, 0xe1, 0x07,             /* and r9, 7 */
      0x74, 0x1c,                         /* je end */
      0x49, 0x83, 0xe9, 0x08,             /* sub r9, 8 */
      0x4a, 0x8d, 0x0c, 0xc9,             /* lea rcx, [rcx+r9*8] */
      0x49, 0xf7, 0xd9,                   /* neg r9 */
      0x49, 0xff, 0xc2,                   /* inc r10 */
      0x4c, 0x8d, 0x1d, 0x06, 0, 0, 0,    /* lea r11, [rip+6] */
      0x4f, 0x8d, 0x1c, 0x8b,             /* lea r11, [r11+r9*4] */
      0x41, 0xff, 0xe3                    /* jmp r11 */
  };
  memset(bytes, 0xcc, sizeof(bytes));
  memcpy(bytes, code, sizeof(code));
  bytes[0x22] = 0xc3;
  for (i = 1; i <= 7; ++i)
    bytes[0x21 + i * 4u] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0xe000, 0xe000);
  memset(&options, 0, sizeof(options));
  memset(&error, 0, sizeof(error));
  options.arch = view.arch;
  options.entry = view.entry;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = decoder;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, &stats, &error));
  require_ok(xair_cfg_verify(cfg, &error));
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) == 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 7);
  for (i = 0; i < count; ++i)
    assert(candidates[i] == 0xe025 + i * 4u);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_indirect_jump_recovers_strided_range(void) {
  assert_indirect_jump_recovers_strided_range(XAIR_CFG_DECODER_ZYDIS_MINI);
#if XAIR_CFG_HAVE_ZYDIS
  assert_indirect_jump_recovers_strided_range(XAIR_CFG_DECODER_ZYDIS);
#endif
}

static void
test_indirect_jump_resolves_rex_extended_indexed_pointer_table(void) {
  uint8_t bytes[0x140];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id target0;
  xair_cfg_node_id target1;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x42;
  bytes[1] = 0xff;
  bytes[2] = 0x24;
  bytes[3] = 0xe5;
  bytes[4] = 0x40;
  bytes[5] = 0x90;
  bytes[6] = 0x00;
  bytes[7] = 0x00;
  put_le64(bytes, 0x40, 0x9100);
  put_le64(bytes, 0x48, 0x9110);
  put_le64(bytes, 0x50, 0);
  bytes[0x100] = 0xc3;
  bytes[0x110] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x9000, 0x9000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x9000);
  target0 = xair_cfg_find_node_start(cfg, 0x9100);
  target1 = xair_cfg_find_node_start(cfg, 0x9110);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(target0 != XAIR_CFG_INVALID_ID);
  assert(target1 != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 2);
  assert(candidates[0] == 0x9100);
  assert(candidates[1] == 0x9110);
  assert(find_edge_to(cfg, entry, target0, XAIR_EDGE_TAILCALL) != NULL);
  assert(find_edge_to(cfg, entry, target1, XAIR_EDGE_TAILCALL) != NULL);
  assert(stats.indirect_candidate_edges == 2);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_resolves_register_based_pointer_table(void) {
  uint8_t bytes[0x140];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x48;
  bytes[1] = 0x8d;
  bytes[2] = 0x05;
  put_le32(bytes, 3, 0x19);
  bytes[7] = 0xff;
  bytes[8] = 0x24;
  bytes[9] = 0xc8;
  put_le64(bytes, 0x20, 0xa100);
  put_le64(bytes, 0x28, 0xa110);
  put_le64(bytes, 0x30, 0);
  bytes[0x100] = 0xc3;
  bytes[0x110] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xa000, 0xa000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0xa000);
  assert(entry != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_INDIRECT_JUMP);
  assert(edge != NULL);
  assert(edge->confidence == XAIR_EDGE_JUMPTABLE);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 2);
  assert(candidates[0] == 0xa100);
  assert(candidates[1] == 0xa110);
  assert(find_edge_to(cfg, entry, xair_cfg_find_node_start(cfg, 0xa100),
                      XAIR_EDGE_TAILCALL) != NULL);
  assert(find_edge_to(cfg, entry, xair_cfg_find_node_start(cfg, 0xa110),
                      XAIR_EDGE_TAILCALL) != NULL);
  assert(stats.indirect_candidate_edges == 2);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_reads_address_before_overwriting_base(void) {
  uint8_t bytes[0x140];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  /* cmp eax,1; ja default; lea rcx,[rip+0x34];
   * mov ecx,[rcx+rax*4]; lea rdx,[rip-0x16]; add rcx,rdx; jmp rcx.
   * The table load reads the old rcx, and the branch bounds the index. */
  bytes[0] = 0x83; bytes[1] = 0xf8; bytes[2] = 0x01;
  bytes[3] = 0x77; bytes[4] = 0x1b;
  bytes[5] = 0x48; bytes[6] = 0x8d; bytes[7] = 0x0d;
  put_le32(bytes, 8, 0x34);
  bytes[12] = 0x8b; bytes[13] = 0x0c; bytes[14] = 0x81;
  bytes[15] = 0x48; bytes[16] = 0x8d; bytes[17] = 0x15;
  put_le32(bytes, 18, (uint32_t)-22);
  bytes[22] = 0x48; bytes[23] = 0x03; bytes[24] = 0xca;
  bytes[25] = 0xff; bytes[26] = 0xe1;
  bytes[0x20] = 0xc3;
  put_le32(bytes, 0x40, 0x100);
  put_le32(bytes, 0x44, 0x110);
  put_le32(bytes, 0x48, UINT32_MAX);
  bytes[0x100] = 0xc3;
  bytes[0x110] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x8005);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL && resolution->abstract_target.kind == XAIR_ABS_MEM_TABLE);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 2);
  assert(candidates[0] == 0x8100 && candidates[1] == 0x8110);
  assert(find_edge_to(cfg, entry, xair_cfg_find_node_start(cfg, 0x8100),
                      XAIR_EDGE_TAILCALL) != NULL);
  assert(find_edge_to(cfg, entry, xair_cfg_find_node_start(cfg, 0x8110),
                      XAIR_EDGE_TAILCALL) != NULL);
  xair_cfg_destroy(cfg);
}

static void test_indexed_table_reads_only_known_entry(void) {
  uint8_t bytes[0x140];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  /* lea rdx,[rip+0x39]; mov eax,1; mov eax,[rdx+rax*4];
   * lea rcx,[rip-22]; add rax,rcx; jmp rax. */
  bytes[0] = 0x48; bytes[1] = 0x8d; bytes[2] = 0x15;
  put_le32(bytes, 3, 0x39);
  bytes[7] = 0xb8; put_le32(bytes, 8, 1u);
  bytes[12] = 0x8b; bytes[13] = 0x04; bytes[14] = 0x82;
  bytes[15] = 0x48; bytes[16] = 0x8d; bytes[17] = 0x0d;
  put_le32(bytes, 18, (uint32_t)-22);
  bytes[22] = 0x48; bytes[23] = 0x03; bytes[24] = 0xc1;
  bytes[25] = 0xff; bytes[26] = 0xe0;
  put_le32(bytes, 0x40, 0x100);
  put_le32(bytes, 0x44, 0x110);
  put_le32(bytes, 0x48, UINT32_MAX);
  bytes[0x100] = 0xc3;
  bytes[0x110] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL && resolution->candidate_count == 1);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 1);
  assert(candidates[0] == 0x8110);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_uses_concrete_local_memory_store(void) {
  uint8_t bytes[0x120];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0, sizeof(bytes));
  /* lea rax,[rip+0xf9]; mov [rip+0x32],rax;
   * call qword ptr [rip+0x2c]; ret. The image slot starts at zero. */
  bytes[0] = 0x48; bytes[1] = 0x8d; bytes[2] = 0x05;
  put_le32(bytes, 3, 0xf9);
  bytes[7] = 0x48; bytes[8] = 0x89; bytes[9] = 0x05;
  put_le32(bytes, 10, 0x32);
  bytes[14] = 0xff; bytes[15] = 0x15;
  put_le32(bytes, 16, 0x2c);
  bytes[20] = 0xc3;
  bytes[0x100] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 1 && candidates[0] == 0x8100);
  xair_cfg_destroy(cfg);

  /* A later store with unknown contents must hide the known pointer. */
  bytes[9] = 0x0d;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  (void)xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidate_count == 0);
  xair_cfg_destroy(cfg);

  /* A one-byte overwrite also invalidates the stored pointer. */
  bytes[9] = 0x05;
  bytes[14] = 0xc6; bytes[15] = 0x05;
  put_le32(bytes, 16, 0x2b);
  bytes[20] = 0;
  bytes[21] = 0xff; bytes[22] = 0x15;
  put_le32(bytes, 23, 0x25);
  bytes[27] = 0xc3;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  (void)xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidate_count == 0);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_join_keeps_memory_uncertain(void) {
  uint8_t bytes[0x120];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  /* One branch writes 0x8100 to the slot. The other retains its image
   * value 0x8110. A single static-image candidate would miss a target. */
  bytes[0] = 0x83; bytes[1] = 0xf9; bytes[2] = 0;
  bytes[3] = 0x75; bytes[4] = 0x1b;
  bytes[5] = 0x48; bytes[6] = 0x8d; bytes[7] = 0x05;
  put_le32(bytes, 8, 0xf4);
  bytes[12] = 0x48; bytes[13] = 0x89; bytes[14] = 0x05;
  put_le32(bytes, 15, 0x2d);
  bytes[19] = 0xeb; bytes[20] = 0x0b;
  bytes[0x20] = 0xff; bytes[0x21] = 0x15;
  put_le32(bytes, 0x22, 0x1a);
  bytes[0x26] = 0xc3;
  put_le64(bytes, 0x40, 0x8110);
  bytes[0x100] = 0xc3; bytes[0x110] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL &&
         (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 2);
  assert((candidates[0] == 0x8100 && candidates[1] == 0x8110) ||
         (candidates[0] == 0x8110 && candidates[1] == 0x8100));
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_resolves_mov_imm_register_target(void) {
  uint8_t bytes[0x130];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id target;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x48;
  bytes[1] = 0xb8;
  put_le64(bytes, 2, 0x8120);
  bytes[10] = 0xff;
  bytes[11] = 0xe0;
  bytes[0x120] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0x8000);
  target = xair_cfg_find_node_start(cfg, 0x8120);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(target != XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_CONST);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 1);
  assert(candidates[0] == 0x8120);
  edge = find_edge_to(cfg, entry, target, XAIR_EDGE_TAILCALL);
  assert(edge != NULL && edge->raw_target == 0x8120);
  assert(stats.indirect_candidate_edges == 1);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_resolves_c7_register_target(void) {
  uint8_t bytes[0x130];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x48;
  bytes[1] = 0xc7;
  bytes[2] = 0xc0;
  put_le32(bytes, 3, 0x8120);
  bytes[7] = 0xff;
  bytes[8] = 0xe0;
  bytes[0x120] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &count);
  assert(candidates != NULL && count == 1 && candidates[0] == 0x8120);
  assert(resolution->abstract_target.kind == XAIR_ABS_CONST);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_can_skip_candidate_expansion(void) {
  uint8_t bytes[0x130];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id target;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x48;
  bytes[1] = 0xb8;
  put_le64(bytes, 2, 0x8120);
  bytes[10] = 0xff;
  bytes[11] = 0xe0;
  bytes[0x120] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_from_roots(&view, NULL, 0,
                         XAIR_CFG_BUILD_FAST_DIRECT |
                             XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION,
                         &stats);
  entry = xair_cfg_find_node_start(cfg, 0x8000);
  target = xair_cfg_find_node_start(cfg, 0x8120);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(target == XAIR_CFG_INVALID_ID);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_CONST);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 1);
  assert(candidates[0] == 0x8120);
  assert(find_edge(cfg, entry, XAIR_EDGE_INDIRECT_JUMP) != NULL);
  assert(stats.indirect_candidate_edges == 0);
  assert(stats.indirect_expansion_passes == 0);
  xair_cfg_destroy(cfg);
}

static void test_indirect_jump_can_skip_global_indirect_analysis(void) {
  uint8_t bytes[0x130];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x48;
  bytes[1] = 0xb8;
  put_le64(bytes, 2, 0x8120);
  bytes[10] = 0xff;
  bytes[11] = 0xe0;
  bytes[0x120] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x8000, 0x8000);
  cfg = build_from_roots(&view, NULL, 0,
                         XAIR_CFG_BUILD_FAST_DIRECT |
                             XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION |
                             XAIR_CFG_BUILD_SKIP_INDIRECT_ANALYSIS,
                         &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_TOP);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates == NULL);
  assert(candidate_count == 0);
  assert(stats.indirect_candidate_edges == 0);
  assert(stats.indirect_expansion_passes == 0);
  xair_cfg_destroy(cfg);
}

static void test_indirect_call_resolves_mov_imm_register_target(void) {
  uint8_t bytes[0x130];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  xair_cfg_node_id target;
  const xair_cfg_edge *edge;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x48;
  bytes[1] = 0xb8;
  put_le64(bytes, 2, 0xc120);
  bytes[10] = 0xff;
  bytes[11] = 0xd0;
  bytes[12] = 0xc3;
  bytes[0x120] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xc000, 0xc000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0xc000);
  target = xair_cfg_find_node_start(cfg, 0xc120);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(target != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, entry, XAIR_EDGE_INDIRECT_CALL);
  assert(edge != NULL && edge->dst == XAIR_CFG_INVALID_ID);
  edge = find_edge_to(cfg, entry, target, XAIR_EDGE_CALL);
  assert(edge != NULL && edge->raw_target == 0xc120);
  assert(find_edge(cfg, entry, XAIR_EDGE_CALL_RETURN) != NULL);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->abstract_target.kind == XAIR_ABS_CONST);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL);
  assert(candidate_count == 1);
  assert(candidates[0] == 0xc120);
  assert(find_function(cfg, 0xc120) != NULL);
  assert(stats.indirect_candidate_edges == 1);
  xair_cfg_destroy(cfg);
}

static void test_metadata_roots_seed_functions(void) {
  uint8_t bytes[] = {0xcc, 0xcc, 0xc3, 0xcc, 0xc3};
  xair_binary_symbol symbols[2];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_function *exported;
  const xair_function *unwind_init;

  memset(symbols, 0, sizeof(symbols));
  symbols[0].va = 0xb002;
  symbols[0].size = 1;
  symbols[0].flags = XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_EXPORT;
  symbols[1].va = 0xb004;
  symbols[1].size = 1;
  symbols[1].flags = XAIR_BINARY_SYMBOL_FUNCTION | XAIR_BINARY_SYMBOL_UNWIND |
                     XAIR_BINARY_SYMBOL_INIT | XAIR_BINARY_SYMBOL_NO_RETURN;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xb000, 0);
  view.symbols = symbols;
  view.symbol_count = 2;
  cfg = build_from_roots(
      &view, NULL, 0, XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_ROOT_METADATA,
      &stats);
  assert(stats.root_metadata == 2);
  assert(xair_cfg_function_count(cfg) == 2);
  exported = find_function(cfg, 0xb002);
  unwind_init = find_function(cfg, 0xb004);
  assert(exported != NULL);
  assert(unwind_init != NULL);
  assert((exported->flags & XAIR_FUNCTION_ENTRY_METADATA) != 0);
  assert((exported->flags & XAIR_FUNCTION_ENTRY_EXPORT) != 0);
  assert(exported->confidence == XAIR_EDGE_SYMBOL);
  assert((unwind_init->flags & XAIR_FUNCTION_ENTRY_UNWIND) != 0);
  assert((unwind_init->flags & XAIR_FUNCTION_ENTRY_INIT) != 0);
  assert((unwind_init->flags & XAIR_FUNCTION_NO_RETURN) != 0);
  xair_cfg_destroy(cfg);
}

static void test_prologue_roots_seed_functions(void) {
  uint8_t bytes[0x20];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_function *first;
  const xair_function *second;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0x55;
  bytes[1] = 0x48;
  bytes[2] = 0x89;
  bytes[3] = 0xe5;
  bytes[4] = 0xc3;
  bytes[0x10] = 0x55;
  bytes[0x11] = 0x48;
  bytes[0x12] = 0x8b;
  bytes[0x13] = 0xec;
  bytes[0x14] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xc000, 0);
  cfg = build_from_roots(
      &view, NULL, 0,
      XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_ROOT_PROLOGUES, &stats);
  assert(stats.root_prologue == 2);
  first = find_function(cfg, 0xc000);
  second = find_function(cfg, 0xc010);
  assert(first != NULL);
  assert(second != NULL);
  assert((first->flags & XAIR_FUNCTION_ENTRY_PROLOGUE) != 0);
  assert((second->flags & XAIR_FUNCTION_ENTRY_PROLOGUE) != 0);
  assert(first->confidence == XAIR_EDGE_HEURISTIC);
  xair_cfg_destroy(cfg);
}

static void test_endbr_prefixed_prologue_roots_at_function_entry(void) {
  uint8_t bytes[0x20];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0] = 0xf3;
  bytes[1] = 0x0f;
  bytes[2] = 0x1e;
  bytes[3] = 0xfa;
  bytes[4] = 0x55;
  bytes[5] = 0x48;
  bytes[6] = 0x89;
  bytes[7] = 0xe5;
  bytes[8] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xd000, 0);
  cfg = build_from_roots(
      &view, NULL, 0,
      XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_ROOT_PROLOGUES, &stats);
  assert(stats.root_prologue == 1);
  assert(find_function(cfg, 0xd000) != NULL);
  assert(find_function(cfg, 0xd004) == NULL);
  xair_cfg_destroy(cfg);
}

static void test_elf_cet_plt_roots_seed_import_stubs(void) {
  uint8_t bytes[0x40];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_function *stub;

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0xff;
  bytes[0x01] = 0x35;
  put_le32(bytes, 0x02, 0x20);
  bytes[0x06] = 0xff;
  bytes[0x07] = 0x25;
  put_le32(bytes, 0x08, 0x22);
  bytes[0x0c] = 0x0f;
  bytes[0x0d] = 0x1f;
  bytes[0x0e] = 0x40;
  bytes[0x0f] = 0x00;

  bytes[0x10] = 0xf3;
  bytes[0x11] = 0x0f;
  bytes[0x12] = 0x1e;
  bytes[0x13] = 0xfa;
  bytes[0x14] = 0x68;
  put_le32(bytes, 0x15, 0);
  bytes[0x19] = 0xe9;
  put_le32(bytes, 0x1a, 0xffffffe2u);
  bytes[0x1e] = 0x66;
  bytes[0x1f] = 0x90;

  bytes[0x20] = 0xf3;
  bytes[0x21] = 0x0f;
  bytes[0x22] = 0x1e;
  bytes[0x23] = 0xfa;
  bytes[0x24] = 0x68;
  put_le32(bytes, 0x25, 1);
  bytes[0x29] = 0xe9;
  put_le32(bytes, 0x2a, 0xffffffd2u);
  bytes[0x2e] = 0x66;
  bytes[0x2f] = 0x90;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xe000, 0);
  cfg = build_from_roots(
      &view, NULL, 0,
      XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_ROOT_IMPORT_STUBS, &stats);
  assert(stats.root_import_stub == 6);
  assert(find_function(cfg, 0xe000) != NULL);
  assert(find_function(cfg, 0xe00c) != NULL);
  assert(find_function(cfg, 0xe010) != NULL);
  assert(find_function(cfg, 0xe01e) != NULL);
  stub = find_function(cfg, 0xe020);
  assert(stub != NULL);
  assert((stub->flags & XAIR_FUNCTION_ENTRY_IMPORT_STUB) != 0);
  assert(stub->confidence == XAIR_EDGE_RELOCATION);
  assert(find_function(cfg, 0xe02e) != NULL);
  xair_cfg_destroy(cfg);
}

static void test_pe_import_thunk_roots_seed_functions(void) {
  uint8_t text[0x10];
  uint8_t iat[8];
  xair_binary_segment segments[2];
  xair_binary_symbol symbols[1];
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_function *stub;
  xair_cfg_node_id thunk;
  const xair_cfg_edge *edge;

  memset(text, 0xcc, sizeof(text));
  memset(iat, 0, sizeof(iat));
  memset(segments, 0, sizeof(segments));
  memset(symbols, 0, sizeof(symbols));
  memset(&view, 0, sizeof(view));

  text[0] = 0xff;
  text[1] = 0x25;
  put_le32(text, 2, 0x0ffau);

  segments[0].va = 0x1000;
  segments[0].mem_size = sizeof(text);
  segments[0].file_size = sizeof(text);
  segments[0].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segments[0].bytes = text;
  segments[1].va = 0x2000;
  segments[1].mem_size = sizeof(iat);
  segments[1].file_size = sizeof(iat);
  segments[1].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_WRITE;
  segments[1].bytes = iat;
  symbols[0].va = 0x2000;
  symbols[0].size = 8;
  symbols[0].flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL |
                     XAIR_BINARY_SYMBOL_NO_RETURN;
  symbols[0].name = "ImportedTarget";
  view.format = XAIR_BINARY_FORMAT_PE;
  view.arch = XAIR_ARCH_X86_64;
  view.entry = 0;
  view.segments = segments;
  view.segment_count = 2;
  view.symbols = symbols;
  view.symbol_count = 1;

  cfg = build_from_roots(
      &view, NULL, 0,
      XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_ROOT_IMPORT_STUBS, &stats);
  assert(stats.root_import_stub == 1);
  thunk = xair_cfg_find_node_start(cfg, 0x1000);
  assert(thunk != XAIR_CFG_INVALID_ID);
  edge = find_edge(cfg, thunk, XAIR_EDGE_INDIRECT_JUMP);
  assert(edge != NULL);
  stub = find_function(cfg, 0x1000);
  assert(stub != NULL);
  assert((stub->flags & XAIR_FUNCTION_ENTRY_IMPORT_STUB) != 0);
  assert((stub->flags & XAIR_FUNCTION_NO_RETURN) != 0);
  assert(stub->confidence == XAIR_EDGE_RELOCATION);
  xair_cfg_destroy(cfg);
}

static void
test_binary_wide_roots_include_segment_start_and_direct_call_targets(void) {
  uint8_t bytes[] = {0xc3, 0xcc, 0xe8, 0x03, 0x00, 0x00,
                     0x00, 0xcc, 0xcc, 0xcc, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id segment_start;
  xair_cfg_node_id entry;
  xair_cfg_node_id call_target;
  const xair_function *target_function;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x4000, 0x4002);
  cfg = build_from_roots(
      &view, NULL, 0, XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_BINARY_WIDE,
      &stats);
  segment_start = xair_cfg_find_node_start(cfg, 0x4000);
  entry = xair_cfg_find_node_start(cfg, 0x4002);
  call_target = xair_cfg_find_node_start(cfg, 0x400a);
  assert(segment_start != XAIR_CFG_INVALID_ID);
  assert(entry != XAIR_CFG_INVALID_ID);
  assert(call_target != XAIR_CFG_INVALID_ID);
  assert(stats.root_entry == 1);
  assert(stats.root_exec_segment == 1);
  assert(stats.root_direct_call == 1);
  assert(stats.roots_added == 3);
  target_function = find_function(cfg, 0x400a);
  assert(target_function != NULL);
  assert((target_function->flags & XAIR_FUNCTION_ENTRY_ROOT) != 0);
  xair_cfg_destroy(cfg);
}

static void test_binary_wide_sweep_handles_movabs_before_direct_call(void) {
  uint8_t bytes[] = {0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                     0x11, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id call_target;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x9200, 0x9200);
  cfg = build_from_roots(
      &view, NULL, 0, XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_BINARY_WIDE,
      &stats);
  call_target = xair_cfg_find_node_start(cfg, 0x9210);
  assert(call_target != XAIR_CFG_INVALID_ID);
  assert(stats.root_direct_call == 1);
  assert(stats.root_scan_decode_errors == 0);
  xair_cfg_destroy(cfg);
}

static void test_binary_wide_sweep_skips_sse_before_direct_call(void) {
  uint8_t bytes[] = {0x0f, 0x29, 0x44, 0x24, 0x10, 0xe8,
                     0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id call_target;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x5000, 0x5000);
  cfg = build_from_roots(
      &view, NULL, 0, XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_BINARY_WIDE,
      &stats);
  call_target = xair_cfg_find_node_start(cfg, 0x500b);
  assert(call_target != XAIR_CFG_INVALID_ID);
  assert(stats.root_direct_call == 1);
  assert(stats.root_scan_decode_errors == 0);
  xair_cfg_destroy(cfg);
}

static void test_cfg_cancellation_reports_stage_and_address(void) {
  uint8_t bytes[] = {0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg_options options;
  xair_analysis_result result;
  xair_diagnostic diagnostic;
  xair_cancel_token *token = NULL;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xa000, 0xa000);
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  require_ok(xair_cancel_token_create(&token));
  xair_cancel_token_request(token);
  options.analysis.cancel_token = token;
  options.arch = view.arch;
  options.entry = view.entry;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  assert(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic) ==
         XAIR_ERR_CANCELED);
  assert(cfg == NULL);
  assert(result.state == XAIR_ANALYSIS_CANCELED);
  assert(diagnostic.status == XAIR_ERR_CANCELED);
  assert(diagnostic.stage == XAIR_STAGE_CFG);
  assert(diagnostic.address == view.entry);
  xair_cfg_builder_destroy(builder);
  xair_cancel_token_destroy(token);
}

static void test_canonical_and_lightweight_decoder_control_flow_agree(void) {
#if XAIR_CFG_HAVE_ZYDIS
  static const uint8_t fixtures[][8] = {{0x90},
                                        {0xeb, 0x00},
                                        {0xe9, 0, 0, 0, 0},
                                        {0x74, 0},
                                        {0x0f, 0x85, 0, 0, 0, 0},
                                        {0xe8, 0, 0, 0, 0},
                                        {0xc3},
                                        {0x0f, 0x0b}};
  static const size_t sizes[] = {1, 2, 5, 2, 6, 5, 1, 2};
  size_t i;
  for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
    uint8_t bytes[8];
    xair_binary_view view;
    xair_binary_segment segment;
    xair_cfg_decoder canonical, lightweight;
    xair_cfg_decoded_inst a, b;
    memcpy(bytes, fixtures[i], sizeof(bytes));
    init_view(&view, &segment, bytes, sizes[i], 0xb000, 0xb000);
    require_ok(
        xair_cfg_decoder_init(&canonical, &view, XAIR_CFG_DECODER_ZYDIS));
    require_ok(xair_cfg_decoder_init(&lightweight, &view,
                                     XAIR_CFG_DECODER_ZYDIS_MINI));
    require_ok(xair_cfg_decoder_decode(&canonical, &view, view.entry, &a));
    require_ok(xair_cfg_decoder_decode(&lightweight, &view, view.entry, &b));
    assert(a.length == b.length);
    assert(a.kind == b.kind);
    assert((a.flags & (XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_CALL |
                       XAIR_CFG_INST_RETURN | XAIR_CFG_INST_CONDITIONAL)) ==
           (b.flags & (XAIR_CFG_INST_TERMINATOR | XAIR_CFG_INST_CALL |
                       XAIR_CFG_INST_RETURN | XAIR_CFG_INST_CONDITIONAL)));
    xair_cfg_decoder_destroy(&canonical);
    xair_cfg_decoder_destroy(&lightweight);
  }
#endif
}

static void test_phase5_relative_switch_metadata_is_structured(void) {
  uint8_t bytes[0x60];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  size_t candidate_count = 0;
  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x48; bytes[0x01] = 0x8d; bytes[0x02] = 0x15;
  put_le32(bytes, 0x03, 0x29);
  bytes[0x07] = 0x48; bytes[0x08] = 0x63; bytes[0x09] = 0x04;
  bytes[0x0a] = 0x8a;
  bytes[0x0b] = 0x48; bytes[0x0c] = 0x01; bytes[0x0d] = 0xd0;
  bytes[0x0e] = 0xff; bytes[0x0f] = 0xe0;
  put_le32(bytes, 0x30, 0x10);
  put_le32(bytes, 0x34, 0x14);
  put_le32(bytes, 0x38, 0x00100000);
  bytes[0x40] = 0xc3;
  bytes[0x44] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0xb000, 0xb000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->kind == XAIR_INDIRECT_SWITCH);
  assert(resolution->method == XAIR_INDIRECT_METHOD_RELATIVE_TABLE);
  assert(resolution->table_address == 0xb030);
  assert(resolution->entry_width == 4);
  assert(resolution->index_expr != XAIR_INVALID_ID);
  (void)xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidate_count == 2);
  xair_cfg_destroy(cfg);
}

static void test_msvc_x64_unsigned_relative_switch_is_recovered(void) {
  uint8_t bytes[0x90];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  const xair_indirect_resolution *resolution;
  const uint64_t *candidates;
  size_t candidate_count = 0;
  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x83; bytes[0x01] = 0xf9; bytes[0x02] = 0x01;
  bytes[0x03] = 0x77; bytes[0x04] = 0x1b;
  bytes[0x05] = 0x8b; bytes[0x06] = 0xc1;
  bytes[0x07] = 0x48; bytes[0x08] = 0x8d; bytes[0x09] = 0x15;
  put_le32(bytes, 0x0a, (uint32_t)(int32_t)-0x0e);
  bytes[0x0e] = 0x8b; bytes[0x0f] = 0x4c; bytes[0x10] = 0x82;
  bytes[0x11] = 0x60;
  bytes[0x12] = 0x48; bytes[0x13] = 0x01; bytes[0x14] = 0xd1;
  bytes[0x15] = 0xff; bytes[0x16] = 0xe1;
  bytes[0x20] = 0xc3;
  put_le32(bytes, 0x60, 0x70);
  put_le32(bytes, 0x64, 0x74);
  bytes[0x70] = 0xc3;
  bytes[0x74] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0xe000, 0xe000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(xair_cfg_indirect_count(cfg) == 1);
  resolution = xair_cfg_get_indirect(cfg, 0);
  assert(resolution != NULL);
  assert(resolution->kind == XAIR_INDIRECT_SWITCH);
  assert(resolution->method == XAIR_INDIRECT_METHOD_RELATIVE_TABLE);
  assert(resolution->table_address == 0xe060);
  assert(resolution->lower_bound == 0 && resolution->upper_bound == 1);
  assert((resolution->flags & XAIR_INDIRECT_RESOLUTION_HAS_DEFAULT) != 0);
  assert(resolution->default_target == 0xe020);
  candidates = xair_cfg_indirect_candidates(cfg, 0, &candidate_count);
  assert(candidates != NULL && candidate_count == 2);
  assert(candidates[0] == 0xe070 && candidates[1] == 0xe074);
  xair_cfg_destroy(cfg);
}

static void test_phase5_indirect_import_noreturn_removes_continuation(void) {
  uint8_t bytes[0x20];
  xair_binary_symbol symbol;
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_node_id entry;
  const xair_cfg_call_site *site;
  memset(bytes, 0, sizeof(bytes));
  memset(&symbol, 0, sizeof(symbol));
  bytes[0] = 0xff; bytes[1] = 0x15; bytes[2] = 0x02;
  bytes[6] = 0xc3;
  symbol.va = 0xd008;
  symbol.size = 8;
  symbol.flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL |
                 XAIR_BINARY_SYMBOL_NO_RETURN;
  symbol.name = "fatal_import";
  init_view(&view, &segment, bytes, sizeof(bytes), 0xd000, 0xd000);
  view.symbols = &symbol;
  view.symbol_count = 1;
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  entry = xair_cfg_find_node_start(cfg, 0xd000);
  assert(find_edge(cfg, entry, XAIR_EDGE_INDIRECT_CALL) != NULL);
  assert(find_edge(cfg, entry, XAIR_EDGE_CALL_RETURN) == NULL);
  assert(xair_cfg_call_site_count(cfg) == 1);
  site = xair_cfg_get_call_site(cfg, 0);
  assert(site != NULL && (site->flags & XAIR_CALL_SITE_NORETURN) != 0);
  assert(site->continuation == 0);
  assert(count_ir_opcode(xair_cfg_module(cfg), XAIR_OP_CALL) == 1);
  xair_cfg_destroy(cfg);
}

static void test_phase5_skip_ir_is_explicitly_opaque(void) {
  uint8_t bytes[] = {0x90, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_cfg *cfg = NULL;
  const xair_cfg_node *node;
  const xair_cfg_completeness *summary;
  init_view(&view, &segment, bytes, sizeof(bytes), 0xc000, 0xc000);
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  options.arch = view.arch;
  options.entry = view.entry;
  options.flags |= XAIR_CFG_BUILD_SKIP_IR;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build(builder, &cfg, NULL, NULL));
  node = xair_cfg_get_node(cfg, xair_cfg_find_node_start(cfg, view.entry));
  summary = xair_cfg_completeness_summary(cfg);
  assert(node != NULL && node->semantic_coverage == XAIR_CFG_SEMANTICS_OPAQUE);
  assert(node->opaque_instruction_count == node->instruction_count);
  assert(summary != NULL && !summary->complete && summary->nodes_opaque != 0);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_phase5_partial_result_and_memory_statistics_are_explicit(void) {
  uint8_t bytes[] = {0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_builder *builder = NULL;
  xair_cfg_options options;
  xair_cfg_stats stats;
  xair_analysis_result result;
  xair_diagnostic diagnostic;
  xair_cfg *cfg = NULL;
  const xair_cfg_completeness *summary;

  init_view(&view, &segment, bytes, sizeof(bytes), 0xcb00, 0xcb00);
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  options.arch = view.arch;
  options.entry = view.entry;
  options.flags |= XAIR_CFG_BUILD_SKIP_IR;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build_ex(builder, &cfg, &stats, &result, &diagnostic));
  assert(cfg != NULL);
  summary = xair_cfg_completeness_summary(cfg);
  assert(summary != NULL && !summary->complete);
  assert(result.state == XAIR_ANALYSIS_PARTIAL);
  assert(result.reason == XAIR_ERR_INCOMPLETE);
  assert(stats.final_blocks == xair_cfg_node_count(cfg));
  assert(stats.final_edges == xair_cfg_edge_count(cfg));
  assert(stats.exact_blocks + stats.partial_blocks + stats.opaque_blocks ==
         stats.final_blocks);
  assert(stats.memory_bytes >= sizeof(*cfg));
  assert(stats.peak_memory_bytes >= stats.memory_bytes);
  assert(stats.canceled_checks != 0);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_phase5_merged_provenance_keeps_reason_confidence(void) {
  uint8_t bytes[] = {0xc3};
  xair_binary_segment segment;
  xair_binary_symbol symbol;
  xair_binary_view view;
  xair_cfg_options options;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  const xair_function_evidence *evidence;
  size_t evidence_count = 0, i;
  int saw_user = 0, saw_symbol = 0;
  memset(&symbol, 0, sizeof(symbol));
  symbol.va = 0xca00;
  symbol.size = 1;
  symbol.flags = XAIR_BINARY_SYMBOL_FUNCTION;
  symbol.name = "plain_symbol";
  init_view(&view, &segment, bytes, sizeof(bytes), 0xca00, 0xca00);
  view.symbols = &symbol;
  view.symbol_count = 1;
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  options.arch = view.arch;
  options.entry = view.entry;
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_ROOT_METADATA;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_add_root(builder, view.entry));
  require_ok(xair_cfg_build(builder, &cfg, NULL, NULL));
  assert(xair_cfg_function_count(cfg) == 1);
  evidence = xair_cfg_function_evidence(cfg, 0, &evidence_count);
  assert(evidence != NULL && evidence_count >= 2);
  for (i = 0; i < evidence_count; ++i) {
    if (evidence[i].kind == XAIR_FUNCTION_EVIDENCE_USER_ROOT) {
      assert(evidence[i].confidence == XAIR_EDGE_EXACT);
      saw_user = 1;
    }
    if (evidence[i].kind == XAIR_FUNCTION_EVIDENCE_SYMBOL) {
      assert(evidence[i].confidence == XAIR_EDGE_SYMBOL);
      saw_symbol = 1;
    }
  }
  assert(saw_user && saw_symbol);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void require_decoder_result(xair_status status) {
  assert(status == XAIR_OK || status == XAIR_ERR_RANGE ||
         status == XAIR_ERR_UNSUPPORTED);
}

static void exercise_decoders(const uint8_t *bytes, size_t size,
                              xair_arch arch) {
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_decoded_inst inst;

  init_view(&view, &segment, (uint8_t *)bytes, size, 0x100000, 0x100000);
  view.arch = arch;
  memset(&inst, 0xa5, sizeof(inst));
  require_decoder_result(
      xair_cfg_decode_fast_x86(&view, arch, view.entry, &inst));
  memset(&inst, 0xa5, sizeof(inst));
  require_decoder_result(
      xair_cfg_decode_zydis_mini(&view, arch, view.entry, &inst));
}

static void test_decoder_property_matrix(void) {
  static const uint8_t legacy_prefixes[] = {
      0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65,
      0x66, 0x67, 0xf0, 0xf2, 0xf3};
  static const uint8_t vector_forms[][8] = {
      {0xc5, 0xf8, 0x77, 0xc3},
      {0xc4, 0xe1, 0x78, 0x77, 0xc3},
      {0x62, 0xf1, 0x7c, 0x08, 0x58, 0xc0, 0xc3},
      {0x0f, 0x38, 0xf0, 0xc0, 0xc3},
      {0x0f, 0x3a, 0x0f, 0xc0, 0x01, 0xc3}};
  static const size_t vector_sizes[] = {4, 5, 7, 5, 6};
  uint8_t bytes[16];
  unsigned arch_i, opcode, modrm, i;

  for (arch_i = 0; arch_i < 2; ++arch_i) {
    xair_arch arch = arch_i == 0 ? XAIR_ARCH_X86_32 : XAIR_ARCH_X86_64;
    for (opcode = 0; opcode <= 0xffu; ++opcode) {
      memset(bytes, 0, sizeof(bytes));
      bytes[0] = (uint8_t)opcode;
      bytes[1] = 0xc0;
      bytes[2] = 0x11;
      bytes[3] = 0x22;
      bytes[4] = 0x33;
      bytes[5] = 0x44;
      exercise_decoders(bytes, sizeof(bytes), arch);

      memset(bytes, 0, sizeof(bytes));
      bytes[0] = 0x0f;
      bytes[1] = (uint8_t)opcode;
      bytes[2] = 0xc0;
      exercise_decoders(bytes, sizeof(bytes), arch);
    }
    for (modrm = 0; modrm <= 0xffu; ++modrm) {
      static const uint8_t modrm_opcodes[] = {0x81, 0x83, 0x89, 0xff};
      for (i = 0; i < sizeof(modrm_opcodes); ++i) {
        memset(bytes, 0, sizeof(bytes));
        bytes[0] = modrm_opcodes[i];
        bytes[1] = (uint8_t)modrm;
        bytes[2] = 0x25;
        bytes[7] = 0x7f;
        exercise_decoders(bytes, sizeof(bytes), arch);
      }
    }
    for (i = 0; i < sizeof(legacy_prefixes); ++i) {
      memset(bytes, 0, sizeof(bytes));
      bytes[0] = legacy_prefixes[i];
      bytes[1] = 0x90;
      exercise_decoders(bytes, sizeof(bytes), arch);
    }
    if (arch == XAIR_ARCH_X86_64) {
      for (i = 0x40; i <= 0x4f; ++i) {
        memset(bytes, 0, sizeof(bytes));
        bytes[0] = (uint8_t)i;
        bytes[1] = 0xb8;
        exercise_decoders(bytes, sizeof(bytes), arch);
      }
    }
    for (i = 0; i < sizeof(vector_sizes) / sizeof(vector_sizes[0]); ++i) {
      size_t truncated;
      for (truncated = 0; truncated <= vector_sizes[i]; ++truncated)
        exercise_decoders(vector_forms[i], truncated, arch);
    }
  }
  assert(xair_cfg_decode_fast_x86(NULL, XAIR_ARCH_X86_64, 0, NULL) ==
         XAIR_ERR_BAD_ARG);
}

static void test_decoder_finalize_and_public_name_matrix(void) {
  xair_cfg_decoded_inst inst;
  unsigned arch_i, kind, memory_kind;

  for (arch_i = 0; arch_i < 2; ++arch_i) {
    xair_arch arch = arch_i == 0 ? XAIR_ARCH_X86_32 : XAIR_ARCH_X86_64;
    for (kind = XAIR_CFG_DECODE_NORMAL;
         kind <= XAIR_CFG_DECODE_UNSUPPORTED; ++kind) {
      for (memory_kind = XAIR_CFG_MEM_NONE;
           memory_kind <= XAIR_CFG_MEM_ABSOLUTE; ++memory_kind) {
        memset(&inst, 0, sizeof(inst));
        inst.kind = (xair_cfg_decode_kind)kind;
        inst.has_modrm = 1;
        inst.mem_kind = (uint8_t)memory_kind;
        inst.mem_is_reg = memory_kind == XAIR_CFG_MEM_REGISTER;
        inst.mem_rip_relative = memory_kind == XAIR_CFG_MEM_RIP_RELATIVE;
        inst.mem_base_none = memory_kind == XAIR_CFG_MEM_ABSOLUTE;
        inst.mem_has_index = memory_kind == XAIR_CFG_MEM_BASE_INDEX;
        xair_cfg_decoded_finalize(arch, &inst);
        assert(inst.mode_bits == (arch == XAIR_ARCH_X86_64 ? 64u : 32u));
      }
    }
  }
  xair_cfg_decoded_finalize(XAIR_ARCH_X86_64, NULL);
  for (kind = XAIR_EDGE_FALLTHROUGH; kind <= XAIR_EDGE_TAILCALL; ++kind)
    assert(strcmp(xair_cfg_edge_kind_name((xair_cfg_edge_kind)kind),
                  "unknown") != 0);
  assert(strcmp(xair_cfg_edge_kind_name((xair_cfg_edge_kind)99), "unknown") ==
         0);
  for (kind = XAIR_EDGE_EXACT; kind <= XAIR_EDGE_SPECULATIVE; ++kind)
    assert(strcmp(xair_cfg_edge_confidence_name((xair_edge_confidence)kind),
                  "unknown") != 0);
  assert(strcmp(xair_cfg_edge_confidence_name((xair_edge_confidence)99),
                "unknown") == 0);
  for (kind = XAIR_ABS_BOTTOM; kind <= XAIR_ABS_EXTERNAL; ++kind)
    assert(strcmp(xair_abs_kind_name((xair_abs_kind)kind), "unknown") != 0);
  assert(strcmp(xair_abs_kind_name((xair_abs_kind)99), "unknown") == 0);
  for (kind = XAIR_CFG_DECODER_AUTO; kind <= XAIR_CFG_DECODER_ZYDIS; ++kind)
    assert(strcmp(xair_cfg_decoder_backend_name((xair_cfg_decoder_backend)kind),
                  "unknown") != 0);
  assert(strcmp(xair_cfg_decoder_backend_name((xair_cfg_decoder_backend)99),
                "unknown") == 0);
  assert(strcmp(xair_cfg_profile_name((xair_cfg_profile)99), "unknown") == 0);
}

static void test_verify_adversarial_matrix(void) {
  xair_cfg cfg, base, node_base, edge_base;
  xair_cfg_node nodes[2], base_nodes[2], node_base_nodes[2], edge_base_nodes[2];
  xair_cfg_interval intervals[2], base_intervals[2], node_base_intervals[2],
      edge_base_intervals[2];
  xair_cfg_edge edges[2], base_edges[2], edge_base_edges[2];
  xair_error error;

  memset(&cfg, 0, sizeof(cfg));
  memset(nodes, 0, sizeof(nodes));
  memset(intervals, 0, sizeof(intervals));
  cfg.frozen = 1;
  cfg.nodes = nodes;
  cfg.node_count = 1;
  cfg.intervals = intervals;
  cfg.interval_count = 1;
  cfg.completeness.nodes_total = 1;
  cfg.completeness.nodes_exact = 1;
  cfg.completeness.complete = 1;
  nodes[0].start = 0x1000;
  nodes[0].end = 0x1001;
  nodes[0].ir_block = XAIR_INVALID_ID;
  nodes[0].semantic_coverage = XAIR_CFG_SEMANTICS_EXACT;
  intervals[0].start = nodes[0].start;
  intervals[0].end = nodes[0].end;
  intervals[0].node = 0;
  memset(&error, 0, sizeof(error));
  assert(xair_cfg_verify(&cfg, &error) == XAIR_OK);
  node_base = cfg;
  memcpy(node_base_nodes, nodes, sizeof(nodes));
  memcpy(node_base_intervals, intervals, sizeof(intervals));
  base = cfg;
  memcpy(base_nodes, nodes, sizeof(nodes));
  memcpy(base_intervals, intervals, sizeof(intervals));

#define RESET_NODE_CFG()                                                        \
  do {                                                                          \
    cfg = node_base;                                                            \
    memcpy(nodes, node_base_nodes, sizeof(nodes));                              \
    memcpy(intervals, node_base_intervals, sizeof(intervals));                  \
    memset(&error, 0, sizeof(error));                                           \
  } while (0)
#define VERIFY_FAIL() assert(xair_cfg_verify(&cfg, &error) == XAIR_ERR_VERIFY)

  assert(xair_cfg_verify(NULL, &error) == XAIR_ERR_BAD_ARG);
  RESET_NODE_CFG(); cfg.frozen = 0; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.nodes = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.edges = NULL; cfg.edge_count = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.intervals = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.call_sites = NULL; cfg.call_site_count = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); nodes[0].semantic_coverage = (xair_cfg_semantic_coverage)99; VERIFY_FAIL();
  RESET_NODE_CFG(); nodes[0].end = nodes[0].start; VERIFY_FAIL();
  RESET_NODE_CFG(); nodes[0].edge_offset = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); nodes[0].edge_count = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.interval_count = 0; VERIFY_FAIL();
  RESET_NODE_CFG(); intervals[0].node = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); intervals[0].start++; VERIFY_FAIL();
  RESET_NODE_CFG(); intervals[0].end++; VERIFY_FAIL();

  RESET_NODE_CFG();
  cfg.node_count = 2;
  cfg.interval_count = 2;
  cfg.completeness.nodes_total = 2;
  cfg.completeness.nodes_exact = 2;
  nodes[1] = nodes[0];
  nodes[1].start = 0x1001;
  nodes[1].end = 0x1002;
  intervals[1].start = nodes[1].start;
  intervals[1].end = nodes[1].end;
  intervals[1].node = 1;
  intervals[0].end = intervals[1].start + 1;
  VERIFY_FAIL();

  RESET_NODE_CFG();
  memset(edges, 0, sizeof(edges));
  edges[0].src = 0;
  edges[0].dst = XAIR_CFG_INVALID_ID;
  edges[0].kind = XAIR_EDGE_RETURN;
  edges[0].confidence = XAIR_EDGE_EXACT;
  cfg.edges = edges;
  cfg.edge_count = 1;
  cfg.completeness.edges_total = 1;
  nodes[0].edge_count = 1;
  assert(xair_cfg_verify(&cfg, &error) == XAIR_OK);
  edge_base = cfg;
  memcpy(edge_base_nodes, nodes, sizeof(nodes));
  memcpy(edge_base_intervals, intervals, sizeof(intervals));
  memcpy(edge_base_edges, edges, sizeof(edges));
  base = cfg;
  memcpy(base_nodes, nodes, sizeof(nodes));
  memcpy(base_intervals, intervals, sizeof(intervals));
  memcpy(base_edges, edges, sizeof(edges));
#define RESET_EDGE_CFG()                                                        \
  do {                                                                          \
    cfg = edge_base;                                                            \
    memcpy(nodes, edge_base_nodes, sizeof(nodes));                              \
    memcpy(intervals, edge_base_intervals, sizeof(intervals));                  \
    memcpy(edges, edge_base_edges, sizeof(edges));                              \
    memset(&error, 0, sizeof(error));                                           \
  } while (0)
  RESET_EDGE_CFG(); edges[0].src = 1; VERIFY_FAIL();
  RESET_EDGE_CFG(); edges[0].kind = (xair_cfg_edge_kind)99; VERIFY_FAIL();
  RESET_EDGE_CFG(); edges[0].confidence = (xair_edge_confidence)99; VERIFY_FAIL();
  RESET_EDGE_CFG(); edges[0].kind = XAIR_EDGE_JUMP; VERIFY_FAIL();
  RESET_EDGE_CFG(); edges[0].kind = XAIR_EDGE_INDIRECT_JUMP; edges[0].dst = 0; VERIFY_FAIL();
  RESET_EDGE_CFG(); edges[0].kind = XAIR_EDGE_CBRANCH_TRUE; edges[0].dst = 0;
  edges[0].raw_target = nodes[0].start; VERIFY_FAIL();
  RESET_EDGE_CFG(); edges[0].src = 0; nodes[0].edge_offset = 0;
  edges[0].src = 1; VERIFY_FAIL();

  RESET_NODE_CFG(); cfg.function_count = 1; cfg.functions = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.function_node_count = 1; cfg.function_nodes = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.function_call_edge_count = 1; cfg.function_call_edges = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.function_evidence_count = 1; cfg.function_evidence = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.function_chunk_count = 1; cfg.function_chunks = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.function_chunk_node_count = 1; cfg.function_chunk_nodes = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.indirect_count = 1; cfg.indirects = NULL; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.indirect_candidate_count = 1; cfg.indirect_candidates = NULL; VERIFY_FAIL();

  {
    xair_function function, function_base;
    xair_cfg_node_id function_nodes[1] = {0}, function_nodes_base[1] = {0};
    xair_function_chunk chunk, chunk_base;
    xair_cfg_node_id chunk_nodes[1] = {0}, chunk_nodes_base[1] = {0};
    RESET_NODE_CFG();
    memset(&function, 0, sizeof(function));
    memset(&chunk, 0, sizeof(chunk));
    function.entry = nodes[0].start;
    function.node_count = 1;
    function.confidence = XAIR_EDGE_EXACT;
    function.semantic_coverage = XAIR_CFG_SEMANTICS_EXACT;
    function.chunk_count = 1;
    chunk.first_node = 0;
    chunk.node_count = 1;
    chunk.start = nodes[0].start;
    chunk.end = nodes[0].end;
    cfg.functions = &function;
    cfg.function_count = 1;
    cfg.function_nodes = function_nodes;
    cfg.function_node_count = 1;
    cfg.function_chunks = &chunk;
    cfg.function_chunk_count = 1;
    cfg.function_chunk_nodes = chunk_nodes;
    cfg.function_chunk_node_count = 1;
    cfg.completeness.functions_total = 1;
    {
      xair_status verify_status = xair_cfg_verify(&cfg, &error);
      if (verify_status != XAIR_OK)
        fprintf(stderr, "function verifier fixture: %s\n", error.message);
      assert(verify_status == XAIR_OK);
    }
    base = cfg;
    memcpy(base_nodes, nodes, sizeof(nodes));
    memcpy(base_intervals, intervals, sizeof(intervals));
    function_base = function;
    chunk_base = chunk;
#define RESET_FUNCTION_CFG()                                                    \
    do {                                                                        \
      cfg = base;                                                               \
      memcpy(nodes, base_nodes, sizeof(nodes));                                 \
      memcpy(intervals, base_intervals, sizeof(intervals));                     \
      function = function_base;                                                 \
      chunk = chunk_base;                                                       \
      memcpy(function_nodes, function_nodes_base, sizeof(function_nodes));      \
      memcpy(chunk_nodes, chunk_nodes_base, sizeof(chunk_nodes));               \
      memset(&error, 0, sizeof(error));                                         \
    } while (0)
    RESET_FUNCTION_CFG(); function.node_count = 0; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.node_offset = 2; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.call_edge_offset = 1; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.confidence = (xair_edge_confidence)99; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.semantic_coverage = (xair_cfg_semantic_coverage)99; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.evidence_offset = 1; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.chunk_offset = 2; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function_nodes[0] = 1; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.entry++; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); chunk.node_count = 0; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); chunk.node_offset = 2; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); chunk.first_node = 1; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); chunk.start++; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); chunk.end++; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); chunk_nodes[0] = 1; VERIFY_FAIL();
    RESET_FUNCTION_CFG(); function.chunk_count = 0; VERIFY_FAIL();
#undef RESET_FUNCTION_CFG
  }

  {
    xair_function_evidence evidence;
    RESET_NODE_CFG();
    memset(&evidence, 0, sizeof(evidence));
    cfg.function_evidence = &evidence;
    cfg.function_evidence_count = 1;
    evidence.kind = (xair_function_evidence_kind)99;
    VERIFY_FAIL();
    evidence.kind = XAIR_FUNCTION_EVIDENCE_ENTRY_POINT;
    evidence.confidence = (xair_edge_confidence)99;
    VERIFY_FAIL();
  }

  {
    xair_indirect_resolution indirect, indirect_base;
    RESET_EDGE_CFG();
    edges[0].kind = XAIR_EDGE_INDIRECT_JUMP;
    edges[0].target_expr = XAIR_INVALID_ID;
    memset(&indirect, 0, sizeof(indirect));
    indirect.edge = 0;
    indirect.target_expr = XAIR_INVALID_ID;
    indirect.index_expr = XAIR_INVALID_ID;
    indirect.constraint_expr = XAIR_INVALID_ID;
    indirect.index_register = UINT8_MAX;
    cfg.indirects = &indirect;
    cfg.indirect_count = 1;
    cfg.completeness.unresolved_indirects = 1;
    cfg.completeness.complete = 0;
    {
      xair_status verify_status = xair_cfg_verify(&cfg, &error);
      if (verify_status != XAIR_OK)
        fprintf(stderr, "indirect verifier fixture: %s\n", error.message);
      assert(verify_status == XAIR_OK);
    }
    base = cfg;
    memcpy(base_nodes, nodes, sizeof(nodes));
    memcpy(base_intervals, intervals, sizeof(intervals));
    memcpy(base_edges, edges, sizeof(edges));
    indirect_base = indirect;
#define RESET_INDIRECT_CFG()                                                    \
    do {                                                                        \
      cfg = base;                                                               \
      memcpy(nodes, base_nodes, sizeof(nodes));                                 \
      memcpy(intervals, base_intervals, sizeof(intervals));                     \
      memcpy(edges, base_edges, sizeof(edges));                                 \
      indirect = indirect_base;                                                 \
      memset(&error, 0, sizeof(error));                                         \
    } while (0)
    RESET_INDIRECT_CFG(); indirect.edge = 1; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); edges[0].kind = XAIR_EDGE_RETURN; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.kind = (xair_indirect_kind)99; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.method = (xair_indirect_method)99; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.confidence = (xair_edge_confidence)99; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.abstract_target.kind = (xair_abs_kind)99; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.flags = UINT32_MAX; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.entry_width = 3; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.index_register = XAIR_X86_REG_COUNT; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.candidate_offset = 1; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.abstract_target.candidate_offset = 1; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.target_expr = 0; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.index_expr = 0; VERIFY_FAIL();
    RESET_INDIRECT_CFG(); indirect.constraint_expr = 0; VERIFY_FAIL();
#undef RESET_INDIRECT_CFG
  }

  RESET_NODE_CFG(); cfg.completeness.nodes_total = 0; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.nodes_exact = 0; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.nodes_partial = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.nodes_opaque = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.edges_total = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.functions_total = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.functions_partial = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.unresolved_indirects = 1; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.complete = 2; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.complete = 0; VERIFY_FAIL();
  RESET_NODE_CFG(); cfg.completeness.skipped_items = 1; VERIFY_FAIL();

#undef RESET_INDIRECT_CFG
#undef RESET_EDGE_CFG
#undef RESET_NODE_CFG
#undef VERIFY_FAIL
}

static uint32_t cfg_test_prng(uint32_t *state) {
  uint32_t value = *state;
  value ^= value << 13u;
  value ^= value >> 17u;
  value ^= value << 5u;
  *state = value;
  return value;
}

static void test_builder_deterministic_corpus(void) {
  uint8_t bytes[128];
  unsigned case_index;

  assert(xair_cfg_builder_create(NULL, NULL, NULL) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_add_root(NULL, 0) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_add_binary_roots(NULL, NULL) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_reserve_data_range(NULL, 0, 1) == XAIR_ERR_BAD_ARG);
  for (case_index = 0; case_index < 64; ++case_index) {
    xair_binary_segment segment;
    xair_binary_view view;
    xair_cfg_options options;
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_cfg_stats stats;
    xair_error error;
    uint32_t state = UINT32_C(0x9e3779b9) ^ case_index;
    size_t i;

    for (i = 0; i < sizeof(bytes); ++i)
      bytes[i] = (uint8_t)cfg_test_prng(&state);
    for (i = 0; i + 15u < sizeof(bytes); i += 16u) {
      switch ((case_index + (unsigned)(i / 16u)) % 7u) {
      case 0:
        bytes[i + 0u] = 0x55; bytes[i + 1u] = 0x48;
        bytes[i + 2u] = 0x89; bytes[i + 3u] = 0xe5;
        bytes[i + 4u] = 0x90; bytes[i + 5u] = 0xc3;
        break;
      case 1:
        bytes[i + 0u] = 0xe8; bytes[i + 1u] = 0x03;
        bytes[i + 2u] = bytes[i + 3u] = bytes[i + 4u] = 0;
        bytes[i + 5u] = 0x75; bytes[i + 6u] = 0x02;
        bytes[i + 7u] = 0xc3; bytes[i + 10u] = 0xc3;
        break;
      case 2:
        bytes[i + 0u] = 0xff; bytes[i + 1u] = 0x25;
        memset(bytes + i + 2u, 0, 4u);
        put_le64(bytes, i + 6u, 0x100000u + i + 15u);
        bytes[i + 14u] = 0xc3;
        break;
      case 3:
        bytes[i + 0u] = 0x48; bytes[i + 1u] = 0xb8;
        put_le64(bytes, i + 2u, 0x100000u + i + 15u);
        bytes[i + 10u] = 0xff; bytes[i + 11u] = 0xe0;
        bytes[i + 15u] = 0xc3;
        break;
      case 4:
        bytes[i + 0u] = 0xf3; bytes[i + 1u] = 0x0f;
        bytes[i + 2u] = 0x1e; bytes[i + 3u] = 0xfa;
        bytes[i + 4u] = 0x55; bytes[i + 5u] = 0x48;
        bytes[i + 6u] = 0x89; bytes[i + 7u] = 0xe5;
        bytes[i + 8u] = 0xc3;
        break;
      case 5:
        bytes[i + 0u] = 0x31; bytes[i + 1u] = 0xc0;
        bytes[i + 2u] = 0x83; bytes[i + 3u] = 0xf8;
        bytes[i + 4u] = 0x04; bytes[i + 5u] = 0x73;
        bytes[i + 6u] = 0x03; bytes[i + 7u] = 0xeb;
        bytes[i + 8u] = 0xf7; bytes[i + 10u] = 0xc3;
        break;
      default:
        bytes[i + 0u] = 0xc5; bytes[i + 1u] = 0xf8;
        bytes[i + 2u] = 0x77; bytes[i + 3u] = 0xcc;
        bytes[i + 4u] = 0xc3;
        break;
      }
    }
    init_view(&view, &segment, bytes, sizeof(bytes), 0x100000, 0x100000);
    view.format = (case_index & 1u) != 0 ? XAIR_BINARY_FORMAT_PE
                                        : XAIR_BINARY_FORMAT_ELF;
    view.arch = (case_index & 2u) != 0 ? XAIR_ARCH_X86_32
                                      : XAIR_ARCH_X86_64;
    xair_cfg_options_init(
        &options, (xair_cfg_profile)(XAIR_CFG_PROFILE_FAST + case_index % 3u));
    options.arch = view.arch;
    options.entry = view.entry;
    options.max_blocks = 256;
    options.max_block_bytes = 16u + case_index % 49u;
    options.max_roots = 64;
    options.max_indirect_candidates_per_edge = 8;
    options.max_indirect_candidate_edges = 64;
    options.decoder = (xair_cfg_decoder_backend)(
        XAIR_CFG_DECODER_FAST_X86 + case_index % 3u);
    if ((case_index & 3u) == 0)
      options.flags = XAIR_CFG_BUILD_BINARY_WIDE_FULL;
    else if ((case_index & 3u) == 1)
      options.flags = XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_SKIP_IR;
    memset(&error, 0, sizeof(error));
    memset(&stats, 0, sizeof(stats));
    if (xair_cfg_builder_create(&view, &options, &builder) != XAIR_OK) {
      xair_cfg_builder_destroy(builder);
      continue;
    }
    for (i = 0; i < sizeof(bytes); i += 8u)
      (void)xair_cfg_add_root(builder, view.entry + i);
    (void)xair_cfg_add_root(builder, view.entry - 1u);
    (void)xair_cfg_add_root(builder, view.entry + sizeof(bytes));
    (void)xair_cfg_add_binary_roots(builder, &error);
    (void)xair_cfg_reserve_data_range(builder, view.entry + 24u, 8u);
    (void)xair_cfg_reserve_data_range(builder, view.entry + 28u, 12u);
    (void)xair_cfg_reserve_data_range(builder, UINT64_MAX - 1u, 8u);
    if (xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK &&
        cfg != NULL) {
      xair_blob json = {0};
      size_t node_count = xair_cfg_node_count(cfg);
      size_t function_count = xair_cfg_function_count(cfg);
      assert(xair_cfg_verify(cfg, &error) == XAIR_OK);
      for (i = 0; i < node_count; ++i) {
        const xair_cfg_node *node = xair_cfg_get_node(cfg, (xair_cfg_node_id)i);
        size_t edge_count = 0;
        assert(node != NULL);
        (void)xair_cfg_find_node_start(cfg, node->start);
        (void)xair_cfg_find_node_containing(cfg, node->start);
        (void)xair_cfg_node_edges(cfg, (xair_cfg_node_id)i, &edge_count);
      }
      assert(xair_cfg_get_node(cfg, XAIR_CFG_INVALID_ID) == NULL);
      assert(xair_cfg_get_edge(cfg, XAIR_CFG_INVALID_ID) == NULL);
      for (i = 0; i < function_count && i < 8u; ++i) {
        xair_cfg_function_analysis *analysis = NULL;
        if (xair_cfg_analyze_function(cfg, (xair_function_id)i, &analysis) ==
            XAIR_OK) {
          size_t node;
          const xair_cfg_node_id *ignored_nodes = NULL;
          const xair_cfg_node_pair *ignored_edges = NULL;
          const xair_cfg_loop *ignored_loops = NULL;
          const xair_cfg_sese_region *ignored_regions = NULL;
          (void)xair_cfg_analysis_reverse_postorder(analysis, &ignored_nodes);
          (void)xair_cfg_analysis_back_edges(analysis, &ignored_edges);
          (void)xair_cfg_analysis_loops(analysis, &ignored_loops,
                                        &ignored_nodes);
          (void)xair_cfg_analysis_sese_regions(analysis, &ignored_regions);
          for (node = 0; node < node_count; ++node) {
            (void)xair_cfg_analysis_is_reachable(
                analysis, (xair_cfg_node_id)node);
            (void)xair_cfg_analysis_immediate_dominator(
                analysis, (xair_cfg_node_id)node);
            (void)xair_cfg_analysis_immediate_postdominator(
                analysis, (xair_cfg_node_id)node);
            (void)xair_cfg_analysis_dominance_frontier(
                analysis, (xair_cfg_node_id)node, &ignored_nodes);
            (void)xair_cfg_analysis_control_dependents(
                analysis, (xair_cfg_node_id)node, &ignored_nodes);
            (void)xair_cfg_analysis_scc_for_node(
                analysis, (xair_cfg_node_id)node);
          }
          xair_cfg_function_analysis_destroy(analysis);
        }
      }
      require_ok(xair_cfg_serialize_json(cfg, &json));
      xair_blob_destroy(&json);
    }
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
  }
}

static void test_public_accessor_and_analysis_error_matrix(void) {
  uint8_t bytes[] = {0x75, 0x04, 0x90, 0xeb, 0x04,
                     0xcc, 0x90, 0xeb, 0x00, 0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg_function_analysis *analysis = NULL;
  xair_analysis_options options;
  xair_function saved_function;
  xair_function_chunk saved_chunk;
  const xair_cfg_node_id *nodes = (const xair_cfg_node_id *)1;
  const xair_cfg_node_pair *pairs = (const xair_cfg_node_pair *)1;
  const xair_cfg_loop *loops = (const xair_cfg_loop *)1;
  const xair_cfg_sese_region *regions = (const xair_cfg_sese_region *)1;
  size_t count = 99;
  xair_cfg_node_id entry;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x110000, 0x110000);
  cfg = build_default_from_roots(&view, NULL, 0, &stats);
  assert(cfg != NULL && cfg->function_count != 0 && cfg->function_chunk_count != 0);
  entry = xair_cfg_find_node_start(cfg, view.entry);

  assert(xair_cfg_get_node(NULL, 0) == NULL);
  assert(xair_cfg_get_edge(NULL, 0) == NULL);
  assert(xair_cfg_get_function(NULL, 0) == NULL);
  assert(xair_cfg_node_edges(NULL, 0, &count) == NULL && count == 0);
  assert(xair_cfg_node_edges(cfg, XAIR_CFG_INVALID_ID, &count) == NULL &&
         count == 0);
  assert(xair_cfg_function_nodes(NULL, 0, &count) == NULL && count == 0);
  assert(xair_cfg_function_nodes(cfg, XAIR_CFG_INVALID_ID, &count) == NULL &&
         count == 0);
  assert(xair_cfg_function_call_edges(NULL, 0, &count) == NULL && count == 0);
  assert(xair_cfg_function_call_edges(cfg, XAIR_CFG_INVALID_ID, &count) == NULL &&
         count == 0);
  assert(xair_cfg_function_evidence(NULL, 0, &count) == NULL && count == 0);
  assert(xair_cfg_function_evidence(cfg, XAIR_CFG_INVALID_ID, &count) == NULL &&
         count == 0);
  assert(xair_cfg_function_chunks(NULL, 0, &count) == NULL && count == 0);
  assert(xair_cfg_function_chunks(cfg, XAIR_CFG_INVALID_ID, &count) == NULL &&
         count == 0);
  assert(xair_cfg_function_chunk_nodes(NULL, 0, 0, &count) == NULL &&
         count == 0);
  assert(xair_cfg_function_chunk_nodes(cfg, 0, SIZE_MAX, &count) == NULL &&
         count == 0);
  assert(xair_cfg_node_function_owners(NULL, 0, NULL, 0) == 0);
  assert(xair_cfg_node_function_owners(cfg, XAIR_CFG_INVALID_ID, NULL, 0) == 0);
  assert(xair_cfg_node_function_owners(cfg, entry, NULL, 0) != 0);
  (void)xair_cfg_function_nodes(cfg, 0, NULL);
  (void)xair_cfg_function_call_edges(cfg, 0, NULL);
  (void)xair_cfg_function_evidence(cfg, 0, NULL);
  (void)xair_cfg_function_chunks(cfg, 0, NULL);
  (void)xair_cfg_function_chunk_nodes(cfg, 0, 0, NULL);

  saved_function = cfg->functions[0];
#define CHECK_BAD_FUNCTION_RANGE(field, total)                                 \
  do {                                                                         \
    cfg->functions[0] = saved_function;                                        \
    cfg->functions[0].field = (uint32_t)(cfg->total + 1u);                    \
  } while (0)
  CHECK_BAD_FUNCTION_RANGE(node_offset, function_node_count);
  assert(xair_cfg_function_nodes(cfg, 0, &count) == NULL && count == 0);
  cfg->functions[0] = saved_function;
  cfg->functions[0].node_count = (uint32_t)(cfg->function_node_count + 1u);
  assert(xair_cfg_function_nodes(cfg, 0, &count) == NULL && count == 0);
  CHECK_BAD_FUNCTION_RANGE(call_edge_offset, function_call_edge_count);
  assert(xair_cfg_function_call_edges(cfg, 0, &count) == NULL && count == 0);
  cfg->functions[0] = saved_function;
  cfg->functions[0].call_edge_count =
      (uint32_t)(cfg->function_call_edge_count + 1u);
  assert(xair_cfg_function_call_edges(cfg, 0, &count) == NULL && count == 0);
  CHECK_BAD_FUNCTION_RANGE(evidence_offset, function_evidence_count);
  assert(xair_cfg_function_evidence(cfg, 0, &count) == NULL && count == 0);
  cfg->functions[0] = saved_function;
  cfg->functions[0].evidence_count =
      (uint16_t)(cfg->function_evidence_count + 1u);
  assert(xair_cfg_function_evidence(cfg, 0, &count) == NULL && count == 0);
  CHECK_BAD_FUNCTION_RANGE(chunk_offset, function_chunk_count);
  assert(xair_cfg_function_chunks(cfg, 0, &count) == NULL && count == 0);
  cfg->functions[0] = saved_function;
  cfg->functions[0].chunk_count =
      (uint16_t)(cfg->function_chunk_count + 1u);
  assert(xair_cfg_function_chunks(cfg, 0, &count) == NULL && count == 0);
#undef CHECK_BAD_FUNCTION_RANGE
  cfg->functions[0] = saved_function;
  saved_chunk = cfg->function_chunks[saved_function.chunk_offset];
  cfg->function_chunks[saved_function.chunk_offset].node_offset =
      (uint32_t)(cfg->function_chunk_node_count + 1u);
  assert(xair_cfg_function_chunk_nodes(cfg, 0, 0, &count) == NULL && count == 0);
  cfg->function_chunks[saved_function.chunk_offset] = saved_chunk;
  cfg->function_chunks[saved_function.chunk_offset].node_count =
      (uint32_t)(cfg->function_chunk_node_count + 1u);
  assert(xair_cfg_function_chunk_nodes(cfg, 0, 0, &count) == NULL && count == 0);
  cfg->function_chunks[saved_function.chunk_offset] = saved_chunk;

  assert(xair_cfg_analyze_function_ex(NULL, 0, NULL, &analysis) ==
         XAIR_ERR_BAD_ARG);
  assert(xair_cfg_analyze_function_ex(cfg, 0, NULL, NULL) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_analyze_function_ex(cfg, XAIR_CFG_INVALID_ID, NULL,
                                      &analysis) == XAIR_ERR_BAD_ARG);
  xair_analysis_options_init(&options);
  options.max_edges = 1;
  assert(xair_cfg_analyze_function_ex(cfg, 0, &options, &analysis) ==
         XAIR_ERR_RESOURCE_LIMIT);
  assert(analysis == NULL);
  require_ok(xair_cfg_analyze_function_ex(cfg, 0, NULL, &analysis));
  assert(analysis != NULL);
  assert(xair_cfg_analysis_reverse_postorder(NULL, &nodes) == 0 && nodes == NULL);
  assert(xair_cfg_analysis_reverse_postorder(analysis, NULL) != 0);
  assert(!xair_cfg_analysis_is_reachable(NULL, entry));
  assert(!xair_cfg_analysis_is_reachable(analysis, XAIR_CFG_INVALID_ID));
  assert(xair_cfg_analysis_immediate_dominator(NULL, entry) ==
         XAIR_CFG_INVALID_ID);
  assert(xair_cfg_analysis_immediate_dominator(analysis, entry) ==
         XAIR_CFG_INVALID_ID);
  assert(xair_cfg_analysis_immediate_dominator(analysis, XAIR_CFG_INVALID_ID) ==
         XAIR_CFG_INVALID_ID);
  assert(xair_cfg_analysis_immediate_postdominator(NULL, entry) ==
         XAIR_CFG_INVALID_ID);
  assert(xair_cfg_analysis_immediate_postdominator(
             analysis, XAIR_CFG_INVALID_ID) == XAIR_CFG_INVALID_ID);
  assert(!xair_cfg_analysis_dominates(NULL, entry, entry));
  assert(!xair_cfg_analysis_dominates(analysis, XAIR_CFG_INVALID_ID, entry));
  assert(!xair_cfg_analysis_dominates(analysis, entry, XAIR_CFG_INVALID_ID));
  assert(!xair_cfg_analysis_postdominates(NULL, entry, entry));
  assert(!xair_cfg_analysis_postdominates(analysis, XAIR_CFG_INVALID_ID, entry));
  assert(!xair_cfg_analysis_postdominates(analysis, entry,
                                          XAIR_CFG_INVALID_ID));
  nodes = (const xair_cfg_node_id *)1;
  assert(xair_cfg_analysis_dominance_frontier(NULL, entry, &nodes) == 0 &&
         nodes == NULL);
  assert(xair_cfg_analysis_dominance_frontier(
             analysis, XAIR_CFG_INVALID_ID, &nodes) == 0 && nodes == NULL);
  (void)xair_cfg_analysis_dominance_frontier(analysis, entry, NULL);
  nodes = (const xair_cfg_node_id *)1;
  assert(xair_cfg_analysis_control_dependents(NULL, entry, &nodes) == 0 &&
         nodes == NULL);
  assert(xair_cfg_analysis_control_dependents(
             analysis, XAIR_CFG_INVALID_ID, &nodes) == 0 && nodes == NULL);
  (void)xair_cfg_analysis_control_dependents(analysis, entry, NULL);
  pairs = (const xair_cfg_node_pair *)1;
  assert(xair_cfg_analysis_back_edges(NULL, &pairs) == 0 && pairs == NULL);
  assert(xair_cfg_analysis_back_edges(analysis, NULL) == 0);
  loops = (const xair_cfg_loop *)1;
  nodes = (const xair_cfg_node_id *)1;
  assert(xair_cfg_analysis_loops(NULL, &loops, &nodes) == 0 && loops == NULL &&
         nodes == NULL);
  assert(xair_cfg_analysis_loops(analysis, NULL, NULL) == 0);
  assert(xair_cfg_analysis_scc_count(NULL) == 0);
  assert(xair_cfg_analysis_scc_for_node(NULL, entry) == UINT32_MAX);
  assert(xair_cfg_analysis_scc_for_node(analysis, XAIR_CFG_INVALID_ID) ==
         UINT32_MAX);
  assert(!xair_cfg_analysis_is_irreducible(NULL));
  regions = (const xair_cfg_sese_region *)1;
  assert(xair_cfg_analysis_sese_regions(NULL, &regions) == 0 && regions == NULL);
  (void)xair_cfg_analysis_sese_regions(analysis, NULL);
  xair_cfg_function_analysis_destroy(analysis);
  xair_cfg_function_analysis_destroy(NULL);
  {
    xair_binary_view invalid_view;
    xair_binary_segment invalid_segment;
    uint64_t fingerprint = 0;
    xair_blob json = {0};
    memset(&invalid_view, 0, sizeof(invalid_view));
    memset(&invalid_segment, 0, sizeof(invalid_segment));
    assert(xair_cfg_binary_view_hash(NULL) == 0);
    invalid_view.segment_count = 1;
    assert(xair_cfg_binary_view_hash(&invalid_view) == 0);
    invalid_view.segment_count = 0;
    invalid_view.symbol_count = 1;
    assert(xair_cfg_binary_view_hash(&invalid_view) == 0);
    invalid_view.symbol_count = 0;
    invalid_view.metadata_count = 1;
    assert(xair_cfg_binary_view_hash(&invalid_view) == 0);
    invalid_view.metadata_count = 0;
    invalid_view.segments = &invalid_segment;
    invalid_view.segment_count = 1;
    invalid_segment.file_size = 1;
    assert(xair_cfg_binary_view_hash(&invalid_view) == 0);
    assert(xair_cfg_fingerprint(NULL, &fingerprint) == XAIR_ERR_BAD_ARG);
    assert(xair_cfg_fingerprint(cfg, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_cfg_serialize_json(NULL, &json) == XAIR_ERR_BAD_ARG);
    assert(xair_cfg_serialize_json(cfg, NULL) == XAIR_ERR_BAD_ARG);
    assert(xair_cfg_indirect_count(NULL) == 0);
    assert(xair_cfg_get_indirect(NULL, 0) == NULL);
    assert(xair_cfg_get_call_site(NULL, 0) == NULL);
    assert(xair_cfg_completeness_summary(NULL) == NULL);
    assert(xair_cfg_binary_hash(NULL) == 0);
    assert(xair_cfg_options_fingerprint(NULL) == 0);
  }
  xair_cfg_destroy(cfg);
}

static uint32_t cfg_test_get_le32(const uint8_t *bytes, size_t offset) {
  return (uint32_t)bytes[offset] |
         ((uint32_t)bytes[offset + 1u] << 8u) |
         ((uint32_t)bytes[offset + 2u] << 16u) |
         ((uint32_t)bytes[offset + 3u] << 24u);
}

static void cfg_test_cache_reject_u32(xair_blob *cache, size_t offset,
                                      uint32_t replacement,
                                      uint64_t binary_hash,
                                      uint64_t options_hash) {
  uint32_t saved = cfg_test_get_le32(cache->data, offset);
  xair_cfg *copy = NULL;
  xair_error error;
  assert(offset + 4u <= cache->size);
  put_le32(cache->data, offset, replacement);
  memset(&error, 0, sizeof(error));
  assert(xair_cfg_deserialize(cache->data, cache->size, binary_hash,
                              options_hash, &copy, &error) != XAIR_OK);
  assert(copy == NULL);
  put_le32(cache->data, offset, saved);
}

static void cfg_test_cache_reject_u64(xair_blob *cache, size_t offset,
                                      uint64_t replacement,
                                      uint64_t binary_hash,
                                      uint64_t options_hash) {
  uint8_t saved[8];
  xair_cfg *copy = NULL;
  xair_error error;
  assert(offset + sizeof(saved) <= cache->size);
  memcpy(saved, cache->data + offset, sizeof(saved));
  put_le64(cache->data, offset, replacement);
  memset(&error, 0, sizeof(error));
  assert(xair_cfg_deserialize(cache->data, cache->size, binary_hash,
                              options_hash, &copy, &error) != XAIR_OK);
  assert(copy == NULL);
  memcpy(cache->data + offset, saved, sizeof(saved));
}

static void test_cache_roundtrip_all_cfg_tables(void) {
  uint8_t bytes[0x180];
  uint64_t roots[3];
  xair_binary_segment segment;
  xair_binary_symbol import_symbol;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  xair_cfg *copy = NULL;
  xair_blob cache = {0};
  xair_error error;
  xair_cfg_cache_options limits;
  uint64_t binary_hash;
  uint64_t options_hash;
  size_t truncated;
  size_t node_offset, edge_offset, function_offset, function_nodes_offset;
  size_t function_edges_offset, evidence_offset, chunk_offset;
  size_t chunk_nodes_offset, call_offset, indirect_offset, candidates_offset;
  size_t module_size_offset, cursor, i;

  memset(bytes, 0xcc, sizeof(bytes));
  memset(&import_symbol, 0, sizeof(import_symbol));
  /* Direct call plus continuation. */
  bytes[0x00] = 0xe8;
  put_le32(bytes, 0x01, 0xfbu);
  bytes[0x05] = 0xc3;
  bytes[0x100] = 0xc3;
  /* Absolute indexed pointer-table jump with two candidates. */
  bytes[0x20] = 0xff;
  bytes[0x21] = 0x24;
  bytes[0x22] = 0xc5;
  put_le32(bytes, 0x23, 0x120080u);
  put_le64(bytes, 0x80, 0x120120u);
  put_le64(bytes, 0x88, 0x120130u);
  put_le64(bytes, 0x90, 0);
  bytes[0x120] = 0xc3;
  bytes[0x130] = 0xc3;
  /* Imported indirect call, named so both serialized strings are nonempty. */
  bytes[0x40] = 0xff;
  bytes[0x41] = 0x15;
  put_le32(bytes, 0x42, 0x5au);
  bytes[0x46] = 0xc3;
  import_symbol.va = 0x1200a0;
  import_symbol.size = 8;
  import_symbol.flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  import_symbol.name = "cache_target";
  import_symbol.library = "cache_library";

  init_view(&view, &segment, bytes, sizeof(bytes), 0x120000, 0x120000);
  view.symbols = &import_symbol;
  view.symbol_count = 1;
  roots[0] = 0x120000;
  roots[1] = 0x120020;
  roots[2] = 0x120040;
  cfg = build_default_from_roots(&view, roots, 3, &stats);
  assert(cfg != NULL && cfg->node_count != 0 && cfg->edge_count != 0);
  assert(cfg->function_count != 0 && cfg->function_node_count != 0);
  assert(cfg->function_call_edge_count != 0);
  assert(cfg->function_evidence_count != 0 && cfg->function_chunk_count != 0);
  assert(cfg->function_chunk_node_count != 0 && cfg->call_site_count != 0);
  assert(cfg->indirect_count != 0 && cfg->indirect_candidate_count != 0);
  require_ok(xair_cfg_serialize(cfg, &cache));
  binary_hash = xair_cfg_binary_view_hash(&view);
  options_hash = xair_cfg_options_fingerprint(cfg);
  cursor = 152u;
  node_offset = cursor;
  cursor += cfg->node_count * 48u;
  edge_offset = cursor;
  cursor += cfg->edge_count * 32u;
  function_offset = cursor;
  for (i = 0; i < cfg->function_count; ++i) {
    uint32_t string_size = cfg_test_get_le32(cache.data, cursor + 48u);
    cursor += 52u + (string_size == UINT32_MAX ? 0u : string_size);
  }
  function_nodes_offset = cursor;
  cursor += cfg->function_node_count * 4u;
  function_edges_offset = cursor;
  cursor += cfg->function_call_edge_count * 4u;
  evidence_offset = cursor;
  cursor += cfg->function_evidence_count * 20u;
  chunk_offset = cursor;
  cursor += cfg->function_chunk_count * 28u;
  chunk_nodes_offset = cursor;
  cursor += cfg->function_chunk_node_count * 4u;
  call_offset = cursor;
  for (i = 0; i < cfg->call_site_count; ++i) {
    uint32_t module_size = cfg_test_get_le32(cache.data, cursor + 53u);
    size_t module_bytes = module_size == UINT32_MAX ? 0u : module_size;
    uint32_t name_size =
        cfg_test_get_le32(cache.data, cursor + 57u + module_bytes);
    size_t name_bytes = name_size == UINT32_MAX ? 0u : name_size;
    cursor += 65u + module_bytes + name_bytes;
  }
  indirect_offset = cursor;
  cursor += cfg->indirect_count * 118u;
  candidates_offset = cursor;
  cursor += cfg->indirect_candidate_count * 8u;
  module_size_offset = cursor;
  assert(module_size_offset + 8u <= cache.size);
  memset(&error, 0, sizeof(error));
  require_ok(xair_cfg_deserialize(cache.data, cache.size, binary_hash,
                                  options_hash, &copy, &error));
  assert(copy != NULL && copy->node_count == cfg->node_count);
  assert(copy->call_site_count == cfg->call_site_count);
  assert(copy->indirect_count == cfg->indirect_count);
  assert(copy->indirect_candidate_count == cfg->indirect_candidate_count);
  assert(copy->call_sites[1].import_name != NULL ||
         copy->call_sites[0].import_name != NULL);
  assert(xair_cfg_verify(copy, &error) == XAIR_OK);
  xair_cfg_destroy(copy);
  copy = NULL;
  /* Corrupt every structured enum and cross-table span family. */
  cfg_test_cache_reject_u32(&cache, node_offset + 32u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, node_offset + 20u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, edge_offset + 8u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, edge_offset + 12u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, edge_offset, UINT32_MAX, binary_hash,
                            options_hash);
  cfg_test_cache_reject_u32(&cache, edge_offset + 4u, UINT32_MAX - 1u,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_offset + 28u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_offset + 44u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_offset + 8u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_offset + 16u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_offset + 32u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_offset + 36u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_nodes_offset, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, function_edges_offset, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, evidence_offset, UINT32_MAX, binary_hash,
                            options_hash);
  cfg_test_cache_reject_u32(&cache, evidence_offset + 4u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, chunk_offset, UINT32_MAX, binary_hash,
                            options_hash);
  cfg_test_cache_reject_u64(&cache, chunk_offset + 12u, UINT64_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, chunk_offset + 4u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, chunk_nodes_offset, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, call_offset, UINT32_MAX, binary_hash,
                            options_hash);
  cfg_test_cache_reject_u32(&cache, call_offset + 4u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, call_offset + 12u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, call_offset + 16u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, call_offset + 40u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, indirect_offset, UINT32_MAX, binary_hash,
                            options_hash);
  cfg_test_cache_reject_u32(&cache, indirect_offset + 8u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, indirect_offset + 44u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, indirect_offset + 52u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, indirect_offset + 56u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u32(&cache, indirect_offset + 60u, UINT32_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u64(&cache, candidates_offset, UINT64_MAX,
                            binary_hash, options_hash);
  cfg_test_cache_reject_u64(&cache, module_size_offset, UINT64_MAX,
                            binary_hash, options_hash);
  for (i = 0; i < 11u; ++i)
    cfg_test_cache_reject_u32(&cache, 32u + i * 4u, UINT32_MAX, binary_hash,
                              options_hash);
  /* Every structured read site must reject a cache ending at that byte. */
  for (truncated = 0; truncated < cache.size; ++truncated) {
    assert(xair_cfg_deserialize(cache.data, truncated, binary_hash,
                                options_hash, &copy, &error) != XAIR_OK);
    assert(copy == NULL);
  }
#define CHECK_FULL_CACHE_LIMIT(field, value)                                   \
  do {                                                                         \
    xair_cfg_cache_options_init(&limits);                                      \
    limits.field = (value);                                                    \
    assert(xair_cfg_deserialize_ex(cache.data, cache.size, binary_hash,        \
                                   options_hash, &limits, &copy, &error) ==    \
           XAIR_ERR_RESOURCE_LIMIT);                                           \
    assert(copy == NULL);                                                      \
  } while (0)
  CHECK_FULL_CACHE_LIMIT(max_nodes, (uint32_t)(cfg->node_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_edges, (uint32_t)(cfg->edge_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_functions, (uint32_t)(cfg->function_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_function_nodes,
                         (uint32_t)(cfg->function_node_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_function_call_edges,
                         (uint32_t)(cfg->function_call_edge_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_function_evidence,
                         (uint32_t)(cfg->function_evidence_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_function_chunks,
                         (uint32_t)(cfg->function_chunk_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_function_chunk_nodes,
                         (uint32_t)(cfg->function_chunk_node_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_call_sites,
                         (uint32_t)(cfg->call_site_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_indirects,
                         (uint32_t)(cfg->indirect_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_indirect_candidates,
                         (uint32_t)(cfg->indirect_candidate_count - 1u));
  CHECK_FULL_CACHE_LIMIT(max_module_bytes, 0u);
#undef CHECK_FULL_CACHE_LIMIT
  for (i = 0; i < 16384u; ++i) {
    xair_status limited_status;
    xair_cfg_cache_options_init(&limits);
    limits.max_memory = i;
    limited_status = xair_cfg_deserialize_ex(
        cache.data, cache.size, binary_hash, options_hash, &limits, &copy,
        &error);
    assert(limited_status == XAIR_ERR_RESOURCE_LIMIT ||
           limited_status == XAIR_OK);
    xair_cfg_destroy(copy);
    copy = NULL;
  }
  xair_cfg_cache_options_init(&limits);
  limits.max_string_bytes = 0;
  assert(xair_cfg_deserialize_ex(cache.data, cache.size, binary_hash,
                                 options_hash, &limits, &copy, &error) !=
         XAIR_OK);
  assert(copy == NULL);
#if defined(XAIR_CFG_TEST_HOOK_CONTROL)
  for (i = 0; i < 32u; ++i) {
    xair_blob fault_blob = {0};
    xair_status fault_status;
    xair_cfg_test_fail_allocation(i);
    fault_status = xair_cfg_serialize(cfg, &fault_blob);
    xair_cfg_test_disable_allocation_failure();
    assert(fault_status == XAIR_OK || fault_status == XAIR_ERR_OOM ||
           fault_status == XAIR_ERR_VERIFY);
    xair_blob_destroy(&fault_blob);
  }
  for (i = 0; i < 32u; ++i) {
    xair_blob fault_blob = {0};
    xair_status fault_status;
    xair_cfg_test_fail_allocation(i);
    fault_status = xair_cfg_serialize_json(cfg, &fault_blob);
    xair_cfg_test_disable_allocation_failure();
    assert(fault_status == XAIR_OK || fault_status == XAIR_ERR_OOM);
    xair_blob_destroy(&fault_blob);
  }
  for (i = 0; i < 32u; ++i) {
    xair_status fault_status;
    copy = NULL;
    xair_cfg_test_fail_allocation(i);
    fault_status = xair_cfg_deserialize(cache.data, cache.size, binary_hash,
                                        options_hash, &copy, &error);
    xair_cfg_test_disable_allocation_failure();
    assert(fault_status == XAIR_OK || fault_status == XAIR_ERR_OOM ||
           fault_status == XAIR_ERR_VERIFY);
    xair_cfg_destroy(copy);
  }
#endif
  assert(xair_cfg_serialize(NULL, &cache) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_serialize(cfg, NULL) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_deserialize(NULL, cache.size, binary_hash, options_hash,
                              &copy, &error) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_deserialize(cache.data, cache.size, binary_hash, options_hash,
                              NULL, &error) == XAIR_ERR_BAD_ARG);
  xair_blob_destroy(&cache);
  xair_cfg_destroy(cfg);
  {
    xair_cfg empty_cfg;
    xair_cfg *empty_copy = NULL;
    xair_blob empty_cache = {0};
    memset(&empty_cfg, 0, sizeof(empty_cfg));
    empty_cfg.frozen = 1;
    empty_cfg.completeness.complete = 1;
    require_ok(xair_cfg_fingerprint(&empty_cfg, &empty_cfg.fingerprint));
    require_ok(xair_cfg_serialize(&empty_cfg, &empty_cache));
    require_ok(xair_cfg_deserialize(empty_cache.data, empty_cache.size, 0, 0,
                                    &empty_copy, &error));
    assert(empty_copy != NULL && empty_copy->node_count == 0);
    xair_cfg_destroy(empty_copy);
    xair_blob_destroy(&empty_cache);
  }
}

static void test_cfg_builder_fuzzed_cache_string_failure_no_leak(void) {
  static const uint8_t artifact[] = {
      0x38, 0x31, 0xff, 0x11, 0xad, 0xad, 0x40, 0xad,
      0xad, 0xad, 0xad, 0xad, 0xad, 0xad, 0x06, 0xb1};
  xair_binary_segment segment;
  xair_binary_view binary;
  xair_cfg_options options;
  xair_cfg_cache_options cache_options;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg *cached = NULL;
  xair_blob cache = {0};
  xair_error error;

  memset(&segment, 0, sizeof(segment));
  memset(&binary, 0, sizeof(binary));
  memset(&options, 0, sizeof(options));
  memset(&cache_options, 0, sizeof(cache_options));
  memset(&error, 0, sizeof(error));
  assert(sizeof(artifact) == 16u);

  xair_cfg_cache_options_init(&cache_options);
  cache_options.max_bytes = 65536u;
  cache_options.max_memory = 8u * 1024u * 1024u;
  cache_options.max_module_bytes = 4u * 1024u * 1024u;
  cache_options.max_string_bytes = 1u * 1024u * 1024u;
  cache_options.max_nodes = 1024u;
  cache_options.max_edges = 4096u;
  cache_options.max_functions = 1024u;
  cache_options.max_function_nodes = 4096u;
  cache_options.max_function_call_edges = 4096u;
  cache_options.max_function_evidence = 4096u;
  cache_options.max_function_chunks = 4096u;
  cache_options.max_function_chunk_nodes = 4096u;
  cache_options.max_call_sites = 4096u;
  cache_options.max_indirects = 4096u;
  cache_options.max_indirect_candidates = 8192u;

  segment.va = UINT64_C(0x100000);
  segment.mem_size = sizeof(artifact);
  segment.file_size = sizeof(artifact);
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = (uint8_t *)artifact;
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_32;
  binary.entry = segment.va;
  binary.image_base = segment.va;
  binary.segments = &segment;
  binary.segment_count = 1;

  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  options.arch = binary.arch;
  options.entry = binary.entry;
  options.max_blocks = 128;
  options.max_block_bytes = 64;
  options.max_roots = 128;
  options.max_indirect_candidates_per_edge = 32;
  options.max_indirect_candidate_edges = 256;
  options.analysis.max_edges = 1024;
  options.analysis.max_ir_values = 8192;
  options.analysis.max_memory = 16u * 1024u * 1024u;

  if (xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK) {
    (void)xair_cfg_add_root(builder, binary.entry);
    (void)xair_cfg_build(builder, &cfg, NULL, &error);
    if (cfg != NULL && xair_cfg_serialize(cfg, &cache) == XAIR_OK &&
        cache.size != 0) {
      size_t mutation = (size_t)artifact[0] % cache.size;
      cache.data[mutation] ^= UINT8_C(0x40);
      (void)xair_cfg_deserialize_ex(
          cache.data, cache.size, xair_cfg_binary_hash(cfg),
          xair_cfg_options_fingerprint(cfg), &cache_options, &cached, &error);
      cache.data[mutation] ^= UINT8_C(0x40);
      xair_cfg_destroy(cached);
    }
  }

  xair_blob_destroy(&cache);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_builder_defaults_limits_and_growth_matrix(void) {
  uint8_t one[] = {0xc3};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_options options;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_analysis_result result;
  xair_diagnostic diagnostic;
  xair_error error;
  xair_cancel_token *token = NULL;

  init_view(&view, &segment, one, sizeof(one), 0x130000, 0x130000);
  assert(xair_cfg_builder_create(&view, NULL, NULL) == XAIR_ERR_BAD_ARG);
  view.segment_count = 0;
  assert(xair_cfg_builder_create(&view, NULL, &builder) == XAIR_ERR_BAD_ARG);
  view.segment_count = 1;
  memset(&options, 0, sizeof(options));
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  require_ok(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic));
  assert(cfg != NULL);
  assert(result.state == XAIR_ANALYSIS_COMPLETE && result.reason == XAIR_OK);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
  builder = NULL;
  cfg = NULL;
  memset(&options, 0, sizeof(options));
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.decoder = (xair_cfg_decoder_backend)99;
  assert(xair_cfg_builder_create(&view, &options, &builder) ==
         XAIR_ERR_UNSUPPORTED);
  assert(builder == NULL);

  memset(&result, 0, sizeof(result));
  memset(&diagnostic, 0, sizeof(diagnostic));
  assert(xair_cfg_build_ex(NULL, &cfg, NULL, &result, &diagnostic) ==
         XAIR_ERR_BAD_ARG);
  assert(result.state == XAIR_ANALYSIS_FAILED);
  assert(result.reason == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_build(NULL, &cfg, NULL, NULL) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_build(builder, NULL, NULL, NULL) == XAIR_ERR_BAD_ARG);

  require_ok(xair_cancel_token_create(&token));
  xair_cancel_token_request(token);
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
  options.arch = view.arch;
  options.entry = view.entry;
  options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
  options.analysis.cancel_token = token;
  require_ok(xair_cfg_builder_create(&view, &options, &builder));
  memset(&result, 0, sizeof(result));
  assert(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic) ==
         XAIR_ERR_CANCELED);
  assert(result.state == XAIR_ANALYSIS_CANCELED);
  xair_cfg_builder_destroy(builder);
  xair_cancel_token_destroy(token);
  builder = NULL;
  token = NULL;

  {
    uint8_t limited_bytes[] = {0xe8, 0x01, 0x00, 0x00,
                               0x00, 0xc3, 0xc3};
    init_view(&view, &segment, limited_bytes, sizeof(limited_bytes), 0x138000,
              0x138000);
    xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
    options.arch = view.arch;
    options.entry = view.entry;
    options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
    options.max_blocks = 1;
    require_ok(xair_cfg_builder_create(&view, &options, &builder));
    memset(&result, 0, sizeof(result));
    require_ok(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic));
    assert(result.state == XAIR_ANALYSIS_LIMITED);
    assert(result.reason == XAIR_ERR_RESOURCE_LIMIT);
    assert(cfg != NULL);
    require_ok(xair_cfg_verify(cfg, &error));
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
    builder = NULL;
    cfg = NULL;
  }

  {
    uint8_t bytes[2048];
    uint64_t roots[256];
    xair_cfg_stats stats;
    size_t i;
    memset(bytes, 0xcc, sizeof(bytes));
    for (i = 0; i < 256; ++i) {
      roots[i] = 0x140000u + i * 8u;
      bytes[i * 8u] = 0xc3;
    }
    init_view(&view, &segment, bytes, sizeof(bytes), 0x140000, 0x140000);
    cfg = build_from_roots(&view, roots, 256, XAIR_CFG_BUILD_FAST_DIRECT,
                           &stats);
    assert(cfg != NULL && cfg->node_count == 256);
    assert(stats.roots_added == 256);
    xair_cfg_destroy(cfg);
  }
}

#if defined(XAIR_CFG_TEST_HOOK_CONTROL)
static void test_allocator_clock_and_internal_failure_matrix(void) {
  uint8_t bytes[0x40];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_options options;
  xair_analysis_result result;
  xair_diagnostic diagnostic;
  xair_error error;
  size_t ordinal;

  xair_cfg_test_drive_cache_primitives();
  xair_cfg_test_drive_root_matchers();
  xair_cfg_test_drive_indirect_primitives();
  xair_cfg_test_drive_builder_primitives();
  xair_cfg_test_drive_decoder_primitives();
  xair_cfg_test_drive_verify_primitives();

  memset(bytes, 0xcc, sizeof(bytes));
  bytes[0x00] = 0x75; bytes[0x01] = 0x0e;
  bytes[0x02] = 0xe8; put_le32(bytes, 0x03, 0x19);
  bytes[0x07] = 0xc3;
  bytes[0x10] = 0x48; bytes[0x11] = 0xb8;
  put_le64(bytes, 0x12, 0x1b0030);
  bytes[0x1a] = 0xff; bytes[0x1b] = 0xe0;
  bytes[0x20] = 0xc3;
  bytes[0x30] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x1b0000, 0x1b0000);

  for (ordinal = 0; ordinal < 192u; ++ordinal) {
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_status status;
    xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
    options.arch = view.arch;
    options.entry = view.entry;
    options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
    xair_cfg_test_fail_allocation(ordinal);
    status = xair_cfg_builder_create(&view, &options, &builder);
    if (status == XAIR_OK)
      status = xair_cfg_build(builder, &cfg, NULL, &error);
    xair_cfg_test_disable_allocation_failure();
    assert(status == XAIR_OK || status == XAIR_ERR_OOM);
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
  }

  {
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
    options.arch = view.arch;
    options.entry = view.entry;
    options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
    options.analysis.max_wall_time = 1;
    xair_cfg_test_set_clock(0, 2);
    require_ok(xair_cfg_builder_create(&view, &options, &builder));
    memset(&result, 0, sizeof(result));
    require_ok(xair_cfg_build_ex(builder, &cfg, NULL, &result, &diagnostic));
    xair_cfg_test_disable_clock();
    assert(result.state == XAIR_ANALYSIS_LIMITED);
    assert(result.reason == XAIR_ERR_RESOURCE_LIMIT);
    assert(cfg != NULL);
    require_ok(xair_cfg_verify(cfg, &error));
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
  }

  memset(&error, 0, sizeof(error));
  assert(xair_cfg_integrate_ir(NULL, XAIR_ARCH_X86_64, NULL, NULL, &error) ==
         XAIR_ERR_BAD_ARG);
  assert(xair_cfg_recover_functions(NULL, 0, &error) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_recover_functions_from_roots(NULL, NULL, NULL, 0, NULL,
                                               &error) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_resolve_indirects(NULL, NULL, &error) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_record_indirects_only(NULL, &error) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_recover_call_sites(NULL, NULL, NULL, &error) ==
         XAIR_ERR_BAD_ARG);
  assert(xair_cfg_apply_late_noreturn(NULL, NULL, &error) == XAIR_ERR_BAD_ARG);
  assert(xair_cfg_import_index_init(NULL, NULL) == XAIR_ERR_BAD_ARG);
  xair_cfg_import_index_destroy(NULL);
  assert(xair_cfg_import_flags_at(NULL, 0) == 0);
}
#endif

static void test_metadata_root_kind_matrix(void) {
  uint8_t bytes[0x100];
  xair_binary_segment segment;
  xair_binary_metadata metadata[15];
  xair_binary_symbol symbols[2];
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;
  size_t i;

  memset(bytes, 0xcc, sizeof(bytes));
  memset(metadata, 0, sizeof(metadata));
  memset(symbols, 0, sizeof(symbols));
  for (i = 0; i < sizeof(bytes); i += 8u)
    bytes[i] = 0xc3;
  init_view(&view, &segment, bytes, sizeof(bytes), 0x150000, 0);
  for (i = 0; i < 14; ++i) {
    metadata[i].kind = (xair_binary_metadata_kind)i;
    metadata[i].va = 0x150000u + i * 8u;
  }
  metadata[14].kind = XAIR_BINARY_META_EXPORT;
  metadata[14].va = 0x160000;
  view.metadata = metadata;
  view.metadata_count = 15;
  symbols[0].va = 0x1500f0;
  symbols[0].flags = XAIR_BINARY_SYMBOL_EXPORT;
  symbols[1].va = 0x160000;
  symbols[1].flags = XAIR_BINARY_SYMBOL_FUNCTION;
  view.symbols = symbols;
  view.symbol_count = 2;
  cfg = build_from_roots(&view, NULL, 0,
                         XAIR_CFG_BUILD_FAST_DIRECT |
                             XAIR_CFG_BUILD_ROOT_METADATA,
                         &stats);
  assert(cfg != NULL);
  assert(find_function(cfg, 0x150010) != NULL);
  assert(find_function(cfg, 0x150020) != NULL);
  assert(find_function(cfg, 0x150028) != NULL);
  assert(find_function(cfg, 0x150030) != NULL);
  assert(find_function(cfg, 0x150040) != NULL);
  assert(find_function(cfg, 0x150048) != NULL);
  assert(find_function(cfg, 0x160000) == NULL);
  xair_cfg_destroy(cfg);
}

static void test_indirect_transfer_instruction_matrix(void) {
  uint8_t bytes[0x300];
  uint64_t roots[5] = {0x160000, 0x160040, 0x160080, 0x1600c0, 0x160100};
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;

  memset(bytes, 0xcc, sizeof(bytes));
  /* CONST + CONST add, both register-register MOV encodings. */
  bytes[0x00] = 0x48; bytes[0x01] = 0xb8;
  put_le64(bytes, 0x02, 0x1601ff);
  bytes[0x0a] = 0x48; bytes[0x0b] = 0xbb;
  put_le64(bytes, 0x0c, 1);
  bytes[0x14] = 0x48; bytes[0x15] = 0x01; bytes[0x16] = 0xd8;
  bytes[0x17] = 0x48; bytes[0x18] = 0x89; bytes[0x19] = 0xc1;
  bytes[0x1a] = 0x48; bytes[0x1b] = 0x8b; bytes[0x1c] = 0xc1;
  bytes[0x1d] = 0xff; bytes[0x1e] = 0xe0;
  /* XOR same/different, AND-immediate, CMP-immediate dispatch. */
  bytes[0x40] = 0xb8; put_le32(bytes, 0x41, 7);
  bytes[0x45] = 0xb9; put_le32(bytes, 0x46, 3);
  bytes[0x4a] = 0x31; bytes[0x4b] = 0xc8;
  bytes[0x4c] = 0x33; bytes[0x4d] = 0xc9;
  bytes[0x4e] = 0x83; bytes[0x4f] = 0xe1; bytes[0x50] = 0x03;
  bytes[0x51] = 0x3d; put_le32(bytes, 0x52, 5);
  bytes[0x56] = 0x48; bytes[0x57] = 0xb8;
  put_le64(bytes, 0x58, 0x160210);
  bytes[0x60] = 0xff; bytes[0x61] = 0xe0;
  /* LEA computes a RIP-relative constant. */
  bytes[0x80] = 0x48; bytes[0x81] = 0x8d; bytes[0x82] = 0x05;
  put_le32(bytes, 0x83, 0x179);
  bytes[0x87] = 0xff; bytes[0x88] = 0xe0;
  /* Base-register memory load reads a pointer from the binary. */
  bytes[0xc0] = 0x48; bytes[0xc1] = 0xbb;
  put_le64(bytes, 0xc2, 0x160280);
  bytes[0xca] = 0x48; bytes[0xcb] = 0x8b; bytes[0xcc] = 0x03;
  bytes[0xcd] = 0xff; bytes[0xce] = 0xe0;
  put_le64(bytes, 0x280, 0x160220);
  /* ADD with identical operands takes the non-useful path, then recovers. */
  bytes[0x100] = 0x48; bytes[0x101] = 0xb8;
  put_le64(bytes, 0x102, 1);
  bytes[0x10a] = 0x48; bytes[0x10b] = 0x03; bytes[0x10c] = 0xc0;
  bytes[0x10d] = 0x48; bytes[0x10e] = 0xb8;
  put_le64(bytes, 0x10f, 0x160230);
  bytes[0x117] = 0xff; bytes[0x118] = 0xe0;
  bytes[0x200] = 0xc3;
  bytes[0x210] = 0xc3;
  bytes[0x220] = 0xc3;
  bytes[0x230] = 0xc3;

  init_view(&view, &segment, bytes, sizeof(bytes), 0x160000, 0x160000);
  cfg = build_default_from_roots(&view, roots, 5, &stats);
  assert(cfg != NULL && xair_cfg_indirect_count(cfg) == 5);
  assert(stats.indirect_candidate_edges >= 3);
  xair_cfg_destroy(cfg);

  {
    uint8_t x86_bytes[0x30];
    memset(x86_bytes, 0xcc, sizeof(x86_bytes));
    x86_bytes[0] = 0xb8;
    put_le32(x86_bytes, 1, 0x170020);
    x86_bytes[5] = 0xff;
    x86_bytes[6] = 0xe0;
    x86_bytes[0x20] = 0xc3;
    init_view(&view, &segment, x86_bytes, sizeof(x86_bytes), 0x170000,
              0x170000);
    view.arch = XAIR_ARCH_X86_32;
    cfg = build_default_from_roots(&view, NULL, 0, &stats);
    assert(cfg != NULL && xair_cfg_indirect_count(cfg) == 1);
    assert(stats.indirect_candidate_edges == 1);
    xair_cfg_destroy(cfg);
  }
}

static void test_indirect_context_opcode_modrm_matrix(void) {
  static const uint8_t opcodes[] = {0x01, 0x03, 0x31, 0x33, 0x63,
                                    0x81, 0x83, 0x89, 0x8b, 0x8d};
  uint8_t bytes[32];
  size_t opcode_i;
  unsigned modrm;

  for (opcode_i = 0; opcode_i < sizeof(opcodes); ++opcode_i) {
    for (modrm = 0; modrm <= 0xffu; ++modrm) {
      xair_binary_segment segment;
      xair_binary_view view;
      xair_cfg_decoded_inst inst;
      xair_cfg_options options;
      xair_cfg_builder *builder = NULL;
      xair_cfg *cfg = NULL;
      xair_error error;
      xair_status status;
      memset(bytes, 0, sizeof(bytes));
      bytes[0] = opcodes[opcode_i];
      bytes[1] = (uint8_t)modrm;
      status = decode_one_status(bytes, 15u, 0x1c0000, XAIR_ARCH_X86_64,
                                 &inst);
      if (status != XAIR_OK || inst.kind != XAIR_CFG_DECODE_NORMAL ||
          inst.length == 0 || inst.length + 2u > sizeof(bytes))
        continue;
      bytes[inst.length] = 0xff;
      bytes[inst.length + 1u] = 0xe0;
      init_view(&view, &segment, bytes, inst.length + 2u, 0x1c0000,
                0x1c0000);
      xair_cfg_options_init(&options, XAIR_CFG_PROFILE_FAST);
      options.arch = view.arch;
      options.entry = view.entry;
      options.decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
      memset(&error, 0, sizeof(error));
      if (xair_cfg_builder_create(&view, &options, &builder) == XAIR_OK)
        (void)xair_cfg_build(builder, &cfg, NULL, &error);
      xair_cfg_destroy(cfg);
      xair_cfg_builder_destroy(builder);
    }
  }
}

static void test_graph_analysis_exhaustive_four_node_topologies(void) {
  xair_cfg cfg;
  xair_cfg_node nodes[4];
  xair_cfg_interval intervals[4];
  xair_cfg_edge edges[12];
  xair_function function;
  xair_cfg_node_id function_nodes[4] = {0, 1, 2, 3};
  uint32_t mask;

  memset(&cfg, 0, sizeof(cfg));
  memset(nodes, 0, sizeof(nodes));
  memset(intervals, 0, sizeof(intervals));
  memset(&function, 0, sizeof(function));
  cfg.frozen = 1;
  cfg.nodes = nodes;
  cfg.node_count = 4;
  cfg.intervals = intervals;
  cfg.interval_count = 4;
  cfg.edges = edges;
  cfg.functions = &function;
  cfg.function_count = 1;
  cfg.function_nodes = function_nodes;
  cfg.function_node_count = 4;
  function.entry = 0x180000;
  function.node_count = 4;
  function.confidence = XAIR_EDGE_EXACT;
  function.semantic_coverage = XAIR_CFG_SEMANTICS_EXACT;
  for (mask = 0; mask < 4; ++mask) {
    nodes[mask].start = 0x180000u + mask;
    nodes[mask].end = nodes[mask].start + 1u;
    nodes[mask].ir_block = XAIR_INVALID_ID;
    nodes[mask].semantic_coverage = XAIR_CFG_SEMANTICS_EXACT;
    intervals[mask].start = nodes[mask].start;
    intervals[mask].end = nodes[mask].end;
    intervals[mask].node = mask;
  }

  for (mask = 0; mask < (UINT32_C(1) << 12u); ++mask) {
    xair_cfg_function_analysis *analysis = NULL;
    uint32_t src, dst, bit = 0, edge_count = 0;
    const xair_cfg_node_id *ids = NULL;
    const xair_cfg_node_pair *pairs = NULL;
    const xair_cfg_loop *loops = NULL;
    const xair_cfg_sese_region *regions = NULL;
    for (src = 0; src < 4; ++src) {
      nodes[src].edge_offset = edge_count;
      nodes[src].edge_count = 0;
      for (dst = 0; dst < 4; ++dst) {
        if (src == dst)
          continue;
        if ((mask & (UINT32_C(1) << bit)) != 0) {
          memset(&edges[edge_count], 0, sizeof(edges[edge_count]));
          edges[edge_count].src = src;
          edges[edge_count].dst = dst;
          edges[edge_count].kind = XAIR_EDGE_JUMP;
          edges[edge_count].confidence = XAIR_EDGE_EXACT;
          ++edge_count;
          ++nodes[src].edge_count;
        }
        ++bit;
      }
    }
    cfg.edge_count = edge_count;
    require_ok(xair_cfg_analyze_function_ex(&cfg, 0, NULL, &analysis));
    assert(analysis != NULL);
    (void)xair_cfg_analysis_reverse_postorder(analysis, &ids);
    (void)xair_cfg_analysis_back_edges(analysis, &pairs);
    (void)xair_cfg_analysis_loops(analysis, &loops, &ids);
    (void)xair_cfg_analysis_scc_count(analysis);
    (void)xair_cfg_analysis_is_irreducible(analysis);
    (void)xair_cfg_analysis_sese_regions(analysis, &regions);
    for (src = 0; src < 4; ++src) {
      (void)xair_cfg_analysis_dominates(analysis, 0, src);
      (void)xair_cfg_analysis_postdominates(analysis, 0, src);
      (void)xair_cfg_analysis_dominance_frontier(analysis, src, &ids);
      (void)xair_cfg_analysis_control_dependents(analysis, src, &ids);
    }
    xair_cfg_function_analysis_destroy(analysis);
  }
#if defined(XAIR_CFG_TEST_HOOK_CONTROL)
  for (mask = 0; mask < 64u; ++mask) {
    xair_cfg_function_analysis *analysis = NULL;
    xair_status status;
    xair_cfg_test_fail_allocation(mask);
    status = xair_cfg_analyze_function_ex(&cfg, 0, NULL, &analysis);
    xair_cfg_test_disable_allocation_failure();
    assert(status == XAIR_OK || status == XAIR_ERR_OOM);
    xair_cfg_function_analysis_destroy(analysis);
  }
  {
    xair_cfg_function_analysis *analysis = NULL;
    xair_analysis_options options;
    xair_analysis_options_init(&options);
    options.max_wall_time = 1;
    xair_cfg_test_set_clock(0, 2);
    assert(xair_cfg_analyze_function_ex(&cfg, 0, &options, &analysis) ==
           XAIR_ERR_RESOURCE_LIMIT);
    xair_cfg_test_disable_clock();
    assert(analysis == NULL);
  }
#endif
}

static void test_x86_prologue_and_plt_padding_matrix(void) {
  uint8_t x86_bytes[0x30];
  uint8_t plt_bytes[0x70];
  xair_binary_segment segment;
  xair_binary_view view;
  xair_cfg_stats stats;
  xair_cfg *cfg;

  memset(x86_bytes, 0xcc, sizeof(x86_bytes));
  x86_bytes[0x00] = 0xf3; x86_bytes[0x01] = 0x0f;
  x86_bytes[0x02] = 0x1e; x86_bytes[0x03] = 0xfb;
  x86_bytes[0x04] = 0x55; x86_bytes[0x05] = 0x8b;
  x86_bytes[0x06] = 0xec; x86_bytes[0x07] = 0xc3;
  x86_bytes[0x10] = 0x55; x86_bytes[0x11] = 0x89;
  x86_bytes[0x12] = 0xe5; x86_bytes[0x13] = 0xc3;
  init_view(&view, &segment, x86_bytes, sizeof(x86_bytes), 0x190000, 0);
  view.arch = XAIR_ARCH_X86_32;
  cfg = build_from_roots(&view, NULL, 0,
                         XAIR_CFG_BUILD_FAST_DIRECT |
                             XAIR_CFG_BUILD_ROOT_PROLOGUES,
                         &stats);
  assert(cfg != NULL && stats.root_prologue == 2);
  xair_cfg_destroy(cfg);

  memset(plt_bytes, 0xcc, sizeof(plt_bytes));
  /* Classic PLT0 followed by the six-byte alignment form. */
  plt_bytes[0x00] = 0xff; plt_bytes[0x01] = 0x35;
  plt_bytes[0x06] = 0xff; plt_bytes[0x07] = 0x25;
  plt_bytes[0x0c] = 0x66; plt_bytes[0x0d] = 0x0f;
  plt_bytes[0x0e] = 0x1f; plt_bytes[0x0f] = 0x44;
  plt_bytes[0x10] = 0x00; plt_bytes[0x11] = 0x00;
  /* Classic entry followed by the four-byte alignment form. */
  plt_bytes[0x20] = 0xff; plt_bytes[0x21] = 0x25;
  plt_bytes[0x26] = 0x68;
  plt_bytes[0x2b] = 0xe9;
  put_le32(plt_bytes, 0x2c, 0xffffffd0u);
  plt_bytes[0x30] = 0x0f; plt_bytes[0x31] = 0x1f;
  plt_bytes[0x32] = 0x40; plt_bytes[0x33] = 0x00;
  /* Another classic entry followed by the two-byte alignment form. */
  plt_bytes[0x40] = 0xff; plt_bytes[0x41] = 0x25;
  plt_bytes[0x46] = 0x68;
  plt_bytes[0x4b] = 0xe9;
  put_le32(plt_bytes, 0x4c, 0xffffffb0u);
  plt_bytes[0x50] = 0x66; plt_bytes[0x51] = 0x90;
  init_view(&view, &segment, plt_bytes, sizeof(plt_bytes), 0x1a0000, 0);
  cfg = build_from_roots(&view, NULL, 0,
                         XAIR_CFG_BUILD_FAST_DIRECT |
                             XAIR_CFG_BUILD_ROOT_IMPORT_STUBS,
                         &stats);
  assert(cfg != NULL && stats.root_import_stub >= 6);
  xair_cfg_destroy(cfg);
}

int main(void) {
  test_decoder_property_matrix();
  test_decoder_finalize_and_public_name_matrix();
  test_verify_adversarial_matrix();
  test_builder_deterministic_corpus();
  test_public_accessor_and_analysis_error_matrix();
  test_cache_roundtrip_all_cfg_tables();
  test_cfg_builder_fuzzed_cache_string_failure_no_leak();
  test_builder_defaults_limits_and_growth_matrix();
#if defined(XAIR_CFG_TEST_HOOK_CONTROL)
  test_allocator_clock_and_internal_failure_matrix();
#endif
  test_metadata_root_kind_matrix();
  test_indirect_transfer_instruction_matrix();
  test_indirect_context_opcode_modrm_matrix();
  test_graph_analysis_exhaustive_four_node_topologies();
  test_x86_prologue_and_plt_padding_matrix();
  test_phase5_opaque_semantics_preserve_continuation();
  test_phase5_noreturn_call_has_no_continuation();
  test_phase5_function_evidence_and_shared_tail_owners();
  test_function_budget_returns_bounded_partial_cfg();
  test_block_budget_repairs_partial_conditional();
  test_phase5_graph_algorithms_and_deterministic_serialization();
  test_phase5_deep_diamond();
  test_phase5_cache_identity_is_framed_and_complete();
  test_phase5_loop_and_scc_queries();
  test_phase5_relative_switch_metadata_is_structured();
  test_msvc_x64_unsigned_relative_switch_is_recovered();
  test_phase5_indirect_import_noreturn_removes_continuation();
  test_phase5_skip_ir_is_explicitly_opaque();
  test_phase5_partial_result_and_memory_statistics_are_explicit();
  test_phase5_merged_provenance_keeps_reason_confidence();
  test_phase5_graph_self_loop_is_single_node_natural_loop();
  test_phase5_graph_merges_multiple_latches();
  test_phase5_graph_detects_irreducible_two_entry_scc();
  test_phase5_graph_multiple_exits_and_analysis_limits();
  test_cfg_cancellation_reports_stage_and_address();
  test_canonical_and_lightweight_decoder_control_flow_agree();
  test_profile_defaults_are_tunable();
  test_graph_only_cfg_freezes_without_ir_module();
  test_stored_fingerprint_matches_recomputed_value();
  test_max_block_cap_stops_growth();
  test_direct_cbranch_discovers_true_and_false();
  test_direct_call_has_call_and_return_site_edges();
  test_phase5_external_call_target_has_point_chunk();
  test_phase5_win64_callsite_abi_contract();
  test_verify_rejects_mispacked_edge_source();
  test_near_cbranch_uses_zydis_mini_decoder();
  test_decoder_boundary_handles_movabs_length_and_metadata();
  test_decoder_boundary_classifies_special_terminals();
  test_decoder_table_expansion_covers_common_lengths();
  test_decoder_rejects_truncated_x64_vector_prefix();
  test_trap_instruction_emits_exception_edge();
  test_binary_wide_sweep_handles_expanded_decoder_table_before_call();
  test_binary_wide_prologue_scan_skips_referenced_code_data();
  test_function_repair_marks_tailcall_thunk();
  test_target_inside_discovered_block_splits_interval();
  test_indirect_jump_records_resolution_metadata();
  test_indirect_jump_resolves_rip_relative_memory_slot();
  test_indirect_call_resolves_external_import_slot();
  test_indirect_snapshot_resolves_runtime_and_object_slots();
  test_indirect_call_uses_single_predecessor_register_state();
  test_indirect_jump_uses_sparse_multiblock_register_state();
  test_indirect_call_rejects_ambiguous_predecessor_state();
  test_indirect_call_keeps_two_branch_targets();
  test_indirect_call_keeps_known_join_path_open();
  test_indirect_jump_resolves_absolute_indexed_pointer_table();
  test_indirect_call_uses_observed_global_table_write();
  test_indirect_call_uses_observed_global_callback_write();
  test_indirect_expansion_skips_large_per_edge_candidate_set();
  test_indirect_expansion_skips_when_global_budget_would_be_exceeded();
  test_indirect_expansion_respects_confidence_mask();
  test_indirect_jump_uses_branch_bound_for_pointer_table();
  test_indirect_jump_uses_branch_bound_for_relative_table();
  test_indirect_jump_uses_zero_extended_lea_table_base();
  test_indirect_jump_reads_concrete_signed_table_entry();
  test_indirect_jump_uses_mask_bound_for_pointer_table();
  test_indirect_jump_invalidates_modified_index();
  test_indirect_jump_recovers_strided_range();
  test_indirect_jump_resolves_rex_extended_indexed_pointer_table();
  test_indirect_jump_resolves_register_based_pointer_table();
  test_indirect_jump_reads_address_before_overwriting_base();
  test_indexed_table_reads_only_known_entry();
  test_indirect_call_uses_concrete_local_memory_store();
  test_indirect_call_join_keeps_memory_uncertain();
  test_indirect_jump_resolves_mov_imm_register_target();
  test_indirect_jump_resolves_c7_register_target();
  test_indirect_jump_can_skip_candidate_expansion();
  test_indirect_jump_can_skip_global_indirect_analysis();
  test_indirect_call_resolves_mov_imm_register_target();
  test_metadata_roots_seed_functions();
  test_prologue_roots_seed_functions();
  test_endbr_prefixed_prologue_roots_at_function_entry();
  test_elf_cet_plt_roots_seed_import_stubs();
  test_pe_import_thunk_roots_seed_functions();
  test_binary_wide_roots_include_segment_start_and_direct_call_targets();
  test_binary_wide_sweep_handles_movabs_before_direct_call();
  test_binary_wide_sweep_skips_sse_before_direct_call();
  return 0;
}
