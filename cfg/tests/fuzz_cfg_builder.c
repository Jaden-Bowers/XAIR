#include "xair_cfg/xair_cfg.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint64_t read_le64(const uint8_t *data) {
  uint64_t value = 0;
  size_t i;
  for (i = 0; i < 8u; ++i)
    value |= (uint64_t)data[i] << (i * 8u);
  return value;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  xair_binary_segment segment;
  xair_binary_view binary;
  xair_cfg_options options;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg *cached = NULL;
  xair_cfg_function_analysis *function_analysis = NULL;
  xair_cfg_stats stats;
  xair_analysis_options graph_options;
  xair_cfg_cache_options cache_options;
  xair_blob cache = {0};
  xair_error error;

  if (data == NULL || size == 0 || size > 65536u)
    return 0;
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
  if (size >= 24u)
    (void)xair_cfg_deserialize_ex(data, size, read_le64(data + 8u),
                                  read_le64(data + 16u), &cache_options,
                                  &cached, &error);
  xair_cfg_destroy(cached);
  cached = NULL;
  memset(&segment, 0, sizeof(segment));
  memset(&binary, 0, sizeof(binary));
  memset(&stats, 0, sizeof(stats));
  memset(&graph_options, 0, sizeof(graph_options));
  memset(&error, 0, sizeof(error));
  segment.va = UINT64_C(0x100000);
  segment.mem_size = size;
  segment.file_size = size;
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = (uint8_t *)data;
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = (data[0] & 1u) != 0 ? XAIR_ARCH_X86_64 : XAIR_ARCH_X86_32;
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
    (void)xair_cfg_build(builder, &cfg, &stats, &error);
    if (cfg != NULL) {
      (void)xair_cfg_verify(cfg, &error);
      if (xair_cfg_function_count(cfg) != 0) {
        graph_options.max_blocks = 1024u;
        graph_options.max_edges = 4096u;
        graph_options.max_memory = 8u * 1024u * 1024u;
        graph_options.max_wall_time = 100u;
        (void)xair_cfg_analyze_function_ex(cfg, 0, &graph_options,
                                           &function_analysis);
        xair_cfg_function_analysis_destroy(function_analysis);
        function_analysis = NULL;
      }
      if (xair_cfg_serialize(cfg, &cache) == XAIR_OK) {
        (void)xair_cfg_deserialize_ex(
            cache.data, cache.size, xair_cfg_binary_hash(cfg),
            xair_cfg_options_fingerprint(cfg), &cache_options, &cached,
            &error);
        xair_cfg_destroy(cached);
        cached = NULL;
        if (cache.size != 0) {
          size_t mutation = (size_t)data[0] % cache.size;
          cache.data[mutation] ^= UINT8_C(0x40);
          (void)xair_cfg_deserialize_ex(
              cache.data, cache.size, xair_cfg_binary_hash(cfg),
              xair_cfg_options_fingerprint(cfg), &cache_options, &cached,
              &error);
          xair_cfg_destroy(cached);
          cached = NULL;
        }
      }
    }
  }
  xair_blob_destroy(&cache);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
  return 0;
}
