#include "xair_cfg/xair_cfg.h"
#include "indirect_coverage.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_u64(const char *text, uint64_t *out_value) {
  char *end = NULL;
  unsigned long long value;

  if (text == NULL || out_value == NULL || text[0] == '\0') {
    return 0;
  }
  errno = 0;
  value = strtoull(text, &end, 0);
  if (errno != 0 || end == text || *end != '\0') {
    return 0;
  }
  *out_value = (uint64_t)value;
  return 1;
}

static int parse_u32(const char *text, uint32_t *out_value) {
  uint64_t value;

  if (!parse_u64(text, &value) || value > UINT32_MAX) {
    return 0;
  }
  *out_value = (uint32_t)value;
  return 1;
}

static int parse_limit_u32(const char *text, uint32_t *out_value) {
  uint32_t value;

  if (text == NULL || out_value == NULL) {
    return 0;
  }
  if (strcmp(text, "unlimited") == 0 || strcmp(text, "none") == 0) {
    *out_value = XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED;
    return 1;
  }
  if (!parse_u32(text, &value)) {
    return 0;
  }
  *out_value = value == 0 ? XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED : value;
  return 1;
}

static int token_equals(const char *token, size_t token_len, const char *text) {
  return strlen(text) == token_len && strncmp(token, text, token_len) == 0;
}

static uint32_t confidence_mask_for_token(const char *token, size_t token_len) {
  if (token_equals(token, token_len, "default")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_DEFAULT;
  }
  if (token_equals(token, token_len, "all")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_ALL;
  }
  if (token_equals(token, token_len, "high")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_HIGH;
  }
  if (token_equals(token, token_len, "exact")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_EXACT;
  }
  if (token_equals(token, token_len, "relocation")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_RELOCATION;
  }
  if (token_equals(token, token_len, "symbol")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_SYMBOL;
  }
  if (token_equals(token, token_len, "jumptable")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_JUMPTABLE;
  }
  if (token_equals(token, token_len, "abstract") ||
      token_equals(token, token_len, "abstract_interp")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_ABSTRACT_INTERP;
  }
  if (token_equals(token, token_len, "heuristic")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_HEURISTIC;
  }
  if (token_equals(token, token_len, "speculative")) {
    return XAIR_CFG_INDIRECT_CONFIDENCE_SPECULATIVE;
  }
  return 0;
}

static int parse_confidence_mask(const char *text, uint32_t *out_mask) {
  const char *cursor;
  uint32_t mask = 0;

  if (text == NULL || out_mask == NULL || text[0] == '\0') {
    return 0;
  }
  cursor = text;
  while (*cursor != '\0') {
    const char *start = cursor;
    uint32_t token_mask;

    while (*cursor != '\0' && *cursor != ',') {
      ++cursor;
    }
    if (cursor == start) {
      return 0;
    }
    token_mask = confidence_mask_for_token(start, (size_t)(cursor - start));
    if (token_mask == 0) {
      return 0;
    }
    mask |= token_mask;
    if (*cursor == ',') {
      ++cursor;
    }
  }
  *out_mask = mask;
  return 1;
}

static int parse_profile(const char *text, xair_cfg_profile *out_profile) {
  if (text == NULL || out_profile == NULL) {
    return 0;
  }
  if (strcmp(text, "fast") == 0) {
    *out_profile = XAIR_CFG_PROFILE_FAST;
    return 1;
  }
  if (strcmp(text, "balanced") == 0) {
    *out_profile = XAIR_CFG_PROFILE_BALANCED;
    return 1;
  }
  if (strcmp(text, "exhaustive") == 0 || strcmp(text, "full") == 0) {
    *out_profile = XAIR_CFG_PROFILE_EXHAUSTIVE;
    return 1;
  }
  return 0;
}

static void print_usage(const char *argv0) {
  fprintf(stderr,
          "usage: %s [--json] [--load-cache PATH] [--save-cache PATH] "
          "[--profile fast|balanced|exhaustive] [--binary-wide] [--full-sweep] "
          "[--no-ir] [--no-indirect-expand] [--no-indirect-analysis] "
          "[--max-blocks N] [--max-indirect-candidates-per-edge N|0|unlimited] "
          "[--max-indirect-candidate-edges N|0|unlimited] "
          "[--indirect-expand-confidence default|high|all|LIST] [--decoder "
          "auto|zydis|zydis-mini|fast-x86] <pe-or-elf> [root-va]\n",
          argv0);
}

static xair_status read_cache_file(const char *path, xair_blob *blob) {
  FILE *file;
  long length;
  memset(blob, 0, sizeof(*blob));
  file = fopen(path, "rb");
  if (file == NULL)
    return XAIR_ERR_RANGE;
  if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
      fseek(file, 0, SEEK_SET) != 0) {
    fclose(file);
    return XAIR_ERR_RANGE;
  }
  if ((uint64_t)length > (uint64_t)SIZE_MAX ||
      (uint64_t)length > XAIR_CFG_CACHE_DEFAULT_MAX_BYTES) {
    fclose(file);
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  blob->data = (uint8_t *)malloc(length == 0 ? 1u : (size_t)length);
  if (blob->data == NULL) {
    fclose(file);
    return XAIR_ERR_OOM;
  }
  blob->size = (size_t)length;
  if (blob->size != 0 && fread(blob->data, 1, blob->size, file) != blob->size) {
    fclose(file);
    xair_blob_destroy(blob);
    return XAIR_ERR_RANGE;
  }
  fclose(file);
  return XAIR_OK;
}

static xair_status write_cache_file(const char *path, const xair_cfg *cfg) {
  xair_blob blob;
  FILE *file;
  xair_status status = xair_cfg_serialize(cfg, &blob);
  if (status != XAIR_OK)
    return status;
  file = fopen(path, "wb");
  if (file == NULL) {
    xair_blob_destroy(&blob);
    return XAIR_ERR_RANGE;
  }
  if (blob.size != 0 && fwrite(blob.data, 1, blob.size, file) != blob.size)
    status = XAIR_ERR_RANGE;
  if (fclose(file) != 0 && status == XAIR_OK)
    status = XAIR_ERR_RANGE;
  xair_blob_destroy(&blob);
  return status;
}

static void print_json_string(const char *text) {
  const unsigned char *p = (const unsigned char *)(text == NULL ? "" : text);

  putchar('"');
  while (*p != '\0') {
    if (*p == '"' || *p == '\\') {
      putchar('\\');
      putchar((int)*p);
    } else if (*p == '\n') {
      fputs("\\n", stdout);
    } else if (*p == '\r') {
      fputs("\\r", stdout);
    } else if (*p == '\t') {
      fputs("\\t", stdout);
    } else {
      putchar((int)*p);
    }
    ++p;
  }
  putchar('"');
}

static void print_json_cfg(const xair_binary_view *binary,
                           xair_cfg_decoder_backend decoder,
                           xair_cfg_profile profile, const xair_cfg *cfg,
                           const xair_cfg_stats *stats) {
  size_t i;
  xair_module_metrics metrics;

  memset(&metrics, 0, sizeof(metrics));
  if (xair_cfg_module(cfg) != NULL) {
    (void)xair_get_module_metrics(xair_cfg_module(cfg), &metrics);
  }

  printf("{\n");
  printf("  \"status\": \"ok\",\n");
  printf("  \"schema\": \"%s\",\n", XAIR_CFG_SCHEMA_VERSION);
  printf("  \"format\": \"%s\",\n", xair_binary_format_name(binary->format));
  printf("  \"arch\": \"%s\",\n", xair_arch_name(binary->arch));
  printf("  \"decoder\": \"%s\",\n", xair_cfg_decoder_backend_name(decoder));
  printf("  \"profile\": \"%s\",\n", xair_cfg_profile_name(profile));
  printf("  \"entry\": %llu,\n", (unsigned long long)binary->entry);
  printf("  \"image_base\": %llu,\n", (unsigned long long)binary->image_base);
  printf("  \"fingerprint\": %llu,\n",
         (unsigned long long)xair_cfg_stored_fingerprint(cfg));
  {
    const xair_cfg_completeness *c = xair_cfg_completeness_summary(cfg);
    printf("  \"analysis_complete\": %s,\n",
           c != NULL && c->complete ? "true" : "false");
    printf("  \"analysis_incomplete_reasons\": [");
    if (c != NULL) {
      int wrote_reason = 0;
      if (c->nodes_partial != 0 || c->nodes_opaque != 0) {
        printf("\"semantic_coverage\"");
        wrote_reason = 1;
      }
      if (c->unresolved_indirects != 0) {
        printf("%s\"unresolved_indirect\"", wrote_reason ? ", " : "");
        wrote_reason = 1;
      }
      if (c->skipped_items != 0)
        printf("%s\"resource_budget\"", wrote_reason ? ", " : "");
    }
    printf("],\n");
    printf("  \"completeness\": {\"exact_blocks\": %llu, \"partial_blocks\": "
           "%llu, \"opaque_blocks\": %llu, \"unresolved_indirects\": %llu, "
           "\"skipped_items\": %llu},\n",
           (unsigned long long)(c == NULL ? 0 : c->nodes_exact),
           (unsigned long long)(c == NULL ? 0 : c->nodes_partial),
           (unsigned long long)(c == NULL ? 0 : c->nodes_opaque),
           (unsigned long long)(c == NULL ? 0 : c->unresolved_indirects),
           (unsigned long long)(c == NULL ? 0 : c->skipped_items));
  }
  printf("  \"frozen\": %s,\n", xair_cfg_is_frozen(cfg) ? "true" : "false");
  printf("  \"nodes\": %llu,\n", (unsigned long long)xair_cfg_node_count(cfg));
  printf("  \"edges\": %llu,\n", (unsigned long long)xair_cfg_edge_count(cfg));
  printf("  \"functions\": %llu,\n",
         (unsigned long long)xair_cfg_function_count(cfg));
  printf("  \"function_entries\": [");
  for (i = 0; i < xair_cfg_function_count(cfg); ++i) {
    const xair_function *function =
        xair_cfg_get_function(cfg, (xair_function_id)i);

    printf("%s%llu", i == 0 ? "" : ", ",
           (unsigned long long)(function == NULL ? 0 : function->entry));
  }
  printf("],\n");
  printf("  \"function_records\": [\n");
  for (i = 0; i < xair_cfg_function_count(cfg); ++i) {
    const xair_function *function =
        xair_cfg_get_function(cfg, (xair_function_id)i);
    const xair_cfg_node_id *nodes = NULL;
    const xair_cfg_edge_id *call_edges = NULL;
    size_t node_count = 0;
    size_t call_edge_count = 0;
    size_t j;

    if (function != NULL) {
      nodes = xair_cfg_function_nodes(cfg, (xair_function_id)i, &node_count);
      call_edges = xair_cfg_function_call_edges(cfg, (xair_function_id)i,
                                                &call_edge_count);
    }
    printf(
        "    {\"id\": %llu, \"entry\": %llu, \"flags\": %u, \"confidence\": ",
        (unsigned long long)i,
        (unsigned long long)(function == NULL ? 0 : function->entry),
        (unsigned)(function == NULL ? 0u : function->flags));
    print_json_string(xair_cfg_edge_confidence_name(
        function == NULL ? XAIR_EDGE_SPECULATIVE : function->confidence));
    printf(", \"node_count\": %llu, \"call_edge_count\": %llu, \"nodes\": [",
           (unsigned long long)node_count, (unsigned long long)call_edge_count);
    for (j = 0; j < node_count; ++j) {
      printf("%s%llu", j == 0 ? "" : ", ", (unsigned long long)nodes[j]);
    }
    printf("], \"call_edges\": [");
    for (j = 0; j < call_edge_count; ++j) {
      printf("%s%llu", j == 0 ? "" : ", ", (unsigned long long)call_edges[j]);
    }
    printf("]}%s\n", i + 1u == xair_cfg_function_count(cfg) ? "" : ",");
  }
  printf("  ],\n");
  printf("  \"indirects\": %llu,\n",
         (unsigned long long)xair_cfg_indirect_count(cfg));
  print_indirect_coverage(cfg, 1, 1);
  printf("  \"indirect_resolutions\": [\n");
  for (i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const xair_indirect_resolution *resolution = xair_cfg_get_indirect(cfg, i);
    xair_cfg_indirect_operand operand;
    const uint64_t *candidates;
    size_t candidate_count = 0;
    size_t j;

    candidates = xair_cfg_indirect_candidates(cfg, i, &candidate_count);
    printf("    {\"id\": %llu, \"edge\": %llu, \"target_expr\": %llu, "
           "\"abstract\": {\"kind\": ",
           (unsigned long long)i,
           (unsigned long long)(resolution == NULL ? XAIR_CFG_INVALID_ID
                                                   : resolution->edge),
           (unsigned long long)(resolution == NULL ? XAIR_INVALID_ID
                                                   : resolution->target_expr));
    print_json_string(xair_abs_kind_name(
        resolution == NULL ? XAIR_ABS_BOTTOM
                           : resolution->abstract_target.kind));
    printf(", \"lo\": %llu, \"hi\": %llu, \"stride\": %llu}, \"candidates\": [",
           (unsigned long long)(resolution == NULL
                                    ? 0
                                    : resolution->abstract_target.lo),
           (unsigned long long)(resolution == NULL
                                    ? 0
                                    : resolution->abstract_target.hi),
           (unsigned long long)(resolution == NULL
                                    ? 0
                                    : resolution->abstract_target.stride));
    for (j = 0; j < candidate_count; ++j) {
      printf("%s%llu", j == 0 ? "" : ", ", (unsigned long long)candidates[j]);
    }
    printf("], \"truncated\": %s, \"open_target_set\": %s",
           is_truncated(resolution) ? "true" : "false",
           resolution != NULL &&
                   (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0
               ? "true" : "false");
    if (resolution != NULL && resolution->candidate_count == 0 &&
        resolution->abstract_target.kind == XAIR_ABS_TOP &&
        xair_cfg_indirect_operand_get(cfg, binary, i, &operand) == XAIR_OK) {
      printf(", \"operand\": {\"memory\": %s, \"rip_relative\": %s, "
             "\"has_base\": %s, \"base_register\": %u, "
             "\"has_index\": %s, \"index_register\": %u, "
             "\"scale\": %u, \"displacement\": %lld, "
             "\"address_bits\": %u, \"pointer_bytes\": %u}",
             operand.is_memory ? "true" : "false",
             operand.rip_relative ? "true" : "false",
             operand.has_base ? "true" : "false",
             (unsigned)operand.base_register,
             operand.has_index ? "true" : "false",
             (unsigned)operand.index_register, (unsigned)operand.scale,
             (long long)operand.displacement, (unsigned)operand.address_bits,
             (unsigned)operand.pointer_bytes);
    } else {
      printf(", \"operand\": null");
    }
    printf("}%s\n", i + 1u == xair_cfg_indirect_count(cfg) ? "" : ",");
  }
  printf("  ],\n");
  printf(
      "  \"ir_metrics\": {\"blocks\": %llu, \"values\": %llu, \"operations\": "
      "%llu, \"block_parameters\": %llu, \"terminator_arguments\": %llu},\n",
      (unsigned long long)metrics.blocks, (unsigned long long)metrics.values,
      (unsigned long long)metrics.operations,
      (unsigned long long)metrics.block_parameters,
      (unsigned long long)metrics.terminator_arguments);
  printf(
      "  \"stats\": {\"blocks_created\": %llu, \"blocks_split\": %llu, "
      "\"edges_created\": %llu, \"direct_edges\": %llu, \"indirect_edges\": "
      "%llu, \"unresolved_edges\": %llu, \"indirect_candidate_edges\": %llu, "
      "\"indirect_expansion_passes\": %llu, "
      "\"indirect_expansion_skipped_edges\": %llu, "
      "\"indirect_expansion_skipped_candidates\": %llu, "
      "\"unsupported_blocks\": %llu, \"bytes_decoded\": %llu, "
      "\"instructions_decoded\": %llu, \"roots_added\": %llu, \"root_entry\": "
      "%llu, \"root_exec_segment\": %llu, \"root_direct_call\": %llu, "
      "\"root_metadata\": %llu, \"root_prologue\": %llu, \"root_import_stub\": "
      "%llu, \"root_manual\": %llu, \"root_duplicates\": %llu, "
      "\"root_scan_bytes\": %llu, \"root_scan_instructions\": %llu, "
      "\"root_scan_decode_errors\": %llu},\n",
      (unsigned long long)stats->blocks_created,
      (unsigned long long)stats->blocks_split,
      (unsigned long long)stats->edges_created,
      (unsigned long long)stats->direct_edges,
      (unsigned long long)stats->indirect_edges,
      (unsigned long long)stats->unresolved_edges,
      (unsigned long long)stats->indirect_candidate_edges,
      (unsigned long long)stats->indirect_expansion_passes,
      (unsigned long long)stats->indirect_expansion_skipped_edges,
      (unsigned long long)stats->indirect_expansion_skipped_candidates,
      (unsigned long long)stats->unsupported_blocks,
      (unsigned long long)stats->bytes_decoded,
      (unsigned long long)stats->instructions_decoded,
      (unsigned long long)stats->roots_added,
      (unsigned long long)stats->root_entry,
      (unsigned long long)stats->root_exec_segment,
      (unsigned long long)stats->root_direct_call,
      (unsigned long long)stats->root_metadata,
      (unsigned long long)stats->root_prologue,
      (unsigned long long)stats->root_import_stub,
      (unsigned long long)stats->root_manual,
      (unsigned long long)stats->root_duplicates,
      (unsigned long long)stats->root_scan_bytes,
      (unsigned long long)stats->root_scan_instructions,
      (unsigned long long)stats->root_scan_decode_errors);
  printf("  \"blocks\": [\n");
  for (i = 0; i < xair_cfg_node_count(cfg); ++i) {
    const xair_cfg_node *node = xair_cfg_get_node(cfg, (xair_cfg_node_id)i);

    printf(
        "    {\"id\": %llu, \"start\": %llu, \"end\": %llu, \"flags\": %u}%s\n",
        (unsigned long long)i, (unsigned long long)node->start,
        (unsigned long long)node->end, (unsigned)node->flags,
        i + 1u == xair_cfg_node_count(cfg) ? "" : ",");
  }
  printf("  ],\n");
  printf("  \"cfg_edges\": [\n");
  for (i = 0; i < xair_cfg_edge_count(cfg); ++i) {
    const xair_cfg_edge *edge = xair_cfg_get_edge(cfg, (xair_cfg_edge_id)i);

    printf("    {\"src\": %llu, \"dst\": %llu, \"kind\": ",
           (unsigned long long)edge->src, (unsigned long long)edge->dst);
    print_json_string(xair_cfg_edge_kind_name(edge->kind));
    printf(", \"confidence\": ");
    print_json_string(xair_cfg_edge_confidence_name(edge->confidence));
    printf(", \"raw_target\": %llu}%s\n", (unsigned long long)edge->raw_target,
           i + 1u == xair_cfg_edge_count(cfg) ? "" : ",");
  }
  printf("  ]\n");
  printf("}\n");
}

static void print_text_cfg(const xair_binary_view *binary,
                           xair_cfg_decoder_backend decoder,
                           xair_cfg_profile profile, const xair_cfg *cfg,
                           const xair_cfg_stats *stats) {
  size_t i;
  xair_module_metrics metrics;

  memset(&metrics, 0, sizeof(metrics));
  if (xair_cfg_module(cfg) != NULL) {
    (void)xair_get_module_metrics(xair_cfg_module(cfg), &metrics);
  }

  printf("binary.format=%s\n", xair_binary_format_name(binary->format));
  printf("binary.arch=%s\n", xair_arch_name(binary->arch));
  printf("cfg.decoder=%s\n", xair_cfg_decoder_backend_name(decoder));
  printf("cfg.profile=%s\n", xair_cfg_profile_name(profile));
  printf("cfg.schema=%s\n", XAIR_CFG_SCHEMA_VERSION);
  printf("cfg.fingerprint=0x%llx\n",
         (unsigned long long)xair_cfg_stored_fingerprint(cfg));
  printf("binary.entry=0x%llx\n", (unsigned long long)binary->entry);
  printf("cfg.frozen=%d\n", xair_cfg_is_frozen(cfg));
  printf("cfg.nodes=%llu\n", (unsigned long long)xair_cfg_node_count(cfg));
  printf("cfg.edges=%llu\n", (unsigned long long)xair_cfg_edge_count(cfg));
  printf("cfg.functions=%llu\n",
         (unsigned long long)xair_cfg_function_count(cfg));
  {
    const xair_cfg_completeness *c = xair_cfg_completeness_summary(cfg);
    printf("cfg.complete=%d\n", c != NULL && c->complete);
    printf("cfg.incomplete_reasons=");
    if (c != NULL) {
      int wrote_reason = 0;
      if (c->nodes_partial != 0 || c->nodes_opaque != 0) {
        printf("semantic_coverage");
        wrote_reason = 1;
      }
      if (c->unresolved_indirects != 0) {
        printf("%sunresolved_indirect", wrote_reason ? "," : "");
        wrote_reason = 1;
      }
      if (c->skipped_items != 0)
        printf("%sresource_budget", wrote_reason ? "," : "");
    }
    printf("\n");
    printf("cfg.partial_blocks=%llu\n",
           (unsigned long long)(c == NULL ? 0 : c->nodes_partial));
    printf("cfg.opaque_blocks=%llu\n",
           (unsigned long long)(c == NULL ? 0 : c->nodes_opaque));
    printf("cfg.unresolved_indirects=%llu\n",
           (unsigned long long)(c == NULL ? 0 : c->unresolved_indirects));
    printf("cfg.skipped_items=%llu\n",
           (unsigned long long)(c == NULL ? 0 : c->skipped_items));
  }
  printf("cfg.call_sites=%llu\n",
         (unsigned long long)xair_cfg_call_site_count(cfg));
  printf("cfg.indirects=%llu\n",
         (unsigned long long)xair_cfg_indirect_count(cfg));
  print_indirect_coverage(cfg, 0, 1);
  printf("ir.blocks=%llu\n", (unsigned long long)metrics.blocks);
  printf("ir.values=%llu\n", (unsigned long long)metrics.values);
  printf("ir.operations=%llu\n", (unsigned long long)metrics.operations);
  printf("stats.blocks_created=%llu\n",
         (unsigned long long)stats->blocks_created);
  printf("stats.blocks_split=%llu\n", (unsigned long long)stats->blocks_split);
  printf("stats.unsupported_blocks=%llu\n\n",
         (unsigned long long)stats->unsupported_blocks);
  printf("stats.indirect_candidate_edges=%llu\n",
         (unsigned long long)stats->indirect_candidate_edges);
  printf("stats.indirect_expansion_passes=%llu\n",
         (unsigned long long)stats->indirect_expansion_passes);
  printf("stats.indirect_expansion_skipped_edges=%llu\n",
         (unsigned long long)stats->indirect_expansion_skipped_edges);
  printf("stats.indirect_expansion_skipped_candidates=%llu\n",
         (unsigned long long)stats->indirect_expansion_skipped_candidates);
  printf("stats.roots_added=%llu\n", (unsigned long long)stats->roots_added);
  printf("stats.root_entry=%llu\n", (unsigned long long)stats->root_entry);
  printf("stats.root_exec_segment=%llu\n",
         (unsigned long long)stats->root_exec_segment);
  printf("stats.root_direct_call=%llu\n",
         (unsigned long long)stats->root_direct_call);
  printf("stats.root_metadata=%llu\n",
         (unsigned long long)stats->root_metadata);
  printf("stats.root_prologue=%llu\n",
         (unsigned long long)stats->root_prologue);
  printf("stats.root_import_stub=%llu\n",
         (unsigned long long)stats->root_import_stub);
  printf("stats.root_manual=%llu\n", (unsigned long long)stats->root_manual);
  printf("stats.root_duplicates=%llu\n\n",
         (unsigned long long)stats->root_duplicates);
  for (i = 0; i < xair_cfg_node_count(cfg); ++i) {
    const xair_cfg_node *node = xair_cfg_get_node(cfg, (xair_cfg_node_id)i);
    const xair_cfg_edge *edges;
    size_t edge_count;
    size_t edge_i;

    printf("bb%llu [0x%llx, 0x%llx) flags=0x%x\n", (unsigned long long)i,
           (unsigned long long)node->start, (unsigned long long)node->end,
           (unsigned)node->flags);
    edges = xair_cfg_node_edges(cfg, (xair_cfg_node_id)i, &edge_count);
    for (edge_i = 0; edge_i < edge_count; ++edge_i) {
      printf("  -> ");
      if (edges[edge_i].dst == XAIR_CFG_INVALID_ID) {
        printf("invalid");
      } else {
        printf("bb%llu", (unsigned long long)edges[edge_i].dst);
      }
      printf(" %s target=0x%llx\n", xair_cfg_edge_kind_name(edges[edge_i].kind),
             (unsigned long long)edges[edge_i].raw_target);
    }
  }
}

int main(int argc, char **argv) {
  xair_binary_view binary;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg_options options;
  xair_cfg_stats stats;
  xair_error error;
  uint64_t root = 0;
  uint32_t max_blocks = 0;
  uint32_t max_indirect_candidates_per_edge = 0;
  uint32_t max_indirect_candidate_edges = 0;
  uint32_t indirect_expansion_confidence_mask = 0;
  uint32_t build_flags = 0;
  xair_status status;
  int json = 0;
  int binary_wide = 0;
  int full_sweep = 0;
  int no_ir = 0;
  const char *load_cache = NULL;
  const char *save_cache = NULL;
  xair_cfg_decoder_backend decoder = XAIR_CFG_DECODER_AUTO;
  xair_cfg_profile profile = XAIR_CFG_PROFILE_BALANCED;
  int argi = 1;
  int exit_code = 1;

  memset(&binary, 0, sizeof(binary));
  memset(&stats, 0, sizeof(stats));
  memset(&error, 0, sizeof(error));
  while (argi < argc && argv[argi][0] == '-' && argv[argi][1] != '\0') {
    if (strcmp(argv[argi], "--json") == 0) {
      json = 1;
      ++argi;
    } else if (strcmp(argv[argi], "--load-cache") == 0) {
      if (argi + 1 >= argc) {
        print_usage(argv[0]);
        return 1;
      }
      load_cache = argv[argi + 1];
      argi += 2;
    } else if (strcmp(argv[argi], "--save-cache") == 0) {
      if (argi + 1 >= argc) {
        print_usage(argv[0]);
        return 1;
      }
      save_cache = argv[argi + 1];
      argi += 2;
    } else if (strcmp(argv[argi], "--binary-wide") == 0) {
      binary_wide = 1;
      ++argi;
    } else if (strcmp(argv[argi], "--full-sweep") == 0) {
      binary_wide = 1;
      full_sweep = 1;
      ++argi;
    } else if (strcmp(argv[argi], "--profile") == 0) {
      if (argi + 1 >= argc || !parse_profile(argv[argi + 1], &profile)) {
        print_usage(argv[0]);
        return 1;
      }
      ++argi;
      ++argi;
    } else if (strcmp(argv[argi], "--no-ir") == 0) {
      no_ir = 1;
      ++argi;
    } else if (strcmp(argv[argi], "--no-indirect-expand") == 0) {
      build_flags |= XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION;
      ++argi;
    } else if (strcmp(argv[argi], "--no-indirect-analysis") == 0) {
      build_flags |= XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION |
                     XAIR_CFG_BUILD_SKIP_INDIRECT_ANALYSIS;
      ++argi;
    } else if (strcmp(argv[argi], "--max-blocks") == 0) {
      if (argi + 1 >= argc || !parse_u32(argv[argi + 1], &max_blocks) ||
          max_blocks == 0) {
        print_usage(argv[0]);
        return 1;
      }
      argi += 2;
    } else if (strcmp(argv[argi], "--max-indirect-candidates-per-edge") == 0) {
      if (argi + 1 >= argc ||
          !parse_limit_u32(argv[argi + 1], &max_indirect_candidates_per_edge)) {
        print_usage(argv[0]);
        return 1;
      }
      argi += 2;
    } else if (strcmp(argv[argi], "--max-indirect-candidate-edges") == 0) {
      if (argi + 1 >= argc ||
          !parse_limit_u32(argv[argi + 1], &max_indirect_candidate_edges)) {
        print_usage(argv[0]);
        return 1;
      }
      argi += 2;
    } else if (strcmp(argv[argi], "--indirect-expand-confidence") == 0) {
      if (argi + 1 >= argc ||
          !parse_confidence_mask(argv[argi + 1],
                                 &indirect_expansion_confidence_mask)) {
        print_usage(argv[0]);
        return 1;
      }
      argi += 2;
    } else if (strcmp(argv[argi], "--decoder") == 0) {
      if (argi + 1 >= argc) {
        print_usage(argv[0]);
        return 1;
      }
      if (strcmp(argv[argi + 1], "auto") == 0) {
        decoder = XAIR_CFG_DECODER_AUTO;
      } else if (strcmp(argv[argi + 1], "zydis") == 0) {
        decoder = XAIR_CFG_DECODER_ZYDIS;
      } else if (strcmp(argv[argi + 1], "fast-x86") == 0) {
        decoder = XAIR_CFG_DECODER_FAST_X86;
      } else if (strcmp(argv[argi + 1], "zydis-mini") == 0) {
        decoder = XAIR_CFG_DECODER_ZYDIS_MINI;
      } else {
        print_usage(argv[0]);
        return 1;
      }
      argi += 2;
    } else {
      print_usage(argv[0]);
      return 1;
    }
  }
  if (argc - argi < 1 || argc - argi > 2) {
    print_usage(argv[0]);
    return 1;
  }
  if (argc - argi == 2 && !parse_u64(argv[argi + 1], &root)) {
    print_usage(argv[0]);
    return 1;
  }
  status = xair_binary_view_load_path(argv[argi], &binary);
  if (status != XAIR_OK) {
    fprintf(stderr, "binary load failed: %s\n", xair_status_name(status));
    goto done;
  }
  if (root == 0) {
    root = binary.entry;
  }
  xair_cfg_options_init(&options, profile);
  options.arch = binary.arch;
  options.entry = root;
  if (max_blocks != 0) {
    options.max_blocks = max_blocks;
  }
  if (max_indirect_candidates_per_edge != 0) {
    options.max_indirect_candidates_per_edge = max_indirect_candidates_per_edge;
  }
  if (max_indirect_candidate_edges != 0) {
    options.max_indirect_candidate_edges = max_indirect_candidate_edges;
  }
  if (indirect_expansion_confidence_mask != 0) {
    options.indirect_expansion_confidence_mask =
        indirect_expansion_confidence_mask;
  }
  options.decoder = decoder;
  options.flags |= build_flags;
  if (binary_wide) {
    options.flags |= full_sweep ? XAIR_CFG_BUILD_BINARY_WIDE_FULL
                                : XAIR_CFG_BUILD_BINARY_WIDE_RECURSIVE;
  }
  if (no_ir) {
    options.flags |= XAIR_CFG_BUILD_SKIP_IR;
  }
  if (load_cache != NULL) {
    xair_blob cache_blob;
    status = read_cache_file(load_cache, &cache_blob);
    if (status == XAIR_OK) {
      status = xair_cfg_deserialize(
          cache_blob.data, cache_blob.size, xair_cfg_binary_view_hash(&binary),
          xair_cfg_options_hash(&options), &cfg, &error);
      xair_blob_destroy(&cache_blob);
    }
    if (status != XAIR_OK) {
      fprintf(stderr, "cfg cache load failed: %s (%s)\n",
              xair_status_name(status), error.message);
      goto done;
    }
  }
  if (cfg == NULL)
    status = xair_cfg_builder_create(&binary, &options, &builder);
  if (status != XAIR_OK) {
    fprintf(stderr, "cfg builder create failed: %s\n",
            xair_status_name(status));
    goto done;
  }
  if (builder != NULL && (options.flags & XAIR_CFG_BUILD_BINARY_WIDE) == 0) {
    status = xair_cfg_add_root(builder, root);
    if (status != XAIR_OK) {
      fprintf(stderr, "cfg root add failed: %s\n", xair_status_name(status));
      goto done;
    }
  }
  status =
      builder == NULL ? XAIR_OK : xair_cfg_build(builder, &cfg, &stats, &error);
  if (status != XAIR_OK) {
    fprintf(stderr,
            "cfg build failed: %s (status=%s, block=%llu, value=%llu)\n",
            error.message, xair_status_name(status),
            (unsigned long long)error.block, (unsigned long long)error.value);
    goto done;
  }
  status = xair_cfg_verify(cfg, &error);
  if (status != XAIR_OK) {
    fprintf(stderr, "cfg verify failed: %s\n", error.message);
    goto done;
  }
  if (save_cache != NULL) {
    status = write_cache_file(save_cache, cfg);
    if (status != XAIR_OK) {
      fprintf(stderr, "cfg cache save failed: %s\n", xair_status_name(status));
      goto done;
    }
  }
  if (json) {
    print_json_cfg(&binary, decoder, profile, cfg, &stats);
  } else {
    print_text_cfg(&binary, decoder, profile, cfg, &stats);
  }
  exit_code = 0;

done:
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
  xair_binary_view_destroy(&binary);
  return exit_code;
}
