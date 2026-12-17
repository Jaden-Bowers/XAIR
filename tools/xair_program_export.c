/* Stream the verified native CFG and its v3 SSA data into program graph v1. */
#include "xair_cfg/xair_cfg.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

/* Binary symbol names are byte strings. Escape non-ASCII bytes one-to-one. */
static void string_json(const char *s) {
  putchar('"');
  for (; s && *s; ++s) {
    unsigned char c = (unsigned char)*s;
    if (c < 32 || c > 126 || c == '"' || c == '\\')
      printf("\\u%04x", (unsigned)c);
    else
      putchar(c);
  }
  putchar('"');
}

static int first;
static void separator(void) {
  if (!first)
    puts(",");
  first = 0;
}

static void node(char category, size_t id, const char *kind) {
  separator();
  printf("{\"id\":\"%c%zu\",\"kind\":\"%s\"", category, id, kind);
}

static void edge(char from, size_t src, char to, size_t dst, const char *kind) {
  separator();
  printf("{\"src\":\"%c%zu\",\"dst\":\"%c%zu\",\"kind\":\"%s\"", from, src, to,
         dst, kind);
}

static void operations(const xair_module *module) {
  for (xair_op_id i = 0; i < xair_module_op_count(module); ++i) {
    xair_op_view_v3 op;
    xair_source_record source;
    xair_op_attributes attrs;
    xair_module_get_op_v3(module, i, &op);
    int constant =
        op.opcode == XAIR_OP_CONST_U64 || op.opcode == XAIR_OP_CONST_WIDE;
    node('o', i,
         constant                    ? "constant"
         : op.opcode == XAIR_OP_CALL ? "call"
                                     : "operation");
    printf(",\"opcode\":");
    string_json(xair_opcode_name(op.opcode));
    if (constant) {
      uint64_t lo, hi;
      xair_op_immediate_wide(module, i, &lo, &hi);
      if (hi)
        printf(",\"value\":\"0x%" PRIx64 "%016" PRIx64 "\"", hi, lo);
      else
        printf(",\"value\":\"0x%" PRIx64 "\"", lo);
    }
    if (xair_module_get_source(module, op.source, &source) == XAIR_OK)
      printf(",\"origin\":{\"address\":\"0x%" PRIx64 "\",\"micro_op\":%u}",
             source.location.instruction_va,
             (unsigned)source.location.micro_op_index);
    if (xair_op_attributes_get(module, i, &attrs) == XAIR_OK) {
      printf(",\"effects\":%u", (unsigned)attrs.effects);
      if (attrs.kind == XAIR_ATTR_CALL) {
        printf(",\"target\":\"0x%" PRIx64 "\"", attrs.direct_target);
        if (attrs.import_name) {
          printf(",\"name\":");
          string_json(attrs.import_name);
        }
      }
    }
    putchar('}');
  }
  for (xair_value_id i = 0; i < xair_module_value_count(module); ++i) {
    xair_type type = xair_value_type(module, i);
    node('v', i, "value");
    printf(",\"name\":");
    string_json(xair_value_name(module, i));
    printf(",\"machine_type\":%u,\"bits\":%u,\"aux\":%u}", (unsigned)type.kind,
           (unsigned)type.bits, (unsigned)type.aux);
  }
}

static void data_edges(const xair_module *module) {
  for (xair_op_id i = 0; i < xair_module_op_count(module); ++i) {
    const xair_value_id *values;
    size_t count;
    xair_op_inputs(module, i, &values, &count);
    for (size_t j = 0; j < count; ++j) {
      /* Machine inputs may include register state and memory tokens. */
      edge('v', values[j], 'o', i, "flow");
      printf(",\"index\":%zu}", j);
    }
    xair_op_results(module, i, &values, &count);
    for (size_t j = 0; j < count; ++j) {
      edge('o', i, 'v', values[j], "flow");
      printf(",\"index\":%zu}", j);
    }
  }
}

static const char *relation(xair_cfg_edge_kind kind) {
  switch (kind) {
  case XAIR_EDGE_CBRANCH_TRUE:
    return "true";
  case XAIR_EDGE_CBRANCH_FALSE:
    return "false";
  case XAIR_EDGE_FALLTHROUGH:
  case XAIR_EDGE_CALL_RETURN:
  case XAIR_EDGE_JUMP:
    return "next";
  default:
    return xair_cfg_edge_kind_name(kind);
  }
}

static int export_graph(const xair_cfg *cfg) {
  const xair_module *module = xair_cfg_module(cfg);
  size_t blocks = xair_cfg_node_count(cfg);
  xair_function_id *entries = calloc(blocks ? blocks : 1, sizeof(*entries));
  if (!entries || !module) {
    free(entries);
    return 1;
  }
  printf("{\"version\":1,\"metadata\":{\"binary_hash\":\"%016" PRIx64
         "\"},\"nodes\":[",
         xair_cfg_binary_hash(cfg));
  first = 1;
  for (xair_cfg_node_id i = 0; i < blocks; ++i) {
    const xair_cfg_node *block = xair_cfg_get_node(cfg, i);
    entries[i] = XAIR_CFG_INVALID_FUNCTION;
    node('b', i, "block");
    printf(",\"origin\":{\"address\":\"0x%" PRIx64 "\"},\"coverage\":%u}",
           block->start, (unsigned)block->semantic_coverage);
  }
  for (xair_function_id i = 0; i < xair_cfg_function_count(cfg); ++i) {
    const xair_function *fn = xair_cfg_get_function(cfg, i);
    xair_cfg_node_id entry = xair_cfg_find_node_start(cfg, fn->entry);
    if (entry < blocks)
      entries[entry] = i;
    node('f', i, "function");
    printf(",\"origin\":{\"address\":\"0x%" PRIx64
           "\"},\"symbol\":\"bin:%016" PRIx64 ":%" PRIx64 "\",\"name\":",
           fn->entry, xair_cfg_binary_hash(cfg), fn->entry);
    if (fn->name && *fn->name)
      string_json(fn->name);
    else
      printf("\"sub_%" PRIx64 "\"", fn->entry);
    putchar('}');
  }
  /* Destination-less edges are real exits or open analysis boundaries. */
  for (xair_cfg_edge_id i = 0; i < xair_cfg_edge_count(cfg); ++i) {
    const xair_cfg_edge *e = xair_cfg_get_edge(cfg, i);
    if (e->dst < blocks)
      continue;
    node('x', i, e->kind == XAIR_EDGE_RETURN ? "operation" : "boundary");
    printf(",\"opcode\":\"%s\",\"origin\":{\"block\":\"b%u\"}",
           xair_cfg_edge_kind_name(e->kind), (unsigned)e->src);
    if (e->kind != XAIR_EDGE_RETURN)
      printf(",\"status\":\"unresolved\",\"raw_target\":\"0x%" PRIx64 "\"",
             e->raw_target);
    putchar('}');
  }
  operations(module);
  printf("],\"edges\":[");
  first = 1;
  for (xair_function_id i = 0; i < xair_cfg_function_count(cfg); ++i) {
    size_t count;
    const xair_cfg_node_id *ids = xair_cfg_function_nodes(cfg, i, &count);
    for (size_t j = 0; j < count; ++j) {
      edge('f', i, 'b', ids[j], "contains");
      putchar('}');
    }
  }
  for (xair_cfg_node_id i = 0; i < blocks; ++i) {
    const xair_cfg_node *block = xair_cfg_get_node(cfg, i);
    const xair_op_id *ops;
    size_t count;
    if (xair_block_ops(module, block->ir_block, &ops, &count) != XAIR_OK)
      continue;
    for (size_t j = 0; j < count; ++j) {
      edge('b', i, 'o', ops[j], "contains");
      printf(",\"index\":%zu}", j);
    }
  }
  for (xair_cfg_edge_id i = 0; i < xair_cfg_edge_count(cfg); ++i) {
    const xair_cfg_edge *e = xair_cfg_get_edge(cfg, i);
    if (e->dst >= blocks) {
      edge('b', e->src, 'x', i, "contains");
      putchar('}');
      continue;
    }
    edge('b', e->src, 'b', e->dst, relation(e->kind));
    printf(",\"native_kind\":\"%s\",\"confidence\":\"%s\"}",
           xair_cfg_edge_kind_name(e->kind),
           xair_cfg_edge_confidence_name(e->confidence));
    if ((e->kind == XAIR_EDGE_CBRANCH_TRUE ||
         e->kind == XAIR_EDGE_CBRANCH_FALSE) &&
        e->condition < xair_module_value_count(module)) {
      edge('v', e->condition, 'b', e->dst, "guard");
      printf(",\"branch\":\"%s\"}", relation(e->kind));
    }
  }
  for (size_t i = 0; i < xair_cfg_call_site_count(cfg); ++i) {
    const xair_cfg_call_site *site = xair_cfg_get_call_site(cfg, i);
    const xair_cfg_edge *e = xair_cfg_get_edge(cfg, site->edge);
    if (e->dst < blocks && entries[e->dst] != XAIR_CFG_INVALID_FUNCTION) {
      edge('o', site->ir_op, 'f', entries[e->dst], "calls");
      printf(",\"confidence\":\"%s\"}",
             xair_cfg_edge_confidence_name(site->confidence));
    }
  }
  free(entries);
  data_edges(module);
  printf("],\"diagnostics\":[");
  if (!xair_cfg_completeness_summary(cfg)->complete)
    printf("{\"message\":\"Native CFG recovery is incomplete\"}");
  puts("]}");
  return fflush(stdout) != 0 || ferror(stdout);
}

int main(int argc, char **argv) {
  xair_binary_view binary = {0};
  xair_cfg_options options;
  xair_cfg_builder *builder = NULL;
  xair_cfg *cfg = NULL;
  xair_cfg_stats stats = {0};
  xair_error error = {0};
  int result = 1;
  if (argc != 2) {
    fprintf(stderr, "usage: xair_program_export BINARY\n");
    return 2;
  }
  xair_status status = xair_binary_view_load_path(argv[1], &binary);
  if (status == XAIR_OK) {
    xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
    options.arch = binary.arch;
    options.entry = binary.entry;
    status = xair_cfg_builder_create(&binary, &options, &builder);
  }
  if (status == XAIR_OK)
    status = xair_cfg_build(builder, &cfg, &stats, &error);
  if (status == XAIR_OK)
    status = xair_cfg_verify(cfg, &error);
  if (status == XAIR_OK)
    result = export_graph(cfg);
  else
    fprintf(stderr, "binary export failed: %s %s\n", xair_status_name(status),
            error.message);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
  xair_binary_view_destroy(&binary);
  return result;
}
