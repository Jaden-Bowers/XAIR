#include "xair_flow/xair_flow.h"

#include <cstdio>
#include <cstring>

namespace {

void json_string(const char *value) {
  std::putchar('"');
  for (const unsigned char *p = reinterpret_cast<const unsigned char *>(value);
       p && *p; ++p) {
    if (*p == '"' || *p == '\\') {
      std::putchar('\\');
      std::putchar(*p);
    } else if (*p < 0x20) {
      std::printf("\\u%04x", static_cast<unsigned>(*p));
    } else {
      std::putchar(*p);
    }
  }
  std::putchar('"');
}

void json_address(uint64_t address) {
  std::printf("%llu", static_cast<unsigned long long>(address));
}

const char *fact_name(xair_flow_fact_kind kind) {
  switch (kind) {
    case XAIR_FLOW_FACT_CONCRETE: return "concrete";
    case XAIR_FLOW_FACT_GLOBAL_SLOT: return "global_slot";
    case XAIR_FLOW_FACT_OBJECT_SLOT: return "object_slot";
    case XAIR_FLOW_FACT_INPUT_OBJECT_SLOT: return "input_object_slot";
    case XAIR_FLOW_FACT_STACK_SLOT: return "stack_slot";
    case XAIR_FLOW_FACT_REGISTER_VALUE: return "register_value";
    case XAIR_FLOW_FACT_DYNAMIC_EXPORT: return "dynamic_export";
    case XAIR_FLOW_FACT_MODULE_TABLE: return "module_table";
    case XAIR_FLOW_FACT_PARAMETER_ORIGIN: return "parameter_origin";
    case XAIR_FLOW_FACT_ENTRY_REGISTER: return "entry_register";
    case XAIR_FLOW_FACT_STORE_WRITER: return "store_writer";
    case XAIR_FLOW_FACT_CALL_RETURN: return "call_return";
    case XAIR_FLOW_FACT_EXTERNAL_RETURN: return "external_return";
    default: return "unknown";
  }
}

}  // namespace

int main(int argc, char **argv) {
  const bool exhaustive = argc == 3 &&
      std::strcmp(argv[1], "--exhaustive") == 0;
  if ((argc != 2 && !exhaustive) ||
      (argc == 2 && std::strcmp(argv[1], "--exhaustive") == 0)) {
    std::fprintf(stderr, "usage: xair_flow_dump [--exhaustive] <binary>\n");
    return 2;
  }
  const char *path = argv[exhaustive ? 2 : 1];
  xair_binary_view binary{};
  xair_binary_load_options load_options{};
  xair_analysis_result load_result{};
  xair_diagnostic diagnostic{};
  xair_cfg_options options{};
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_flow_analysis *analysis = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  int rc = 1;
  xair_binary_load_options_init(&load_options);
  xair_status status = xair_binary_view_load_path_ex(
      path, &load_options, &binary, &load_result, &diagnostic);
  if (status != XAIR_OK) {
    std::fprintf(stderr, "load failed: %s (%s)\n",
                 xair_status_name(status), diagnostic.message);
    goto done;
  }
  xair_cfg_options_init(&options, exhaustive ? XAIR_CFG_PROFILE_EXHAUSTIVE
                                            : XAIR_CFG_PROFILE_BALANCED);
  options.arch = binary.arch;
  options.entry = binary.entry;
  status = xair_cfg_builder_create(&binary, &options, &builder);
  if (status == XAIR_OK) status = xair_cfg_build(builder, &cfg, &stats, &error);
  if (status != XAIR_OK) {
    std::fprintf(stderr, "CFG build failed: %s (%s)\n",
                 xair_status_name(status), error.message);
    goto done;
  }
  status = exhaustive ? xair_flow_analysis_create_with_budget(
      cfg, &binary, 4194304u, &analysis)
                      : xair_flow_analysis_create(cfg, &binary, &analysis);
  if (status != XAIR_OK) {
    std::fprintf(stderr, "flow creation failed: %s\n", xair_status_name(status));
    goto done;
  }
  std::printf("{\"schema\":1,\"binary\":");
  json_string(path);
  std::printf(",\"indirect_count\":%llu,\"sites\":[",
              static_cast<unsigned long long>(xair_cfg_indirect_count(cfg)));
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const xair_indirect_resolution *resolution = xair_cfg_get_indirect(cfg, i);
    const xair_cfg_edge *edge = resolution ?
        xair_cfg_get_edge(cfg, resolution->edge) : nullptr;
    const xair_cfg_node *node = edge ? xair_cfg_get_node(cfg, edge->src) : nullptr;
    const xair_flow_result *result = nullptr;
    size_t old_count = 0;
    (void)xair_cfg_indirect_candidates(cfg, i, &old_count);
    status = xair_flow_query_indirect(analysis, i, &result);
    if (status != XAIR_OK || !result) {
      std::fprintf(stderr, "flow query %llu failed: %s\n",
                   static_cast<unsigned long long>(i), xair_status_name(status));
      goto done;
    }
    if (i) std::putchar(',');
    std::printf("{\"index\":%llu,\"edge\":%u,\"site_va\":",
                static_cast<unsigned long long>(i), resolution->edge);
    json_address(node ? node->end : 0);
    std::printf(",\"kind\":\"%s\",\"cfg_flags\":%u,\"cfg_candidate_count\":%llu,"
                "\"open\":%s,\"budget_limited\":%s,\"candidates\":[",
                edge && edge->kind == XAIR_EDGE_INDIRECT_CALL ? "call" : "jump",
                resolution->flags,
                static_cast<unsigned long long>(old_count),
                result->has_unknown_remainder ? "true" : "false",
                result->budget_limited ? "true" : "false");
    for (size_t j = 0; j < result->candidate_count; ++j) {
      if (j) std::putchar(',');
      json_address(result->candidates[j]);
    }
    std::printf("],\"facts\":[");
    for (size_t j = 0; j < result->fact_count; ++j) {
      const xair_flow_fact &fact = result->facts[j];
      if (j) std::putchar(',');
      std::printf("{\"kind\":\"%s\",\"address\":", fact_name(fact.kind));
      json_address(fact.address);
      std::printf(",\"slot_address\":");
      json_address(fact.slot_address);
      std::printf(",\"byte_offset\":%lld,\"argument_index\":%u,"
                  "\"base_register\":%u,\"evidence_va\":",
                  static_cast<long long>(fact.byte_offset), fact.argument_index,
                  static_cast<unsigned>(fact.base_register));
      json_address(fact.evidence_va);
      if (fact.export_name) {
        std::printf(",\"export_name\":");
        json_string(fact.export_name);
      }
      std::putchar('}');
    }
    std::printf("]}");
  }
  std::printf("]}\n");
  rc = 0;
done:
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
  xair_binary_view_destroy(&binary);
  return rc;
}
