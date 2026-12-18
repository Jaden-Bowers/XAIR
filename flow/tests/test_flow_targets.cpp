#include "../src/xair_flow_targets.hpp"
#include "xair_flow/xair_flow.h"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

static void put_u32(uint8_t *bytes, size_t offset, uint32_t value) {
  for (size_t i = 0; i < 4; ++i)
    bytes[offset + i] = static_cast<uint8_t>(value >> (8u * i));
}


static void put_u64(uint8_t *bytes, size_t offset, uint64_t value) {
  for (size_t i = 0; i < 8; ++i)
    bytes[offset + i] = static_cast<uint8_t>(value >> (8u * i));
}

static void test_unicode_runtime_lookup_provenance() {
  uint8_t code[0x200], globals[0x100]{}, imports[0x10]{};
  xair_binary_segment segments[3]{};
  xair_binary_symbol symbols[2]{};
  xair_binary_view binary{};
  xair_cfg_options options{};
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  const char *name = "ZwQueryInformationProcess";
  std::memset(code, 0xcc, sizeof(code));
  /* RtlInitUnicodeString(&stack, L"ZwQueryInformationProcess");
   * global = MmGetSystemRoutineAddress(&stack); call [global]. */
  const uint8_t program[] = {
      0x48, 0x8d, 0x15, 0, 0, 0, 0,       /* lea rdx,[rip+name] */
      0x48, 0x8d, 0x4c, 0x24, 0x20,       /* lea rcx,[rsp+0x20] */
      0xff, 0x15, 0, 0, 0, 0,             /* call [RtlInitUnicodeString] */
      0x48, 0x8d, 0x4c, 0x24, 0x20,       /* lea rcx,[rsp+0x20] */
      0xff, 0x15, 0, 0, 0, 0,             /* call [MmGetSystemRoutineAddress] */
      0x48, 0x89, 0x05, 0, 0, 0, 0,       /* mov [global],rax */
      0xff, 0x15, 0, 0, 0, 0,             /* call [global] */
      0x48, 0x8b, 0x05, 0, 0, 0, 0,       /* mov rax,[global] */
      0xff, 0xd0,                         /* call rax */
      0xc3};
  std::memcpy(code, program, sizeof(program));
  put_u32(code, 3, 0x10100u - 0x10007u);
  put_u32(code, 14, 0x12000u - 0x10012u);
  put_u32(code, 25, 0x12008u - 0x1001du);
  put_u32(code, 32, 0x11000u - 0x10024u);
  put_u32(code, 38, 0x11000u - 0x1002au);
  put_u32(code, 45, 0x11000u - 0x10031u);
  for (size_t i = 0; name[i] != '\0'; ++i) {
    code[0x100 + i * 2u] = static_cast<uint8_t>(name[i]);
    code[0x101 + i * 2u] = 0;
  }
  code[0x100 + std::strlen(name) * 2u] = 0;
  code[0x101 + std::strlen(name) * 2u] = 0;
  segments[0].va = 0x10000;
  segments[0].mem_size = sizeof(code);
  segments[0].file_size = sizeof(code);
  segments[0].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segments[0].bytes = code;
  segments[1].va = 0x11000;
  segments[1].mem_size = sizeof(globals);
  segments[1].file_size = sizeof(globals);
  segments[1].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_WRITE;
  segments[1].bytes = globals;
  segments[2].va = 0x12000;
  segments[2].mem_size = sizeof(imports);
  segments[2].file_size = sizeof(imports);
  segments[2].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_WRITE;
  segments[2].bytes = imports;
  symbols[0].va = 0x12000;
  symbols[0].size = 8;
  symbols[0].flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  symbols[0].name = "RtlInitUnicodeString";
  symbols[0].library = "ntoskrnl.exe";
  symbols[1].va = 0x12008;
  symbols[1].size = 8;
  symbols[1].flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  symbols[1].name = "MmGetSystemRoutineAddress";
  symbols[1].library = "ntoskrnl.exe";
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = 0x10000;
  binary.image_base = 0x10000;
  binary.segments = segments;
  binary.segment_count = 3;
  binary.symbols = symbols;
  binary.symbol_count = 2;
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = XAIR_ARCH_X86_64;
  options.entry = binary.entry;
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_add_root(builder, binary.entry) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  assert(cfg != nullptr);
  const auto hints = xair_flow::recover_target_hints(cfg, &binary);
  assert(hints.size() == 2u);
  assert(hints[0].site_va == 0x1002au);
  assert(hints[0].slot_va == 0x11000u);
  assert(hints[0].kind == xair_flow::TargetHintKind::RUNTIME_LOOKUP);
  assert(hints[0].export_name == name);
  assert(hints[0].evidence_va == 0x1001du);
  assert(hints[0].open && hints[0].candidate_addresses.empty());
  assert(hints[1].site_va == 0x10033u);
  assert(hints[1].slot_va == 0x11000u);
  assert(hints[1].kind == xair_flow::TargetHintKind::RUNTIME_LOOKUP);
  assert(hints[1].export_name == name);
  assert(hints[1].open && hints[1].candidate_addresses.empty());
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_module_table_object_chain_remains_open() {
  uint8_t code[0x100], table[0x20]{};
  xair_binary_segment segments[2]{};
  xair_binary_view binary{};
  xair_cfg_options options{};
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  std::memset(code, 0xcc, sizeof(code));
  /* RCX is caller-supplied. A local store/read proves one module table can
   * reach the method call, but aliases and later writes keep the set open. */
  const uint8_t program[] = {
      0x48, 0x8d, 0x05, 0, 0, 0, 0, /* lea rax,[rip+table] */
      0x48, 0x89, 0x01,             /* mov [rcx],rax */
      0x48, 0x8b, 0x11,             /* mov rdx,[rcx] */
      0xff, 0x52, 0x18,             /* call [rdx+0x18] */
      0xc3};
  std::memcpy(code, program, sizeof(program));
  put_u32(code, 3, 0x11000u - 0x10007u);
  code[0x40] = 0xc3;
  put_u64(table, 0x18, 0x10040u);
  segments[0].va = 0x10000;
  segments[0].mem_size = sizeof(code);
  segments[0].file_size = sizeof(code);
  segments[0].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segments[0].bytes = code;
  segments[1].va = 0x11000;
  segments[1].mem_size = sizeof(table);
  segments[1].file_size = sizeof(table);
  segments[1].perms = XAIR_BINARY_PERM_READ;
  segments[1].bytes = table;
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = 0x10000;
  binary.image_base = 0x10000;
  binary.segments = segments;
  binary.segment_count = 2;
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = XAIR_ARCH_X86_64;
  options.entry = binary.entry;
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_add_root(builder, binary.entry) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  const auto hints = xair_flow::recover_target_hints(cfg, &binary);
  assert(hints.size() == 1u);
  assert(hints[0].kind == xair_flow::TargetHintKind::MODULE_TABLE);
  assert(hints[0].site_va == 0x10010u);
  assert(hints[0].slot_va == 0x11000u);
  assert(hints[0].byte_offset == 0x18);
  assert(hints[0].evidence_va == 0x10007u);
  assert(hints[0].candidate_addresses.size() == 1u);
  assert(hints[0].candidate_addresses[0] == 0x10040u);
  assert(hints[0].open);

  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool saw_site = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const auto *node = xair_cfg_get_node(cfg, edge->src);
    if (node->end != 0x10010u) continue;
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    assert(result != nullptr && result->has_unknown_remainder);
    bool has_table_fact = false;
    for (size_t j = 0; j < result->fact_count; ++j)
      has_table_fact |= result->facts[j].kind == XAIR_FLOW_FACT_MODULE_TABLE;
    assert(has_table_fact);
    saw_site = true;
  }
  assert(saw_site);
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_input_supplied_table_stays_symbolic() {
  uint8_t code[] = {
      0x48, 0x8b, 0x01, /* mov rax,[rcx] */
      0xff, 0x50, 0x18, /* call [rax+0x18] */
      0xc3};
  xair_binary_segment segment{};
  segment.va = 0x10000;
  segment.mem_size = sizeof(code);
  segment.file_size = sizeof(code);
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = code;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = 0x10000;
  binary.image_base = 0x10000;
  binary.segments = &segment;
  binary.segment_count = 1;
  xair_cfg_options options{};
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = XAIR_ARCH_X86_64;
  options.entry = binary.entry;
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_add_root(builder, binary.entry) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  assert(xair_flow::recover_target_hints(cfg, &binary).empty());
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool saw_site = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const auto *node = xair_cfg_get_node(cfg, edge->src);
    if (node->end != 0x10006u) continue;
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    assert(result != nullptr && result->has_unknown_remainder);
    assert(result->candidate_count == 0u);
    bool has_object_slot = false;
    for (size_t j = 0; j < result->fact_count; ++j) {
      const auto &fact = result->facts[j];
      has_object_slot |= fact.kind == XAIR_FLOW_FACT_OBJECT_SLOT &&
                         fact.byte_offset == 0x18;
      assert(fact.kind != XAIR_FLOW_FACT_MODULE_TABLE &&
             fact.kind != XAIR_FLOW_FACT_DYNAMIC_EXPORT);
    }
    assert(has_object_slot);
    saw_site = true;
  }
  assert(saw_site);
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

static void test_function_entry_input_object_spill() {
  uint8_t code[] = {
      0x48, 0x89, 0x4c, 0x24, 0x08, /* mov [rsp+8],rcx */
      0x48, 0x83, 0xec, 0x38,       /* sub rsp,0x38 */
      0x48, 0x8b, 0x44, 0x24, 0x40, /* mov rax,[rsp+0x40] */
      0x48, 0x8b, 0x00,             /* mov rax,[rax] */
      0xff, 0x50, 0x18,             /* call [rax+0x18] */
      0xc3};
  xair_binary_segment segment{};
  segment.va = 0x10000;
  segment.mem_size = sizeof(code);
  segment.file_size = sizeof(code);
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = code;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = 0x10000;
  binary.image_base = 0x10000;
  binary.segments = &segment;
  binary.segment_count = 1;
  xair_cfg_options options{};
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = XAIR_ARCH_X86_64;
  options.entry = binary.entry;
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_add_root(builder, binary.entry) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  const auto hints = xair_flow::recover_target_hints(cfg, &binary);
  assert(hints.size() == 1u);
  assert(hints[0].kind == xair_flow::TargetHintKind::INPUT_OBJECT_SLOT);
  assert(hints[0].site_va == 0x10014u);
  assert(hints[0].argument_index == 0u);
  assert(hints[0].base_register == XAIR_X86_RCX);
  assert(hints[0].byte_offset == 0x18);
  assert(hints[0].evidence_va == 0x10000u);
  assert(hints[0].open && hints[0].candidate_addresses.empty());
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool saw_origin = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const auto *node = xair_cfg_get_node(cfg, edge->src);
    if (node->end != 0x10014u) continue;
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    assert(result != nullptr && result->has_unknown_remainder &&
           result->candidate_count == 0u);
    for (size_t j = 0; j < result->fact_count; ++j) {
      const auto &fact = result->facts[j];
      if (fact.kind != XAIR_FLOW_FACT_INPUT_OBJECT_SLOT) continue;
      assert(fact.argument_index == 0u &&
             fact.base_register == XAIR_X86_RCX &&
             fact.byte_offset == 0x18 &&
             fact.evidence_va == 0x10000u);
      saw_origin = true;
    }
  }
  assert(saw_origin);
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

} // namespace

int main() {
  test_unicode_runtime_lookup_provenance();
  test_module_table_object_chain_remains_open();
  test_input_supplied_table_stays_symbolic();
  test_function_entry_input_object_spill();
  return 0;
}
