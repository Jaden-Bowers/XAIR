#include "xair_flow/xair_flow.h"

#include <cassert>
#include <cstdint>
#include <cstring>

namespace {

void put_u32(uint8_t *bytes, size_t offset, uint32_t value) {
  for (size_t i = 0; i < 4; ++i)
    bytes[offset + i] = static_cast<uint8_t>(value >> (i * 8u));
}

void test_store_load_indirect_call(bool possible_alias = false) {
  uint8_t code[0x100];
  uint8_t global[8]{};
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t program[] = {
      0x48, 0xb8, 0x80, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0x48, 0x89, 0x05, 0, 0, 0, 0,
      0x48, 0x8b, 0x05, 0, 0, 0, 0,
      0xff, 0xd0, 0xc3};
  const uint8_t alias_program[] = {
      0x48, 0xb8, 0x80, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0x48, 0x89, 0x05, 0, 0, 0, 0,
      0x48, 0x89, 0x11,  // mov [rcx],rdx may overwrite the global slot
      0x48, 0x8b, 0x05, 0, 0, 0, 0,
      0xff, 0xd0, 0xc3};
  std::memcpy(code, possible_alias ? alias_program : program,
              possible_alias ? sizeof(alias_program) : sizeof(program));
  put_u32(code, 13, 0x11000u - 0x10011u);
  put_u32(code, possible_alias ? 23 : 20,
          0x11000u - (possible_alias ? 0x1001bu : 0x10018u));
  code[0x80] = 0xc3;

  xair_binary_segment segments[2]{};
  segments[0].va = 0x10000;
  segments[0].mem_size = sizeof(code);
  segments[0].file_size = sizeof(code);
  segments[0].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segments[0].bytes = code;
  segments[1].va = 0x11000;
  segments[1].mem_size = sizeof(global);
  segments[1].file_size = sizeof(global);
  segments[1].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_WRITE;
  segments[1].bytes = global;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = 0x10000;
  binary.image_base = 0x10000;
  binary.segments = segments;
  binary.segment_count = 2;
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
  assert(cfg != nullptr);
  assert(xair_cfg_indirect_count(cfg) >= 1);
  const uint8_t original_byte = code[0];
  code[0] ^= 1u;
  xair_flow_analysis *mismatched = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &mismatched) ==
         XAIR_ERR_BAD_ARG);
  assert(mismatched == nullptr);
  code[0] = original_byte;
  assert(xair_flow_analysis_create_with_budget(cfg, &binary, 0,
                                               &mismatched) == XAIR_ERR_BAD_ARG);
  assert(mismatched == nullptr);
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create_with_budget(cfg, &binary, 1048576u,
                                               &analysis) == XAIR_OK);
  bool found_writer = false;
  bool found_target = false;
  bool saw_open = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    saw_open |= result->has_unknown_remainder != 0;
    for (size_t j = 0; j < result->candidate_count; ++j)
      found_target |= result->candidates[j] == 0x10080u;
    for (size_t j = 0; j < result->fact_count; ++j)
      found_writer |= result->facts[j].kind == XAIR_FLOW_FACT_STORE_WRITER &&
                      result->facts[j].evidence_va != 0;
  }
#if XAIR_HAVE_ZYDIS
  assert(found_writer);
  assert(found_target != possible_alias);
#endif
  assert(saw_open);
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

void test_symbolic_stack_slot(bool possible_alias, bool split_path = false,
                              bool disjoint_store = false) {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t prefix[] = {
      0x48, 0xb8, 0x80, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0x48, 0x89, 0x44, 0x24, 0x08};  // mov [rsp+8], rax
  const uint8_t may_alias[] = {0x48, 0x89, 0x11}; // mov [rcx], rdx
  const uint8_t disjoint[] = {0x48, 0x89, 0x54, 0x24, 0x10};
  const uint8_t branch[] = {0x85, 0xc9, 0x74, 0x02, 0x90, 0x90};
  const uint8_t transfer[] = {0xff, 0x54, 0x24, 0x08, 0xc3};
  std::memcpy(code, prefix, sizeof(prefix));
  size_t offset = sizeof(prefix);
  if (possible_alias) {
    std::memcpy(code + offset, may_alias, sizeof(may_alias));
    offset += sizeof(may_alias);
  }
  if (disjoint_store) {
    std::memcpy(code + offset, disjoint, sizeof(disjoint));
    offset += sizeof(disjoint);
  }
  if (split_path) {
    std::memcpy(code + offset, branch, sizeof(branch));
    offset += sizeof(branch);
  }
  std::memcpy(code + offset, transfer, sizeof(transfer));
  const uint64_t site_end = 0x10000u + offset + 4u;
  code[0x80] = 0xc3;
  xair_binary_segment segment{};
  segment.va = 0x10000;
  segment.mem_size = sizeof(code);
  segment.file_size = sizeof(code);
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = code;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = segment.va;
  binary.image_base = segment.va;
  binary.segments = &segment;
  binary.segment_count = 1;
  xair_cfg_options options{};
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = binary.arch;
  options.entry = binary.entry;
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool found = false;
  bool saw_site = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const auto *node = edge ? xair_cfg_get_node(cfg, edge->src) : nullptr;
    if (node == nullptr || node->end != site_end) continue;
    saw_site = true;
    assert(resolution->candidate_count == 0);
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
#if XAIR_HAVE_ZYDIS
    for (size_t j = 0; j < result->candidate_count; ++j)
      found |= result->candidates[j] == 0x10080u;
    assert(found != possible_alias);
    if (possible_alias) assert(result->has_unknown_remainder != 0);
#endif
  }
#if XAIR_HAVE_ZYDIS
  assert(saw_site);
  assert(found != possible_alias);
#else
  (void)saw_site;
#endif
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

void test_x86_symbolic_stack_slot() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t program[] = {
      0xb8, 0x80, 0x00, 0x01, 0x00, // mov eax,0x10080
      0x89, 0x44, 0x24, 0x04,       // mov [esp+4],eax
      0xff, 0x54, 0x24, 0x04, 0xc3}; // call [esp+4]; ret
  std::memcpy(code, program, sizeof(program));
  code[0x80] = 0xc3;
  xair_binary_segment segment{};
  segment.va = 0x10000;
  segment.mem_size = sizeof(code);
  segment.file_size = sizeof(code);
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = code;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_32;
  binary.entry = segment.va;
  binary.image_base = segment.va;
  binary.segments = &segment;
  binary.segment_count = 1;
  xair_cfg_options options{};
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = binary.arch;
  options.entry = binary.entry;
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool found = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const auto *node = edge ? xair_cfg_get_node(cfg, edge->src) : nullptr;
    if (node == nullptr || node->end != 0x1000du) continue;
    assert(resolution->candidate_count == 0);
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    for (size_t j = 0; j < result->candidate_count; ++j)
      found |= result->candidates[j] == 0x10080u;
  }
#if XAIR_HAVE_ZYDIS
  assert(found);
#else
  (void)found;
#endif
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

void test_signed_relative_table_entry(bool overwrite = false) {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t program[] = {
      0x48, 0x8d, 0x15, 0x59, 0, 0, 0,  // lea rdx,[rip+0x59]
      0x48, 0x63, 0x02,                  // movsxd rax,dword ptr [rdx]
      0x48, 0x01, 0xd0,                  // add rax,rdx
      0xff, 0xe0};                       // jmp rax
  const uint8_t overwritten_program[] = {
      0x48, 0x8d, 0x15, 0x59, 0, 0, 0,
      0xc7, 0x02, 0xe4, 0xff, 0xff, 0xff,  // mov dword ptr [rdx],-0x1c
      0x48, 0x63, 0x02,
      0x48, 0x01, 0xd0,
      0xff, 0xe0};
  std::memcpy(code, overwrite ? overwritten_program : program,
              overwrite ? sizeof(overwritten_program) : sizeof(program));
  code[0x40] = 0xc3;
  code[0x44] = 0xc3;
  put_u32(code, 0x60, 0xffffffe0u);
  xair_binary_segment segment{};
  segment.va = 0x10000;
  segment.mem_size = sizeof(code);
  segment.file_size = sizeof(code);
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = code;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = segment.va;
  binary.image_base = segment.va;
  binary.segments = &segment;
  binary.segment_count = 1;
  xair_cfg_options options{};
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = binary.arch;
  options.entry = binary.entry;
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool found_flow_candidate = false;
  bool found_stale_candidate = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const auto *node = edge ? xair_cfg_get_node(cfg, edge->src) : nullptr;
    const uint64_t site_end = overwrite ? 0x10015u : 0x1000fu;
    if (!node || node->end != site_end) continue;
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    for (size_t j = 0; j < result->fact_count; ++j) {
      found_flow_candidate |= result->facts[j].kind == XAIR_FLOW_FACT_CONCRETE &&
          result->facts[j].address == (overwrite ? 0x10044u : 0x10040u) &&
          result->facts[j].evidence_va == site_end;
      found_stale_candidate |= overwrite &&
          result->facts[j].kind == XAIR_FLOW_FACT_CONCRETE &&
          result->facts[j].address == 0x10040u;
    }
  }
#if XAIR_HAVE_ZYDIS
  assert(found_flow_candidate);
  assert(!found_stale_candidate);
#else
  (void)found_flow_candidate;
  (void)found_stale_candidate;
#endif
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

void test_encoded_register_targets() {
  const uint8_t xor_program[] = {
      0x48, 0xb8, 0xda, 0x5a, 0x5b, 0x5a, 0, 0, 0, 0,
      0x48, 0x35, 0x5a, 0x5a, 0x5a, 0x5a,
      0xff, 0xd0, 0xc3};
  const uint8_t shift_program[] = {
      0xb8, 0x40, 0x80, 0, 0,
      0x48, 0xd1, 0xe0,
      0xff, 0xd0, 0xc3};
  const uint8_t arithmetic_shift_program[] = {
      0xb8, 0, 0, 0xff, 0xff,
      0xc1, 0xf8, 0x10,              // sar eax,16
      0x05, 0x81, 0, 0x01, 0,       // add eax,0x10081
      0xff, 0xd0, 0xc3};
  const struct {
    const uint8_t *bytes;
    size_t size;
    uint64_t site_end;
  } programs[] = {
      {xor_program, sizeof(xor_program), 0x10012u},
      {shift_program, sizeof(shift_program), 0x1000au},
      {arithmetic_shift_program, sizeof(arithmetic_shift_program), 0x1000fu}};
  for (const auto &program : programs) {
    uint8_t code[0x100];
    std::memset(code, 0xcc, sizeof(code));
    std::memcpy(code, program.bytes, program.size);
    code[0x80] = 0xc3;
    xair_binary_segment segment{};
    segment.va = 0x10000;
    segment.mem_size = sizeof(code);
    segment.file_size = sizeof(code);
    segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
    segment.bytes = code;
    xair_binary_view binary{};
    binary.format = XAIR_BINARY_FORMAT_PE;
    binary.arch = XAIR_ARCH_X86_64;
    binary.entry = segment.va;
    binary.image_base = segment.va;
    binary.segments = &segment;
    binary.segment_count = 1;
    xair_cfg_options options{};
    xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
    options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
    options.arch = binary.arch;
    options.entry = binary.entry;
    xair_cfg_builder *builder = nullptr;
    xair_cfg *cfg = nullptr;
    xair_cfg_stats stats{};
    xair_error error{};
    assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
    assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
    xair_flow_analysis *analysis = nullptr;
    assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
    bool found = false;
    for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
      const auto *resolution = xair_cfg_get_indirect(cfg, i);
      const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
      const auto *node = edge ? xair_cfg_get_node(cfg, edge->src) : nullptr;
      if (!node || node->end != program.site_end) continue;
      const xair_flow_result *result = nullptr;
      assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
      for (size_t j = 0; j < result->fact_count; ++j)
        found |= result->facts[j].kind == XAIR_FLOW_FACT_CONCRETE &&
            result->facts[j].address == 0x10080u &&
            result->facts[j].evidence_va == program.site_end;
    }
#if XAIR_HAVE_ZYDIS
    assert(found);
#else
    (void)found;
#endif
    xair_flow_analysis_destroy(analysis);
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
  }
}

void test_callee_symbolic_store(bool possible_alias) {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t caller[] = {
      0x48, 0xba, 0x80, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0x48, 0x8d, 0x4c, 0x24, 0x08,
      0xe8, 0x2c, 0, 0, 0,
      0xff, 0x54, 0x24, 0x08, 0xc3};
  const uint8_t matching_callee[] = {0x48, 0x89, 0x11, 0xc3};
  const uint8_t alias_callee[] = {0x49, 0x89, 0x10, 0xc3};
  std::memcpy(code, caller, sizeof(caller));
  std::memcpy(code + 0x40,
              possible_alias ? alias_callee : matching_callee,
              sizeof(matching_callee));
  code[0x80] = 0xc3;
  xair_binary_segment segment{};
  segment.va = 0x10000;
  segment.mem_size = sizeof(code);
  segment.file_size = sizeof(code);
  segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segment.bytes = code;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = segment.va;
  binary.image_base = segment.va;
  binary.segments = &segment;
  binary.segment_count = 1;
  xair_cfg_options options{};
  xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
  options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
  options.arch = binary.arch;
  options.entry = binary.entry;
  xair_cfg_builder *builder = nullptr;
  xair_cfg *cfg = nullptr;
  xair_cfg_stats stats{};
  xair_error error{};
  assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
  assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool saw_site = false, saw_writer = false, saw_flow_candidate = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const auto *resolution = xair_cfg_get_indirect(cfg, i);
    const auto *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const auto *node = edge ? xair_cfg_get_node(cfg, edge->src) : nullptr;
    if (!node || node->end != 0x10018u) continue;
    saw_site = true;
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    for (size_t j = 0; j < result->fact_count; ++j) {
      saw_writer |= result->facts[j].kind == XAIR_FLOW_FACT_STORE_WRITER &&
                    result->facts[j].evidence_va == 0x10040u;
      saw_flow_candidate |= result->facts[j].kind == XAIR_FLOW_FACT_CONCRETE &&
          result->facts[j].address == 0x10080u &&
          result->facts[j].evidence_va == 0x10018u;
    }
    assert(result->has_unknown_remainder != 0);
  }
#if XAIR_HAVE_ZYDIS
  assert(saw_site && (saw_writer != possible_alias));
  assert(saw_flow_candidate != possible_alias);
#else
  (void)saw_site;
  (void)saw_writer;
  (void)saw_flow_candidate;
  (void)possible_alias;
#endif
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

void check_cross_call_program(const uint8_t *code, size_t code_size,
                              uint64_t expected,
                              xair_flow_fact_kind expected_provenance,
                              bool expect_concrete,
                              bool require_caller_open = false,
                              int flow_candidate_expectation = -1) {
  uint8_t global[8]{};
  xair_binary_segment segments[2]{};
  segments[0].va = 0x10000;
  segments[0].mem_size = code_size;
  segments[0].file_size = code_size;
  segments[0].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segments[0].bytes = const_cast<uint8_t *>(code);
  segments[1].va = 0x11000;
  segments[1].mem_size = sizeof(global);
  segments[1].file_size = sizeof(global);
  segments[1].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_WRITE;
  segments[1].bytes = global;
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = 0x10000;
  binary.image_base = 0x10000;
  binary.segments = segments;
  binary.segment_count = 2;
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
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool found = false;
  bool found_provenance = false;
  bool saw_open = false;
  bool caller_open = false;
  bool found_flow_candidate = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    saw_open |= result->has_unknown_remainder != 0;
    const xair_indirect_resolution *resolution = xair_cfg_get_indirect(cfg, i);
    const xair_cfg_edge *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const xair_cfg_node *node = edge ? xair_cfg_get_node(cfg, edge->src) : nullptr;
    if (node && node->end == 0x10007u)
      caller_open |= result->has_unknown_remainder != 0;
    for (size_t j = 0; j < result->fact_count; ++j) {
      const auto &fact = result->facts[j];
      found_flow_candidate |= fact.kind == XAIR_FLOW_FACT_CONCRETE &&
          fact.address == expected && fact.evidence_va != 0;
      if (fact.kind != expected_provenance) continue;
      if (expected_provenance == XAIR_FLOW_FACT_PARAMETER_ORIGIN)
        found_provenance |= fact.argument_index == 0;
      else if (expected_provenance == XAIR_FLOW_FACT_ENTRY_REGISTER)
        found_provenance |= fact.argument_index == UINT32_MAX &&
                            fact.base_register == XAIR_X86_RCX;
      else found_provenance |= fact.evidence_va != 0;
    }
    for (size_t j = 0; j < result->candidate_count; ++j)
      found |= result->candidates[j] == expected;
  }
#if XAIR_HAVE_ZYDIS
  if (expect_concrete) assert(found);
  else {
    if (expected_provenance != XAIR_FLOW_FACT_STORE_WRITER) assert(!found);
    assert(saw_open);
  }
  assert(found_provenance);
  if (require_caller_open) assert(caller_open);
  if (flow_candidate_expectation >= 0)
    assert(found_flow_candidate == (flow_candidate_expectation != 0));
#else
  // The bootstrap frontend leaves this indirect transfer opaque.
  (void)expect_concrete;
  assert(saw_open);
#endif
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

void test_cross_call_return() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t caller[] = {0xe8, 0x7b, 0, 0, 0, 0xff, 0xd0, 0xc3};
  const uint8_t callee[] = {
      0x48, 0xb8, 0xc0, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0xc3};
  std::memcpy(code, caller, sizeof(caller));
  std::memcpy(code + 0x80, callee, sizeof(callee));
  code[0xc0] = 0xc3;
  check_cross_call_program(code, sizeof(code), 0x100c0,
                           XAIR_FLOW_FACT_CALL_RETURN, true);
}

void test_cross_call_global_store(bool conditional = false) {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t caller[] = {
      0xe8, 0x7b, 0, 0, 0,             // call helper
      0x48, 0x8b, 0x05, 0, 0, 0, 0,    // mov rax,[global]
      0xff, 0xd0, 0xc3};              // call rax; ret
  const uint8_t callee[] = {
      0x48, 0xb8, 0xc0, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0x48, 0x89, 0x05, 0, 0, 0, 0,
      0xc3};
  const uint8_t conditional_callee[] = {
      0x85, 0xc9, 0x74, 0x11,  // test ecx,ecx; je return
      0x48, 0xb8, 0xc0, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0x48, 0x89, 0x05, 0, 0, 0, 0,
      0xc3};
  std::memcpy(code, caller, sizeof(caller));
  std::memcpy(code + 0x80,
              conditional ? conditional_callee : callee,
              conditional ? sizeof(conditional_callee) : sizeof(callee));
  put_u32(code, 8, 0x11000u - 0x1000cu);
  put_u32(code, conditional ? 0x91 : 0x8d,
          0x11000u - (conditional ? 0x10095u : 0x10091u));
  code[0xc0] = 0xc3;
  check_cross_call_program(code, sizeof(code), 0x100c0,
                           XAIR_FLOW_FACT_STORE_WRITER, !conditional,
                           false, conditional ? 0 : 1);
}

void test_cross_call_unknown_global_store() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t caller[] = {
      0xe8, 0x7b, 0, 0, 0,
      0x48, 0x8b, 0x05, 0, 0, 0, 0,
      0xff, 0xd0, 0xc3};
  const uint8_t callee[] = {
      0x48, 0x89, 0x0d, 0, 0, 0, 0,  // mov [global],rcx
      0xc3};
  std::memcpy(code, caller, sizeof(caller));
  std::memcpy(code + 0x80, callee, sizeof(callee));
  put_u32(code, 8, 0x11000u - 0x1000cu);
  put_u32(code, 0x83, 0x11000u - 0x10087u);
  code[0xc0] = 0xc3;
  check_cross_call_program(code, sizeof(code), 0x100c0,
                           XAIR_FLOW_FACT_STORE_WRITER, false, false, 0);
}

void test_bound_caller_argument() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t caller[] = {
      0x48, 0xb9, 0xc0, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0xe8, 0x71, 0, 0, 0, 0xff, 0xd0, 0xc3};
  const uint8_t callee[] = {0x48, 0x89, 0xc8, 0xc3};
  std::memcpy(code, caller, sizeof(caller));
  std::memcpy(code + 0x80, callee, sizeof(callee));
  code[0xc0] = 0xc3;
  check_cross_call_program(code, sizeof(code), 0x100c0,
                           XAIR_FLOW_FACT_PARAMETER_ORIGIN, true);
}

void test_unbound_entry_register() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  code[0] = 0xff;
  code[1] = 0xd1;  // call rcx
  code[2] = 0xc3;
  check_cross_call_program(code, sizeof(code), 0,
                           XAIR_FLOW_FACT_ENTRY_REGISTER, false);
}

void test_non_rax_callee_write_is_not_return() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t caller[] = {0xe8, 0x7b, 0, 0, 0, 0xff, 0xd0, 0xc3};
  const uint8_t callee[] = {
      0x48, 0xb9, 0xc0, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0xc3};
  std::memcpy(code, caller, sizeof(caller));
  std::memcpy(code + 0x80, callee, sizeof(callee));
  code[0xc0] = 0xc3;
  check_cross_call_program(code, sizeof(code), 0x100c0,
                           XAIR_FLOW_FACT_CALL_RETURN, false);
}

void test_unresolved_callee_exit_keeps_return_open() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t caller[] = {0xe8, 0x7b, 0, 0, 0, 0xff, 0xd0, 0xc3};
  const uint8_t callee[] = {
      0x85, 0xc9, 0x74, 0x0b,                 // test ecx,ecx; je indirect
      0x48, 0xb8, 0xc0, 0x00, 0x01, 0x00, 0, 0, 0, 0,
      0xc3,                                   // return concrete target
      0xff, 0xe1};                            // jmp rcx
  std::memcpy(code, caller, sizeof(caller));
  std::memcpy(code + 0x80, callee, sizeof(callee));
  code[0xc0] = 0xc3;
  check_cross_call_program(code, sizeof(code), 0x100c0,
                           XAIR_FLOW_FACT_CALL_RETURN, false, true);
}

void check_unresolved_global_transfer(const uint8_t *code,
                                      size_t terminal_end,
                                      uint64_t forbidden_candidate) {
  uint8_t global[8]{};
  uint8_t imports[8]{};
  xair_binary_segment segments[3]{};
  segments[0].va = 0x10000;
  segments[0].mem_size = 0x100;
  segments[0].file_size = 0x100;
  segments[0].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
  segments[0].bytes = const_cast<uint8_t *>(code);
  segments[1].va = 0x11000;
  segments[1].mem_size = sizeof(global);
  segments[1].file_size = sizeof(global);
  segments[1].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_WRITE;
  segments[1].bytes = global;
  segments[2].va = 0x12000;
  segments[2].mem_size = sizeof(imports);
  segments[2].file_size = sizeof(imports);
  segments[2].perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_WRITE;
  segments[2].bytes = imports;
  xair_binary_symbol symbol{};
  symbol.va = 0x12000;
  symbol.size = 8;
  symbol.flags = XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL;
  symbol.name = "MmAllocateContiguousMemory";
  symbol.library = "ntoskrnl.exe";
  xair_binary_view binary{};
  binary.format = XAIR_BINARY_FORMAT_PE;
  binary.arch = XAIR_ARCH_X86_64;
  binary.entry = 0x10000;
  binary.image_base = 0x10000;
  binary.segments = segments;
  binary.segment_count = 3;
  binary.symbols = &symbol;
  binary.symbol_count = 1;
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
  xair_flow_analysis *analysis = nullptr;
  assert(xair_flow_analysis_create(cfg, &binary, &analysis) == XAIR_OK);
  bool saw_site = false;
  for (size_t i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
    const xair_indirect_resolution *resolution = xair_cfg_get_indirect(cfg, i);
    const xair_cfg_edge *edge = xair_cfg_get_edge(cfg, resolution->edge);
    const xair_cfg_node *node = xair_cfg_get_node(cfg, edge->src);
    if (!node || node->end != 0x10000u + terminal_end) continue;
    const xair_flow_result *result = nullptr;
    assert(xair_flow_query_indirect(analysis, i, &result) == XAIR_OK);
    assert(result->has_unknown_remainder != 0);
    for (size_t j = 0; j < result->candidate_count; ++j)
      assert(result->candidates[j] != forbidden_candidate);
    saw_site = true;
  }
  assert(saw_site);
  xair_flow_analysis_destroy(analysis);
  xair_cfg_destroy(cfg);
  xair_cfg_builder_destroy(builder);
}

void test_allocator_result_is_not_code_target() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t program[] = {
      0xff, 0x15, 0, 0, 0, 0,         // call [allocator import]
      0x48, 0x89, 0x05, 0, 0, 0, 0,  // mov [global],rax
      0xff, 0x25, 0, 0, 0, 0};        // jmp [global]
  std::memcpy(code, program, sizeof(program));
  put_u32(code, 2, 0x12000u - 0x10006u);
  put_u32(code, 9, 0x11000u - 0x1000du);
  put_u32(code, 15, 0x11000u - 0x10013u);
  check_unresolved_global_transfer(code, 0x13, 0x10013);
}

void test_callback_stack_argument_is_not_target() {
  uint8_t code[0x100];
  std::memset(code, 0xcc, sizeof(code));
  const uint8_t program[] = {
      0x48, 0x8d, 0x0d, 0, 0, 0, 0,  // lea rcx,[callback]
      0x48, 0x89, 0x4c, 0x24, 0x20,  // mov [rsp+0x20],rcx
      0xff, 0x15, 0, 0, 0, 0,        // call [import]
      0xff, 0x25, 0, 0, 0, 0};       // jmp [global]
  std::memcpy(code, program, sizeof(program));
  put_u32(code, 3, 0x10080u - 0x10007u);
  put_u32(code, 14, 0x12000u - 0x10012u);
  put_u32(code, 20, 0x11000u - 0x10018u);
  code[0x80] = 0xc3;
  check_unresolved_global_transfer(code, 0x18, 0x10080);
}

}  // namespace

int main() {
  test_store_load_indirect_call();
  test_store_load_indirect_call(true);
  test_symbolic_stack_slot(false);
  test_symbolic_stack_slot(true);
  test_symbolic_stack_slot(false, true);
  test_symbolic_stack_slot(false, false, true);
  test_x86_symbolic_stack_slot();
  test_signed_relative_table_entry();
  test_signed_relative_table_entry(true);
  test_encoded_register_targets();
  test_callee_symbolic_store(false);
  test_callee_symbolic_store(true);
  test_cross_call_return();
  test_cross_call_global_store();
  test_cross_call_global_store(true);
  test_cross_call_unknown_global_store();
  test_bound_caller_argument();
  test_unbound_entry_register();
  test_non_rax_callee_write_is_not_return();
  test_unresolved_callee_exit_keeps_return_open();
  test_allocator_result_is_not_code_target();
  test_callback_stack_argument_is_not_target();
  return 0;
}
