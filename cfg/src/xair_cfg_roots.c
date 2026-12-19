#include "xair_cfg_internal.h"

#include <string.h>

static int add_u64_checked(uint64_t lhs, uint64_t rhs, uint64_t *out_value) {
  if (rhs > UINT64_MAX - lhs) {
    return 0;
  }
  *out_value = lhs + rhs;
  return 1;
}

static xair_status poll_root_scan(xair_cfg_builder *builder, uint64_t work) {
  if ((work & UINT64_C(1023)) != 0)
    return XAIR_OK;
  if (xair_cancel_token_requested(builder->options.analysis.cancel_token))
    return XAIR_ERR_CANCELED;
  if (builder->options.analysis.max_wall_time != 0 &&
      xair_monotonic_milliseconds() - builder->started_ms >=
          builder->options.analysis.max_wall_time) {
    builder->limited = 1;
    builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
    if (builder->limited_skipped_items != UINT64_MAX)
      ++builder->limited_skipped_items;
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  return XAIR_OK;
}

static uint32_t read_le32_unaligned(const uint8_t *bytes) {
  return ((uint32_t)bytes[0]) | ((uint32_t)bytes[1] << 8u) |
         ((uint32_t)bytes[2] << 16u) | ((uint32_t)bytes[3] << 24u);
}

static int add_i64_checked(uint64_t lhs, int64_t rhs, uint64_t *out_value) {
  if (rhs < 0) {
    uint64_t delta = (uint64_t)(-rhs);

    if (delta > lhs) {
      return 0;
    }
    *out_value = lhs - delta;
    return 1;
  }
  return add_u64_checked(lhs, (uint64_t)rhs, out_value);
}

static int is_executable_va(const xair_binary_view *binary, uint64_t va) {
  return xair_binary_view_find_segment(binary, va, XAIR_BINARY_PERM_EXEC) !=
         NULL;
}

static size_t pointer_width(xair_arch arch) {
  return arch == XAIR_ARCH_X86_64 ? 8u : 4u;
}

static int static_memory_target(const xair_cfg_decoded_inst *inst,
                                uint64_t *out_target) {
  if (inst->mem_rip_relative) {
    return add_i64_checked(inst->fallthrough, inst->mem_disp, out_target);
  }
  if (inst->mem_base_none && !inst->mem_has_index && inst->mem_disp >= 0) {
    *out_target = (uint64_t)inst->mem_disp;
    return 1;
  }
  return 0;
}

static xair_status reserve_executable_data_ref(xair_cfg_builder *builder,
                                               uint64_t target,
                                               size_t preferred_size) {
  const xair_binary_segment *segment;
  uint64_t offset;
  uint64_t available;
  uint64_t size = preferred_size == 0 ? 1u : (uint64_t)preferred_size;

  segment = xair_binary_view_find_segment(builder->binary, target,
                                          XAIR_BINARY_PERM_EXEC);
  if (segment == NULL || target < segment->va || segment->file_size == 0) {
    return XAIR_OK;
  }
  offset = target - segment->va;
  if (offset >= segment->file_size) {
    return XAIR_OK;
  }
  available = segment->file_size - offset;
  if (size > available) {
    size = available;
  }
  return xair_cfg_reserve_data_range(builder, target, size);
}

static xair_status
scan_segment_for_data_references(xair_cfg_builder *builder,
                                 const xair_binary_segment *segment) {
  uint64_t pc = segment->va;
  uint64_t end;

  if (!add_u64_checked(segment->va, segment->file_size, &end)) {
    return XAIR_ERR_RANGE;
  }
  while (pc < end) {
    xair_cfg_decoded_inst inst;
    uint64_t target;
    xair_status status = poll_root_scan(builder, pc - segment->va);

    if (status != XAIR_OK)
      return status;
    status = xair_cfg_decoder_decode(&builder->decoder, builder->binary, pc,
                                     &inst);

    if (status != XAIR_OK || inst.length == 0 || inst.length > end - pc) {
      ++pc;
      continue;
    }
    if ((inst.flags & XAIR_CFG_INST_HAS_MEMORY) != 0 &&
        static_memory_target(&inst, &target)) {
      status = reserve_executable_data_ref(
          builder, target, pointer_width(builder->binary->arch));
      if (status != XAIR_OK) {
        return status;
      }
    }
    pc += (uint64_t)inst.length;
  }
  return XAIR_OK;
}

#if defined(XAIR_CFG_TEST_COVERAGE_DRIVERS)
static int matches_endbr64(const uint8_t *bytes, size_t remaining);
static int matches_endbr32(const uint8_t *bytes, size_t remaining);
static int matches_x64_frame_setup(const uint8_t *bytes, size_t remaining);
static int matches_x86_frame_setup(const uint8_t *bytes, size_t remaining);
static int matches_function_prologue(xair_arch arch, const uint8_t *bytes,
                                     size_t remaining);
static int matches_plt_pad(const uint8_t *bytes, size_t remaining,
                           size_t *out_len);
static int matches_classic_plt0(const uint8_t *bytes, size_t remaining);
static int matches_cet_plt_indirect_entry(const uint8_t *bytes,
                                          size_t remaining);
void xair_cfg_test_drive_root_matchers(void) {
  uint8_t bytes[20];
  size_t length = 0;
  volatile int result;
  memset(bytes, 0, sizeof(bytes));
  result = matches_endbr64(bytes, 3);
  result = matches_endbr64(bytes, 4);
  bytes[0] = 0xf3; result = matches_endbr64(bytes, 4);
  bytes[1] = 0x0f; result = matches_endbr64(bytes, 4);
  bytes[2] = 0x1e; result = matches_endbr64(bytes, 4);
  bytes[3] = 0xfa; result = matches_endbr64(bytes, 4);
  bytes[3] = 0xfb; result = matches_endbr32(bytes, 4);
  bytes[2] = 0; result = matches_endbr32(bytes, 4);
  memset(bytes, 0, sizeof(bytes));
  result = matches_x64_frame_setup(bytes, 3);
  bytes[0] = 0x55; bytes[1] = 0x48; bytes[2] = 0x89;
  result = matches_x64_frame_setup(bytes, 4);
  bytes[3] = 0xe5; result = matches_x64_frame_setup(bytes, 4);
  bytes[2] = 0x8b; bytes[3] = 0xec;
  result = matches_x64_frame_setup(bytes, 4);
  memset(bytes, 0, sizeof(bytes));
  bytes[0] = 0x55; bytes[1] = 0x8b; bytes[2] = 0xec;
  result = matches_x86_frame_setup(bytes, 3);
  bytes[1] = 0x89; bytes[2] = 0xe5;
  result = matches_x86_frame_setup(bytes, 3);
  result = matches_function_prologue((xair_arch)99, bytes, 3);
  memset(bytes, 0, sizeof(bytes));
  result = matches_plt_pad(bytes, sizeof(bytes), &length);
  bytes[0] = 0x66; bytes[1] = 0x90;
  result = matches_plt_pad(bytes, sizeof(bytes), &length);
  memset(bytes, 0, sizeof(bytes));
  bytes[0] = 0x0f; bytes[1] = 0x1f; bytes[2] = 0x40;
  result = matches_plt_pad(bytes, sizeof(bytes), &length);
  memset(bytes, 0, sizeof(bytes));
  bytes[0] = 0x66; bytes[1] = 0x0f; bytes[2] = 0x1f;
  bytes[3] = 0x44;
  result = matches_plt_pad(bytes, sizeof(bytes), &length);
  memset(bytes, 0, sizeof(bytes));
  result = matches_classic_plt0(bytes, 11);
  result = matches_classic_plt0(bytes, 12);
  bytes[0] = 0xff; result = matches_classic_plt0(bytes, 12);
  bytes[1] = 0x35; result = matches_classic_plt0(bytes, 12);
  bytes[6] = 0xff; result = matches_classic_plt0(bytes, 12);
  bytes[7] = 0x25; result = matches_classic_plt0(bytes, 12);
  memset(bytes, 0, sizeof(bytes));
  result = matches_cet_plt_indirect_entry(bytes, 9);
  bytes[0] = 0xf3; bytes[1] = 0x0f; bytes[2] = 0x1e; bytes[3] = 0xfa;
  result = matches_cet_plt_indirect_entry(bytes, 10);
  bytes[4] = 0xff; result = matches_cet_plt_indirect_entry(bytes, 10);
  bytes[5] = 0x25; result = matches_cet_plt_indirect_entry(bytes, 10);
  (void)result;
}
#endif

static xair_status reserve_data_references(xair_cfg_builder *builder) {
  size_t i;

  for (i = 0; i < builder->binary->segment_count; ++i) {
    const xair_binary_segment *segment = &builder->binary->segments[i];
    xair_status status;

    if ((segment->perms & XAIR_BINARY_PERM_EXEC) == 0 ||
        segment->file_size == 0 || segment->bytes == NULL) {
      continue;
    }
    status = scan_segment_for_data_references(builder, segment);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static xair_status add_entry_root(xair_cfg_builder *builder) {
  if (builder->options.entry == 0) {
    return XAIR_OK;
  }
  return xair_cfg_add_root_kind(builder, builder->options.entry,
                                XAIR_CFG_BUILD_ROOT_ENTRY);
}

static xair_status add_executable_segment_roots(xair_cfg_builder *builder) {
  size_t i;

  for (i = 0; i < builder->binary->segment_count; ++i) {
    const xair_binary_segment *segment = &builder->binary->segments[i];
    xair_status status;

    if ((segment->perms & XAIR_BINARY_PERM_EXEC) == 0 ||
        segment->file_size == 0) {
      continue;
    }
    status = xair_cfg_add_root_kind(builder, segment->va,
                                    XAIR_CFG_BUILD_ROOT_EXEC_SEGMENTS);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static uint32_t symbol_root_flags(const xair_binary_symbol *symbol) {
  uint32_t flags = XAIR_CFG_BUILD_ROOT_METADATA | XAIR_CFG_ROOT_DETAIL_SYMBOL;

  if ((symbol->flags & XAIR_BINARY_SYMBOL_EXPORT) != 0) {
    flags |= XAIR_CFG_ROOT_DETAIL_EXPORT;
  }
  if ((symbol->flags & XAIR_BINARY_SYMBOL_UNWIND) != 0) {
    flags |= XAIR_CFG_ROOT_DETAIL_UNWIND;
  }
  if ((symbol->flags & XAIR_BINARY_SYMBOL_INIT) != 0) {
    flags |= XAIR_CFG_ROOT_DETAIL_INIT;
  }
  if ((symbol->flags & XAIR_BINARY_SYMBOL_NO_RETURN) != 0) {
    flags |= XAIR_CFG_ROOT_DETAIL_NORETURN;
  }
  return flags;
}

static xair_status add_metadata_roots(xair_cfg_builder *builder) {
  size_t i;

  for (i = 0; i < builder->binary->symbol_count; ++i) {
    const xair_binary_symbol *symbol = &builder->binary->symbols[i];
    xair_status status;

    if ((symbol->flags & XAIR_BINARY_SYMBOL_FUNCTION) == 0 ||
        !is_executable_va(builder->binary, symbol->va)) {
      continue;
    }
    status =
        xair_cfg_add_root_kind(builder, symbol->va, symbol_root_flags(symbol));
    if (status != XAIR_OK) {
      return status;
    }
  }
  for (i = 0; i < builder->binary->metadata_count; ++i) {
    const xair_binary_metadata *metadata = &builder->binary->metadata[i];
    uint32_t flags = XAIR_CFG_BUILD_ROOT_METADATA;
    xair_status status;
    switch (metadata->kind) {
    case XAIR_BINARY_META_ENTRY_POINT:
      flags |= XAIR_CFG_BUILD_ROOT_ENTRY;
      break;
    case XAIR_BINARY_META_EXPORT:
      flags |= XAIR_CFG_ROOT_DETAIL_EXPORT;
      break;
    case XAIR_BINARY_META_FUNCTION_RANGE:
    case XAIR_BINARY_META_UNWIND_HANDLER:
      flags |= XAIR_CFG_ROOT_DETAIL_UNWIND;
      break;
    case XAIR_BINARY_META_TLS_CALLBACK:
      flags |= XAIR_CFG_ROOT_DETAIL_TLS_CALLBACK | XAIR_CFG_ROOT_DETAIL_INIT;
      break;
    case XAIR_BINARY_META_GUARD_CF_TARGET:
      flags |= XAIR_CFG_ROOT_DETAIL_GUARD_CF;
      break;
    case XAIR_BINARY_META_INITIALIZER:
      flags |= XAIR_CFG_ROOT_DETAIL_INIT;
      break;
    default:
      continue;
    }
    if (!is_executable_va(builder->binary, metadata->va))
      continue;
    status = xair_cfg_add_root_kind(builder, metadata->va, flags);
    if (status != XAIR_OK)
      return status;
  }
  return XAIR_OK;
}

static int matches_endbr64(const uint8_t *bytes, size_t remaining) {
  return remaining >= 4u && bytes[0] == 0xf3u && bytes[1] == 0x0fu &&
         bytes[2] == 0x1eu && bytes[3] == 0xfau;
}

static int matches_endbr32(const uint8_t *bytes, size_t remaining) {
  return remaining >= 4u && bytes[0] == 0xf3u && bytes[1] == 0x0fu &&
         bytes[2] == 0x1eu && bytes[3] == 0xfbu;
}

static int matches_x64_frame_setup(const uint8_t *bytes, size_t remaining) {
  if (remaining >= 4u && bytes[0] == 0x55u && bytes[1] == 0x48u &&
      bytes[2] == 0x89u && bytes[3] == 0xe5u) {
    return 1;
  }
  if (remaining >= 4u && bytes[0] == 0x55u && bytes[1] == 0x48u &&
      bytes[2] == 0x8bu && bytes[3] == 0xecu) {
    return 1;
  }
  return 0;
}

static int matches_x86_frame_setup(const uint8_t *bytes, size_t remaining) {
  if (remaining >= 3u && bytes[0] == 0x55u &&
      ((bytes[1] == 0x8bu && bytes[2] == 0xecu) ||
       (bytes[1] == 0x89u && bytes[2] == 0xe5u))) {
    return 1;
  }
  return 0;
}

static int matches_function_prologue(xair_arch arch, const uint8_t *bytes,
                                     size_t remaining) {
  if (arch == XAIR_ARCH_X86_64) {
    return matches_x64_frame_setup(bytes, remaining) ||
           (matches_endbr64(bytes, remaining) &&
            matches_x64_frame_setup(bytes + 4u, remaining - 4u));
  }
  if (arch == XAIR_ARCH_X86_32) {
    return matches_x86_frame_setup(bytes, remaining) ||
           (matches_endbr32(bytes, remaining) &&
            matches_x86_frame_setup(bytes + 4u, remaining - 4u));
  }
  return 0;
}

static int prologue_is_after_endbr(xair_arch arch, const uint8_t *segment_bytes,
                                   size_t offset, size_t remaining) {
  if (offset < 4u) {
    return 0;
  }
  if (arch == XAIR_ARCH_X86_64) {
    return matches_endbr64(segment_bytes + offset - 4u, 4u) &&
           matches_x64_frame_setup(segment_bytes + offset, remaining);
  }
  if (arch == XAIR_ARCH_X86_32) {
    return matches_endbr32(segment_bytes + offset - 4u, 4u) &&
           matches_x86_frame_setup(segment_bytes + offset, remaining);
  }
  return 0;
}

static xair_status
scan_segment_for_prologue_roots(xair_cfg_builder *builder,
                                const xair_binary_segment *segment) {
  size_t i;

  for (i = 0; i < segment->file_size; ++i) {
    uint64_t va;
    xair_status status;

    status = poll_root_scan(builder, i);
    if (status != XAIR_OK)
      return status;

    if (!add_u64_checked(segment->va, (uint64_t)i, &va)) {
      return XAIR_ERR_RANGE;
    }
    if (xair_cfg_reserved_range_containing(builder, va, NULL)) {
      continue;
    }
    if (prologue_is_after_endbr(builder->binary->arch, segment->bytes, i,
                                segment->file_size - i) ||
        !matches_function_prologue(builder->binary->arch, &segment->bytes[i],
                                   segment->file_size - i)) {
      continue;
    }
    status = xair_cfg_add_root_kind(builder, va, XAIR_CFG_BUILD_ROOT_PROLOGUES);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static xair_status add_prologue_roots(xair_cfg_builder *builder) {
  size_t i;

  for (i = 0; i < builder->binary->segment_count; ++i) {
    const xair_binary_segment *segment = &builder->binary->segments[i];
    xair_status status;

    if ((segment->perms & XAIR_BINARY_PERM_EXEC) == 0 ||
        segment->file_size == 0 || segment->bytes == NULL) {
      continue;
    }
    status = scan_segment_for_prologue_roots(builder, segment);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static int rel32_target_is_executable(const xair_binary_view *binary,
                                      const xair_binary_segment *segment,
                                      size_t offset, size_t fallthrough_offset,
                                      uint64_t *out_target) {
  uint64_t fallthrough;
  uint64_t target;
  int32_t rel;

  if (!add_u64_checked(segment->va, (uint64_t)fallthrough_offset,
                       &fallthrough)) {
    return 0;
  }
  rel = (int32_t)read_le32_unaligned(&segment->bytes[offset]);
  if (!add_i64_checked(fallthrough, (int64_t)rel, &target) ||
      !is_executable_va(binary, target)) {
    return 0;
  }
  if (out_target != NULL) {
    *out_target = target;
  }
  return 1;
}

static int matches_plt_pad(const uint8_t *bytes, size_t remaining,
                           size_t *out_len) {
  if (remaining >= 2u && bytes[0] == 0x66u && bytes[1] == 0x90u) {
    *out_len = 2u;
    return 1;
  }
  if (remaining >= 4u && bytes[0] == 0x0fu && bytes[1] == 0x1fu &&
      bytes[2] == 0x40u && bytes[3] == 0x00u) {
    *out_len = 4u;
    return 1;
  }
  if (remaining >= 6u && bytes[0] == 0x66u && bytes[1] == 0x0fu &&
      bytes[2] == 0x1fu && bytes[3] == 0x44u && bytes[4] == 0x00u &&
      bytes[5] == 0x00u) {
    *out_len = 6u;
    return 1;
  }
  return 0;
}

static int matches_classic_plt0(const uint8_t *bytes, size_t remaining) {
  return remaining >= 12u && bytes[0] == 0xffu && bytes[1] == 0x35u &&
         bytes[6] == 0xffu && bytes[7] == 0x25u;
}

static int matches_classic_plt_entry(const xair_binary_view *binary,
                                     const xair_binary_segment *segment,
                                     size_t offset, size_t remaining) {
  uint64_t target;

  return remaining >= 16u && segment->bytes[offset] == 0xffu &&
         segment->bytes[offset + 1u] == 0x25u &&
         segment->bytes[offset + 6u] == 0x68u &&
         segment->bytes[offset + 11u] == 0xe9u &&
         rel32_target_is_executable(binary, segment, offset + 12u, offset + 16u,
                                    &target) &&
         target < segment->va + (uint64_t)offset;
}

static int matches_cet_plt_resolver_entry(const xair_binary_view *binary,
                                          const xair_binary_segment *segment,
                                          size_t offset, size_t remaining) {
  uint64_t target;

  return remaining >= 14u &&
         matches_endbr64(&segment->bytes[offset], remaining) &&
         segment->bytes[offset + 4u] == 0x68u &&
         segment->bytes[offset + 9u] == 0xe9u &&
         rel32_target_is_executable(binary, segment, offset + 10u, offset + 14u,
                                    &target) &&
         target < segment->va + (uint64_t)offset;
}

static int matches_cet_plt_indirect_entry(const uint8_t *bytes,
                                          size_t remaining) {
  return remaining >= 10u && matches_endbr64(bytes, remaining) &&
         bytes[4] == 0xffu && bytes[5] == 0x25u;
}

static xair_status add_import_stub_root(xair_cfg_builder *builder,
                                        uint64_t va) {
  return xair_cfg_add_root_kind(builder, va, XAIR_CFG_BUILD_ROOT_IMPORT_STUBS);
}

static int inst_is_import_thunk(const xair_cfg_builder *builder,
                                const xair_cfg_decoded_inst *inst,
                                uint32_t *out_root_flags) {
  uint64_t target;
  uint32_t symbol_flags;

  *out_root_flags = XAIR_CFG_BUILD_ROOT_IMPORT_STUBS;
  if ((inst->kind != XAIR_CFG_DECODE_INDIRECT_JUMP &&
       inst->kind != XAIR_CFG_DECODE_INDIRECT_CALL) ||
      (inst->flags & XAIR_CFG_INST_HAS_MEMORY) == 0 ||
      !static_memory_target(inst, &target)) {
    return 0;
  }
  symbol_flags = xair_cfg_import_flags_at(&builder->import_index, target);
  if (symbol_flags == 0) {
    return 0;
  }
  if ((symbol_flags & XAIR_BINARY_SYMBOL_NO_RETURN) != 0) {
    *out_root_flags |= XAIR_CFG_ROOT_DETAIL_NORETURN;
  }
  return 1;
}

static xair_status
scan_segment_for_pe_import_thunks(xair_cfg_builder *builder,
                                  const xair_binary_segment *segment) {
  uint64_t pc = segment->va;
  uint64_t end;

  if (!add_u64_checked(segment->va, segment->file_size, &end)) {
    return XAIR_ERR_RANGE;
  }
  while (pc < end) {
    xair_cfg_decoded_inst inst;
    uint32_t root_flags;
    xair_status status = poll_root_scan(builder, pc - segment->va);

    if (status != XAIR_OK)
      return status;
    status = xair_cfg_decoder_decode(&builder->decoder, builder->binary, pc,
                                     &inst);

    if (status != XAIR_OK || inst.length == 0 || inst.length > end - pc) {
      ++pc;
      continue;
    }
    if (inst_is_import_thunk(builder, &inst, &root_flags)) {
      status = xair_cfg_add_root_kind(builder, pc, root_flags);
      if (status != XAIR_OK) {
        return status;
      }
      pc += (uint64_t)inst.length;
      continue;
    }
    ++pc;
  }
  return XAIR_OK;
}

static xair_status add_pe_import_stub_roots(xair_cfg_builder *builder) {
  size_t i;

  if (builder->binary->format != XAIR_BINARY_FORMAT_PE ||
      (builder->binary->arch != XAIR_ARCH_X86_64 &&
       builder->binary->arch != XAIR_ARCH_X86_32)) {
    return XAIR_OK;
  }
  for (i = 0; i < builder->binary->segment_count; ++i) {
    const xair_binary_segment *segment = &builder->binary->segments[i];
    xair_status status;

    if ((segment->perms & XAIR_BINARY_PERM_EXEC) == 0 ||
        segment->file_size == 0 || segment->bytes == NULL ||
        segment->file_size > (uint64_t)SIZE_MAX) {
      continue;
    }
    status = scan_segment_for_pe_import_thunks(builder, segment);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static xair_status maybe_add_plt_pad_root(xair_cfg_builder *builder,
                                          const xair_binary_segment *segment,
                                          size_t offset) {
  size_t pad_len = 0;
  uint64_t va;

  if (offset >= segment->file_size ||
      !matches_plt_pad(&segment->bytes[offset],
                       (size_t)(segment->file_size - offset), &pad_len)) {
    return XAIR_OK;
  }
  (void)pad_len;
  if (!add_u64_checked(segment->va, (uint64_t)offset, &va)) {
    return XAIR_ERR_RANGE;
  }
  return add_import_stub_root(builder, va);
}

static xair_status
scan_segment_for_import_stub_roots(xair_cfg_builder *builder,
                                   const xair_binary_segment *segment) {
  size_t i;

  for (i = 0; i < segment->file_size; ++i) {
    size_t remaining = (size_t)(segment->file_size - i);
    uint64_t va;
    size_t pad_offset = SIZE_MAX;
    xair_status status;

    status = poll_root_scan(builder, i);
    if (status != XAIR_OK)
      return status;

    if (builder->binary->arch == XAIR_ARCH_X86_64 &&
        matches_cet_plt_resolver_entry(builder->binary, segment, i,
                                       remaining)) {
      pad_offset = 14u;
    } else if (builder->binary->arch == XAIR_ARCH_X86_64 &&
               matches_cet_plt_indirect_entry(&segment->bytes[i], remaining)) {
      pad_offset = SIZE_MAX;
    } else if (matches_classic_plt_entry(builder->binary, segment, i,
                                         remaining)) {
      pad_offset = 16u;
    } else if (matches_classic_plt0(&segment->bytes[i], remaining)) {
      pad_offset = 12u;
    } else {
      continue;
    }
    if (!add_u64_checked(segment->va, (uint64_t)i, &va)) {
      return XAIR_ERR_RANGE;
    }
    status = add_import_stub_root(builder, va);
    if (status != XAIR_OK) {
      return status;
    }
    if (pad_offset != SIZE_MAX) {
      status = maybe_add_plt_pad_root(builder, segment, i + pad_offset);
      if (status != XAIR_OK) {
        return status;
      }
    }
  }
  return XAIR_OK;
}

static xair_status add_import_stub_roots(xair_cfg_builder *builder) {
  size_t i;
  xair_status status;

  if (builder->binary->format == XAIR_BINARY_FORMAT_PE) {
    return add_pe_import_stub_roots(builder);
  }

  if (builder->binary->format != XAIR_BINARY_FORMAT_ELF ||
      (builder->binary->arch != XAIR_ARCH_X86_64 &&
       builder->binary->arch != XAIR_ARCH_X86_32)) {
    return XAIR_OK;
  }
  for (i = 0; i < builder->binary->segment_count; ++i) {
    const xair_binary_segment *segment = &builder->binary->segments[i];

    if ((segment->perms & XAIR_BINARY_PERM_EXEC) == 0 ||
        segment->file_size == 0 || segment->bytes == NULL ||
        segment->file_size > (uint64_t)SIZE_MAX) {
      continue;
    }
    status = scan_segment_for_import_stub_roots(builder, segment);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static xair_status
scan_segment_for_direct_call_roots(xair_cfg_builder *builder,
                                   const xair_binary_segment *segment) {
  uint64_t pc = segment->va;
  uint64_t end;

  if (!add_u64_checked(segment->va, segment->file_size, &end)) {
    return XAIR_ERR_RANGE;
  }
  while (pc < end) {
    xair_cfg_decoded_inst inst;
    uint64_t reserved_end;
    xair_status status;

    status = poll_root_scan(builder, pc - segment->va);
    if (status != XAIR_OK)
      return status;

    if (xair_cfg_reserved_range_containing(builder, pc, &reserved_end)) {
      pc = reserved_end > pc && reserved_end <= end ? reserved_end : pc + 1u;
      continue;
    }
    status =
        xair_cfg_decoder_decode(&builder->decoder, builder->binary, pc, &inst);
    if (status != XAIR_OK || inst.length == 0 || inst.length > end - pc) {
      ++builder->stats.root_scan_decode_errors;
      ++pc;
      continue;
    }
    builder->stats.root_scan_bytes += inst.length;
    ++builder->stats.root_scan_instructions;
    if (inst.kind == XAIR_CFG_DECODE_DIRECT_CALL &&
        is_executable_va(builder->binary, inst.target) &&
        !xair_cfg_reserved_range_containing(builder, inst.target, NULL)) {
      status = xair_cfg_add_root_kind(builder, inst.target,
                                      XAIR_CFG_BUILD_ROOT_DIRECT_CALLS);
      if (status != XAIR_OK) {
        return status;
      }
    }
    pc += (uint64_t)inst.length;
  }
  return XAIR_OK;
}

static xair_status add_direct_call_roots(xair_cfg_builder *builder) {
  size_t i;

  for (i = 0; i < builder->binary->segment_count; ++i) {
    const xair_binary_segment *segment = &builder->binary->segments[i];
    xair_status status;

    if ((segment->perms & XAIR_BINARY_PERM_EXEC) == 0 ||
        segment->file_size == 0) {
      continue;
    }
    status = scan_segment_for_direct_call_roots(builder, segment);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

xair_status xair_cfg_add_binary_roots(xair_cfg_builder *builder,
                                      xair_error *error) {
  xair_status status;

  if (builder == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  if ((builder->options.flags & XAIR_CFG_BUILD_ROOT_ENTRY) != 0) {
    status = add_entry_root(builder);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "failed to add binary entry root");
      return status;
    }
  }
  if ((builder->options.flags & XAIR_CFG_BUILD_ROOT_EXEC_SEGMENTS) != 0) {
    status = add_executable_segment_roots(builder);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "failed to add executable segment roots");
      return status;
    }
  }
  if ((builder->options.flags & XAIR_CFG_BUILD_ROOT_METADATA) != 0) {
    status = add_metadata_roots(builder);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "failed to add metadata roots");
      return status;
    }
  }
  status = reserve_data_references(builder);
  if (status != XAIR_OK) {
    xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "failed to scan data references");
    return status;
  }
  if ((builder->options.flags & XAIR_CFG_BUILD_ROOT_PROLOGUES) != 0) {
    status = add_prologue_roots(builder);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "failed to add prologue roots");
      return status;
    }
  }
  if ((builder->options.flags & XAIR_CFG_BUILD_ROOT_IMPORT_STUBS) != 0) {
    status = add_import_stub_roots(builder);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "failed to add import stub roots");
      return status;
    }
  }
  if ((builder->options.flags & XAIR_CFG_BUILD_ROOT_DIRECT_CALLS) != 0) {
    status = add_direct_call_roots(builder);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "failed to add direct call roots");
      return status;
    }
  }
  return XAIR_OK;
}
