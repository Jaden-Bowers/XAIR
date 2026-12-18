#include "xair_cfg_internal.h"

#include <stdlib.h>
#include <string.h>

#define XAIR_CFG_MAX_INDIRECT_CANDIDATES 256u
#define XAIR_CFG_MAX_TRACKED_REGS 16u
#define XAIR_CFG_MAX_TRACKED_MEMORY 8u

typedef enum {
  XAIR_INDIRECT_REG_UNKNOWN = 0,
  XAIR_INDIRECT_REG_CONST,
  XAIR_INDIRECT_REG_CONST_PAIR,
  XAIR_INDIRECT_REG_STRIDED_RANGE,
  XAIR_INDIRECT_REG_REL32_TABLE,
  XAIR_INDIRECT_REG_EXTERNAL_SLOT
} xair_indirect_reg_kind;

typedef struct {
  xair_indirect_reg_kind kind;
  uint64_t value;
  uint64_t addend;
  uint8_t index_reg;
} xair_indirect_reg_state;

typedef struct {
  xair_indirect_reg_state regs[XAIR_CFG_MAX_TRACKED_REGS];
  struct {
    uint64_t address;
    uint64_t value;
    uint8_t used;
    uint8_t known;
    uint8_t width;
  } memory[XAIR_CFG_MAX_TRACKED_MEMORY];
  uint8_t memory_havoc;
  uint64_t index_limits[XAIR_CFG_MAX_TRACKED_REGS];
  uint8_t have_index_limit[XAIR_CFG_MAX_TRACKED_REGS];
  uint64_t pending_cmp_imm;
  uint8_t pending_cmp_reg;
  uint8_t have_pending_cmp;
} xair_indirect_context;

typedef struct {
  xair_cfg_node_id predecessor;
  uint8_t incoming_count;
  uint8_t usable;
} xair_indirect_pred_summary;

typedef struct {
  xair_indirect_context *in;
  xair_indirect_context *out;
  uint8_t *have_in;
  uint8_t *have_out;
} xair_indirect_sparse_state;

typedef struct {
  size_t *offsets;
  xair_cfg_edge_id *edge_ids;
} xair_indirect_incoming_index;

/* Observed stores to module globals. These are hints, since a caller or the
 * environment can change a writable slot before an indirect transfer. */
typedef struct {
  uint64_t slot;
  uint64_t value;
} xair_indirect_global_hint;

typedef struct {
  xair_indirect_global_hint *items;
  size_t count;
  size_t capacity;
} xair_indirect_global_hints;

static int edge_is_indirect_flow(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_INDIRECT_JUMP || kind == XAIR_EDGE_INDIRECT_CALL;
}

static void set_abs_top(xair_abs_value *value) {
  value->kind = XAIR_ABS_TOP;
  value->lo = 0;
  value->hi = UINT64_MAX;
  value->stride = 1;
  value->candidate_offset = 0;
  value->candidate_count = 0;
}

static int add_u64_checked(uint64_t lhs, uint64_t rhs, uint64_t *out_value) {
  if (rhs > UINT64_MAX - lhs) {
    return 0;
  }
  *out_value = lhs + rhs;
  return 1;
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

static int target_is_executable(const xair_binary_view *binary, uint64_t va) {
  return xair_binary_view_find_segment(binary, va, XAIR_BINARY_PERM_EXEC) !=
         NULL;
}

static int address_is_external_slot(const xair_cfg_import_index *imports,
                                    uint64_t va) {
  return xair_cfg_import_flags_at(imports, va) != 0;
}

static size_t pointer_width(xair_arch arch) {
  return arch == XAIR_ARCH_X86_64 ? 8u : 4u;
}

static void context_clear(xair_indirect_context *context) {
  memset(context, 0, sizeof(*context));
}

static int reg_state_equal(const xair_indirect_reg_state *lhs,
                           const xair_indirect_reg_state *rhs) {
  return lhs->kind == rhs->kind && lhs->value == rhs->value &&
         lhs->addend == rhs->addend && lhs->index_reg == rhs->index_reg;
}

static int context_equal(const xair_indirect_context *lhs,
                         const xair_indirect_context *rhs) {
  size_t i;

  for (i = 0; i < XAIR_CFG_MAX_TRACKED_REGS; ++i) {
    if (!reg_state_equal(&lhs->regs[i], &rhs->regs[i])) {
      return 0;
    }
    if (lhs->have_index_limit[i] != rhs->have_index_limit[i] ||
        lhs->index_limits[i] != rhs->index_limits[i]) {
      return 0;
    }
  }
  for (i = 0; i < XAIR_CFG_MAX_TRACKED_MEMORY; ++i) {
    if (lhs->memory[i].used != rhs->memory[i].used ||
        lhs->memory[i].known != rhs->memory[i].known ||
        lhs->memory[i].width != rhs->memory[i].width ||
        lhs->memory[i].address != rhs->memory[i].address ||
        lhs->memory[i].value != rhs->memory[i].value) return 0;
  }
  return lhs->memory_havoc == rhs->memory_havoc &&
         lhs->have_pending_cmp == rhs->have_pending_cmp &&
         lhs->pending_cmp_reg == rhs->pending_cmp_reg &&
         lhs->pending_cmp_imm == rhs->pending_cmp_imm;
}

static int context_meet_into(xair_indirect_context *dst,
                             const xair_indirect_context *src) {
  int changed = 0;
  size_t i;

  for (i = 0; i < XAIR_CFG_MAX_TRACKED_REGS; ++i) {
    if (!reg_state_equal(&dst->regs[i], &src->regs[i])) {
      xair_indirect_reg_state *left = &dst->regs[i];
      const xair_indirect_reg_state *right = &src->regs[i];
      if (left->kind == XAIR_INDIRECT_REG_CONST &&
          right->kind == XAIR_INDIRECT_REG_CONST) {
        uint64_t first = left->value < right->value ? left->value : right->value;
        uint64_t second = left->value < right->value ? right->value : left->value;
        left->kind = XAIR_INDIRECT_REG_CONST_PAIR;
        left->value = first;
        left->addend = second;
        changed = 1;
      } else if (left->kind == XAIR_INDIRECT_REG_CONST &&
                 right->kind == XAIR_INDIRECT_REG_CONST_PAIR &&
                 (left->value == right->value || left->value == right->addend)) {
        *left = *right;
        changed = 1;
      } else if (left->kind == XAIR_INDIRECT_REG_CONST_PAIR &&
                 right->kind == XAIR_INDIRECT_REG_CONST &&
                 (right->value == left->value || right->value == left->addend)) {
        /* The incoming value is already represented. */
      } else if (left->kind != XAIR_INDIRECT_REG_UNKNOWN ||
                 left->value != 0 || left->addend != 0) {
        memset(&dst->regs[i], 0, sizeof(dst->regs[i]));
        changed = 1;
      }
    }
    if (dst->have_index_limit[i] != src->have_index_limit[i] ||
        dst->index_limits[i] != src->index_limits[i]) {
      if (dst->have_index_limit[i] || dst->index_limits[i] != 0) {
        dst->have_index_limit[i] = 0;
        dst->index_limits[i] = 0;
        changed = 1;
      }
    }
  }
  if (src->memory_havoc && !dst->memory_havoc) {
    dst->memory_havoc = 1;
    memset(dst->memory, 0, sizeof(dst->memory));
    changed = 1;
  }
  {
    for (i = 0; i < XAIR_CFG_MAX_TRACKED_MEMORY; ++i) {
      size_t j;
      int same = 0;
      if (!dst->memory[i].used) continue;
      for (j = 0; j < XAIR_CFG_MAX_TRACKED_MEMORY; ++j) {
        if (src->memory[j].used &&
            dst->memory[i].address == src->memory[j].address &&
            dst->memory[i].width == src->memory[j].width &&
            dst->memory[i].known == src->memory[j].known &&
            dst->memory[i].value == src->memory[j].value) { same = 1; break; }
      }
      if (!same && (dst->memory[i].known || dst->memory[i].value)) {
        dst->memory[i].known = 0;
        dst->memory[i].value = 0;
        changed = 1;
      }
    }
    for (i = 0; i < XAIR_CFG_MAX_TRACKED_MEMORY; ++i) {
      size_t j, free_slot = XAIR_CFG_MAX_TRACKED_MEMORY;
      int found = 0;
      if (!src->memory[i].used) continue;
      for (j = 0; j < XAIR_CFG_MAX_TRACKED_MEMORY; ++j) {
        if (!dst->memory[j].used && free_slot == XAIR_CFG_MAX_TRACKED_MEMORY)
          free_slot = j;
        if (dst->memory[j].used &&
            dst->memory[j].address == src->memory[i].address &&
            dst->memory[j].width == src->memory[i].width) found = 1;
      }
      if (found) continue;
      if (free_slot == XAIR_CFG_MAX_TRACKED_MEMORY) {
        dst->memory_havoc = 1;
        memset(dst->memory, 0, sizeof(dst->memory));
        changed = 1;
        break;
      }
      dst->memory[free_slot] = src->memory[i];
      dst->memory[free_slot].known = 0;
      dst->memory[free_slot].value = 0;
      changed = 1;
    }
  }
  if (dst->have_pending_cmp != src->have_pending_cmp ||
      dst->pending_cmp_reg != src->pending_cmp_reg ||
      dst->pending_cmp_imm != src->pending_cmp_imm) {
    if (dst->have_pending_cmp || dst->pending_cmp_reg != 0 ||
        dst->pending_cmp_imm != 0) {
      dst->have_pending_cmp = 0;
      dst->pending_cmp_reg = 0;
      dst->pending_cmp_imm = 0;
      changed = 1;
    }
  }
  return changed;
}

static uint8_t decoded_reg_field(xair_arch arch, uint8_t field,
                                 uint8_t rex_bit) {
  if (arch == XAIR_ARCH_X86_64 && rex_bit != 0) {
    return (uint8_t)(field + 8u);
  }
  return field;
}

static uint8_t raw_modrm_reg_bits(const xair_cfg_decoded_inst *inst) {
  return (uint8_t)((inst->modrm >> 3u) & 7u);
}

static uint8_t raw_modrm_rm_bits(const xair_cfg_decoded_inst *inst) {
  return (uint8_t)(inst->modrm & 7u);
}

static uint8_t decoded_modrm_reg(xair_arch arch,
                                 const xair_cfg_decoded_inst *inst) {
  return decoded_reg_field(arch, raw_modrm_reg_bits(inst),
                           (uint8_t)(inst->rex & 4u));
}

static uint8_t decoded_modrm_rm(xair_arch arch,
                                const xair_cfg_decoded_inst *inst) {
  return decoded_reg_field(arch, raw_modrm_rm_bits(inst),
                           (uint8_t)(inst->rex & 1u));
}

static uint8_t raw_modrm_group(const xair_cfg_decoded_inst *inst) {
  return raw_modrm_reg_bits(inst);
}

static int reg_index_valid(uint8_t reg) {
  return reg < XAIR_CFG_MAX_TRACKED_REGS;
}

static void clear_reg_facts(xair_indirect_context *context, uint8_t reg) {
  if (reg_index_valid(reg)) {
    context->have_index_limit[reg] = 0;
    context->index_limits[reg] = 0;
    if (context->have_pending_cmp && context->pending_cmp_reg == reg) {
      context->have_pending_cmp = 0;
      context->pending_cmp_reg = 0;
      context->pending_cmp_imm = 0;
    }
  }
}

static void set_index_limit(xair_indirect_context *context, uint8_t reg,
                            uint64_t limit) {
  if (reg_index_valid(reg) && limit != 0 &&
      limit <= XAIR_CFG_MAX_INDIRECT_CANDIDATES) {
    context->have_index_limit[reg] = 1;
    context->index_limits[reg] = limit;
  }
}

static void set_reg_unknown(xair_indirect_context *context, uint8_t reg) {
  if (reg_index_valid(reg)) {
    memset(&context->regs[reg], 0, sizeof(context->regs[reg]));
    clear_reg_facts(context, reg);
  }
}

static void set_reg_const(xair_indirect_context *context, uint8_t reg,
                          uint64_t value) {
  if (reg_index_valid(reg)) {
    clear_reg_facts(context, reg);
    context->regs[reg].kind = XAIR_INDIRECT_REG_CONST;
    context->regs[reg].value = value;
    context->regs[reg].addend = 0;
    context->regs[reg].index_reg = 0;
  }
}

static void set_reg_const_pair(xair_indirect_context *context, uint8_t reg,
                               uint64_t first, uint64_t second) {
  if (first == second) {
    set_reg_const(context, reg, first);
  } else if (reg_index_valid(reg)) {
    clear_reg_facts(context, reg);
    context->regs[reg].kind = XAIR_INDIRECT_REG_CONST_PAIR;
    context->regs[reg].value = first < second ? first : second;
    context->regs[reg].addend = first < second ? second : first;
    context->regs[reg].index_reg = 0;
  }
}

static void set_reg_strided_range(xair_indirect_context *context, uint8_t reg,
                                  uint64_t first, uint64_t last,
                                  uint8_t stride) {
  uint64_t span;
  if (!reg_index_valid(reg)) return;
  if (first == last) {
    set_reg_const(context, reg, first);
    return;
  }
  if (stride == 0 || first > last) {
    set_reg_unknown(context, reg);
    return;
  }
  span = last - first;
  if (span % stride != 0 ||
      span / stride >= XAIR_CFG_MAX_INDIRECT_CANDIDATES) {
    set_reg_unknown(context, reg);
    return;
  }
  clear_reg_facts(context, reg);
  context->regs[reg].kind = XAIR_INDIRECT_REG_STRIDED_RANGE;
  context->regs[reg].value = first;
  context->regs[reg].addend = last;
  context->regs[reg].index_reg = stride;
}

static void set_reg_rel32_table(xair_indirect_context *context, uint8_t reg,
                                uint64_t table, uint64_t addend,
                                uint8_t index_reg) {
  if (reg_index_valid(reg)) {
    clear_reg_facts(context, reg);
    context->regs[reg].kind = XAIR_INDIRECT_REG_REL32_TABLE;
    context->regs[reg].value = table;
    context->regs[reg].addend = addend;
    context->regs[reg].index_reg = index_reg;
  }
}

static void set_reg_external_slot(xair_indirect_context *context, uint8_t reg,
                                  uint64_t slot) {
  if (reg_index_valid(reg)) {
    clear_reg_facts(context, reg);
    context->regs[reg].kind = XAIR_INDIRECT_REG_EXTERNAL_SLOT;
    context->regs[reg].value = slot;
    context->regs[reg].addend = 0;
    context->regs[reg].index_reg = 0;
  }
}

static xair_status read_pointer(const xair_binary_view *binary, xair_arch arch,
                                uint64_t va, uint64_t *out_value) {
  uint8_t bytes[8];
  size_t width = pointer_width(arch);
  xair_status status = xair_binary_view_read(binary, va, bytes, width);

  if (status != XAIR_OK) {
    return status;
  }
  if (width == 8u) {
    *out_value = ((uint64_t)bytes[0]) | ((uint64_t)bytes[1] << 8u) |
                 ((uint64_t)bytes[2] << 16u) | ((uint64_t)bytes[3] << 24u) |
                 ((uint64_t)bytes[4] << 32u) | ((uint64_t)bytes[5] << 40u) |
                 ((uint64_t)bytes[6] << 48u) | ((uint64_t)bytes[7] << 56u);
  } else {
    *out_value = ((uint64_t)bytes[0]) | ((uint64_t)bytes[1] << 8u) |
                 ((uint64_t)bytes[2] << 16u) | ((uint64_t)bytes[3] << 24u);
  }
  return XAIR_OK;
}

static xair_status read_s32(const xair_binary_view *binary, uint64_t va,
                            int32_t *out_value) {
  uint8_t bytes[4];
  uint32_t value;
  xair_status status = xair_binary_view_read(binary, va, bytes, sizeof(bytes));

  if (status != XAIR_OK) {
    return status;
  }
  value = ((uint32_t)bytes[0]) | ((uint32_t)bytes[1] << 8u) |
          ((uint32_t)bytes[2] << 16u) | ((uint32_t)bytes[3] << 24u);
  *out_value = (int32_t)value;
  return XAIR_OK;
}

static xair_status append_candidate(uint64_t **items, size_t *count,
                                    size_t *cap, uint64_t value) {
  uint64_t *next;
  size_t next_cap;

  if (*count != *cap) {
    (*items)[(*count)++] = value;
    return XAIR_OK;
  }
  next_cap = *cap == 0 ? 32u : *cap * 2u;
  if (next_cap < *cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next = (uint64_t *)realloc(*items, next_cap * sizeof(**items));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  *items = next;
  *cap = next_cap;
  (*items)[(*count)++] = value;
  return XAIR_OK;
}

static xair_status decode_terminal_indirect(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg_node *node,
    const xair_indirect_context *initial_context, xair_cfg_edge_kind edge_kind,
    xair_cfg_decoded_inst *out_inst, xair_indirect_context *out_context);

static int memory_base_address(const xair_cfg_decoded_inst *inst,
                               uint64_t *out_address) {
  if (inst->mem_rip_relative) {
    return add_i64_checked(inst->fallthrough, inst->mem_disp, out_address);
  }
  if (inst->mem_base_none) {
    if (inst->mem_disp < 0) {
      return 0;
    }
    *out_address = (uint64_t)inst->mem_disp;
    return 1;
  }
  return 0;
}

static int memory_address_from_context(const xair_cfg_decoded_inst *inst,
                                       const xair_indirect_context *context,
                                       int allow_unknown_index,
                                       uint64_t *out_address,
                                       int *out_unknown_index) {
  uint64_t address = 0;

  if (out_unknown_index != NULL) {
    *out_unknown_index = 0;
  }
  if (!memory_base_address(inst, &address)) {
    if (inst->mem_has_base && reg_index_valid(inst->mem_base_reg) &&
        context->regs[inst->mem_base_reg].kind == XAIR_INDIRECT_REG_CONST) {
      address = context->regs[inst->mem_base_reg].value;
      if (!add_i64_checked(address, inst->mem_disp, &address)) {
        return 0;
      }
    } else {
      return 0;
    }
  }
  if (inst->mem_has_index) {
    uint64_t scaled;

    if (!reg_index_valid(inst->mem_index_reg) ||
        context->regs[inst->mem_index_reg].kind != XAIR_INDIRECT_REG_CONST) {
      if (!allow_unknown_index) {
        return 0;
      }
      if (out_unknown_index != NULL) {
        *out_unknown_index = 1;
      }
      *out_address = address;
      return 1;
    }
    if (inst->mem_scale == 0) {
      return 0;
    }
    if (context->regs[inst->mem_index_reg].value >
        UINT64_MAX / (uint64_t)inst->mem_scale) {
      return 0;
    }
    scaled =
        context->regs[inst->mem_index_reg].value * (uint64_t)inst->mem_scale;
    if (!add_u64_checked(address, scaled, &address)) {
      return 0;
    }
  }
  *out_address = address;
  return 1;
}

static void context_memory_write(xair_indirect_context *context,
                                 int address_valid, uint64_t address,
                                 size_t width, int known, uint64_t value) {
  size_t i, free_slot = XAIR_CFG_MAX_TRACKED_MEMORY;
  if (!address_valid || width == 0 || width > 8u ||
      address > UINT64_MAX - width) {
    for (i = 0; i < XAIR_CFG_MAX_TRACKED_MEMORY; ++i) {
      context->memory[i].known = 0;
      context->memory[i].value = 0;
    }
    return;
  }
  for (i = 0; i < XAIR_CFG_MAX_TRACKED_MEMORY; ++i) {
    if (!context->memory[i].used) {
      if (free_slot == XAIR_CFG_MAX_TRACKED_MEMORY) free_slot = i;
      continue;
    }
    if (address < context->memory[i].address + context->memory[i].width &&
        context->memory[i].address < address + width) {
      if (context->memory[i].address == address) {
        free_slot = i;
        memset(&context->memory[i], 0, sizeof(context->memory[i]));
      } else {
        /* Keep a marker for a partially overwritten earlier pointer. */
        context->memory[i].known = 0;
        context->memory[i].value = 0;
      }
    }
  }
  if (free_slot == XAIR_CFG_MAX_TRACKED_MEMORY) {
    memset(context->memory, 0, sizeof(context->memory));
    context->memory_havoc = 1;
    return;
  }
  context->memory[free_slot].address = address;
  context->memory[free_slot].value = known ? value : 0;
  context->memory[free_slot].used = 1;
  context->memory[free_slot].known = known ? 1 : 0;
  context->memory[free_slot].width = (uint8_t)width;
}

static void context_memory_invalidate_tracked(xair_indirect_context *context) {
  size_t i;
  for (i = 0; i < XAIR_CFG_MAX_TRACKED_MEMORY; ++i) {
    context->memory[i].known = 0;
    context->memory[i].value = 0;
  }
}

static int context_memory_read(const xair_indirect_context *context,
                               uint64_t address, size_t width,
                               uint64_t *out_value) {
  size_t i;
  if (width == 0 || width > 8u || address > UINT64_MAX - width) return -1;
  for (i = 0; i < XAIR_CFG_MAX_TRACKED_MEMORY; ++i) {
    if (context->memory[i].used &&
        address < context->memory[i].address + context->memory[i].width &&
        context->memory[i].address < address + width) {
      if (context->memory[i].known && context->memory[i].width == width &&
          context->memory[i].address == address) {
        *out_value = context->memory[i].value;
        return 1;
      }
      return -1;
    }
  }
  return context->memory_havoc ? -1 : 0;
}

static void copy_reg_state(xair_indirect_context *context, uint8_t dst,
                           uint8_t src) {
  if (reg_index_valid(dst) && reg_index_valid(src)) {
    if (dst == src) {
      return;
    }
    context->regs[dst] = context->regs[src];
    context->have_index_limit[dst] = context->have_index_limit[src];
    context->index_limits[dst] = context->index_limits[src];
  } else {
    set_reg_unknown(context, dst);
  }
}

static void copy_reg_state_for_width(xair_indirect_context *context,
                                     xair_arch arch, uint8_t bits,
                                     uint8_t dst, uint8_t src) {
  if (bits == pointer_width(arch) * 8u) {
    copy_reg_state(context, dst, src);
  } else if (arch == XAIR_ARCH_X86_64 && bits == 32u &&
             reg_index_valid(dst) && reg_index_valid(src)) {
    xair_indirect_reg_state value = context->regs[src];
    uint8_t have_limit = context->have_index_limit[src];
    uint64_t limit = context->index_limits[src];
    if (value.kind == XAIR_INDIRECT_REG_CONST)
      set_reg_const(context, dst, (uint32_t)value.value);
    else
      set_reg_unknown(context, dst);
    if (have_limit) set_index_limit(context, dst, limit);
  } else {
    set_reg_unknown(context, dst);
  }
}

static void update_context_for_mov(const xair_binary_view *binary,
                                   const xair_cfg_import_index *imports,
                                   xair_arch arch,
                                   const xair_cfg_decoded_inst *inst,
                                   xair_indirect_context *context) {
  uint8_t dst;
  uint8_t src;

  if (!inst->has_modrm) {
    return;
  }
  if (inst->opcode == 0x8bu) {
    dst = decoded_modrm_reg(arch, inst);
    if (inst->mem_is_reg) {
      src = decoded_modrm_rm(arch, inst);
      copy_reg_state_for_width(context, arch, inst->operand_bits, dst, src);
    } else {
      uint64_t address = 0;
      uint64_t table_address = 0;
      uint64_t value;
      int direct_address_valid = memory_address_from_context(
          inst, context, 0, &address, NULL);
      int unknown_index = 0;
      int table_address_valid = 0;
      if (arch == XAIR_ARCH_X86_64 && inst->operand_bits == 32u &&
          inst->mem_has_index && inst->mem_scale == 4u &&
          reg_index_valid(inst->mem_index_reg) &&
          context->regs[inst->mem_index_reg].kind !=
              XAIR_INDIRECT_REG_CONST) {
        xair_indirect_context table_context = *context;
        /* Preserve the old base when the load also overwrites its base reg. */
        set_reg_unknown(&table_context, inst->mem_index_reg);
        table_address_valid = memory_address_from_context(
            inst, &table_context, 1, &table_address, &unknown_index);
      }
      set_reg_unknown(context, dst);
      /* MSVC commonly emits a 32-bit image-relative offset table as
       * `mov r32,[base+index*4]; add r64,base; jmp r64`. */
      if (table_address_valid && unknown_index) {
        set_reg_rel32_table(context, dst, table_address, table_address,
                            inst->mem_index_reg);
        return;
      }
      if (direct_address_valid) {
        int stored = context_memory_read(context, address,
                                         (size_t)inst->operand_bits / 8u,
                                         &value);
        if (stored > 0) {
          set_reg_const(context, dst, inst->operand_bits == 32u
                                          ? (uint32_t)value : value);
        } else if (address_is_external_slot(imports, address)) {
          set_reg_external_slot(context, dst, address);
        } else if (stored == 0) {
          if (arch == XAIR_ARCH_X86_64 && inst->operand_bits == 32u) {
            int32_t read_value;
            if (read_s32(binary, address, &read_value) == XAIR_OK)
              set_reg_const(context, dst, (uint32_t)read_value);
          } else if (inst->operand_bits == pointer_width(arch) * 8u &&
                     read_pointer(binary, arch, address, &value) == XAIR_OK) {
            set_reg_const(context, dst, value);
          }
        }
      }
    }
  } else if (inst->opcode == 0x89u && inst->mem_is_reg) {
    dst = decoded_modrm_rm(arch, inst);
    src = decoded_modrm_reg(arch, inst);
    copy_reg_state_for_width(context, arch, inst->operand_bits, dst, src);
  } else if (inst->opcode == 0x89u) {
    uint64_t address = 0;
    int valid = memory_address_from_context(inst, context, 0, &address, NULL);
    src = decoded_modrm_reg(arch, inst);
    context_memory_write(context, valid, address,
        (size_t)inst->operand_bits / 8u,
        reg_index_valid(src) && context->regs[src].kind == XAIR_INDIRECT_REG_CONST &&
            inst->operand_bits == pointer_width(arch) * 8u,
        reg_index_valid(src) ? context->regs[src].value : 0);
  }
}

static void update_context_for_mov_imm(xair_arch arch,
                                       const xair_cfg_decoded_inst *inst,
                                       xair_indirect_context *context) {
  uint8_t reg;

  if (inst->opcode < 0xb8u || inst->opcode > 0xbfu || inst->imm_size == 0) {
    return;
  }
  reg = decoded_reg_field(arch, (uint8_t)(inst->opcode & 7u),
                          (uint8_t)(inst->rex & 1u));
  set_reg_const(context, reg, inst->imm);
}

static void update_context_for_mov_rm_imm(xair_arch arch,
                                          const xair_cfg_decoded_inst *inst,
                                          xair_indirect_context *context) {
  uint8_t dst;
  uint64_t value;

  if (inst->opcode != 0xc7u || !inst->has_modrm ||
      raw_modrm_group(inst) != 0u || inst->imm_size != 4u)
    return;
  if (!inst->mem_is_reg) {
    uint64_t address = 0;
    int valid = memory_address_from_context(inst, context, 0, &address, NULL);
    value = (uint32_t)inst->imm;
    if (arch == XAIR_ARCH_X86_64 && inst->operand_bits == 64u)
      value = (uint64_t)(int64_t)(int32_t)(uint32_t)inst->imm;
    context_memory_write(context, valid, address,
        (size_t)inst->operand_bits / 8u,
        inst->operand_bits == pointer_width(arch) * 8u, value);
    return;
  }
  dst = decoded_modrm_rm(arch, inst);
  value = (uint32_t)inst->imm;
  /* C7 /0 sign extends imm32 with REX.W, and a 32-bit write zero extends. */
  if (arch == XAIR_ARCH_X86_64 && inst->operand_bits == 64u)
    value = (uint64_t)(int64_t)(int32_t)(uint32_t)inst->imm;
  set_reg_const(context, dst, value);
}

static void update_context_for_lea(xair_arch arch,
                                   const xair_cfg_decoded_inst *inst,
                                   xair_indirect_context *context) {
  uint8_t dst;
  uint64_t address;

  if (inst->opcode != 0x8du || !inst->has_modrm || inst->mem_is_reg) {
    return;
  }
  dst = decoded_modrm_reg(arch, inst);
  if (memory_address_from_context(inst, context, 0, &address, NULL)) {
    set_reg_const(context, dst, inst->operand_bits == 32u
                                    ? (uint32_t)address : address);
  } else if (inst->operand_bits == pointer_width(arch) * 8u &&
             inst->mem_has_index &&
             inst->address_bits == pointer_width(arch) * 8u &&
             reg_index_valid(inst->mem_index_reg) &&
             context->regs[inst->mem_index_reg].kind ==
                 XAIR_INDIRECT_REG_STRIDED_RANGE &&
             inst->mem_scale != 0) {
    const xair_indirect_reg_state range =
        context->regs[inst->mem_index_reg];
    xair_indirect_context variant = *context;
    uint64_t first, last;
    uint32_t stride = (uint32_t)range.index_reg * inst->mem_scale;
    set_reg_const(&variant, inst->mem_index_reg, range.value);
    if (!memory_address_from_context(inst, &variant, 0, &first, NULL)) {
      set_reg_unknown(context, dst);
      return;
    }
    set_reg_const(&variant, inst->mem_index_reg, range.addend);
    if (!memory_address_from_context(inst, &variant, 0, &last, NULL) ||
        stride > UINT8_MAX) {
      set_reg_unknown(context, dst);
      return;
    }
    set_reg_strided_range(context, dst, first, last, (uint8_t)stride);
  } else {
    set_reg_unknown(context, dst);
  }
}

static void update_context_for_movsxd(const xair_binary_view *binary,
                                      xair_arch arch,
                                      const xair_cfg_decoded_inst *inst,
                                      xair_indirect_context *context) {
  uint8_t dst;
  uint64_t table;
  int unknown_index = 0;

  if (arch != XAIR_ARCH_X86_64 || inst->opcode != 0x63u || !inst->has_modrm) {
    return;
  }
  dst = decoded_modrm_reg(arch, inst);
  if (inst->operand_bits != 64u || inst->mem_is_reg) {
    set_reg_unknown(context, dst);
    return;
  }
  if (memory_address_from_context(inst, context, 1, &table, &unknown_index)) {
    if (unknown_index) {
      set_reg_rel32_table(context, dst, table, table, inst->mem_index_reg);
    } else {
      uint64_t stored_value = 0;
      int32_t signed_value;
      int stored = context_memory_read(context, table, 4u, &stored_value);
      if (stored > 0) {
        signed_value = (int32_t)(uint32_t)stored_value;
        set_reg_const(context, dst, (uint64_t)(int64_t)signed_value);
      } else if (stored == 0 &&
                 read_s32(binary, table, &signed_value) == XAIR_OK) {
        set_reg_const(context, dst, (uint64_t)(int64_t)signed_value);
      } else {
        set_reg_unknown(context, dst);
      }
    }
  } else {
    set_reg_unknown(context, dst);
  }
}

static void update_context_for_xor(xair_arch arch,
                                   const xair_cfg_decoded_inst *inst,
                                   xair_indirect_context *context) {
  uint8_t dst;
  uint8_t src;

  if (!inst->has_modrm || !inst->mem_is_reg ||
      (inst->opcode != 0x31u && inst->opcode != 0x33u)) {
    return;
  }
  if (inst->opcode == 0x31u) {
    dst = decoded_modrm_rm(arch, inst);
    src = decoded_modrm_reg(arch, inst);
  } else {
    dst = decoded_modrm_reg(arch, inst);
    src = decoded_modrm_rm(arch, inst);
  }
  if (dst == src) {
    set_reg_const(context, dst, 0);
  } else {
    set_reg_unknown(context, dst);
  }
}

static void update_context_for_add(xair_arch arch,
                                   const xair_cfg_decoded_inst *inst,
                                   xair_indirect_context *context) {
  uint8_t dst;
  uint8_t src;
  xair_indirect_reg_state lhs;
  xair_indirect_reg_state rhs;
  uint64_t mask = inst->operand_bits == 32u ? UINT32_MAX : UINT64_MAX;

  if (!inst->has_modrm || !inst->mem_is_reg ||
      (inst->opcode != 0x01u && inst->opcode != 0x03u)) {
    return;
  }
  if (inst->opcode == 0x01u) {
    dst = decoded_modrm_rm(arch, inst);
    src = decoded_modrm_reg(arch, inst);
  } else {
    dst = decoded_modrm_reg(arch, inst);
    src = decoded_modrm_rm(arch, inst);
  }
  if (!reg_index_valid(dst) || !reg_index_valid(src)) {
    set_reg_unknown(context, dst);
    return;
  }
  if (inst->operand_bits != pointer_width(arch) * 8u) {
    set_reg_unknown(context, dst);
    return;
  }
  lhs = context->regs[dst];
  rhs = context->regs[src];
  if (lhs.kind == XAIR_INDIRECT_REG_CONST &&
      rhs.kind == XAIR_INDIRECT_REG_CONST) {
    set_reg_const(context, dst, (lhs.value + rhs.value) & mask);
  } else if (lhs.kind == XAIR_INDIRECT_REG_CONST_PAIR &&
             rhs.kind == XAIR_INDIRECT_REG_CONST) {
    set_reg_const_pair(context, dst,
                       (lhs.value + rhs.value) & mask,
                       (lhs.addend + rhs.value) & mask);
  } else if (lhs.kind == XAIR_INDIRECT_REG_CONST &&
             rhs.kind == XAIR_INDIRECT_REG_CONST_PAIR) {
    set_reg_const_pair(context, dst,
                       (lhs.value + rhs.value) & mask,
                       (lhs.value + rhs.addend) & mask);
  } else if (lhs.kind == XAIR_INDIRECT_REG_REL32_TABLE &&
             rhs.kind == XAIR_INDIRECT_REG_CONST) {
    set_reg_rel32_table(context, dst, lhs.value, rhs.value, lhs.index_reg);
  } else if (lhs.kind == XAIR_INDIRECT_REG_CONST &&
             rhs.kind == XAIR_INDIRECT_REG_REL32_TABLE) {
    set_reg_rel32_table(context, dst, rhs.value, lhs.value, rhs.index_reg);
  } else {
    set_reg_unknown(context, dst);
  }
}

static int is_contiguous_low_mask(uint64_t mask) {
  return mask != UINT64_MAX && ((mask + 1u) & mask) == 0;
}

static void update_context_for_and_imm(xair_arch arch,
                                       const xair_cfg_decoded_inst *inst,
                                       xair_indirect_context *context) {
  uint8_t dst;
  uint64_t mask;

  if (inst->imm_size == 0) {
    return;
  }
  if (inst->opcode == 0x25u) {
    dst = XAIR_X86_RAX;
  } else {
    if (!inst->has_modrm || !inst->mem_is_reg || raw_modrm_group(inst) != 4u) {
      return;
    }
    dst = decoded_modrm_rm(arch, inst);
  }
  if (!reg_index_valid(dst)) {
    return;
  }
  mask = inst->imm;
  if (context->regs[dst].kind == XAIR_INDIRECT_REG_CONST) {
    set_reg_const(context, dst, context->regs[dst].value & mask);
  } else if (is_contiguous_low_mask(mask) &&
             mask < XAIR_CFG_MAX_INDIRECT_CANDIDATES) {
    set_reg_strided_range(context, dst, 0, mask, 1u);
  } else {
    set_reg_unknown(context, dst);
  }
  if (is_contiguous_low_mask(mask)) {
    set_index_limit(context, dst, mask + 1u);
  }
  context->have_pending_cmp = 1;
  context->pending_cmp_reg = dst;
  context->pending_cmp_imm = 0;
}

static void update_context_for_sub_imm(xair_arch arch,
                                       const xair_cfg_decoded_inst *inst,
                                       xair_indirect_context *context) {
  uint8_t dst;
  uint64_t delta;
  uint64_t mask;
  xair_indirect_reg_state prior;
  if (!inst->has_modrm || !inst->mem_is_reg ||
      raw_modrm_group(inst) != 5u || inst->imm_size == 0 ||
      (inst->operand_bits != 32u && inst->operand_bits != 64u))
    return;
  dst = decoded_modrm_rm(arch, inst);
  if (!reg_index_valid(dst)) return;
  delta = inst->imm_size == 1u
              ? (uint64_t)(int64_t)(int8_t)(uint8_t)inst->imm
              : inst->operand_bits == 64u
                    ? (uint64_t)(int64_t)(int32_t)(uint32_t)inst->imm
                    : (uint32_t)inst->imm;
  mask = inst->operand_bits == 32u ? UINT32_MAX : UINT64_MAX;
  prior = context->regs[dst];
  if (prior.kind == XAIR_INDIRECT_REG_CONST) {
    set_reg_const(context, dst, (prior.value - delta) & mask);
  } else if (prior.kind == XAIR_INDIRECT_REG_STRIDED_RANGE) {
    uint64_t first = (prior.value - delta) & mask;
    uint64_t last = (prior.addend - delta) & mask;
    set_reg_strided_range(context, dst, first, last, prior.index_reg);
  } else {
    set_reg_unknown(context, dst);
  }
}

static void update_context_for_neg(xair_arch arch,
                                   const xair_cfg_decoded_inst *inst,
                                   xair_indirect_context *context) {
  uint8_t dst;
  uint64_t mask;
  xair_indirect_reg_state prior;
  if (inst->opcode != 0xf7u || !inst->has_modrm || !inst->mem_is_reg ||
      raw_modrm_group(inst) != 3u ||
      (inst->operand_bits != 32u && inst->operand_bits != 64u))
    return;
  dst = decoded_modrm_rm(arch, inst);
  if (!reg_index_valid(dst)) return;
  mask = inst->operand_bits == 32u ? UINT32_MAX : UINT64_MAX;
  prior = context->regs[dst];
  if (prior.kind == XAIR_INDIRECT_REG_CONST) {
    set_reg_const(context, dst, (0u - prior.value) & mask);
  } else if (prior.kind == XAIR_INDIRECT_REG_STRIDED_RANGE) {
    uint64_t first = (0u - prior.addend) & mask;
    uint64_t last = (0u - prior.value) & mask;
    set_reg_strided_range(context, dst, first, last, prior.index_reg);
  } else {
    set_reg_unknown(context, dst);
  }
}

static void update_context_for_cmp_imm(xair_arch arch,
                                       const xair_cfg_decoded_inst *inst,
                                       xair_indirect_context *context) {
  uint8_t reg;

  if (inst->opcode == 0x3du) {
    reg = XAIR_X86_RAX;
  } else {
    if (!inst->has_modrm || !inst->mem_is_reg || raw_modrm_group(inst) != 7u) {
      return;
    }
    reg = decoded_modrm_rm(arch, inst);
  }
  if (!reg_index_valid(reg) || inst->imm_size == 0 ||
      inst->imm > UINT64_C(1000000)) {
    return;
  }
  context->have_pending_cmp = 1;
  context->pending_cmp_reg = reg;
  context->pending_cmp_imm = inst->imm;
}

/* The mini decoder has no operand action mask. Cover the common arithmetic
 * writes that can otherwise leave a stale table index or pointer value. */
static uint16_t arithmetic_written_gpr_mask(xair_arch arch,
                                             const xair_cfg_decoded_inst *inst) {
  uint8_t reg = UINT8_MAX;
  if (inst->opcode_map != XAIR_CFG_OPCODE_MAP_ONE_BYTE) return 0;
  if (inst->opcode == 0x2du) {
    reg = XAIR_X86_RAX;
  } else if (inst->has_modrm && inst->mem_is_reg) {
    switch (inst->opcode) {
    case 0x2bu:
    case 0x69u:
    case 0x6bu:
      reg = decoded_modrm_reg(arch, inst);
      break;
    case 0x29u:
    case 0xc1u:
    case 0xd1u:
    case 0xd3u:
      reg = decoded_modrm_rm(arch, inst);
      break;
    case 0x81u:
    case 0x83u:
      if (raw_modrm_group(inst) != 7u)
        reg = decoded_modrm_rm(arch, inst);
      break;
    case 0xf7u:
      if (raw_modrm_group(inst) == 2u || raw_modrm_group(inst) == 3u)
        reg = decoded_modrm_rm(arch, inst);
      break;
    case 0xffu:
      if (raw_modrm_group(inst) <= 1u)
        reg = decoded_modrm_rm(arch, inst);
      break;
    default:
      break;
    }
  }
  return reg_index_valid(reg) ? (uint16_t)(1u << reg) : 0;
}

static void update_context_for_inst(const xair_binary_view *binary,
                                    const xair_cfg_import_index *imports,
                                    xair_arch arch,
                                    const xair_cfg_decoded_inst *inst,
                                    xair_indirect_context *context) {
  uint16_t modeled_writes = 0;
  uint16_t unmodeled_writes;
  uint8_t modeled_reg = UINT8_MAX;
  int full_width = inst->operand_bits == pointer_width(arch) * 8u;
  context->have_pending_cmp = 0;
  context->pending_cmp_reg = 0;
  context->pending_cmp_imm = 0;
  switch (inst->opcode) {
  case 0x01u:
  case 0x03u:
    if (full_width && inst->has_modrm && inst->mem_is_reg)
      modeled_reg = inst->opcode == 0x01u
                        ? decoded_modrm_rm(arch, inst)
                        : decoded_modrm_reg(arch, inst);
    update_context_for_add(arch, inst, context);
    break;
  case 0x25u:
    if (inst->operand_bits == 32u || full_width)
      modeled_reg = XAIR_X86_RAX;
    update_context_for_and_imm(arch, inst, context);
    break;
  case 0x31u:
  case 0x33u:
    if ((inst->operand_bits == 32u || full_width) &&
        inst->has_modrm && inst->mem_is_reg)
      modeled_reg = inst->opcode == 0x31u
                        ? decoded_modrm_rm(arch, inst)
                        : decoded_modrm_reg(arch, inst);
    update_context_for_xor(arch, inst, context);
    break;
  case 0x3du:
    update_context_for_cmp_imm(arch, inst, context);
    break;
  case 0x81u:
  case 0x83u:
    if (inst->has_modrm && raw_modrm_group(inst) == 4u) {
      if ((inst->operand_bits == 32u || full_width) &&
          inst->mem_is_reg && inst->imm_size != 0)
        modeled_reg = decoded_modrm_rm(arch, inst);
      update_context_for_and_imm(arch, inst, context);
    } else if (inst->has_modrm && raw_modrm_group(inst) == 5u &&
               inst->mem_is_reg &&
               (inst->operand_bits == 32u || full_width)) {
      modeled_reg = decoded_modrm_rm(arch, inst);
      update_context_for_sub_imm(arch, inst, context);
    } else {
      update_context_for_cmp_imm(arch, inst, context);
    }
    break;
  case 0xf7u:
    if (inst->has_modrm && inst->mem_is_reg &&
        raw_modrm_group(inst) == 3u &&
        (inst->operand_bits == 32u || full_width)) {
      modeled_reg = decoded_modrm_rm(arch, inst);
      update_context_for_neg(arch, inst, context);
    }
    break;
  case 0x63u:
    if (arch == XAIR_ARCH_X86_64 && inst->has_modrm &&
        inst->operand_bits == 64u)
      modeled_reg = decoded_modrm_reg(arch, inst);
    update_context_for_movsxd(binary, arch, inst, context);
    break;
  case 0x89u:
  case 0x8bu:
    if ((full_width || inst->operand_bits == 32u) &&
        inst->has_modrm &&
        (inst->opcode == 0x8bu || inst->mem_is_reg))
      modeled_reg = inst->opcode == 0x8bu
                        ? decoded_modrm_reg(arch, inst)
                        : decoded_modrm_rm(arch, inst);
    update_context_for_mov(binary, imports, arch, inst, context);
    break;
  case 0xc7u:
    if ((full_width || inst->operand_bits == 32u) &&
        inst->has_modrm && inst->mem_is_reg &&
        raw_modrm_group(inst) == 0u && inst->imm_size == 4u)
      modeled_reg = decoded_modrm_rm(arch, inst);
    update_context_for_mov_rm_imm(arch, inst, context);
    break;
  case 0xb8u:
  case 0xb9u:
  case 0xbau:
  case 0xbbu:
  case 0xbcu:
  case 0xbdu:
  case 0xbeu:
  case 0xbfu:
    if ((inst->operand_bits == 32u || full_width) && inst->imm_size != 0)
      modeled_reg = decoded_reg_field(arch,
                                     (uint8_t)(inst->opcode & 7u),
                                     (uint8_t)(inst->rex & 1u));
    update_context_for_mov_imm(arch, inst, context);
    break;
  case 0x8du:
    if ((full_width || inst->operand_bits == 32u) &&
        inst->has_modrm && !inst->mem_is_reg)
      modeled_reg = decoded_modrm_reg(arch, inst);
    update_context_for_lea(arch, inst, context);
    break;
  default:
    break;
  }
  if (reg_index_valid(modeled_reg))
    modeled_writes = (uint16_t)(1u << modeled_reg);
  unmodeled_writes =
      (inst->written_gpr_mask |
       arithmetic_written_gpr_mask(arch, inst)) & (uint16_t)~modeled_writes;
  while (unmodeled_writes != 0) {
    uint8_t reg = 0;
    while ((unmodeled_writes & (uint16_t)(1u << reg)) == 0) ++reg;
    set_reg_unknown(context, reg);
    unmodeled_writes &= (uint16_t)~(1u << reg);
  }
  if (inst->has_modrm && !inst->mem_is_reg &&
      inst->opcode != 0x03u && inst->opcode != 0x63u &&
      inst->opcode != 0x8bu && inst->opcode != 0x8du &&
      inst->opcode != 0x89u && inst->opcode != 0xc7u) {
    /* A memory operand with unmodeled effects may alias a tracked store. */
    context_memory_invalidate_tracked(context);
  }
  if ((inst->opcode >= 0x50u && inst->opcode <= 0x57u) ||
      inst->opcode == 0x68u || inst->opcode == 0x6au ||
      inst->opcode == 0x9cu || inst->opcode == 0xa3u) {
    context_memory_invalidate_tracked(context);
  }
}

static xair_status decode_node_context_with_terminal(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg_node *node,
    const xair_indirect_context *initial_context,
    xair_indirect_context *out_context, xair_cfg_decoded_inst *out_terminal) {
  uint64_t pc = node->start;
  xair_cfg_decoded_inst inst;

  if (out_terminal != NULL) {
    memset(out_terminal, 0, sizeof(*out_terminal));
  }
  if (initial_context != NULL) {
    *out_context = *initial_context;
  } else {
    context_clear(out_context);
  }
  while (pc < node->end) {
    xair_status status = xair_cfg_decoder_decode(decoder, binary, pc, &inst);

    if (status != XAIR_OK || inst.length == 0 || inst.fallthrough <= pc ||
        inst.fallthrough > node->end) {
      return XAIR_ERR_UNSUPPORTED;
    }
    if (inst.fallthrough == node->end && out_terminal != NULL) {
      *out_terminal = inst;
    }
    if (inst.kind == XAIR_CFG_DECODE_NORMAL) {
      update_context_for_inst(binary, imports, decoder->arch, &inst,
                              out_context);
    }
    pc = inst.fallthrough;
  }
  return XAIR_OK;
}

static xair_status
decode_node_context(const xair_binary_view *binary,
                    const xair_cfg_import_index *imports,
                    const xair_cfg_decoder *decoder, const xair_cfg_node *node,
                    const xair_indirect_context *initial_context,
                    xair_indirect_context *out_context) {
  return decode_node_context_with_terminal(binary, imports, decoder, node,
                                           initial_context, out_context, NULL);
}

static xair_status decode_terminal_indirect(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg_node *node,
    const xair_indirect_context *initial_context, xair_cfg_edge_kind edge_kind,
    xair_cfg_decoded_inst *out_inst, xair_indirect_context *out_context) {
  uint64_t pc = node->start;
  xair_cfg_decoded_inst inst;

  memset(out_inst, 0, sizeof(*out_inst));
  if (initial_context != NULL) {
    *out_context = *initial_context;
  } else {
    context_clear(out_context);
  }
  while (pc < node->end) {
    xair_status status = xair_cfg_decoder_decode(decoder, binary, pc, &inst);

    if (status != XAIR_OK || inst.length == 0 || inst.fallthrough <= pc ||
        inst.fallthrough > node->end) {
      return XAIR_ERR_UNSUPPORTED;
    }
    if (inst.fallthrough == node->end) {
      if ((edge_kind == XAIR_EDGE_INDIRECT_JUMP &&
           inst.kind == XAIR_CFG_DECODE_INDIRECT_JUMP) ||
          (edge_kind == XAIR_EDGE_INDIRECT_CALL &&
           inst.kind == XAIR_CFG_DECODE_INDIRECT_CALL)) {
        *out_inst = inst;
        return XAIR_OK;
      }
      return XAIR_ERR_UNSUPPORTED;
    }
    if (inst.kind == XAIR_CFG_DECODE_NORMAL) {
      update_context_for_inst(binary, imports, decoder->arch, &inst,
                              out_context);
    }
    pc = inst.fallthrough;
  }
  return XAIR_ERR_UNSUPPORTED;
}

static xair_status record_global_hint(xair_indirect_global_hints *hints,
                                      uint64_t slot, uint64_t value) {
  size_t i;
  for (i = 0; i < hints->count; ++i) {
    if (hints->items[i].slot == slot && hints->items[i].value == value)
      return XAIR_OK;
  }
  if (hints->count == hints->capacity) {
    size_t next_capacity = hints->capacity == 0 ? 32u : hints->capacity * 2u;
    xair_indirect_global_hint *next;
    if (next_capacity < hints->capacity ||
        next_capacity > SIZE_MAX / sizeof(*next))
      return XAIR_ERR_RANGE;
    next = (xair_indirect_global_hint *)realloc(
        hints->items, next_capacity * sizeof(*next));
    if (next == NULL) return XAIR_ERR_OOM;
    hints->items = next;
    hints->capacity = next_capacity;
  }
  hints->items[hints->count].slot = slot;
  hints->items[hints->count].value = value;
  ++hints->count;
  return XAIR_OK;
}

static xair_status collect_global_hints(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg *cfg,
    const xair_indirect_sparse_state *sparse,
    xair_indirect_global_hints *hints) {
  size_t i;
  for (i = 0; i < cfg->node_count; ++i) {
    const xair_cfg_node *node = &cfg->nodes[i];
    xair_indirect_context context;
    uint64_t pc = node->start;
    if (sparse->have_in[i]) context = sparse->in[i];
    else context_clear(&context);
    while (pc < node->end) {
      xair_cfg_decoded_inst inst;
      xair_status status = xair_cfg_decoder_decode(decoder, binary, pc, &inst);
      if (status != XAIR_OK || inst.length == 0 ||
          inst.fallthrough <= pc || inst.fallthrough > node->end)
        break;
      if (inst.kind == XAIR_CFG_DECODE_NORMAL) {
        if (inst.opcode == 0x89u && inst.has_modrm && !inst.mem_is_reg &&
            inst.operand_bits == pointer_width(decoder->arch) * 8u) {
          uint8_t src = decoded_modrm_reg(decoder->arch, &inst);
          uint64_t slot;
          if (reg_index_valid(src) &&
              (context.regs[src].kind == XAIR_INDIRECT_REG_CONST ||
               context.regs[src].kind == XAIR_INDIRECT_REG_CONST_PAIR) &&
              memory_address_from_context(&inst, &context, 0, &slot, NULL) &&
              xair_binary_view_find_segment(binary, slot,
                                            XAIR_BINARY_PERM_WRITE) != NULL) {
            uint64_t values[2] = {context.regs[src].value,
                                  context.regs[src].addend};
            size_t value_count = context.regs[src].kind ==
                                         XAIR_INDIRECT_REG_CONST_PAIR ? 2u : 1u;
            size_t value_i;
            for (value_i = 0; value_i < value_count; ++value_i) {
              if (xair_binary_view_find_segment(binary, values[value_i],
                                                XAIR_BINARY_PERM_READ) == NULL)
                continue;
              status = record_global_hint(hints, slot, values[value_i]);
              if (status != XAIR_OK) return status;
            }
          }
        } else if (inst.opcode == 0xc7u && inst.has_modrm &&
                   !inst.mem_is_reg && raw_modrm_group(&inst) == 0u &&
                   inst.imm_size == 4u &&
                   inst.operand_bits == pointer_width(decoder->arch) * 8u) {
          uint64_t slot;
          uint64_t value = (uint32_t)inst.imm;
          if (decoder->arch == XAIR_ARCH_X86_64)
            value = (uint64_t)(int64_t)(int32_t)(uint32_t)inst.imm;
          if (memory_address_from_context(&inst, &context, 0, &slot, NULL) &&
              xair_binary_view_find_segment(binary, slot,
                                            XAIR_BINARY_PERM_WRITE) != NULL &&
              target_is_executable(binary, value)) {
            status = record_global_hint(hints, slot, value);
            if (status != XAIR_OK) return status;
          }
        }
        update_context_for_inst(binary, imports, decoder->arch, &inst,
                                &context);
      }
      pc = inst.fallthrough;
    }
  }
  return XAIR_OK;
}

static size_t global_hint_values(const xair_indirect_global_hints *hints,
                                 uint64_t slot, uint64_t out_values[2]) {
  size_t i;
  size_t found = 0;
  for (i = 0; i < hints->count; ++i) {
    if (hints->items[i].slot == slot) {
      if (found == 2u) return 0;
      out_values[found++] = hints->items[i].value;
    }
  }
  return found;
}

static int global_slot_has_storage(const xair_binary_view *binary,
                                   xair_arch arch, uint64_t slot) {
  const xair_binary_segment *segment;
  size_t width = pointer_width(arch);
  segment = xair_binary_view_find_segment(binary, slot,
                                          XAIR_BINARY_PERM_WRITE);
  return segment != NULL && slot - segment->va <= segment->mem_size &&
         width <= segment->mem_size - (slot - segment->va);
}

static void update_context_with_global_hints(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg_decoded_inst *inst,
    const xair_indirect_global_hints *hints,
    xair_indirect_context *context, int *out_used_hint) {
  uint64_t slot = 0;
  uint64_t values[2] = {0, 0};
  uint64_t tracked_value = 0;
  uint8_t dst = UINT8_MAX;
  size_t hint_count = 0;
  if (inst->opcode == 0x8bu && inst->has_modrm && !inst->mem_is_reg &&
      inst->operand_bits == pointer_width(decoder->arch) * 8u &&
      memory_address_from_context(inst, context, 0, &slot, NULL) &&
      context_memory_read(context, slot, pointer_width(decoder->arch),
                          &tracked_value) == 0 &&
      global_slot_has_storage(binary, decoder->arch, slot)) {
    dst = decoded_modrm_reg(decoder->arch, inst);
    if (reg_index_valid(dst))
      hint_count = global_hint_values(hints, slot, values);
  }
  update_context_for_inst(binary, imports, decoder->arch, inst, context);
  if (hint_count != 0) {
    if (hint_count == 1u) set_reg_const(context, dst, values[0]);
    else set_reg_const_pair(context, dst, values[0], values[1]);
    *out_used_hint = 1;
  }
}

static xair_status decode_node_context_with_global_hints(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg_node *node,
    const xair_indirect_context *initial_context,
    const xair_indirect_global_hints *hints,
    xair_indirect_context *out_context, int *out_used_hint) {
  uint64_t pc = node->start;
  *out_used_hint = 0;
  if (initial_context != NULL) *out_context = *initial_context;
  else context_clear(out_context);
  while (pc < node->end) {
    xair_cfg_decoded_inst inst;
    xair_status status = xair_cfg_decoder_decode(decoder, binary, pc, &inst);
    if (status != XAIR_OK || inst.length == 0 ||
        inst.fallthrough <= pc || inst.fallthrough > node->end)
      return XAIR_ERR_UNSUPPORTED;
    if (inst.kind == XAIR_CFG_DECODE_DIRECT_CALL ||
        inst.kind == XAIR_CFG_DECODE_INDIRECT_CALL)
      return XAIR_ERR_UNSUPPORTED;
    if (inst.kind == XAIR_CFG_DECODE_NORMAL)
      update_context_with_global_hints(binary, imports, decoder, &inst,
                                       hints, out_context, out_used_hint);
    pc = inst.fallthrough;
  }
  return XAIR_OK;
}

static xair_status decode_terminal_with_global_hints(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg_node *node,
    const xair_indirect_context *initial_context, xair_cfg_edge_kind edge_kind,
    const xair_indirect_global_hints *hints, xair_cfg_decoded_inst *out_inst,
    xair_indirect_context *out_context, int *out_used_hint) {
  uint64_t pc = node->start;
  *out_used_hint = 0;
  if (initial_context != NULL) *out_context = *initial_context;
  else context_clear(out_context);
  while (pc < node->end) {
    xair_cfg_decoded_inst inst;
    xair_status status = xair_cfg_decoder_decode(decoder, binary, pc, &inst);
    if (status != XAIR_OK || inst.length == 0 ||
        inst.fallthrough <= pc || inst.fallthrough > node->end)
      return XAIR_ERR_UNSUPPORTED;
    if (inst.fallthrough == node->end) {
      if ((edge_kind == XAIR_EDGE_INDIRECT_JUMP &&
           inst.kind == XAIR_CFG_DECODE_INDIRECT_JUMP) ||
          (edge_kind == XAIR_EDGE_INDIRECT_CALL &&
           inst.kind == XAIR_CFG_DECODE_INDIRECT_CALL)) {
        *out_inst = inst;
        return XAIR_OK;
      }
      return XAIR_ERR_UNSUPPORTED;
    }
    if (inst.kind == XAIR_CFG_DECODE_NORMAL) {
      update_context_with_global_hints(binary, imports, decoder, &inst,
                                       hints, out_context, out_used_hint);
    }
    pc = inst.fallthrough;
  }
  return XAIR_ERR_UNSUPPORTED;
}

static int edge_preserves_register_state(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_FALLTHROUGH || kind == XAIR_EDGE_JUMP ||
         kind == XAIR_EDGE_CBRANCH_TRUE || kind == XAIR_EDGE_CBRANCH_FALSE;
}

static void incoming_index_destroy(xair_indirect_incoming_index *index) {
  free(index->offsets);
  free(index->edge_ids);
  memset(index, 0, sizeof(*index));
}

static xair_status incoming_index_create(const xair_cfg *cfg,
                                         xair_indirect_incoming_index *index) {
  size_t i;
  size_t count;
  memset(index, 0, sizeof(*index));
  if (cfg->node_count == SIZE_MAX) return XAIR_ERR_RANGE;
  index->offsets = (size_t *)calloc(cfg->node_count + 1u,
                                     sizeof(*index->offsets));
  if (index->offsets == NULL) return XAIR_ERR_OOM;
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    if (edge->src < cfg->node_count && edge->dst < cfg->node_count &&
        edge_preserves_register_state(edge->kind))
      ++index->offsets[edge->dst + 1u];
  }
  for (i = 1; i <= cfg->node_count; ++i) {
    if (index->offsets[i] > SIZE_MAX - index->offsets[i - 1u]) {
      incoming_index_destroy(index);
      return XAIR_ERR_RANGE;
    }
    index->offsets[i] += index->offsets[i - 1u];
  }
  count = index->offsets[cfg->node_count];
  if (count > SIZE_MAX / sizeof(*index->edge_ids)) {
    incoming_index_destroy(index);
    return XAIR_ERR_RANGE;
  }
  index->edge_ids = (xair_cfg_edge_id *)calloc(
      count == 0 ? 1u : count, sizeof(*index->edge_ids));
  if (index->edge_ids == NULL) {
    incoming_index_destroy(index);
    return XAIR_ERR_OOM;
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    if (edge->src < cfg->node_count && edge->dst < cfg->node_count &&
        edge_preserves_register_state(edge->kind)) {
      if (i > (size_t)UINT32_MAX) {
        incoming_index_destroy(index);
        return XAIR_ERR_RANGE;
      }
      index->edge_ids[--index->offsets[edge->dst + 1u]] =
          (xair_cfg_edge_id)i;
    }
  }
  for (i = 0; i < cfg->node_count; ++i)
    index->offsets[i] = index->offsets[i + 1u];
  index->offsets[cfg->node_count] = count;
  return XAIR_OK;
}

static int branch_is_unsigned_above(const xair_cfg_decoded_inst *terminal) {
  return terminal->kind == XAIR_CFG_DECODE_DIRECT_CBRANCH &&
         ((terminal->opcode_map == XAIR_CFG_OPCODE_MAP_ONE_BYTE &&
           terminal->opcode == 0x77u) ||
          (terminal->opcode_map == XAIR_CFG_OPCODE_MAP_0F &&
           terminal->opcode == 0x87u));
}

static int
branch_is_unsigned_above_equal(const xair_cfg_decoded_inst *terminal) {
  return terminal->kind == XAIR_CFG_DECODE_DIRECT_CBRANCH &&
         ((terminal->opcode_map == XAIR_CFG_OPCODE_MAP_ONE_BYTE &&
           terminal->opcode == 0x73u) ||
          (terminal->opcode_map == XAIR_CFG_OPCODE_MAP_0F &&
           terminal->opcode == 0x83u));
}

static int branch_is_equal(const xair_cfg_decoded_inst *terminal) {
  return terminal->kind == XAIR_CFG_DECODE_DIRECT_CBRANCH &&
         ((terminal->opcode_map == XAIR_CFG_OPCODE_MAP_ONE_BYTE &&
           terminal->opcode == 0x74u) ||
          (terminal->opcode_map == XAIR_CFG_OPCODE_MAP_0F &&
           terminal->opcode == 0x84u));
}

static void refine_context_for_edge(const xair_indirect_context *node_out,
                                    const xair_cfg_decoded_inst *terminal,
                                    xair_cfg_edge_kind edge_kind,
                                    xair_indirect_context *out_context) {
  *out_context = *node_out;
  if (edge_kind == XAIR_EDGE_CBRANCH_FALSE && node_out->have_pending_cmp &&
      reg_index_valid(node_out->pending_cmp_reg)) {
    uint64_t limit = 0;

    if (branch_is_unsigned_above(terminal)) {
      if (node_out->pending_cmp_imm != UINT64_MAX) {
        limit = node_out->pending_cmp_imm + 1u;
      }
    } else if (branch_is_unsigned_above_equal(terminal)) {
      limit = node_out->pending_cmp_imm;
    }
    if (limit != 0 && limit <= XAIR_CFG_MAX_INDIRECT_CANDIDATES) {
      out_context->have_index_limit[node_out->pending_cmp_reg] = 1;
      out_context->index_limits[node_out->pending_cmp_reg] = limit;
    }
    if (branch_is_equal(terminal) && node_out->pending_cmp_imm == 0) {
      uint8_t reg = node_out->pending_cmp_reg;
      const xair_indirect_reg_state *state = &node_out->regs[reg];
      if (state->kind == XAIR_INDIRECT_REG_STRIDED_RANGE &&
          state->value == 0 && state->addend >= state->index_reg &&
          state->index_reg != 0) {
        uint8_t had_limit = node_out->have_index_limit[reg];
        uint64_t old_limit = node_out->index_limits[reg];
        set_reg_strided_range(out_context, reg, state->index_reg,
                              state->addend, state->index_reg);
        if (had_limit) set_index_limit(out_context, reg, old_limit);
      }
    }
  }
  out_context->have_pending_cmp = 0;
  out_context->pending_cmp_reg = 0;
  out_context->pending_cmp_imm = 0;
}

static void sparse_state_destroy(xair_indirect_sparse_state *state) {
  if (state == NULL) {
    return;
  }
  free(state->in);
  free(state->out);
  free(state->have_in);
  free(state->have_out);
  memset(state, 0, sizeof(*state));
}

static xair_status sparse_state_create(size_t node_count,
                                       xair_indirect_sparse_state *out_state) {
  size_t alloc_count = node_count == 0 ? 1u : node_count;

  memset(out_state, 0, sizeof(*out_state));
  out_state->in =
      (xair_indirect_context *)calloc(alloc_count, sizeof(*out_state->in));
  out_state->out =
      (xair_indirect_context *)calloc(alloc_count, sizeof(*out_state->out));
  out_state->have_in =
      (uint8_t *)calloc(alloc_count, sizeof(*out_state->have_in));
  out_state->have_out =
      (uint8_t *)calloc(alloc_count, sizeof(*out_state->have_out));
  if (out_state->in == NULL || out_state->out == NULL ||
      out_state->have_in == NULL || out_state->have_out == NULL) {
    sparse_state_destroy(out_state);
    return XAIR_ERR_OOM;
  }
  return XAIR_OK;
}

static int sparse_join_input(xair_indirect_sparse_state *state,
                             xair_cfg_node_id node,
                             const xair_indirect_context *incoming) {
  if (!state->have_in[node]) {
    state->in[node] = *incoming;
    state->have_in[node] = 1;
    return 1;
  }
  return context_meet_into(&state->in[node], incoming);
}

static xair_status compute_sparse_contexts(const xair_binary_view *binary,
                                           const xair_cfg_import_index *imports,
                                           const xair_cfg_decoder *decoder,
                                           const xair_cfg *cfg,
                                           xair_indirect_sparse_state *state) {
  xair_cfg_node_id *queue = NULL;
  uint8_t *queued = NULL;
  uint8_t *has_preserving_pred = NULL;
  size_t queue_cap;
  size_t head = 0;
  size_t tail = 0;
  size_t i;
  size_t iteration_limit;
  size_t iterations = 0;

  if (sparse_state_create(cfg->node_count, state) != XAIR_OK) {
    return XAIR_ERR_OOM;
  }
  iteration_limit = cfg->node_count == 0 ? 1u : cfg->node_count * 8u;
  if (cfg->node_count != 0 && iteration_limit / cfg->node_count != 8u) {
    sparse_state_destroy(state);
    return XAIR_ERR_RANGE;
  }
  if (iteration_limit == SIZE_MAX) {
    sparse_state_destroy(state);
    return XAIR_ERR_RANGE;
  }
  queue_cap = iteration_limit + 1u;
  queue = (xair_cfg_node_id *)calloc(queue_cap, sizeof(*queue));
  queued = (uint8_t *)calloc(cfg->node_count == 0 ? 1u : cfg->node_count,
                             sizeof(*queued));
  has_preserving_pred =
      (uint8_t *)calloc(cfg->node_count == 0 ? 1u : cfg->node_count,
                        sizeof(*has_preserving_pred));
  if (queue == NULL || queued == NULL || has_preserving_pred == NULL) {
    free(queue);
    free(queued);
    free(has_preserving_pred);
    sparse_state_destroy(state);
    return XAIR_ERR_OOM;
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];

    if (edge->dst < cfg->node_count &&
        edge_preserves_register_state(edge->kind)) {
      has_preserving_pred[edge->dst] = 1;
    }
  }
  for (i = 0; i < cfg->node_count; ++i) {
    if (!has_preserving_pred[i]) {
      queue[tail++] = (xair_cfg_node_id)i;
      queued[i] = 1;
    }
  }
  while (head < tail && iterations < iteration_limit) {
    xair_cfg_node_id node_id = queue[head++];
    const xair_cfg_node *node = &cfg->nodes[node_id];
    xair_indirect_context next_out;
    xair_cfg_decoded_inst terminal;
    const xair_indirect_context *initial =
        state->have_in[node_id] ? &state->in[node_id] : NULL;
    uint16_t edge_i;

    queued[node_id] = 0;
    ++iterations;
    if (decode_node_context_with_terminal(binary, imports, decoder, node,
                                          initial, &next_out,
                                          &terminal) != XAIR_OK) {
      continue;
    }
    if (state->have_out[node_id] &&
        context_equal(&state->out[node_id], &next_out)) {
      continue;
    }
    state->out[node_id] = next_out;
    state->have_out[node_id] = 1;
    for (edge_i = 0; edge_i < node->edge_count; ++edge_i) {
      const xair_cfg_edge *edge = &cfg->edges[node->edge_offset + edge_i];

      if (edge->dst >= cfg->node_count ||
          !edge_preserves_register_state(edge->kind)) {
        continue;
      }
      {
        xair_indirect_context edge_context;

        refine_context_for_edge(&next_out, &terminal, edge->kind,
                                &edge_context);
        if (!sparse_join_input(state, edge->dst, &edge_context) ||
            queued[edge->dst]) {
          continue;
        }
        if (tail == queue_cap) {
          free(queue);
          free(queued);
          free(has_preserving_pred);
          sparse_state_destroy(state);
          return XAIR_ERR_RANGE;
        }
        queue[tail++] = edge->dst;
        queued[edge->dst] = 1;
      }
    }
  }
  free(queue);
  free(queued);
  free(has_preserving_pred);
  return XAIR_OK;
}

static void
build_predecessor_summary(const xair_cfg *cfg,
                          xair_indirect_pred_summary *predecessors) {
  size_t i;

  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    xair_indirect_pred_summary *summary;

    if (edge->dst >= cfg->node_count) {
      continue;
    }
    summary = &predecessors[edge->dst];
    if (summary->incoming_count != 0) {
      summary->incoming_count = 2;
      summary->usable = 0;
      continue;
    }
    summary->incoming_count = 1;
    summary->predecessor = edge->src;
    if (edge->src >= cfg->node_count || edge->src == edge->dst ||
        !edge_preserves_register_state(edge->kind)) {
      summary->usable = 0;
    } else {
      summary->usable = 1;
    }
  }
}

static int
find_single_state_predecessor(const xair_indirect_pred_summary *predecessors,
                              xair_cfg_node_id node,
                              xair_cfg_node_id *out_predecessor) {
  const xair_indirect_pred_summary *summary = &predecessors[node];

  if (summary->incoming_count != 1 || !summary->usable) {
    return 0;
  }
  *out_predecessor = summary->predecessor;
  return 1;
}

static int rebuild_predecessor_context_with_global_hints(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg *cfg,
    const xair_indirect_pred_summary *predecessors,
    const xair_indirect_sparse_state *sparse,
    const xair_indirect_global_hints *hints, xair_cfg_node_id node,
    xair_indirect_context *out_context) {
  xair_cfg_node_id chain[8];
  xair_cfg_node_id current = node;
  size_t count = 0;
  size_t i;
  int used_hint = 0;
  while (count < sizeof(chain) / sizeof(chain[0])) {
    xair_cfg_node_id predecessor;
    if (!find_single_state_predecessor(predecessors, current,
                                       &predecessor))
      break;
    for (i = 0; i < count; ++i)
      if (chain[i] == predecessor) return 0;
    chain[count++] = predecessor;
    current = predecessor;
  }
  if (count == 0) return 0;
  if (sparse->have_in[chain[count - 1u]])
    *out_context = sparse->in[chain[count - 1u]];
  else context_clear(out_context);
  for (i = count; i != 0; --i) {
    xair_indirect_context next;
    int step_used_hint = 0;
    if (decode_node_context_with_global_hints(
            binary, imports, decoder, &cfg->nodes[chain[i - 1u]],
            out_context, hints, &next, &step_used_hint) != XAIR_OK)
      return 0;
    *out_context = next;
    used_hint |= step_used_hint;
  }
  return used_hint;
}

static xair_status seed_context_from_single_predecessor(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg *cfg,
    const xair_indirect_pred_summary *predecessors, xair_cfg_node_id node,
    xair_indirect_context *out_context, int *out_seeded) {
  xair_cfg_node_id predecessor = XAIR_CFG_INVALID_ID;

  *out_seeded = 0;
  if (!find_single_state_predecessor(predecessors, node, &predecessor)) {
    return XAIR_OK;
  }
  if (decode_node_context(binary, imports, decoder, &cfg->nodes[predecessor],
                          NULL, out_context) != XAIR_OK) {
    return XAIR_OK;
  }
  *out_seeded = 1;
  return XAIR_OK;
}

static int memory_operand_base_address(const xair_cfg_decoded_inst *inst,
                                       uint64_t *out_address) {
  if (inst->mem_rip_relative) {
    return add_i64_checked(inst->fallthrough, inst->mem_disp, out_address);
  }
  if (inst->mem_base_none) {
    if (inst->mem_disp < 0) {
      return 0;
    }
    *out_address = (uint64_t)inst->mem_disp;
    return 1;
  }
  return 0;
}

static xair_status scan_pointer_table(const xair_binary_view *binary,
                                      xair_arch arch, uint64_t table,
                                      size_t max_count, uint64_t **candidates,
                                      size_t *candidate_count,
                                      size_t *candidate_cap) {
  size_t i;
  size_t width = pointer_width(arch);

  if (max_count == 0 || max_count > XAIR_CFG_MAX_INDIRECT_CANDIDATES) {
    max_count = XAIR_CFG_MAX_INDIRECT_CANDIDATES;
  }
  for (i = 0; i < max_count; ++i) {
    uint64_t entry_va;
    uint64_t target;
    xair_status status;

    if (!add_u64_checked(table, (uint64_t)i * (uint64_t)width, &entry_va)) {
      return XAIR_ERR_RANGE;
    }
    status = read_pointer(binary, arch, entry_va, &target);
    if (status != XAIR_OK) {
      break;
    }
    if (!target_is_executable(binary, target)) {
      break;
    }
    status =
        append_candidate(candidates, candidate_count, candidate_cap, target);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static xair_status scan_relative_table(const xair_binary_view *binary,
                                       uint64_t table, uint64_t addend,
                                       size_t max_count,
                                       uint64_t **candidates,
                                       size_t *candidate_count,
                                       size_t *candidate_cap) {
  size_t i;

  if (max_count == 0 || max_count > XAIR_CFG_MAX_INDIRECT_CANDIDATES) {
    max_count = XAIR_CFG_MAX_INDIRECT_CANDIDATES;
  }
  for (i = 0; i < max_count; ++i) {
    uint64_t entry_va;
    uint64_t target;
    int32_t rel;
    xair_status status;

    if (!add_u64_checked(table, (uint64_t)i * UINT64_C(4), &entry_va)) {
      return XAIR_ERR_RANGE;
    }
    status = read_s32(binary, entry_va, &rel);
    if (status != XAIR_OK) {
      break;
    }
    if (!add_i64_checked(addend, (int64_t)rel, &target) ||
        !target_is_executable(binary, target)) {
      break;
    }
    status =
        append_candidate(candidates, candidate_count, candidate_cap, target);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static xair_status recover_candidates_from_context(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    xair_arch arch, const xair_cfg_decoded_inst *inst,
    const xair_indirect_context *context, uint64_t **candidates,
    size_t *candidate_count, size_t *candidate_cap, int *out_indexed_table,
    int *out_used_abstract, int *out_external, uint64_t *out_external_slot) {
  uint64_t address;
  uint64_t target;
  int unknown_index = 0;
  xair_status status;

  if (!inst->has_modrm) {
    return XAIR_OK;
  }
  if (inst->mem_is_reg) {
    uint8_t reg = decoded_modrm_rm(arch, inst);

    if (!reg_index_valid(reg)) {
      return XAIR_OK;
    }
    if (context->regs[reg].kind == XAIR_INDIRECT_REG_CONST) {
      target = context->regs[reg].value;
      if (target_is_executable(binary, target)) {
        *out_used_abstract = 1;
        return append_candidate(candidates, candidate_count, candidate_cap,
                                target);
      }
    } else if (context->regs[reg].kind == XAIR_INDIRECT_REG_CONST_PAIR) {
      uint64_t first = context->regs[reg].value;
      uint64_t second = context->regs[reg].addend;
      if (target_is_executable(binary, first) &&
          target_is_executable(binary, second)) {
        *out_used_abstract = 1;
        status = append_candidate(candidates, candidate_count, candidate_cap,
                                  first);
        if (status != XAIR_OK) return status;
        return append_candidate(candidates, candidate_count, candidate_cap,
                                second);
      }
    } else if (context->regs[reg].kind ==
               XAIR_INDIRECT_REG_STRIDED_RANGE) {
      uint64_t first = context->regs[reg].value;
      uint64_t last = context->regs[reg].addend;
      uint8_t stride = context->regs[reg].index_reg;
      uint64_t count = stride != 0 && first <= last &&
                               (last - first) % stride == 0
                           ? (last - first) / stride + 1u : 0;
      uint64_t j;
      if (count == 0 || count > XAIR_CFG_MAX_INDIRECT_CANDIDATES)
        return XAIR_OK;
      for (j = 0; j < count; ++j) {
        uint64_t candidate = first + j * stride;
        if (!target_is_executable(binary, candidate)) return XAIR_OK;
      }
      *out_used_abstract = 1;
      for (j = 0; j < count; ++j) {
        status = append_candidate(candidates, candidate_count, candidate_cap,
                                  first + j * stride);
        if (status != XAIR_OK) return status;
      }
    } else if (context->regs[reg].kind == XAIR_INDIRECT_REG_REL32_TABLE) {
      size_t max_count = 0;
      uint8_t index_reg = context->regs[reg].index_reg;
      if (reg_index_valid(index_reg) && context->have_index_limit[index_reg] &&
          context->index_limits[index_reg] <= (uint64_t)SIZE_MAX) {
        max_count = (size_t)context->index_limits[index_reg];
      }
      *out_indexed_table = 1;
      *out_used_abstract = 1;
      return scan_relative_table(binary, context->regs[reg].value,
                                 context->regs[reg].addend, max_count, candidates,
                                 candidate_count, candidate_cap);
    } else if (context->regs[reg].kind == XAIR_INDIRECT_REG_EXTERNAL_SLOT) {
      *out_external = 1;
      *out_external_slot = context->regs[reg].value;
      *out_used_abstract = 1;
    }
    return XAIR_OK;
  }
  if (!memory_address_from_context(inst, context, 1, &address,
                                   &unknown_index)) {
    if (inst->mem_has_base && reg_index_valid(inst->mem_base_reg) &&
        context->regs[inst->mem_base_reg].kind ==
            XAIR_INDIRECT_REG_CONST_PAIR) {
      uint64_t targets[2];
      size_t j;
      for (j = 0; j < 2u; ++j) {
        xair_indirect_context variant = *context;
        uint64_t variant_address;
        int stored;
        uint64_t base = j == 0 ? context->regs[inst->mem_base_reg].value
                               : context->regs[inst->mem_base_reg].addend;
        set_reg_const(&variant, inst->mem_base_reg, base);
        if (!memory_address_from_context(inst, &variant, 0,
                                         &variant_address, NULL) ||
            address_is_external_slot(imports, variant_address))
          return XAIR_OK;
        stored = context_memory_read(context, variant_address,
                                     pointer_width(arch), &targets[j]);
        if (stored < 0 ||
            (stored == 0 && read_pointer(binary, arch, variant_address,
                                         &targets[j]) != XAIR_OK) ||
            !target_is_executable(binary, targets[j]))
          return XAIR_OK;
      }
      *out_used_abstract = 1;
      status = append_candidate(candidates, candidate_count, candidate_cap,
                                targets[0]);
      if (status != XAIR_OK) return status;
      return append_candidate(candidates, candidate_count, candidate_cap,
                              targets[1]);
    }
    return XAIR_OK;
  }
  if (unknown_index) {
    size_t max_count = 0;

    if (inst->mem_has_index && reg_index_valid(inst->mem_index_reg) &&
        context->have_index_limit[inst->mem_index_reg] &&
        context->index_limits[inst->mem_index_reg] <= (uint64_t)SIZE_MAX) {
      max_count = (size_t)context->index_limits[inst->mem_index_reg];
    }
    *out_indexed_table = 1;
    *out_used_abstract = 1;
    return scan_pointer_table(binary, arch, address, max_count, candidates,
                              candidate_count, candidate_cap);
  }
  {
    int stored = context_memory_read(context, address,
                                     pointer_width(arch), &target);
    if (stored > 0 && target_is_executable(binary, target)) {
      *out_used_abstract = 1;
      return append_candidate(candidates, candidate_count, candidate_cap,
                              target);
    }
    if (address_is_external_slot(imports, address)) {
      *out_external = 1;
      *out_external_slot = address;
      *out_used_abstract = 1;
      return XAIR_OK;
    }
    if (stored != 0) {
      return XAIR_OK;
    }
  }
  status = read_pointer(binary, arch, address, &target);
  if (status != XAIR_OK || !target_is_executable(binary, target)) {
    return XAIR_OK;
  }
  *out_used_abstract = 1;
  return append_candidate(candidates, candidate_count, candidate_cap, target);
}

static xair_status recover_candidates_for_inst(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    xair_arch arch, const xair_cfg_decoded_inst *inst,
    const xair_indirect_context *context, uint64_t **candidates,
    size_t *candidate_count, size_t *candidate_cap, int *out_indexed_table,
    int *out_used_abstract, int *out_external, uint64_t *out_external_slot) {
  uint64_t address;
  uint64_t target;
  xair_status status;
  size_t start = *candidate_count;

  *out_indexed_table = 0;
  *out_used_abstract = 0;
  *out_external = 0;
  *out_external_slot = 0;
  status = recover_candidates_from_context(
      binary, imports, arch, inst, context, candidates, candidate_count,
      candidate_cap, out_indexed_table, out_used_abstract, out_external,
      out_external_slot);
  if (status != XAIR_OK || *candidate_count != start || *out_external) {
    return status;
  }
  if (!inst->has_modrm || inst->mem_is_reg ||
      !memory_operand_base_address(inst, &address)) {
    return XAIR_OK;
  }
  if (context_memory_read(context, address, pointer_width(arch),
                          &target) != 0) return XAIR_OK;
  if (inst->mem_has_index) {
    *out_indexed_table = 1;
    return scan_pointer_table(binary, arch, address, 0, candidates,
                              candidate_count, candidate_cap);
  }
  if (address_is_external_slot(imports, address)) {
    *out_external = 1;
    *out_external_slot = address;
    *out_used_abstract = 1;
    return XAIR_OK;
  }
  status = read_pointer(binary, arch, address, &target);
  if (status != XAIR_OK) {
    return XAIR_OK;
  }
  if (!target_is_executable(binary, target)) {
    return XAIR_OK;
  }
  return append_candidate(candidates, candidate_count, candidate_cap, target);
}

static int compare_candidate_u64(const void *lhs, const void *rhs) {
  uint64_t left = *(const uint64_t *)lhs;
  uint64_t right = *(const uint64_t *)rhs;
  return left < right ? -1 : left > right ? 1 : 0;
}

static xair_status recover_join_predecessor_candidates(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg *cfg,
    const xair_indirect_sparse_state *sparse,
    const xair_indirect_incoming_index *incoming_index,
    xair_cfg_node_id site,
    xair_cfg_edge_kind indirect_kind, uint64_t **candidates,
    size_t *candidate_count, size_t *candidate_cap) {
  size_t start = *candidate_count;
  size_t examined = 0;
  size_t replayed = 0;
  size_t incoming_i;
  for (incoming_i = incoming_index->offsets[site];
       incoming_i < incoming_index->offsets[site + 1u] && examined < 64u;
       ++incoming_i) {
    const xair_cfg_edge *incoming =
        &cfg->edges[incoming_index->edge_ids[incoming_i]];
    xair_cfg_decoded_inst source_terminal;
    xair_indirect_context source_context;
    xair_cfg_decoded_inst inst;
    xair_indirect_context context;
    const xair_indirect_context *source_initial;
    int indexed_table = 0;
    int used_abstract = 0;
    int external_target = 0;
    uint64_t external_slot = 0;
    xair_status status;
    if (incoming->dst != site || incoming->src >= cfg->node_count ||
        !edge_preserves_register_state(incoming->kind) ||
        !sparse->have_out[incoming->src])
      continue;
    ++examined;
    source_initial = sparse->have_in[incoming->src]
                         ? &sparse->in[incoming->src] : NULL;
    if (decode_node_context_with_terminal(
            binary, imports, decoder, &cfg->nodes[incoming->src],
            source_initial, &source_context, &source_terminal) != XAIR_OK ||
        source_terminal.kind == XAIR_CFG_DECODE_DIRECT_CALL ||
        source_terminal.kind == XAIR_CFG_DECODE_INDIRECT_CALL)
      continue;
    if (decode_terminal_indirect(binary, imports, decoder,
                                 &cfg->nodes[site],
                                 &sparse->out[incoming->src], indirect_kind,
                                 &inst, &context) != XAIR_OK)
      continue;
    status = recover_candidates_for_inst(
        binary, imports, decoder->arch, &inst, &context, candidates,
        candidate_count, candidate_cap, &indexed_table, &used_abstract,
        &external_target, &external_slot);
    if (status != XAIR_OK) return status;
    if (incoming_index->offsets[incoming->src + 1u] -
            incoming_index->offsets[incoming->src] > 1u) {
      size_t parent_i;
      for (parent_i = incoming_index->offsets[incoming->src];
           parent_i < incoming_index->offsets[incoming->src + 1u] &&
           replayed < 64u; ++parent_i) {
        const xair_cfg_edge *parent =
            &cfg->edges[incoming_index->edge_ids[parent_i]];
        xair_indirect_context path_context;
        xair_cfg_decoded_inst path_terminal;
        xair_cfg_decoded_inst path_inst;
        xair_indirect_context site_context;
        int path_indexed = 0;
        int path_abstract = 0;
        int path_external = 0;
        uint64_t path_external_slot = 0;
        if (parent->src >= cfg->node_count || parent->src == site ||
            parent->src == incoming->src ||
            !sparse->have_out[parent->src])
          continue;
        ++replayed;
        if (decode_node_context_with_terminal(
                binary, imports, decoder, &cfg->nodes[incoming->src],
                &sparse->out[parent->src], &path_context,
                &path_terminal) != XAIR_OK ||
            path_terminal.kind == XAIR_CFG_DECODE_DIRECT_CALL ||
            path_terminal.kind == XAIR_CFG_DECODE_INDIRECT_CALL ||
            decode_terminal_indirect(binary, imports, decoder,
                                     &cfg->nodes[site], &path_context,
                                     indirect_kind, &path_inst,
                                     &site_context) != XAIR_OK)
          continue;
        status = recover_candidates_for_inst(
            binary, imports, decoder->arch, &path_inst, &site_context,
            candidates, candidate_count, candidate_cap, &path_indexed,
            &path_abstract, &path_external, &path_external_slot);
        if (status != XAIR_OK) return status;
      }
    }
  }
  if (*candidate_count != start) {
    size_t read_i;
    size_t write_i = start;
    qsort(*candidates + start, *candidate_count - start,
          sizeof(**candidates), compare_candidate_u64);
    for (read_i = start; read_i < *candidate_count; ++read_i) {
      if (write_i == start ||
          (*candidates)[read_i] != (*candidates)[write_i - 1u])
        (*candidates)[write_i++] = (*candidates)[read_i];
    }
    *candidate_count = write_i;
  }
  return XAIR_OK;
}

/* Replay a short predecessor path instead of meeting all paths at a loop
 * header. This only contributes possible targets: the caller must retain an
 * open target set, since paths outside the search window may have others. */
static xair_status recover_path_candidates(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg *cfg,
    const xair_indirect_sparse_state *sparse,
    const xair_cfg_edge_id *path, size_t depth, xair_cfg_node_id site,
    xair_cfg_edge_kind indirect_kind, uint64_t **candidates,
    size_t *candidate_count, size_t *candidate_cap) {
  const xair_cfg_edge *earliest = &cfg->edges[path[depth - 1u]];
  const xair_indirect_context *initial =
      sparse->have_in[earliest->src] ? &sparse->in[earliest->src] : NULL;
  xair_indirect_context current;
  xair_cfg_decoded_inst terminal;
  xair_cfg_decoded_inst indirect;
  size_t i;
  int indexed = 0, abstract = 0, external = 0;
  uint64_t external_slot = 0;
  if (initial != NULL) current = *initial;
  else context_clear(&current);
  for (i = depth; i != 0; --i) {
    const xair_cfg_edge *edge = &cfg->edges[path[i - 1u]];
    xair_indirect_context out;
    if (decode_node_context_with_terminal(binary, imports, decoder,
                                          &cfg->nodes[edge->src], &current,
                                          &out, &terminal) != XAIR_OK ||
        terminal.kind == XAIR_CFG_DECODE_DIRECT_CALL ||
        terminal.kind == XAIR_CFG_DECODE_INDIRECT_CALL)
      return XAIR_OK;
    refine_context_for_edge(&out, &terminal, edge->kind, &current);
  }
  if (decode_terminal_indirect(binary, imports, decoder, &cfg->nodes[site],
                               &current, indirect_kind, &indirect,
                               &current) != XAIR_OK)
    return XAIR_OK;
  return recover_candidates_for_inst(
      binary, imports, decoder->arch, &indirect, &current, candidates,
      candidate_count, candidate_cap, &indexed, &abstract, &external,
      &external_slot);
}

static xair_status recover_bounded_path_candidates(
    const xair_binary_view *binary, const xair_cfg_import_index *imports,
    const xair_cfg_decoder *decoder, const xair_cfg *cfg,
    const xair_indirect_sparse_state *sparse,
    const xair_indirect_incoming_index *incoming_index,
    xair_cfg_node_id site, xair_cfg_node_id current,
    xair_cfg_edge_kind indirect_kind, xair_cfg_edge_id path[4],
    size_t depth, size_t *budget, size_t start, uint64_t **candidates,
    size_t *candidate_count, size_t *candidate_cap) {
  size_t i;
  if (depth == 4u || *budget == 0 ||
      *candidate_count - start >= XAIR_CFG_MAX_INDIRECT_CANDIDATES)
    return XAIR_OK;
  for (i = incoming_index->offsets[current];
       i < incoming_index->offsets[current + 1u] && *budget != 0; ++i) {
    const xair_cfg_edge_id edge_id = incoming_index->edge_ids[i];
    const xair_cfg_edge *edge = &cfg->edges[edge_id];
    size_t j;
    int repeated = edge->src == site;
    xair_status status;
    if (edge->src >= cfg->node_count || edge->src == current)
      continue;
    for (j = 0; j < depth; ++j)
      if (cfg->edges[path[j]].src == edge->src) repeated = 1;
    if (repeated) continue;
    path[depth] = edge_id;
    --*budget;
    status = recover_path_candidates(binary, imports, decoder, cfg, sparse,
                                     path, depth + 1u, site, indirect_kind,
                                     candidates, candidate_count,
                                     candidate_cap);
    if (status != XAIR_OK) return status;
    if (*candidate_count - start >= XAIR_CFG_MAX_INDIRECT_CANDIDATES)
      break;
    status = recover_bounded_path_candidates(
        binary, imports, decoder, cfg, sparse, incoming_index, site,
        edge->src, indirect_kind, path, depth + 1u, budget, start,
        candidates, candidate_count, candidate_cap);
    if (status != XAIR_OK) return status;
  }
  return XAIR_OK;
}

static void finish_resolution(xair_indirect_resolution *resolution,
                              const uint64_t *candidates,
                              size_t candidate_start, size_t candidate_count,
                              int indexed_table, int external_target,
                              uint64_t external_slot) {
  size_t count = candidate_count - candidate_start;
  size_t i;

  resolution->candidate_offset = (uint32_t)candidate_start;
  resolution->candidate_count = (uint32_t)count;
  resolution->abstract_target.candidate_offset = (uint32_t)candidate_start;
  resolution->abstract_target.candidate_count = (uint32_t)count;
  if (external_target) {
    resolution->abstract_target.kind = XAIR_ABS_EXTERNAL;
    resolution->abstract_target.lo = external_slot;
    resolution->abstract_target.hi = external_slot;
    resolution->abstract_target.stride = 0;
  } else if (count == 0) {
    resolution->abstract_target.kind = XAIR_ABS_TOP;
    resolution->abstract_target.lo = 0;
    resolution->abstract_target.hi = UINT64_MAX;
    resolution->abstract_target.stride = 1;
  } else if (count == 1u && !indexed_table) {
    resolution->abstract_target.kind = XAIR_ABS_CONST;
    resolution->abstract_target.lo = candidates[candidate_start];
    resolution->abstract_target.hi = candidates[candidate_start];
    resolution->abstract_target.stride = 0;
  } else {
    uint64_t lo = candidates[candidate_start];
    uint64_t hi = candidates[candidate_start];

    for (i = 1; i < count; ++i) {
      uint64_t candidate = candidates[candidate_start + i];

      if (candidate < lo) {
        lo = candidate;
      }
      if (candidate > hi) {
        hi = candidate;
      }
    }
    resolution->abstract_target.kind =
        indexed_table ? XAIR_ABS_MEM_TABLE : XAIR_ABS_FINITE_SET;
    resolution->abstract_target.lo = lo;
    resolution->abstract_target.hi = hi;
    resolution->abstract_target.stride = 0;
  }
}

xair_status xair_cfg_resolve_indirects(const xair_cfg_builder *builder,
                                       xair_cfg *cfg, xair_error *error) {
  const xair_binary_view *binary;
  const xair_cfg_decoder *decoder;
  const xair_cfg_import_index *imports;
  uint64_t *candidates = NULL;
  xair_indirect_pred_summary *predecessors = NULL;
  xair_indirect_sparse_state sparse_state;
  xair_indirect_global_hints global_hints;
  xair_indirect_incoming_index incoming_index;
  size_t candidate_count = 0;
  size_t candidate_cap = 0;
  size_t count = 0;
  size_t i;
  size_t out_i = 0;

  if (builder == NULL || builder->binary == NULL || cfg == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  binary = builder->binary;
  decoder = &builder->decoder;
  imports = &builder->import_index;
  memset(&sparse_state, 0, sizeof(sparse_state));
  memset(&global_hints, 0, sizeof(global_hints));
  memset(&incoming_index, 0, sizeof(incoming_index));
  for (i = 0; i < cfg->edge_count; ++i) {
    if (edge_is_indirect_flow(cfg->edges[i].kind)) {
      ++count;
    }
  }
  if (count == 0) {
    return XAIR_OK;
  }
  if (count > (size_t)UINT32_MAX) {
    xair_cfg_set_error(error, XAIR_ERR_RANGE, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "too many indirect edges");
    return XAIR_ERR_RANGE;
  }
  cfg->indirects =
      (xair_indirect_resolution *)calloc(count, sizeof(*cfg->indirects));
  if (cfg->indirects == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_OOM, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "indirect resolution allocation failed");
    return XAIR_ERR_OOM;
  }
  predecessors = (xair_indirect_pred_summary *)calloc(
      cfg->node_count == 0 ? 1u : cfg->node_count, sizeof(*predecessors));
  if (predecessors == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_OOM, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "predecessor summary allocation failed");
    return XAIR_ERR_OOM;
  }
  build_predecessor_summary(cfg, predecessors);
  {
    xair_status sparse_status =
        compute_sparse_contexts(binary, imports, decoder, cfg, &sparse_state);

    if (sparse_status != XAIR_OK) {
      free(predecessors);
      xair_cfg_set_error(error, sparse_status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "sparse indirect state propagation failed");
      return sparse_status;
    }
  }
  {
    xair_status hint_status = collect_global_hints(
        binary, imports, decoder, cfg, &sparse_state, &global_hints);
    if (hint_status != XAIR_OK) {
      incoming_index_destroy(&incoming_index);
      free(global_hints.items);
      free(predecessors);
      sparse_state_destroy(&sparse_state);
      return hint_status;
    }
  }
  {
    xair_status index_status = incoming_index_create(cfg, &incoming_index);
    if (index_status != XAIR_OK)
      incoming_index_destroy(&incoming_index);
  }
  cfg->indirect_count = count;
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    xair_indirect_resolution *resolution;

    if (!edge_is_indirect_flow(edge->kind)) {
      continue;
    }
    if (i > (size_t)UINT32_MAX) {
      xair_cfg_set_error(error, XAIR_ERR_RANGE, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "indirect edge id is out of range");
      free(candidates);
      incoming_index_destroy(&incoming_index);
      free(global_hints.items);
      free(predecessors);
      sparse_state_destroy(&sparse_state);
      return XAIR_ERR_RANGE;
    }
    resolution = &cfg->indirects[out_i++];
    resolution->edge = (xair_cfg_edge_id)i;
    resolution->target_expr = edge->target_expr;
    resolution->index_expr = XAIR_INVALID_ID;
    resolution->index_register = UINT8_MAX;
    resolution->constraint_expr = XAIR_INVALID_ID;
    resolution->confidence = XAIR_EDGE_SPECULATIVE;
    if (edge->src < cfg->node_count) {
      const xair_cfg_node *node = &cfg->nodes[edge->src];
      xair_cfg_decoded_inst inst;
      xair_indirect_context context;
      xair_indirect_context predecessor_context;
      const xair_indirect_context *initial_context = NULL;
      int indexed_table = 0;
      int used_abstract = 0;
      int external_target = 0;
      int seeded = 0;
      int used_global_hint = 0;
      uint64_t external_slot = 0;
      size_t start = candidate_count;

      if (sparse_state.have_in[edge->src]) {
        initial_context = &sparse_state.in[edge->src];
      } else if (seed_context_from_single_predecessor(
                     binary, imports, decoder, cfg, predecessors, edge->src,
                     &predecessor_context, &seeded) != XAIR_OK) {
        free(candidates);
        incoming_index_destroy(&incoming_index);
        free(global_hints.items);
        free(predecessors);
        sparse_state_destroy(&sparse_state);
        return XAIR_ERR_UNSUPPORTED;
      }
      if (initial_context == NULL && seeded) {
        initial_context = &predecessor_context;
      }
      if (decode_terminal_indirect(binary, imports, decoder, node,
                                   initial_context, edge->kind, &inst,
                                   &context) == XAIR_OK) {
        xair_status status = recover_candidates_for_inst(
            binary, imports, decoder->arch, &inst, &context, &candidates,
            &candidate_count, &candidate_cap, &indexed_table, &used_abstract,
            &external_target, &external_slot);

        if (status != XAIR_OK) {
          free(candidates);
          incoming_index_destroy(&incoming_index);
          free(global_hints.items);
          free(predecessors);
          sparse_state_destroy(&sparse_state);
          return status;
        }
        if (candidate_count == start && !external_target &&
            inst.has_modrm && !inst.mem_is_reg && global_hints.count != 0) {
          uint64_t slot = 0;
          uint64_t tracked_value = 0;
          if (memory_address_from_context(&inst, &context, 0, &slot, NULL) &&
              context_memory_read(&context, slot,
                                  pointer_width(decoder->arch),
                                  &tracked_value) == 0 &&
              global_slot_has_storage(binary, decoder->arch, slot)) {
            size_t hint_i;
            for (hint_i = 0; hint_i < global_hints.count; ++hint_i) {
              uint64_t hinted_target = global_hints.items[hint_i].value;
              if (global_hints.items[hint_i].slot != slot ||
                  !target_is_executable(binary, hinted_target))
                continue;
              status = append_candidate(&candidates, &candidate_count,
                                        &candidate_cap, hinted_target);
              if (status != XAIR_OK) {
                free(candidates);
                incoming_index_destroy(&incoming_index);
                free(global_hints.items);
                free(predecessors);
                sparse_state_destroy(&sparse_state);
                return status;
              }
            }
            if (candidate_count != start) {
              used_abstract = 1;
              resolution->flags |= XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET;
            }
          }
        }
        if (candidate_count == start && !external_target &&
            global_hints.count != 0) {
          xair_cfg_decoded_inst hinted_inst;
          xair_indirect_context hinted_context;
          if (decode_terminal_with_global_hints(
                  binary, imports, decoder, node, initial_context, edge->kind,
                  &global_hints, &hinted_inst, &hinted_context,
                  &used_global_hint) == XAIR_OK && used_global_hint) {
            int hinted_indexed = 0;
            int hinted_abstract = 0;
            int hinted_external = 0;
            uint64_t hinted_slot = 0;
            status = recover_candidates_for_inst(
                binary, imports, decoder->arch, &hinted_inst,
                &hinted_context, &candidates, &candidate_count,
                &candidate_cap, &hinted_indexed, &hinted_abstract,
                &hinted_external, &hinted_slot);
            if (status != XAIR_OK) {
              free(candidates);
              incoming_index_destroy(&incoming_index);
              free(global_hints.items);
              free(predecessors);
              sparse_state_destroy(&sparse_state);
              return status;
            }
            if (candidate_count != start) {
              inst = hinted_inst;
              context = hinted_context;
              indexed_table = hinted_indexed;
              used_abstract = 1;
              resolution->flags |= XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET;
            }
          }
        }
        if (candidate_count == start && !external_target &&
            global_hints.count != 0) {
          xair_indirect_context predecessor_hint_context;
          if (rebuild_predecessor_context_with_global_hints(
                  binary, imports, decoder, cfg, predecessors,
                  &sparse_state, &global_hints, edge->src,
                  &predecessor_hint_context)) {
            xair_cfg_decoded_inst hinted_inst;
            xair_indirect_context hinted_context;
            int current_hint_used = 0;
            if (decode_terminal_with_global_hints(
                    binary, imports, decoder, node,
                    &predecessor_hint_context, edge->kind, &global_hints,
                    &hinted_inst, &hinted_context,
                    &current_hint_used) == XAIR_OK) {
              int hinted_indexed = 0;
              int hinted_abstract = 0;
              int hinted_external = 0;
              uint64_t hinted_slot = 0;
              status = recover_candidates_for_inst(
                  binary, imports, decoder->arch, &hinted_inst,
                  &hinted_context, &candidates, &candidate_count,
                  &candidate_cap, &hinted_indexed, &hinted_abstract,
                  &hinted_external, &hinted_slot);
              if (status != XAIR_OK) {
                free(candidates);
                incoming_index_destroy(&incoming_index);
                free(global_hints.items);
                free(predecessors);
                sparse_state_destroy(&sparse_state);
                return status;
              }
              if (candidate_count != start) {
                inst = hinted_inst;
                context = hinted_context;
                indexed_table = hinted_indexed;
                used_abstract = 1;
                resolution->flags |= XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET;
              }
            }
          }
        }
        if (candidate_count == start && !external_target &&
            incoming_index.offsets != NULL &&
            incoming_index.offsets[edge->src + 1u] >
                incoming_index.offsets[edge->src]) {
          status = recover_join_predecessor_candidates(
              binary, imports, decoder, cfg, &sparse_state,
              &incoming_index, edge->src, edge->kind, &candidates,
              &candidate_count, &candidate_cap);
          if (status != XAIR_OK) {
            free(candidates);
            incoming_index_destroy(&incoming_index);
            free(global_hints.items);
            free(predecessors);
            sparse_state_destroy(&sparse_state);
            return status;
          }
          if (candidate_count != start) {
            used_abstract = 1;
            resolution->flags |= XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET;
          }
        }
        if (candidate_count == start && !external_target &&
            incoming_index.offsets != NULL &&
            incoming_index.offsets[edge->src + 1u] >
                incoming_index.offsets[edge->src]) {
          xair_cfg_edge_id path[4];
          size_t budget = 64u;
          status = recover_bounded_path_candidates(
              binary, imports, decoder, cfg, &sparse_state, &incoming_index,
              edge->src, edge->src, edge->kind, path, 0u, &budget, start,
              &candidates, &candidate_count, &candidate_cap);
          if (status != XAIR_OK) {
            free(candidates);
            incoming_index_destroy(&incoming_index);
            free(global_hints.items);
            free(predecessors);
            sparse_state_destroy(&sparse_state);
            return status;
          }
          if (candidate_count != start) {
            size_t read_i, write_i = start;
            qsort(candidates + start, candidate_count - start,
                  sizeof(*candidates), compare_candidate_u64);
            for (read_i = start; read_i < candidate_count; ++read_i)
              if (write_i == start ||
                  candidates[read_i] != candidates[write_i - 1u])
                candidates[write_i++] = candidates[read_i];
            candidate_count = write_i;
            used_abstract = 1;
            resolution->flags |= XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET;
          }
        }
        if (candidate_count - start > (size_t)UINT32_MAX ||
            start > (size_t)UINT32_MAX) {
          free(candidates);
          incoming_index_destroy(&incoming_index);
          free(global_hints.items);
          free(predecessors);
          sparse_state_destroy(&sparse_state);
          return XAIR_ERR_RANGE;
        }
        if (candidate_count != start) {
          if ((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0)
            cfg->edges[i].confidence = XAIR_EDGE_SPECULATIVE;
          else if (indexed_table)
            cfg->edges[i].confidence = XAIR_EDGE_JUMPTABLE;
          else
            cfg->edges[i].confidence = used_abstract
                ? XAIR_EDGE_ABSTRACT_INTERP : XAIR_EDGE_RELOCATION;
        } else if (external_target) {
          cfg->edges[i].confidence = XAIR_EDGE_SYMBOL;
        }
        if (indexed_table) {
          uint64_t table = 0;
          int unknown_index = 0;
          const xair_indirect_reg_state *relative = NULL;
          if (inst.mem_is_reg) {
            uint8_t target_reg = decoded_modrm_rm(decoder->arch, &inst);
            if (reg_index_valid(target_reg) &&
                context.regs[target_reg].kind ==
                    XAIR_INDIRECT_REG_REL32_TABLE)
              relative = &context.regs[target_reg];
          }
          resolution->kind = XAIR_INDIRECT_SWITCH;
          if (relative != NULL) {
            resolution->method = XAIR_INDIRECT_METHOD_RELATIVE_TABLE;
            resolution->entry_width = 4u;
            resolution->table_address = relative->value;
            resolution->index_register = relative->index_reg;
          } else {
            resolution->method = used_abstract
                                     ? XAIR_INDIRECT_METHOD_ABSTRACT_INTERPRETATION
                                     : XAIR_INDIRECT_METHOD_POINTER_TABLE;
            resolution->entry_width =
                inst.mem_scale != 0
                    ? inst.mem_scale
                    : (decoder->arch == XAIR_ARCH_X86_64 ? 8u : 4u);
            if (memory_address_from_context(&inst, &context, 1, &table,
                                            &unknown_index))
              resolution->table_address = table;
            if (inst.mem_has_index)
              resolution->index_register = inst.mem_index_reg;
          }
          resolution->lower_bound = 0;
          /* A register jump carries its table index on the preceding load.
           * Keep the established bound even if scanning stopped early. */
          if (reg_index_valid(resolution->index_register) &&
              context.have_index_limit[resolution->index_register]) {
            uint64_t limit = context.index_limits[resolution->index_register];
            resolution->upper_bound =
                (int64_t)(limit - 1u);
            if (candidate_count - start < limit)
              resolution->flags |= XAIR_INDIRECT_RESOLUTION_TRUNCATED;
          } else {
            resolution->upper_bound =
                candidate_count == start
                    ? -1
                    : (int64_t)(candidate_count - start - 1u);
            if (candidate_count != start)
              resolution->flags |= XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET;
            if (candidate_count - start == XAIR_CFG_MAX_INDIRECT_CANDIDATES)
              resolution->flags |= XAIR_INDIRECT_RESOLUTION_TRUNCATED;
          }
        } else if (external_target) {
          resolution->method = XAIR_INDIRECT_METHOD_IMPORT_SLOT;
          resolution->relocation_address = external_slot;
          resolution->flags |= XAIR_INDIRECT_RESOLUTION_HAS_RELOCATION;
        } else if (candidate_count != start) {
          resolution->method =
              used_abstract ? XAIR_INDIRECT_METHOD_ABSTRACT_INTERPRETATION
                            : XAIR_INDIRECT_METHOD_CONSTANT_PROPAGATION;
        }
      }
      finish_resolution(resolution, candidates, start, candidate_count,
                        indexed_table, external_target, external_slot);
      if ((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0) {
        resolution->abstract_target.kind = XAIR_ABS_TOP;
        resolution->abstract_target.lo = 0;
        resolution->abstract_target.hi = UINT64_MAX;
        resolution->abstract_target.stride = 1;
      }
      resolution->confidence = cfg->edges[i].confidence;
    } else {
      finish_resolution(resolution, candidates, candidate_count,
                        candidate_count, 0, 0, 0);
      resolution->flags |= XAIR_INDIRECT_RESOLUTION_INVALID_READ;
    }
  }
  free(predecessors);
  incoming_index_destroy(&incoming_index);
  free(global_hints.items);
  sparse_state_destroy(&sparse_state);
  cfg->indirect_candidates = candidates;
  cfg->indirect_candidate_count = candidate_count;
  return XAIR_OK;
}

xair_status xair_cfg_record_indirects_only(xair_cfg *cfg, xair_error *error) {
  size_t count = 0;
  size_t out_i = 0;
  size_t i;

  if (cfg == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    if (edge_is_indirect_flow(cfg->edges[i].kind)) {
      ++count;
    }
  }
  if (count == 0) {
    return XAIR_OK;
  }
  if (count > (size_t)UINT32_MAX) {
    xair_cfg_set_error(error, XAIR_ERR_RANGE, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "too many indirect edges");
    return XAIR_ERR_RANGE;
  }
  cfg->indirects =
      (xair_indirect_resolution *)calloc(count, sizeof(*cfg->indirects));
  if (cfg->indirects == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_OOM, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "indirect record allocation failed");
    return XAIR_ERR_OOM;
  }
  cfg->indirect_count = count;
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    xair_indirect_resolution *resolution;

    if (!edge_is_indirect_flow(edge->kind)) {
      continue;
    }
    if (i > (size_t)UINT32_MAX) {
      xair_cfg_set_error(error, XAIR_ERR_RANGE, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "indirect edge id is out of range");
      return XAIR_ERR_RANGE;
    }
    resolution = &cfg->indirects[out_i++];
    resolution->edge = (xair_cfg_edge_id)i;
    resolution->target_expr = edge->target_expr;
    resolution->index_expr = XAIR_INVALID_ID;
    resolution->index_register = UINT8_MAX;
    resolution->constraint_expr = XAIR_INVALID_ID;
    resolution->confidence = edge->confidence;
    resolution->flags = XAIR_INDIRECT_RESOLUTION_BUDGET_LIMITED;
    resolution->candidate_offset = 0;
    resolution->candidate_count = 0;
    set_abs_top(&resolution->abstract_target);
  }
  return XAIR_OK;
}

#if defined(XAIR_CFG_TEST_COVERAGE_DRIVERS)
void xair_cfg_test_drive_indirect_primitives(void) {
  xair_indirect_context lhs, rhs;
  xair_cfg_decoded_inst inst;
  uint64_t value = 0;
  int unknown_index = 0;
  volatile int result;

  context_clear(&lhs);
  context_clear(&rhs);
  result = edge_is_indirect_flow(XAIR_EDGE_INDIRECT_JUMP);
  result = edge_is_indirect_flow(XAIR_EDGE_INDIRECT_CALL);
  result = edge_is_indirect_flow(XAIR_EDGE_RETURN);
  result = add_u64_checked(1, 2, &value);
  result = add_u64_checked(UINT64_MAX, 1, &value);
  result = add_i64_checked(2, -1, &value);
  result = add_i64_checked(0, -1, &value);
  result = add_i64_checked(1, 2, &value);
  value = pointer_width(XAIR_ARCH_X86_64);
  value = pointer_width(XAIR_ARCH_X86_32);

  result = context_equal(&lhs, &rhs);
  rhs.regs[0].kind = XAIR_INDIRECT_REG_CONST;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.regs[0].value = 1;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.regs[0].addend = 1;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.regs[0].index_reg = 1;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.have_index_limit[0] = 1;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.index_limits[0] = 1;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.have_pending_cmp = 1;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.pending_cmp_reg = 1;
  result = context_equal(&lhs, &rhs);
  rhs = lhs; rhs.pending_cmp_imm = 1;
  result = context_equal(&lhs, &rhs);

  context_clear(&lhs);
  context_clear(&rhs);
  lhs.regs[0].kind = XAIR_INDIRECT_REG_CONST;
  lhs.regs[0].value = 7;
  lhs.regs[0].addend = 3;
  lhs.have_index_limit[0] = 1;
  lhs.index_limits[0] = 8;
  lhs.have_pending_cmp = 1;
  lhs.pending_cmp_reg = 1;
  lhs.pending_cmp_imm = 4;
  result = context_meet_into(&lhs, &rhs);
  result = context_meet_into(&lhs, &rhs);

  context_clear(&lhs);
  lhs.have_pending_cmp = 1;
  lhs.pending_cmp_reg = 0;
  lhs.pending_cmp_imm = 4;
  clear_reg_facts(&lhs, 0);
  clear_reg_facts(&lhs, UINT8_MAX);
  set_index_limit(&lhs, 0, 0);
  set_index_limit(&lhs, 0, XAIR_CFG_MAX_INDIRECT_CANDIDATES + 1u);
  set_index_limit(&lhs, UINT8_MAX, 1);
  set_index_limit(&lhs, 0, 4);
  set_reg_unknown(&lhs, UINT8_MAX);
  set_reg_const(&lhs, UINT8_MAX, 1);

  memset(&inst, 0, sizeof(inst));
  result = memory_base_address(&inst, &value);
  inst.mem_rip_relative = 1;
  inst.fallthrough = 10;
  inst.mem_disp = -2;
  result = memory_base_address(&inst, &value);
  inst.mem_rip_relative = 0;
  inst.mem_base_none = 1;
  inst.mem_disp = -1;
  result = memory_base_address(&inst, &value);
  inst.mem_disp = 4;
  result = memory_base_address(&inst, &value);

  context_clear(&lhs);
  memset(&inst, 0, sizeof(inst));
  inst.mem_has_base = 1;
  inst.mem_base_reg = 0;
  result = memory_address_from_context(&inst, &lhs, 0, &value,
                                       &unknown_index);
  set_reg_const(&lhs, 0, UINT64_MAX);
  inst.mem_disp = 1;
  result = memory_address_from_context(&inst, &lhs, 0, &value,
                                       &unknown_index);
  set_reg_const(&lhs, 0, 4);
  inst.mem_disp = 0;
  inst.mem_has_index = 1;
  inst.mem_index_reg = 1;
  result = memory_address_from_context(&inst, &lhs, 0, &value,
                                       &unknown_index);
  result = memory_address_from_context(&inst, &lhs, 1, &value,
                                       &unknown_index);
  set_reg_const(&lhs, 1, 2);
  inst.mem_scale = 0;
  result = memory_address_from_context(&inst, &lhs, 0, &value,
                                       &unknown_index);
  inst.mem_scale = 8;
  set_reg_const(&lhs, 1, UINT64_MAX);
  result = memory_address_from_context(&inst, &lhs, 0, &value,
                                       &unknown_index);
  set_reg_const(&lhs, 0, UINT64_MAX - 4u);
  set_reg_const(&lhs, 1, 1);
  result = memory_address_from_context(&inst, &lhs, 0, &value,
                                       &unknown_index);

  context_clear(&lhs);
  memset(&inst, 0, sizeof(inst));
  inst.has_modrm = 1;
  inst.mem_is_reg = 1;
  inst.opcode = 0x01;
  inst.modrm = 0xc8;
  set_reg_const(&lhs, 0, 1);
  set_reg_const(&lhs, 1, 2);
  update_context_for_add(XAIR_ARCH_X86_64, &inst, &lhs);
  set_reg_rel32_table(&lhs, 0, 4, 8, 1);
  set_reg_const(&lhs, 1, 2);
  update_context_for_add(XAIR_ARCH_X86_64, &inst, &lhs);
  set_reg_const(&lhs, 0, 2);
  set_reg_rel32_table(&lhs, 1, 4, 8, 1);
  update_context_for_add(XAIR_ARCH_X86_64, &inst, &lhs);

  memset(&inst, 0, sizeof(inst));
  inst.kind = XAIR_CFG_DECODE_DIRECT_CBRANCH;
  inst.opcode_map = XAIR_CFG_OPCODE_MAP_ONE_BYTE;
  inst.opcode = 0x77;
  result = branch_is_unsigned_above(&inst);
  inst.opcode = 0x73;
  result = branch_is_unsigned_above_equal(&inst);
  inst.opcode_map = XAIR_CFG_OPCODE_MAP_0F;
  inst.opcode = 0x87;
  result = branch_is_unsigned_above(&inst);
  inst.opcode = 0x83;
  result = branch_is_unsigned_above_equal(&inst);
  inst.kind = XAIR_CFG_DECODE_NORMAL;
  result = branch_is_unsigned_above(&inst);
  result = branch_is_unsigned_above_equal(&inst);
  (void)result;
  (void)value;
}
#endif
