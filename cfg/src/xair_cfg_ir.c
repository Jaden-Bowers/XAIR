#include "xair_cfg_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XAIR_CFG_TRAP_EXTERNAL 0x58434645u
#define XAIR_CFG_TRAP_INDIRECT 0x58434649u
#define XAIR_CFG_TRAP_EXCEPTION 0x58434658u
#define XAIR_CFG_TRAP_NORETURN 0x5843464eu
#define XAIR_CFG_FAULT_UNSUPPORTED 0x58434655u
#define XAIR_CFG_FAULT_EMPTY 0x58434630u

static uint16_t arch_bits(xair_arch arch) {
  return arch == XAIR_ARCH_X86_64 ? 64u : 32u;
}

static xair_type arch_reg_type(xair_arch arch) {
  return xair_type_i(arch_bits(arch));
}

static xair_type arch_mem_type(xair_arch arch) {
  return xair_type_mem(0, arch_bits(arch));
}

static xair_value_id find_input_reg(const xair_lift_result *lift,
                                    xair_x86_reg reg) {
  size_t i;

  for (i = 0; i < lift->input_reg_count; ++i) {
    if (lift->input_regs[i].reg == reg) {
      return lift->input_regs[i].value;
    }
  }
  return XAIR_INVALID_ID;
}

static xair_value_id find_output_reg(const xair_lift_result *lift,
                                     xair_x86_reg reg) {
  size_t i;

  for (i = 0; i < lift->output_reg_count; ++i) {
    if (lift->output_regs[i].reg == reg) {
      return lift->output_regs[i].value;
    }
  }
  return XAIR_INVALID_ID;
}

static xair_value_id find_input_vector(const xair_lift_result *lift,
                                       uint16_t index) {
  size_t i;
  for (i = 0; i < lift->input_vector_count; ++i)
    if (lift->input_vectors[i].index == index)
      return lift->input_vectors[i].value;
  return XAIR_INVALID_ID;
}

static xair_value_id find_output_vector(const xair_lift_result *lift,
                                        uint16_t index) {
  size_t i;
  for (i = 0; i < lift->output_vector_count; ++i)
    if (lift->output_vectors[i].index == index)
      return lift->output_vectors[i].value;
  return XAIR_INVALID_ID;
}

static int param_state_vector(const xair_cfg_lift_state *state,
                              xair_value_id param) {
  size_t i;
  for (i = 0; i < state->lift.input_vector_count; ++i)
    if (state->lift.input_vectors[i].value == param)
      return state->lift.input_vectors[i].index;
  for (i = 0; i < XAIR_LIFT_MAX_VECTOR_OUTPUTS; ++i)
    if (state->have_pass_vector[i] && state->pass_vectors[i] == param)
      return (int)i;
  return -1;
}

static int param_state_flag(const xair_cfg_lift_state *state,
                            xair_value_id param) {
  size_t i;
  for (i = 0; i < state->lift.input_flag_count; ++i)
    if (state->lift.input_flags[i].value == param)
      return state->lift.input_flags[i].bit;
  for (i = 0; i < 6; ++i)
    if (state->have_pass_flag[i] && state->pass_flags[i] == param)
      return (int)i;
  return -1;
}

static xair_value_id find_input_flag(const xair_lift_result *lift,
                                     uint8_t bit) {
  size_t i;
  for (i = 0; i < lift->input_flag_count; ++i)
    if (lift->input_flags[i].bit == bit)
      return lift->input_flags[i].value;
  return XAIR_INVALID_ID;
}

static xair_value_id find_output_flag(const xair_lift_result *lift,
                                      uint8_t bit) {
  size_t i;
  for (i = 0; i < lift->output_flag_count; ++i)
    if (lift->output_flags[i].bit == bit)
      return lift->output_flags[i].value;
  return XAIR_INVALID_ID;
}

static xair_x86_reg param_state_reg(const xair_cfg_lift_state *state,
                                    xair_value_id param, int *out_found) {
  size_t i;

  for (i = 0; i < state->lift.input_reg_count; ++i) {
    if (state->lift.input_regs[i].value == param) {
      *out_found = 1;
      return state->lift.input_regs[i].reg;
    }
  }
  for (i = 0; i < XAIR_X86_REG_COUNT; ++i) {
    if (state->have_pass_reg[i] && state->pass_regs[i] == param) {
      *out_found = 1;
      return (xair_x86_reg)i;
    }
  }
  *out_found = 0;
  return XAIR_X86_REG_COUNT;
}

static int param_state_memory(const xair_cfg_lift_state *state,
                              xair_value_id param) {
  return state->lift.memory_in == param ||
         (state->have_pass_memory && state->pass_memory == param);
}

static int param_segment_base(const xair_module *module, xair_value_id param) {
  const char *name = xair_value_name(module, param);
  if (name == NULL)
    return -1;
  if (strcmp(name, "fs_base") == 0)
    return 0;
  if (strcmp(name, "gs_base") == 0)
    return 1;
  return -1;
}

static xair_status source_segment_base(xair_cfg *cfg, xair_arch arch,
                                       xair_cfg_node_id src, int segment,
                                       xair_value_id *out_value) {
  xair_block_id block = cfg->nodes[src].ir_block;
  const char *name = segment == 0 ? "fs_base" : "gs_base";
  size_t i, count = xair_block_param_count(cfg->module, block);
  for (i = 0; i < count; ++i) {
    xair_value_id param;
    xair_status status = xair_block_param_value(cfg->module, block, i, &param);
    if (status != XAIR_OK)
      return status;
    if (strcmp(xair_value_name(cfg->module, param), name) == 0) {
      *out_value = param;
      return XAIR_OK;
    }
  }
  return xair_block_add_param(cfg->module, block,
                              xair_type_addr(arch_bits(arch)), name, out_value);
}

static xair_status create_blocks(xair_cfg *cfg) {
  size_t i;
  xair_status status;

  status = xair_module_create(&cfg->module);
  if (status != XAIR_OK) {
    return status;
  }
  for (i = 0; i < cfg->node_count; ++i) {
    char name[48];

    (void)snprintf(name, sizeof(name), "bb_%llx",
                   (unsigned long long)cfg->nodes[i].start);
    status = xair_block_create(cfg->module, name, &cfg->nodes[i].ir_block);
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static int node_has_edge_kind(const xair_cfg *cfg, const xair_cfg_node *node,
                              xair_cfg_edge_kind kind) {
  uint32_t i;

  for (i = 0; i < node->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[(size_t)node->edge_offset + i];

    if (edge->kind == kind) {
      return 1;
    }
  }
  return 0;
}

static xair_status lift_node_body(const xair_binary_view *binary,
                                  xair_arch arch, xair_cfg *cfg,
                                  xair_cfg_lift_state *states,
                                  const xair_analysis_options *analysis,
                                  xair_cfg_node_id node_id) {
  xair_cfg_node *node = &cfg->nodes[node_id];
  const xair_binary_segment *segment;
  xair_image image;
  xair_lift_options options;
  xair_status status;

  if ((node->flags & XAIR_CFG_NODE_EXTERNAL) != 0) {
    return XAIR_OK;
  }
  if (node_has_edge_kind(cfg, node, XAIR_EDGE_EXCEPTION)) {
    return XAIR_OK;
  }
  if (node->instruction_count == 0) {
    node->flags |= XAIR_CFG_NODE_UNSUPPORTED;
    return XAIR_OK;
  }
  segment =
      xair_binary_view_find_segment(binary, node->start, XAIR_BINARY_PERM_EXEC);
  if (segment == NULL || segment->file_size > (uint64_t)SIZE_MAX) {
    node->flags |= XAIR_CFG_NODE_UNSUPPORTED;
    return XAIR_OK;
  }
  status = xair_image_init(&image, segment->bytes, (size_t)segment->file_size,
                           segment->va);
  if (status != XAIR_OK) {
    return status;
  }
  memset(&options, 0, sizeof(options));
  if (analysis != NULL)
    options.analysis = *analysis;
  options.arch = arch;
  options.calling_convention =
      arch == XAIR_ARCH_X86_64
          ? (binary->format == XAIR_BINARY_FORMAT_PE ? XAIR_CC_WIN64
                                                     : XAIR_CC_SYSV_X64)
          : XAIR_CC_CDECL_X86;
  options.address = node->start;
  options.max_instructions = node->instruction_count;
  status = xair_lift_block_body_into(cfg->module, &image, &options,
                                     node->ir_block, &states[node_id].lift);
  if (status != XAIR_OK) {
    return status;
  }
  states[node_id].lifted = 1;
  node->flags |= XAIR_CFG_NODE_IR_LIFTED;
  node->opaque_instruction_count =
      (uint32_t)states[node_id].lift.opaque_instruction_count;
  if (states[node_id].lift.end_kind == XAIR_LIFT_END_UNSUPPORTED) {
    node->flags |= XAIR_CFG_NODE_SEMANTIC_PARTIAL;
    node->incomplete_address = states[node_id].lift.unsupported_address;
    node->semantic_coverage = states[node_id].lift.instructions <= 1u
                                  ? XAIR_CFG_SEMANTICS_OPAQUE
                                  : XAIR_CFG_SEMANTICS_PARTIAL;
  } else if (states[node_id].lift.opaque_instruction_count != 0) {
    node->semantic_coverage =
        states[node_id].lift.opaque_instruction_count >= node->instruction_count
            ? XAIR_CFG_SEMANTICS_OPAQUE
            : XAIR_CFG_SEMANTICS_PARTIAL;
  }
  return XAIR_OK;
}

static xair_status source_reg_value(xair_cfg *cfg, xair_cfg_lift_state *states,
                                    xair_arch arch, xair_cfg_node_id src,
                                    xair_x86_reg reg,
                                    xair_value_id *out_value) {
  xair_cfg_lift_state *state = &states[src];
  xair_value_id value;
  xair_status status;

  value = find_output_reg(&state->lift, reg);
  if (value != XAIR_INVALID_ID) {
    *out_value = value;
    return XAIR_OK;
  }
  value = find_input_reg(&state->lift, reg);
  if (value != XAIR_INVALID_ID) {
    *out_value = value;
    return XAIR_OK;
  }
  if (state->have_pass_reg[reg]) {
    *out_value = state->pass_regs[reg];
    return XAIR_OK;
  }
  status = xair_block_add_param(cfg->module, cfg->nodes[src].ir_block,
                                arch_reg_type(arch), xair_x86_reg_name(reg),
                                &state->pass_regs[reg]);
  if (status != XAIR_OK) {
    return status;
  }
  state->have_pass_reg[reg] = 1;
  *out_value = state->pass_regs[reg];
  return XAIR_OK;
}

static xair_status source_memory_value(xair_cfg *cfg,
                                       xair_cfg_lift_state *states,
                                       xair_arch arch, xair_cfg_node_id src,
                                       xair_value_id *out_value) {
  xair_cfg_lift_state *state = &states[src];
  xair_status status;

  if (state->lift.memory_out != XAIR_INVALID_ID) {
    *out_value = state->lift.memory_out;
    return XAIR_OK;
  }
  if (state->lift.memory_in != XAIR_INVALID_ID) {
    *out_value = state->lift.memory_in;
    return XAIR_OK;
  }
  if (state->have_pass_memory) {
    *out_value = state->pass_memory;
    return XAIR_OK;
  }
  status =
      xair_block_add_param(cfg->module, cfg->nodes[src].ir_block,
                           arch_mem_type(arch), "mem", &state->pass_memory);
  if (status != XAIR_OK) {
    return status;
  }
  state->have_pass_memory = 1;
  *out_value = state->pass_memory;
  return XAIR_OK;
}

static xair_status source_vector_value(xair_cfg *cfg,
                                       xair_cfg_lift_state *states,
                                       xair_cfg_node_id src, uint16_t index,
                                       xair_value_id *out_value) {
  xair_cfg_lift_state *state = &states[src];
  xair_value_id value = find_output_vector(&state->lift, index);
  char name[16];
  xair_status status;
  if (value == XAIR_INVALID_ID)
    value = find_input_vector(&state->lift, index);
  if (value != XAIR_INVALID_ID) {
    *out_value = value;
    return XAIR_OK;
  }
  if (state->have_pass_vector[index]) {
    *out_value = state->pass_vectors[index];
    return XAIR_OK;
  }
  (void)snprintf(name, sizeof(name), "xmm%u", (unsigned)index);
  status =
      xair_block_add_param(cfg->module, cfg->nodes[src].ir_block,
                           xair_type_i(128), name, &state->pass_vectors[index]);
  if (status != XAIR_OK)
    return status;
  state->have_pass_vector[index] = 1;
  *out_value = state->pass_vectors[index];
  return XAIR_OK;
}

static xair_status source_flag_value(xair_cfg *cfg, xair_cfg_lift_state *states,
                                     xair_cfg_node_id src, uint8_t bit,
                                     xair_value_id *out_value) {
  static const char *const names[6] = {"cf", "pf", "af", "zf", "sf", "of"};
  xair_cfg_lift_state *state = &states[src];
  xair_value_id value = find_output_flag(&state->lift, bit);
  xair_status status;
  if (value == XAIR_INVALID_ID)
    value = find_input_flag(&state->lift, bit);
  if (value != XAIR_INVALID_ID) {
    *out_value = value;
    return XAIR_OK;
  }
  if (state->have_pass_flag[bit]) {
    *out_value = state->pass_flags[bit];
    return XAIR_OK;
  }
  status =
      xair_block_add_param(cfg->module, cfg->nodes[src].ir_block,
                           xair_type_i(1), names[bit], &state->pass_flags[bit]);
  if (status != XAIR_OK)
    return status;
  state->have_pass_flag[bit] = 1;
  *out_value = state->pass_flags[bit];
  return XAIR_OK;
}

static xair_status build_edge_args(xair_cfg *cfg, xair_cfg_lift_state *states,
                                   xair_arch arch, xair_cfg_node_id src,
                                   xair_cfg_node_id dst,
                                   xair_value_id **out_args,
                                   size_t *out_count) {
  xair_block_id target_block;
  size_t count;
  xair_value_id *args;
  size_t i;

  *out_args = NULL;
  *out_count = 0;
  if (dst == XAIR_CFG_INVALID_ID || dst >= cfg->node_count) {
    return XAIR_ERR_BAD_ARG;
  }
  target_block = cfg->nodes[dst].ir_block;
  count = xair_block_param_count(cfg->module, target_block);
  if (count == 0) {
    return XAIR_OK;
  }
  args = (xair_value_id *)calloc(count, sizeof(*args));
  if (args == NULL) {
    return XAIR_ERR_OOM;
  }
  for (i = 0; i < count; ++i) {
    xair_value_id param;
    int found = 0;
    xair_x86_reg reg;
    xair_status status;

    status = xair_block_param_value(cfg->module, target_block, i, &param);
    if (status != XAIR_OK) {
      free(args);
      return status;
    }
    reg = param_state_reg(&states[dst], param, &found);
    if (found) {
      status = source_reg_value(cfg, states, arch, src, reg, &args[i]);
    } else if (param_state_vector(&states[dst], param) >= 0) {
      status = source_vector_value(
          cfg, states, src, (uint16_t)param_state_vector(&states[dst], param),
          &args[i]);
    } else if (param_state_flag(&states[dst], param) >= 0) {
      status = source_flag_value(cfg, states, src,
                                 (uint8_t)param_state_flag(&states[dst], param),
                                 &args[i]);
    } else if (param_state_memory(&states[dst], param)) {
      status = source_memory_value(cfg, states, arch, src, &args[i]);
    } else if (param_segment_base(cfg->module, param) >= 0) {
      status = source_segment_base(
          cfg, arch, src, param_segment_base(cfg->module, param), &args[i]);
    } else {
      status = XAIR_ERR_UNSUPPORTED;
    }
    if (status != XAIR_OK) {
      free(args);
      return status;
    }
  }
  *out_args = args;
  *out_count = count;
  return XAIR_OK;
}

static xair_status ensure_edge_args_available(xair_cfg *cfg,
                                              xair_cfg_lift_state *states,
                                              xair_arch arch,
                                              xair_cfg_node_id src,
                                              xair_cfg_node_id dst) {
  xair_block_id target_block;
  size_t count;
  size_t i;

  if (dst == XAIR_CFG_INVALID_ID || dst >= cfg->node_count) {
    return XAIR_OK;
  }
  target_block = cfg->nodes[dst].ir_block;
  count = xair_block_param_count(cfg->module, target_block);
  for (i = 0; i < count; ++i) {
    xair_value_id param;
    int found = 0;
    xair_x86_reg reg;
    xair_value_id ignored;
    xair_status status;

    status = xair_block_param_value(cfg->module, target_block, i, &param);
    if (status != XAIR_OK) {
      return status;
    }
    reg = param_state_reg(&states[dst], param, &found);
    if (found) {
      status = source_reg_value(cfg, states, arch, src, reg, &ignored);
    } else if (param_state_vector(&states[dst], param) >= 0) {
      status = source_vector_value(
          cfg, states, src, (uint16_t)param_state_vector(&states[dst], param),
          &ignored);
    } else if (param_state_flag(&states[dst], param) >= 0) {
      status = source_flag_value(cfg, states, src,
                                 (uint8_t)param_state_flag(&states[dst], param),
                                 &ignored);
    } else if (param_state_memory(&states[dst], param)) {
      status = source_memory_value(cfg, states, arch, src, &ignored);
    } else if (param_segment_base(cfg->module, param) >= 0) {
      status = source_segment_base(
          cfg, arch, src, param_segment_base(cfg->module, param), &ignored);
    } else {
      status = XAIR_ERR_UNSUPPORTED;
    }
    if (status != XAIR_OK) {
      return status;
    }
  }
  return XAIR_OK;
}

static size_t total_block_params(const xair_cfg *cfg) {
  size_t i;
  size_t total = 0;

  for (i = 0; i < cfg->node_count; ++i) {
    total += xair_block_param_count(cfg->module, cfg->nodes[i].ir_block);
  }
  return total;
}

static xair_cfg_edge *find_edge_mut(xair_cfg *cfg, xair_cfg_node *node,
                                    xair_cfg_edge_kind kind);

static xair_status prepare_edge_argument_params(const xair_binary_view *binary,
                                                xair_cfg *cfg,
                                                xair_cfg_lift_state *states,
                                                xair_arch arch) {
  size_t iteration;
  size_t limit = cfg->node_count *
                     (XAIR_X86_REG_COUNT + XAIR_LIFT_MAX_VECTOR_OUTPUTS + 8u) +
                 1u;

  for (iteration = 0; iteration < limit; ++iteration) {
    size_t before = total_block_params(cfg);
    size_t i;

    for (i = 0; i < cfg->node_count; ++i) {
      xair_cfg_node *node = &cfg->nodes[i];
      if (find_edge_mut(cfg, node, XAIR_EDGE_TAILCALL) != NULL &&
          find_edge_mut(cfg, node, XAIR_EDGE_INDIRECT_JUMP) == NULL) {
        static const xair_x86_reg win64_regs[] = {
            XAIR_X86_RCX, XAIR_X86_RDX, XAIR_X86_R8, XAIR_X86_R9};
        static const xair_x86_reg sysv_regs[] = {
            XAIR_X86_RDI, XAIR_X86_RSI, XAIR_X86_RDX,
            XAIR_X86_RCX, XAIR_X86_R8,  XAIR_X86_R9};
        const xair_x86_reg *regs = NULL;
        size_t reg_count = 0;
        size_t reg_i;
        xair_value_id ignored;
        if (arch == XAIR_ARCH_X86_64) {
          if (binary->format == XAIR_BINARY_FORMAT_PE) {
            regs = win64_regs;
            reg_count = sizeof(win64_regs) / sizeof(win64_regs[0]);
          } else {
            regs = sysv_regs;
            reg_count = sizeof(sysv_regs) / sizeof(sysv_regs[0]);
          }
        }
        for (reg_i = 0; reg_i < reg_count; ++reg_i) {
          xair_status status = source_reg_value(
              cfg, states, arch, (xair_cfg_node_id)i, regs[reg_i], &ignored);
          if (status != XAIR_OK)
            return status;
        }
        {
          xair_status status = source_memory_value(
              cfg, states, arch, (xair_cfg_node_id)i, &ignored);
          if (status != XAIR_OK)
            return status;
        }
      }
    }

    for (i = 0; i < cfg->edge_count; ++i) {
      xair_status status = ensure_edge_args_available(
          cfg, states, arch, cfg->edges[i].src, cfg->edges[i].dst);

      if (status != XAIR_OK) {
        return status;
      }
    }
    if (total_block_params(cfg) == before) {
      return XAIR_OK;
    }
  }
  return XAIR_ERR_RANGE;
}

static xair_cfg_edge *find_edge_mut(xair_cfg *cfg, xair_cfg_node *node,
                                    xair_cfg_edge_kind kind) {
  size_t i;

  for (i = 0; i < node->edge_count; ++i) {
    xair_cfg_edge *edge = &cfg->edges[node->edge_offset + i];

    if (edge->kind == kind) {
      return edge;
    }
  }
  return NULL;
}

static xair_status unknown_branch_condition(xair_cfg *cfg,
                                            xair_cfg_lift_state *states,
                                            xair_cfg_node_id src,
                                            xair_value_id *out_condition) {
  (void)states;
  return xair_build_unknown(cfg->module, cfg->nodes[src].ir_block,
                            xair_type_i(1), "cfg.unresolved_branch_condition",
                            "branch_cond", out_condition);
}

static xair_status set_jump_to_edge(xair_cfg *cfg, xair_cfg_lift_state *states,
                                    xair_arch arch, xair_cfg_node_id src,
                                    const xair_cfg_edge *edge) {
  xair_value_id *args = NULL;
  size_t arg_count = 0;
  xair_status status;

  status =
      build_edge_args(cfg, states, arch, src, edge->dst, &args, &arg_count);
  if (status == XAIR_OK) {
    status = xair_set_jump(cfg->module, cfg->nodes[src].ir_block,
                           cfg->nodes[edge->dst].ir_block, args, arg_count);
  }
  free(args);
  return status;
}

static xair_status set_cbranch_for_node(xair_cfg *cfg,
                                        xair_cfg_lift_state *states,
                                        xair_arch arch, xair_cfg_node_id src,
                                        xair_cfg_edge *true_edge,
                                        xair_cfg_edge *false_edge) {
  xair_value_id condition = states[src].lift.branch_condition;
  xair_value_id *true_args = NULL;
  xair_value_id *false_args = NULL;
  size_t true_arg_count = 0;
  size_t false_arg_count = 0;
  xair_status status;

  if (condition == XAIR_INVALID_ID) {
    status = unknown_branch_condition(cfg, states, src, &condition);
    if (status != XAIR_OK) {
      return status;
    }
  }
  true_edge->condition = condition;
  false_edge->condition = condition;
  status = build_edge_args(cfg, states, arch, src, true_edge->dst, &true_args,
                           &true_arg_count);
  if (status != XAIR_OK) {
    free(true_args);
    return status;
  }
  status = build_edge_args(cfg, states, arch, src, false_edge->dst, &false_args,
                           &false_arg_count);
  if (status == XAIR_OK) {
    status = xair_set_cbranch(
        cfg->module, cfg->nodes[src].ir_block, condition,
        cfg->nodes[true_edge->dst].ir_block, true_args, true_arg_count,
        cfg->nodes[false_edge->dst].ir_block, false_args, false_arg_count);
  }
  free(true_args);
  free(false_args);
  return status;
}

static xair_status set_return_for_node(xair_cfg *cfg,
                                       xair_cfg_lift_state *states,
                                       xair_arch arch, xair_cfg_node_id src) {
  xair_value_id values[XAIR_LIFT_MAX_RETURNS + 1u];
  xair_status status = source_reg_value(cfg, states, arch, src, XAIR_X86_RAX,
                                        &values[0]);
  if (status != XAIR_OK)
    return status;
  memcpy(values + 1u, states[src].lift.return_values,
         states[src].lift.return_count * sizeof(values[0]));
  return xair_set_return(cfg->module, cfg->nodes[src].ir_block, values,
                         states[src].lift.return_count + 1u);
}

static xair_status set_tailcall_for_node(const xair_binary_view *binary,
                                         xair_cfg *cfg,
                                         xair_cfg_lift_state *states,
                                         xair_arch arch, xair_cfg_node_id src,
                                         const xair_cfg_edge *edge) {
  static const xair_x86_reg win64_regs[] = {XAIR_X86_RCX, XAIR_X86_RDX,
                                             XAIR_X86_R8, XAIR_X86_R9};
  static const xair_x86_reg sysv_regs[] = {XAIR_X86_RDI, XAIR_X86_RSI,
                                            XAIR_X86_RDX, XAIR_X86_RCX,
                                            XAIR_X86_R8, XAIR_X86_R9};
  const xair_x86_reg *argument_regs = NULL;
  size_t argument_count = 0;
  xair_calling_convention convention = XAIR_CC_CDECL_X86;
  xair_value_id inputs[7];
  xair_value_id results[2];
  xair_type result_types[2];
  const char *result_names[2] = {"tail_rax", "tail_memory"};
  xair_op_attributes attributes;
  xair_status status;
  size_t i;
  uint64_t register_reads = 0;
  if (arch == XAIR_ARCH_X86_64) {
    if (binary->format == XAIR_BINARY_FORMAT_PE) {
      argument_regs = win64_regs;
      argument_count = 4u;
      convention = XAIR_CC_WIN64;
    } else {
      argument_regs = sysv_regs;
      argument_count = 6u;
      convention = XAIR_CC_SYSV_X64;
    }
  }
  for (i = 0; i < argument_count; ++i) {
    status =
        source_reg_value(cfg, states, arch, src, argument_regs[i], &inputs[i]);
    if (status != XAIR_OK)
      return status;
    register_reads |= UINT64_C(1) << argument_regs[i];
  }
  status = source_memory_value(cfg, states, arch, src, &inputs[argument_count]);
  if (status != XAIR_OK)
    return status;
  result_types[0] = arch_reg_type(arch);
  result_types[1] = arch_mem_type(arch);
  memset(&attributes, 0, sizeof(attributes));
  attributes.kind = XAIR_ATTR_CALL;
  attributes.call_kind = XAIR_CALL_TAIL;
  attributes.calling_convention = convention;
  attributes.direct_target = edge->dst < cfg->node_count
                                 ? cfg->nodes[edge->dst].start
                                 : edge->raw_target;
  attributes.effects = XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_WRITE_MEMORY |
                       XAIR_EFFECT_WRITE_FLAGS | XAIR_EFFECT_MAY_FAULT;
  attributes.register_reads = register_reads;
  attributes.register_writes = UINT64_C(1) << XAIR_X86_RAX;
  attributes.confidence = edge->confidence == XAIR_EDGE_SPECULATIVE
                              ? XAIR_CONFIDENCE_LOW
                              : XAIR_CONFIDENCE_HIGH;
  status =
      xair_build_call(cfg->module, cfg->nodes[src].ir_block, inputs,
                      argument_count + 1u,
                      result_types, result_names, 2u, &attributes, results);
  if (status != XAIR_OK)
    return status;
  return xair_set_return(cfg->module, cfg->nodes[src].ir_block, results, 1u);
}

static xair_status set_terminator_for_node(const xair_binary_view *binary,
                                           xair_cfg *cfg,
                                           xair_cfg_lift_state *states,
                                           xair_arch arch,
                                           xair_cfg_node_id src) {
  xair_cfg_node *node = &cfg->nodes[src];
  xair_cfg_edge *edge;
  xair_cfg_edge *true_edge;
  xair_cfg_edge *false_edge;

  if ((node->flags & XAIR_CFG_NODE_EXTERNAL) != 0 ||
      (node->flags & XAIR_CFG_NODE_UNSUPPORTED) != 0) {
    if ((node->flags & XAIR_CFG_NODE_EXTERNAL) != 0) {
      return xair_set_trap(cfg->module, node->ir_block, XAIR_CFG_TRAP_EXTERNAL);
    }
    return xair_set_fault(cfg->module, node->ir_block,
                          XAIR_CFG_FAULT_UNSUPPORTED);
  }
  true_edge = find_edge_mut(cfg, node, XAIR_EDGE_CBRANCH_TRUE);
  false_edge = find_edge_mut(cfg, node, XAIR_EDGE_CBRANCH_FALSE);
  if (true_edge != NULL || false_edge != NULL) {
    if (true_edge == NULL || false_edge == NULL) {
      return XAIR_ERR_VERIFY;
    }
    return set_cbranch_for_node(cfg, states, arch, src, true_edge, false_edge);
  }
  edge = find_edge_mut(cfg, node, XAIR_EDGE_CALL_RETURN);
  if (edge != NULL) {
    return set_jump_to_edge(cfg, states, arch, src, edge);
  }
  edge = find_edge_mut(cfg, node, XAIR_EDGE_INDIRECT_JUMP);
  if (edge != NULL) {
    return xair_set_trap(cfg->module, node->ir_block, XAIR_CFG_TRAP_INDIRECT);
  }
  edge = find_edge_mut(cfg, node, XAIR_EDGE_TAILCALL);
  if (edge != NULL)
    return set_tailcall_for_node(binary, cfg, states, arch, src, edge);
  edge = find_edge_mut(cfg, node, XAIR_EDGE_CALL);
  if (edge != NULL)
    return xair_set_trap(cfg->module, node->ir_block, XAIR_CFG_TRAP_NORETURN);
  edge = find_edge_mut(cfg, node, XAIR_EDGE_JUMP);
  if (edge != NULL) {
    return set_jump_to_edge(cfg, states, arch, src, edge);
  }
  edge = find_edge_mut(cfg, node, XAIR_EDGE_FALLTHROUGH);
  if (edge != NULL) {
    return set_jump_to_edge(cfg, states, arch, src, edge);
  }
  edge = find_edge_mut(cfg, node, XAIR_EDGE_RETURN);
  if (edge != NULL) {
    return set_return_for_node(cfg, states, arch, src);
  }
  edge = find_edge_mut(cfg, node, XAIR_EDGE_INDIRECT_CALL);
  if (edge != NULL) {
    return xair_set_trap(cfg->module, node->ir_block, XAIR_CFG_TRAP_INDIRECT);
  }
  edge = find_edge_mut(cfg, node, XAIR_EDGE_EXCEPTION);
  if (edge != NULL) {
    return xair_set_trap(cfg->module, node->ir_block, XAIR_CFG_TRAP_EXCEPTION);
  }
  return xair_set_fault(cfg->module, node->ir_block, XAIR_CFG_FAULT_EMPTY);
}

xair_status xair_cfg_integrate_ir(const xair_binary_view *binary,
                                  xair_arch arch, xair_cfg *cfg,
                                  const xair_analysis_options *analysis,
                                  xair_error *error) {
  xair_cfg_lift_state *states;
  size_t i;
  xair_status status;

  if (binary == NULL || cfg == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  states = (xair_cfg_lift_state *)calloc(
      cfg->node_count == 0 ? 1u : cfg->node_count, sizeof(*states));
  if (states == NULL) {
    return XAIR_ERR_OOM;
  }
  for (i = 0; i < cfg->node_count; ++i) {
    size_t reg_i;

    states[i].pass_memory = XAIR_INVALID_ID;
    states[i].lift.memory_in = XAIR_INVALID_ID;
    states[i].lift.memory_out = XAIR_INVALID_ID;
    states[i].lift.branch_condition = XAIR_INVALID_ID;
    for (reg_i = 0; reg_i < XAIR_X86_REG_COUNT; ++reg_i) {
      states[i].pass_regs[reg_i] = XAIR_INVALID_ID;
    }
    for (reg_i = 0; reg_i < XAIR_LIFT_MAX_VECTOR_OUTPUTS; ++reg_i)
      states[i].pass_vectors[reg_i] = XAIR_INVALID_ID;
    for (reg_i = 0; reg_i < 6; ++reg_i)
      states[i].pass_flags[reg_i] = XAIR_INVALID_ID;
  }
  status = create_blocks(cfg);
  if (status != XAIR_OK) {
    free(states);
    return status;
  }
  status = xair_module_set_target(
      cfg->module, arch == XAIR_ARCH_X86_64 ? "x86_64" : "x86_32",
      binary->format == XAIR_BINARY_FORMAT_ELF
          ? (arch == XAIR_ARCH_X86_64 ? "sysv_x64" : "cdecl_x86")
          : (arch == XAIR_ARCH_X86_64 ? "win64" : "cdecl_x86"));
  if (status != XAIR_OK) {
    free(states);
    return status;
  }
  for (i = 0; i < cfg->node_count; ++i) {
    status = lift_node_body(binary, arch, cfg, states, analysis,
                            (xair_cfg_node_id)i);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, (xair_block_id)i, XAIR_INVALID_ID,
                         "failed to lift CFG node into XAIR");
      free(states);
      return status;
    }
  }
  for (i = 0; i < cfg->indirect_count; ++i) {
    xair_indirect_resolution *resolution = &cfg->indirects[i];
    if (resolution->edge < cfg->edge_count) {
      xair_cfg_edge *edge = &cfg->edges[resolution->edge];
      if (edge->src < cfg->node_count && states[edge->src].lifted &&
          states[edge->src].lift.indirect_target != XAIR_INVALID_ID) {
        resolution->target_expr = states[edge->src].lift.indirect_target;
        edge->target_expr = resolution->target_expr;
      }
    }
    if (resolution->kind == XAIR_INDIRECT_SWITCH &&
        resolution->index_register < XAIR_X86_REG_COUNT &&
        resolution->edge < cfg->edge_count) {
      const xair_cfg_edge *edge = &cfg->edges[resolution->edge];
      if (edge->src < cfg->node_count) {
        status = source_reg_value(
            cfg, states, arch, edge->src,
            (xair_x86_reg)resolution->index_register,
            &resolution->index_expr);
        if (status != XAIR_OK) {
          xair_cfg_set_error(error, status, (xair_block_id)edge->src,
                             XAIR_INVALID_ID,
                             "failed to recover switch index expression");
          free(states);
          return status;
        }
      }
    }
  }
  /* A CFG return carries the architectural return register first. Create its
   * block parameter before predecessor arguments are wired. */
  for (i = 0; i < cfg->node_count; ++i) {
    if (states[i].lifted &&
        node_has_edge_kind(cfg, &cfg->nodes[i], XAIR_EDGE_RETURN)) {
      xair_value_id ignored = XAIR_INVALID_ID;
      status = source_reg_value(cfg, states, arch, (xair_cfg_node_id)i,
                                XAIR_X86_RAX, &ignored);
      if (status != XAIR_OK) {
        free(states);
        return status;
      }
    }
  }
  status = prepare_edge_argument_params(binary, cfg, states, arch);
  if (status != XAIR_OK) {
    xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "failed to prepare XAIR edge arguments");
    free(states);
    return status;
  }
  for (i = 0; i < cfg->node_count; ++i) {
    status = set_terminator_for_node(binary, cfg, states, arch,
                                     (xair_cfg_node_id)i);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, (xair_block_id)i, XAIR_INVALID_ID,
                         "failed to set XAIR terminator for CFG node");
      free(states);
      return status;
    }
  }
  status = xair_verify_module(cfg->module, error);
  if (status != XAIR_OK) {
    free(states);
    return status;
  }
  status = xair_module_freeze(cfg->module);
  if (status != XAIR_OK) {
    free(states);
    return status;
  }
  cfg->frozen = 1;
  free(states);
  return XAIR_OK;
}
