#include "xair_cfg_internal.h"

#include <stdlib.h>
#include <string.h>

static char *copy_string(const char *text) {
  size_t length;
  char *copy;
  if (text == NULL || text[0] == '\0')
    return NULL;
  length = strlen(text);
  copy = (char *)malloc(length + 1u);
  if (copy != NULL)
    memcpy(copy, text, length + 1u);
  return copy;
}

static const xair_binary_symbol *find_symbol(const xair_binary_view *binary,
                                             uint64_t va) {
  size_t i;
  for (i = 0; i < binary->symbol_count; ++i)
    if (binary->symbols[i].va == va)
      return &binary->symbols[i];
  return NULL;
}

static const xair_binary_symbol *find_import_symbol(
    const xair_binary_view *binary, uint64_t va) {
  size_t i;
  for (i = 0; i < binary->symbol_count; ++i) {
    const xair_binary_symbol *symbol = &binary->symbols[i];
    if (symbol->va == va &&
        (symbol->flags & (XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL)) ==
            (XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL))
      return symbol;
  }
  return NULL;
}

static uint64_t indirect_slot_for_source(const xair_cfg *cfg,
                                         xair_cfg_node_id source) {
  size_t i;
  for (i = 0; i < cfg->indirect_count; ++i) {
    const xair_indirect_resolution *resolution = &cfg->indirects[i];
    if (resolution->edge < cfg->edge_count &&
        cfg->edges[resolution->edge].src == source &&
        resolution->abstract_target.kind == XAIR_ABS_EXTERNAL)
      return resolution->abstract_target.lo;
  }
  return 0;
}

static int source_is_late_noreturn(const xair_binary_view *binary,
                                   const xair_cfg *cfg,
                                   xair_cfg_node_id source) {
  uint64_t slot = indirect_slot_for_source(cfg, source);
  const xair_binary_symbol *symbol = slot == 0 ? NULL : find_symbol(binary, slot);
  return symbol != NULL &&
         (symbol->flags & XAIR_BINARY_SYMBOL_NO_RETURN) != 0;
}

xair_status xair_cfg_apply_late_noreturn(const xair_binary_view *binary,
                                         xair_cfg *cfg, xair_error *error) {
  uint32_t *old_to_new;
  uint8_t *noreturn_source;
  size_t i, out = 0;
  if (binary == NULL || cfg == NULL)
    return XAIR_ERR_BAD_ARG;
  old_to_new = (uint32_t *)malloc((cfg->edge_count == 0 ? 1u : cfg->edge_count) *
                                  sizeof(*old_to_new));
  noreturn_source = (uint8_t *)calloc(cfg->node_count == 0 ? 1u : cfg->node_count,
                                      sizeof(*noreturn_source));
  if (old_to_new == NULL || noreturn_source == NULL) {
    free(old_to_new);
    free(noreturn_source);
    return XAIR_ERR_OOM;
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    if (edge->kind == XAIR_EDGE_INDIRECT_CALL && edge->src < cfg->node_count &&
        source_is_late_noreturn(binary, cfg, edge->src))
      noreturn_source[edge->src] = 1;
  }
  for (i = 0; i < cfg->node_count; ++i) {
    xair_cfg_node *node = &cfg->nodes[i];
    size_t j;
    uint16_t kept = 0;
    uint32_t new_offset = (uint32_t)out;
    for (j = 0; j < node->edge_count; ++j) {
      size_t old = (size_t)node->edge_offset + j;
      xair_cfg_edge edge = cfg->edges[old];
      if (noreturn_source[i] && edge.kind == XAIR_EDGE_CALL_RETURN) {
        old_to_new[old] = XAIR_CFG_INVALID_ID;
        continue;
      }
      old_to_new[old] = (uint32_t)out;
      cfg->edges[out++] = edge;
      ++kept;
    }
    node->edge_offset = new_offset;
    node->edge_count = kept;
  }
  for (i = 0; i < cfg->indirect_count; ++i) {
    xair_cfg_edge_id old = cfg->indirects[i].edge;
    if (old >= cfg->edge_count || old_to_new[old] == XAIR_CFG_INVALID_ID) {
      free(old_to_new);
      free(noreturn_source);
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "late noreturn edge remap failed");
      return XAIR_ERR_VERIFY;
    }
    cfg->indirects[i].edge = old_to_new[old];
  }
  cfg->edge_count = out;
  free(old_to_new);
  free(noreturn_source);
  return XAIR_OK;
}

static xair_op_id find_call_op(const xair_cfg *cfg, const xair_cfg_node *node) {
  const xair_op_id *ops = NULL;
  size_t count = 0, i;
  if (cfg->module == NULL || node->ir_block == XAIR_INVALID_ID ||
      xair_block_ops(cfg->module, node->ir_block, &ops, &count) != XAIR_OK)
    return XAIR_INVALID_ID;
  for (i = 0; i < count; ++i) {
    xair_op_view op;
    if (xair_module_get_op(cfg->module, ops[i], &op) == XAIR_OK &&
        op.opcode == XAIR_OP_CALL)
      return ops[i];
  }
  return XAIR_INVALID_ID;
}

xair_status xair_cfg_recover_call_sites(const xair_binary_view *binary,
                                         xair_cfg *cfg,
                                         const xair_analysis_options *analysis,
                                         xair_error *error) {
  size_t count = 0, node_i, out_i = 0;
  if (binary == NULL || cfg == NULL)
    return XAIR_ERR_BAD_ARG;
  for (node_i = 0; node_i < cfg->node_count; ++node_i) {
    if (analysis != NULL &&
        xair_cancel_token_requested(analysis->cancel_token))
      return XAIR_ERR_CANCELED;
    const xair_cfg_node *node = &cfg->nodes[node_i];
    size_t edge_i;
    for (edge_i = 0; edge_i < node->edge_count; ++edge_i) {
      xair_cfg_edge_kind kind = cfg->edges[node->edge_offset + edge_i].kind;
      if (kind == XAIR_EDGE_CALL || kind == XAIR_EDGE_INDIRECT_CALL ||
          kind == XAIR_EDGE_TAILCALL) {
        /* Candidate edges attached to an indirect jump describe possible
         * function boundaries, not an additional semantic call site. */
        if (cfg->module == NULL || find_call_op(cfg, node) != XAIR_INVALID_ID)
          ++count;
        break;
      }
    }
  }
  cfg->call_sites = (xair_cfg_call_site *)calloc(count == 0 ? 1u : count,
                                                 sizeof(*cfg->call_sites));
  if (cfg->call_sites == NULL)
    return XAIR_ERR_OOM;
  cfg->call_site_count = count;
  for (node_i = 0; node_i < cfg->node_count; ++node_i) {
    if (analysis != NULL &&
        xair_cancel_token_requested(analysis->cancel_token))
      return XAIR_ERR_CANCELED;
    const xair_cfg_node *node = &cfg->nodes[node_i];
    const xair_cfg_edge *primary = NULL;
    xair_cfg_edge_id primary_id = XAIR_CFG_INVALID_ID;
    uint64_t continuation = 0;
    uint64_t identity_va;
    const xair_binary_symbol *symbol;
    size_t edge_i;
    for (edge_i = 0; edge_i < node->edge_count; ++edge_i) {
      xair_cfg_edge_id id = node->edge_offset + (xair_cfg_edge_id)edge_i;
      const xair_cfg_edge *edge = &cfg->edges[id];
      if (edge->kind == XAIR_EDGE_CALL_RETURN && edge->dst < cfg->node_count)
        continuation = cfg->nodes[edge->dst].start;
      if (primary == NULL && (edge->kind == XAIR_EDGE_CALL ||
                              edge->kind == XAIR_EDGE_INDIRECT_CALL ||
                              edge->kind == XAIR_EDGE_TAILCALL)) {
        primary = edge;
        primary_id = id;
      }
    }
    if (primary == NULL)
      continue;
    if (cfg->module != NULL && find_call_op(cfg, node) == XAIR_INVALID_ID)
      continue;
    {
      xair_cfg_call_site *site = &cfg->call_sites[out_i++];
      site->node = (xair_cfg_node_id)node_i;
      site->edge = primary_id;
      site->ir_op = find_call_op(cfg, node);
      site->confidence = primary->confidence;
      site->target = primary->dst < cfg->node_count
                         ? cfg->nodes[primary->dst].start
                         : primary->raw_target;
      site->continuation = continuation;
      site->calling_convention =
          binary->arch == XAIR_ARCH_X86_64
              ? (binary->format == XAIR_BINARY_FORMAT_PE ? XAIR_CC_WIN64
                                                         : XAIR_CC_SYSV_X64)
              : XAIR_CC_CDECL_X86;
      site->register_argument_count =
          binary->arch == XAIR_ARCH_X86_64
              ? (site->calling_convention == XAIR_CC_WIN64 ? 4u : 6u)
              : 0u;
      site->stack_argument_base =
          site->calling_convention == XAIR_CC_WIN64
              ? 40u
              : (binary->arch == XAIR_ARCH_X86_64 ? 8u : 4u);
      site->shadow_space_size =
          site->calling_convention == XAIR_CC_WIN64 ? 32u : 0u;
      if (primary->kind == XAIR_EDGE_TAILCALL) {
        site->kind = XAIR_CALL_TAIL;
        site->flags |= XAIR_CALL_SITE_TAIL;
      } else if (primary->kind == XAIR_EDGE_INDIRECT_CALL) {
        site->kind = XAIR_CALL_INDIRECT;
        site->flags |= XAIR_CALL_SITE_INDIRECT;
      } else
        site->kind = XAIR_CALL_DIRECT_INTERNAL;
      identity_va = site->target != 0
                        ? site->target
                        : indirect_slot_for_source(cfg, site->node);
      /* Import metadata takes precedence over a local alias at the same slot. */
      symbol = find_import_symbol(binary, identity_va);
      if (symbol == NULL)
        symbol = find_symbol(binary, identity_va);
      if (symbol != NULL) {
        if ((symbol->flags &
             (XAIR_BINARY_SYMBOL_IMPORT | XAIR_BINARY_SYMBOL_EXTERNAL)) != 0) {
          site->flags |= XAIR_CALL_SITE_IMPORT;
          if (site->kind != XAIR_CALL_TAIL)
            site->kind = XAIR_CALL_DIRECT_EXTERNAL;
          site->import_module = copy_string(symbol->library);
          site->import_name = copy_string(symbol->name);
          site->import_ordinal = symbol->ordinal;
          if ((symbol->library != NULL && symbol->library[0] != '\0' &&
               site->import_module == NULL) ||
              (symbol->name != NULL && symbol->name[0] != '\0' &&
               site->import_name == NULL)) {
            xair_cfg_set_error(error, XAIR_ERR_OOM, (xair_block_id)site->node,
                               XAIR_INVALID_ID,
                               "call-site import identity allocation failed");
            return XAIR_ERR_OOM;
          }
        }
        if ((symbol->flags & XAIR_BINARY_SYMBOL_NO_RETURN) != 0)
          site->flags |= XAIR_CALL_SITE_NORETURN;
      }
      if (continuation == 0)
        site->flags |= XAIR_CALL_SITE_NORETURN;
    }
  }
  return XAIR_OK;
}
