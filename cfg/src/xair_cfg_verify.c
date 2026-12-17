#include "xair_cfg_internal.h"

#include <stdio.h>
#include <string.h>

static int edge_allows_invalid_dst(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_RETURN || kind == XAIR_EDGE_INDIRECT_JUMP ||
         kind == XAIR_EDGE_INDIRECT_CALL || kind == XAIR_EDGE_UNRESOLVED ||
         kind == XAIR_EDGE_EXTERNAL || kind == XAIR_EDGE_EXCEPTION;
}

static int edge_targets_exact_node(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_FALLTHROUGH || kind == XAIR_EDGE_JUMP ||
         kind == XAIR_EDGE_CBRANCH_TRUE || kind == XAIR_EDGE_CBRANCH_FALSE ||
         kind == XAIR_EDGE_CALL || kind == XAIR_EDGE_CALL_RETURN ||
         kind == XAIR_EDGE_TAILCALL;
}

static int edge_is_indirect_flow(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_INDIRECT_JUMP || kind == XAIR_EDGE_INDIRECT_CALL;
}

static int edge_is_call_flow(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_CALL || kind == XAIR_EDGE_INDIRECT_CALL ||
         kind == XAIR_EDGE_TAILCALL;
}

static int function_contains_node(const xair_cfg *cfg,
                                  const xair_function *function,
                                  xair_cfg_node_id node) {
  size_t i;

  for (i = 0; i < function->node_count; ++i) {
    if (cfg->function_nodes[(size_t)function->node_offset + i] == node) {
      return 1;
    }
  }
  return 0;
}

static int block_contains_op(const xair_module *module, xair_block_id block,
                             xair_op_id op) {
  const xair_op_id *ops = NULL;
  size_t count = 0, i;
  if (module == NULL || block == XAIR_INVALID_ID || op == XAIR_INVALID_ID ||
      xair_block_ops(module, block, &ops, &count) != XAIR_OK)
    return 0;
  for (i = 0; i < count; ++i)
    if (ops[i] == op)
      return 1;
  return 0;
}

xair_status xair_cfg_verify(const xair_cfg *cfg, xair_error *error) {
  int has_module;
  uint64_t nodes_exact = 0, nodes_partial = 0, nodes_opaque = 0;
  uint64_t functions_partial = 0, unresolved_indirects = 0;
  size_t expected_intervals = 0;
  size_t i;

  if (cfg == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  if (!cfg->frozen) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "CFG is not frozen");
    return XAIR_ERR_VERIFY;
  }
  if ((cfg->node_count != 0 && cfg->nodes == NULL) ||
      (cfg->edge_count != 0 && cfg->edges == NULL) ||
      (cfg->interval_count != 0 && cfg->intervals == NULL) ||
      (cfg->call_site_count != 0 && cfg->call_sites == NULL)) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                       XAIR_INVALID_ID, "CFG has a missing core table");
    return XAIR_ERR_VERIFY;
  }
  has_module = cfg->module != NULL;
  if (has_module) {
    if (!xair_module_is_frozen(cfg->module)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG XAIR module is not frozen");
      return XAIR_ERR_VERIFY;
    }
    if (xair_verify_module(cfg->module, error) != XAIR_OK) {
      return XAIR_ERR_VERIFY;
    }
  }
  for (i = 0; i < cfg->node_count; ++i) {
    const xair_cfg_node *node = &cfg->nodes[i];
    size_t edge_i;

    if (has_module && node->ir_block >= xair_module_block_count(cfg->module)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)i,
                         XAIR_INVALID_ID, "CFG node has invalid XAIR block");
      return XAIR_ERR_VERIFY;
    }
    if (node->semantic_coverage > XAIR_CFG_SEMANTICS_OPAQUE) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)i,
                         XAIR_INVALID_ID,
                         "CFG node semantic coverage is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (node->semantic_coverage == XAIR_CFG_SEMANTICS_EXACT)
      ++nodes_exact;
    else if (node->semantic_coverage == XAIR_CFG_SEMANTICS_PARTIAL)
      ++nodes_partial;
    else
      ++nodes_opaque;
    if (node->end > node->start)
      ++expected_intervals;
    if ((node->flags & XAIR_CFG_NODE_EXTERNAL) == 0 &&
        node->start >= node->end) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)i,
                         XAIR_INVALID_ID, "CFG node has empty interval");
      return XAIR_ERR_VERIFY;
    }
    if (node->edge_offset > cfg->edge_count ||
        node->edge_count > cfg->edge_count - node->edge_offset) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)i,
                         XAIR_INVALID_ID, "CFG node edge range is invalid");
      return XAIR_ERR_VERIFY;
    }
    for (edge_i = 0; edge_i < node->edge_count; ++edge_i) {
      const xair_cfg_edge *edge =
          &cfg->edges[(size_t)node->edge_offset + edge_i];

      if (edge->src != (xair_cfg_node_id)i) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)i,
                           XAIR_INVALID_ID,
                           "CFG node edge range contains wrong source");
        return XAIR_ERR_VERIFY;
      }
    }
  }
  if (cfg->interval_count != expected_intervals) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                       XAIR_INVALID_ID,
                       "CFG interval table does not cover every node");
    return XAIR_ERR_VERIFY;
  }
  for (i = 1; i < cfg->interval_count; ++i) {
    if (cfg->intervals[i - 1u].end > cfg->intervals[i].start) {
      if (error != NULL) {
        error->status = XAIR_ERR_VERIFY;
        error->block = XAIR_INVALID_ID;
        error->value = XAIR_INVALID_ID;
        (void)snprintf(error->message, sizeof(error->message),
                       "CFG intervals overlap: [0x%llx, 0x%llx) node %llu and "
                       "[0x%llx, 0x%llx) node %llu",
                       (unsigned long long)cfg->intervals[i - 1u].start,
                       (unsigned long long)cfg->intervals[i - 1u].end,
                       (unsigned long long)cfg->intervals[i - 1u].node,
                       (unsigned long long)cfg->intervals[i].start,
                       (unsigned long long)cfg->intervals[i].end,
                       (unsigned long long)cfg->intervals[i].node);
      }
      return XAIR_ERR_VERIFY;
    }
  }
  for (i = 0; i < cfg->interval_count; ++i) {
    const xair_cfg_interval *interval = &cfg->intervals[i];

    if (interval->node >= cfg->node_count ||
        cfg->nodes[interval->node].start != interval->start ||
        cfg->nodes[interval->node].end != interval->end) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG interval does not match node");
      return XAIR_ERR_VERIFY;
    }
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];

    if (edge->kind > XAIR_EDGE_TAILCALL ||
        edge->confidence > XAIR_EDGE_SPECULATIVE) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG edge metadata is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (edge->src >= cfg->node_count) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG edge source is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (edge->dst >= cfg->node_count && !edge_allows_invalid_dst(edge->kind)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                         XAIR_INVALID_ID, "CFG edge destination is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (edge_targets_exact_node(edge->kind) &&
        (edge->dst >= cfg->node_count ||
         cfg->nodes[edge->dst].start != edge->raw_target)) {
      xair_cfg_set_error(
          error, XAIR_ERR_VERIFY, (xair_block_id)edge->src, XAIR_INVALID_ID,
          "CFG exact edge target does not start at destination node");
      return XAIR_ERR_VERIFY;
    }
    if ((edge->kind == XAIR_EDGE_INDIRECT_JUMP ||
         edge->kind == XAIR_EDGE_INDIRECT_CALL ||
         edge->kind == XAIR_EDGE_UNRESOLVED) &&
        edge->dst != XAIR_CFG_INVALID_ID) {
      xair_cfg_set_error(
          error, XAIR_ERR_VERIFY, (xair_block_id)edge->src, XAIR_INVALID_ID,
          "CFG unresolved edge unexpectedly has a concrete destination");
      return XAIR_ERR_VERIFY;
    }
    if (has_module &&
        (edge->kind == XAIR_EDGE_CBRANCH_TRUE ||
         edge->kind == XAIR_EDGE_CBRANCH_FALSE) &&
        (edge->condition == XAIR_INVALID_ID ||
         xair_value_type(cfg->module, edge->condition).kind != XAIR_TYPE_INT ||
         xair_value_type(cfg->module, edge->condition).bits != 1u)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                         edge->condition,
                         "CFG conditional edge has invalid XAIR condition");
      return XAIR_ERR_VERIFY;
    }
  }
  for (i = 0; i < cfg->node_count; ++i) {
    const xair_cfg_node *node = &cfg->nodes[i];
    size_t true_count = 0;
    size_t false_count = 0;
    size_t edge_i;

    for (edge_i = 0; edge_i < node->edge_count; ++edge_i) {
      const xair_cfg_edge *edge = &cfg->edges[node->edge_offset + edge_i];

      if (edge->kind == XAIR_EDGE_CBRANCH_TRUE) {
        ++true_count;
      } else if (edge->kind == XAIR_EDGE_CBRANCH_FALSE) {
        ++false_count;
      }
    }
    if ((true_count != 0 || false_count != 0) &&
        (true_count != 1u || false_count != 1u)) {
      xair_cfg_set_error(
          error, XAIR_ERR_VERIFY, (xair_block_id)i, XAIR_INVALID_ID,
          "CFG conditional branch must have one true and one false edge");
      return XAIR_ERR_VERIFY;
    }
  }
  if (cfg->function_count != 0 && cfg->functions == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "CFG function table is missing");
    return XAIR_ERR_VERIFY;
  }
  if (cfg->function_node_count != 0 && cfg->function_nodes == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "CFG function node table is missing");
    return XAIR_ERR_VERIFY;
  }
  if (cfg->function_call_edge_count != 0 && cfg->function_call_edges == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "CFG function call edge table is missing");
    return XAIR_ERR_VERIFY;
  }
  if ((cfg->function_evidence_count != 0 &&
       cfg->function_evidence == NULL) ||
      (cfg->function_chunk_count != 0 && cfg->function_chunks == NULL) ||
      (cfg->function_chunk_node_count != 0 &&
       cfg->function_chunk_nodes == NULL)) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                       XAIR_INVALID_ID,
                       "CFG function metadata table is missing");
    return XAIR_ERR_VERIFY;
  }
  for (i = 0; i < cfg->function_evidence_count; ++i) {
    const xair_function_evidence *evidence = &cfg->function_evidence[i];
    if (evidence->kind > XAIR_FUNCTION_EVIDENCE_DISCOVERED ||
        evidence->confidence > XAIR_EDGE_SPECULATIVE) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID,
                         "CFG function evidence metadata is invalid");
      return XAIR_ERR_VERIFY;
    }
  }
  for (i = 0; i < cfg->function_count; ++i) {
    const xair_function *function = &cfg->functions[i];
    size_t chunk_node_total = 0;
    size_t j;

    if (function->node_count == 0 ||
        function->node_offset > cfg->function_node_count ||
        function->node_count >
            cfg->function_node_count - function->node_offset) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG function node range is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (function->call_edge_offset > cfg->function_call_edge_count ||
        function->call_edge_count >
            cfg->function_call_edge_count - function->call_edge_offset) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID,
                         "CFG function call edge range is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (function->confidence > XAIR_EDGE_SPECULATIVE ||
        function->semantic_coverage > XAIR_CFG_SEMANTICS_OPAQUE ||
        function->evidence_offset > cfg->function_evidence_count ||
        function->evidence_count >
            cfg->function_evidence_count - function->evidence_offset ||
        function->chunk_offset > cfg->function_chunk_count ||
        function->chunk_count >
            cfg->function_chunk_count - function->chunk_offset) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID,
                         "CFG function metadata range is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (function->semantic_coverage != XAIR_CFG_SEMANTICS_EXACT)
      ++functions_partial;
    for (j = 0; j < function->node_count; ++j) {
      xair_cfg_node_id node =
          cfg->function_nodes[(size_t)function->node_offset + j];

      if (node >= cfg->node_count) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                           XAIR_INVALID_ID,
                           "CFG function references invalid node");
        return XAIR_ERR_VERIFY;
      }
      if (j == 0 && cfg->nodes[node].start != function->entry) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)node,
                           XAIR_INVALID_ID,
                           "CFG function entry does not match first node");
        return XAIR_ERR_VERIFY;
      }
    }
    for (j = 0; j < function->call_edge_count; ++j) {
      xair_cfg_edge_id edge_id =
          cfg->function_call_edges[(size_t)function->call_edge_offset + j];
      const xair_cfg_edge *edge;

      if (edge_id >= cfg->edge_count) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                           XAIR_INVALID_ID,
                           "CFG function references invalid call edge");
        return XAIR_ERR_VERIFY;
      }
      edge = &cfg->edges[edge_id];
      if (!edge_is_call_flow(edge->kind) ||
          !function_contains_node(cfg, function, edge->src)) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                           XAIR_INVALID_ID,
                           "CFG function call edge is invalid");
        return XAIR_ERR_VERIFY;
      }
    }
    for (j = 0; j < function->chunk_count; ++j) {
      const xair_function_chunk *chunk =
          &cfg->function_chunks[(size_t)function->chunk_offset + j];
      const xair_cfg_node *first_node;
      uint64_t expected_end = 0;
      size_t k;
      if (chunk->node_count == 0 ||
          chunk->node_offset > cfg->function_chunk_node_count ||
          chunk->node_count >
              cfg->function_chunk_node_count - chunk->node_offset ||
          chunk->first_node >= cfg->node_count ||
          chunk->first_node != cfg->function_chunk_nodes[chunk->node_offset] ||
          chunk->start > chunk->end ||
          (j != 0 &&
           cfg->function_chunks[(size_t)function->chunk_offset + j - 1u].end >=
               chunk->start)) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                           XAIR_INVALID_ID,
                           "CFG function chunk range is invalid");
        return XAIR_ERR_VERIFY;
      }
      first_node = &cfg->nodes[chunk->first_node];
      if (first_node->start != chunk->start ||
          (chunk->start == chunk->end &&
           (((first_node->flags & XAIR_CFG_NODE_EXTERNAL) == 0) ||
            first_node->start != first_node->end))) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                           XAIR_INVALID_ID,
                           "CFG function chunk range is invalid");
        return XAIR_ERR_VERIFY;
      }
      chunk_node_total += chunk->node_count;
      for (k = 0; k < chunk->node_count; ++k) {
        xair_cfg_node_id node =
            cfg->function_chunk_nodes[(size_t)chunk->node_offset + k];
        if (node >= cfg->node_count ||
            !function_contains_node(cfg, function, node) ||
            cfg->nodes[node].start < chunk->start ||
            cfg->nodes[node].end > chunk->end ||
            (chunk->start == chunk->end &&
             (((cfg->nodes[node].flags & XAIR_CFG_NODE_EXTERNAL) == 0) ||
              cfg->nodes[node].start != cfg->nodes[node].end)) ||
            (k != 0 &&
             cfg->nodes[cfg->function_chunk_nodes
                            [(size_t)chunk->node_offset + k - 1u]]
                     .start >= cfg->nodes[node].start)) {
          xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                             XAIR_INVALID_ID,
                             "CFG function chunk membership is invalid");
          return XAIR_ERR_VERIFY;
        }
        if (cfg->nodes[node].end > expected_end)
          expected_end = cfg->nodes[node].end;
      }
      if (expected_end != chunk->end) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                           XAIR_INVALID_ID,
                           "CFG function chunk extent is inconsistent");
        return XAIR_ERR_VERIFY;
      }
    }
    if (chunk_node_total != function->node_count) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID,
                         "CFG function chunks do not cover its nodes");
      return XAIR_ERR_VERIFY;
    }
  }
  if (cfg->indirect_count != 0 && cfg->indirects == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "CFG indirect table is missing");
    return XAIR_ERR_VERIFY;
  }
  if (cfg->indirect_candidate_count != 0 && cfg->indirect_candidates == NULL) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "CFG indirect candidate table is missing");
    return XAIR_ERR_VERIFY;
  }
  for (i = 0; i < cfg->indirect_count; ++i) {
    const xair_indirect_resolution *resolution = &cfg->indirects[i];
    const xair_cfg_edge *edge;

    if (resolution->edge >= cfg->edge_count) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID,
                         "CFG indirect record references invalid edge");
      return XAIR_ERR_VERIFY;
    }
    edge = &cfg->edges[resolution->edge];
    if (!edge_is_indirect_flow(edge->kind)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                         XAIR_INVALID_ID,
                         "CFG indirect record references non-indirect edge");
      return XAIR_ERR_VERIFY;
    }
    if (resolution->kind > XAIR_INDIRECT_SWITCH ||
        resolution->method > XAIR_INDIRECT_METHOD_RELATIVE_TABLE ||
        resolution->confidence > XAIR_EDGE_SPECULATIVE ||
        resolution->abstract_target.kind > XAIR_ABS_EXTERNAL ||
        (resolution->flags &
         ~(XAIR_INDIRECT_RESOLUTION_TRUNCATED |
           XAIR_INDIRECT_RESOLUTION_BUDGET_LIMITED |
           XAIR_INDIRECT_RESOLUTION_INVALID_READ |
           XAIR_INDIRECT_RESOLUTION_HAS_DEFAULT |
           XAIR_INDIRECT_RESOLUTION_HAS_RELOCATION |
           XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET)) != 0 ||
        (resolution->entry_width != 0 && resolution->entry_width != 1 &&
         resolution->entry_width != 2 && resolution->entry_width != 4 &&
         resolution->entry_width != 8) ||
        (resolution->index_register != UINT8_MAX &&
         resolution->index_register >= XAIR_X86_REG_COUNT)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                         XAIR_INVALID_ID, "CFG indirect metadata is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (resolution->candidate_offset > cfg->indirect_candidate_count ||
        resolution->candidate_count >
            cfg->indirect_candidate_count - resolution->candidate_offset ||
        resolution->abstract_target.candidate_offset >
            cfg->indirect_candidate_count ||
        resolution->abstract_target.candidate_count >
            cfg->indirect_candidate_count -
                resolution->abstract_target.candidate_offset) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                         XAIR_INVALID_ID,
                         "CFG indirect candidate range is invalid");
      return XAIR_ERR_VERIFY;
    }
    if ((resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0 &&
        (resolution->candidate_count == 0 ||
         resolution->abstract_target.kind != XAIR_ABS_TOP)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                         XAIR_INVALID_ID,
                         "open indirect target set must retain candidates and top target");
      return XAIR_ERR_VERIFY;
    }
    if (resolution->target_expr != edge->target_expr ||
        (has_module &&
         ((resolution->target_expr != XAIR_INVALID_ID &&
           resolution->target_expr >= xair_module_value_count(cfg->module)) ||
          (resolution->index_expr != XAIR_INVALID_ID &&
           resolution->index_expr >= xair_module_value_count(cfg->module)) ||
          (resolution->constraint_expr != XAIR_INVALID_ID &&
           resolution->constraint_expr >=
               xair_module_value_count(cfg->module)))) ||
        (!has_module &&
         (resolution->target_expr != XAIR_INVALID_ID ||
          resolution->index_expr != XAIR_INVALID_ID ||
          resolution->constraint_expr != XAIR_INVALID_ID))) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)edge->src,
                         XAIR_INVALID_ID,
                         "CFG indirect IR linkage is invalid");
      return XAIR_ERR_VERIFY;
    }
    if (resolution->candidate_count == 0 ||
        (resolution->flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0)
      ++unresolved_indirects;
  }
  for (i = 0; i < cfg->call_site_count; ++i) {
    const xair_cfg_call_site *site = &cfg->call_sites[i];
    const xair_cfg_edge *edge;
    uint64_t expected_target;
    uint64_t expected_continuation = 0;
    size_t j;
    if (site->node >= cfg->node_count || site->edge >= cfg->edge_count ||
        site->kind > XAIR_CALL_UNKNOWN_EXTERNAL ||
        site->confidence > XAIR_EDGE_SPECULATIVE ||
        site->calling_convention > XAIR_CC_STDCALL_X86 ||
        (site->flags & ~(XAIR_CALL_SITE_NORETURN | XAIR_CALL_SITE_TAIL |
                         XAIR_CALL_SITE_INDIRECT | XAIR_CALL_SITE_IMPORT)) !=
            0) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG call-site metadata is invalid");
      return XAIR_ERR_VERIFY;
    }
    edge = &cfg->edges[site->edge];
    if (edge->src != site->node || !edge_is_call_flow(edge->kind) ||
        site->confidence != edge->confidence) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)site->node,
                         XAIR_INVALID_ID,
                         "CFG call site does not match its call edge");
      return XAIR_ERR_VERIFY;
    }
    expected_target = edge->dst < cfg->node_count
                          ? cfg->nodes[edge->dst].start
                          : edge->raw_target;
    for (j = 0; j < cfg->nodes[site->node].edge_count; ++j) {
      const xair_cfg_edge *candidate =
          &cfg->edges[cfg->nodes[site->node].edge_offset + j];
      if (candidate->kind == XAIR_EDGE_CALL_RETURN &&
          candidate->dst < cfg->node_count)
        expected_continuation = cfg->nodes[candidate->dst].start;
    }
    if (site->target != expected_target ||
        site->continuation != expected_continuation ||
        ((site->flags & XAIR_CALL_SITE_TAIL) != 0) !=
            (edge->kind == XAIR_EDGE_TAILCALL) ||
        ((site->flags & XAIR_CALL_SITE_INDIRECT) != 0) !=
            (edge->kind == XAIR_EDGE_INDIRECT_CALL)) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)site->node,
                         XAIR_INVALID_ID,
                         "CFG call-site control-flow metadata is inconsistent");
      return XAIR_ERR_VERIFY;
    }
    if (has_module) {
      xair_op_view op;
      if (!block_contains_op(cfg->module, cfg->nodes[site->node].ir_block,
                             site->ir_op) ||
          xair_module_get_op(cfg->module, site->ir_op, &op) != XAIR_OK ||
          op.opcode != XAIR_OP_CALL) {
        xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)site->node,
                           site->ir_op,
                           "CFG call site has invalid XAIR call linkage");
        return XAIR_ERR_VERIFY;
      }
    } else if (site->ir_op != XAIR_INVALID_ID) {
      xair_cfg_set_error(error, XAIR_ERR_VERIFY, (xair_block_id)site->node,
                         site->ir_op,
                         "graph-only CFG call site references XAIR");
      return XAIR_ERR_VERIFY;
    }
  }
  if (cfg->completeness.nodes_total != cfg->node_count ||
      cfg->completeness.nodes_exact != nodes_exact ||
      cfg->completeness.nodes_partial != nodes_partial ||
      cfg->completeness.nodes_opaque != nodes_opaque ||
      cfg->completeness.edges_total != cfg->edge_count ||
      cfg->completeness.functions_total != cfg->function_count ||
      cfg->completeness.functions_partial != functions_partial ||
      cfg->completeness.unresolved_indirects != unresolved_indirects ||
      cfg->completeness.complete > 1u ||
      cfg->completeness.complete !=
          (uint32_t)(nodes_partial == 0 && nodes_opaque == 0 &&
                     functions_partial == 0 && unresolved_indirects == 0 &&
                     cfg->completeness.skipped_items == 0)) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                       XAIR_INVALID_ID,
                       "CFG completeness summary is inconsistent");
    return XAIR_ERR_VERIFY;
  }
  return XAIR_OK;
}

#if defined(XAIR_CFG_TEST_COVERAGE_DRIVERS)
void xair_cfg_test_drive_verify_primitives(void) {
  xair_cfg cfg;
  xair_function function;
  xair_cfg_node_id function_nodes[1] = {0};
  unsigned kind;
  volatile int result;
  memset(&cfg, 0, sizeof(cfg));
  memset(&function, 0, sizeof(function));
  cfg.functions = &function;
  cfg.function_count = 1;
  cfg.function_nodes = function_nodes;
  cfg.function_node_count = 1;
  function.node_count = 1;
  for (kind = XAIR_EDGE_FALLTHROUGH; kind <= XAIR_EDGE_TAILCALL; ++kind) {
    result = edge_allows_invalid_dst((xair_cfg_edge_kind)kind);
    result = edge_targets_exact_node((xair_cfg_edge_kind)kind);
    result = edge_is_indirect_flow((xair_cfg_edge_kind)kind);
    result = edge_is_call_flow((xair_cfg_edge_kind)kind);
  }
  result = edge_allows_invalid_dst((xair_cfg_edge_kind)99);
  result = edge_targets_exact_node((xair_cfg_edge_kind)99);
  result = edge_is_indirect_flow((xair_cfg_edge_kind)99);
  result = edge_is_call_flow((xair_cfg_edge_kind)99);
  result = function_contains_node(&cfg, &function, 0);
  function_nodes[0] = 1;
  result = function_contains_node(&cfg, &function, 0);
  function.node_offset = 2;
  result = function_contains_node(&cfg, &function, 0);
  result = block_contains_op(NULL, XAIR_INVALID_ID, XAIR_INVALID_ID);
  (void)result;
}
#endif
