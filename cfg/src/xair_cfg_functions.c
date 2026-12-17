#include "xair_cfg_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  uint64_t entry;
  xair_cfg_node_id node;
  uint32_t flags;
  xair_edge_confidence confidence;
} xair_function_candidate;

typedef struct {
  xair_cfg_node_id node;
  uint64_t start;
  uint64_t end;
} xair_function_chunk_node;

static int compare_chunk_node(const void *lhs, const void *rhs) {
  const xair_function_chunk_node *a = (const xair_function_chunk_node *)lhs;
  const xair_function_chunk_node *b = (const xair_function_chunk_node *)rhs;
  if (a->start < b->start)
    return -1;
  if (a->start > b->start)
    return 1;
  return 0;
}

static int compare_candidate_entry(const void *lhs, const void *rhs) {
  const xair_function_candidate *a = (const xair_function_candidate *)lhs;
  const xair_function_candidate *b = (const xair_function_candidate *)rhs;

  if (a->entry < b->entry) {
    return -1;
  }
  if (a->entry > b->entry) {
    return 1;
  }
  return 0;
}

static unsigned candidate_budget_priority(const xair_function_candidate *candidate) {
  if ((candidate->flags & XAIR_FUNCTION_ENTRY_POINT) != 0)
    return 0;
  if ((candidate->flags & XAIR_FUNCTION_ENTRY_USER_ROOT) != 0)
    return 1;
  if ((candidate->flags & (XAIR_FUNCTION_ENTRY_EXPORT |
                           XAIR_FUNCTION_ENTRY_TLS_CALLBACK |
                           XAIR_FUNCTION_ENTRY_INIT)) != 0)
    return 2;
  if ((candidate->flags & (XAIR_FUNCTION_ENTRY_UNWIND |
                           XAIR_FUNCTION_ENTRY_SYMBOL)) != 0)
    return 3;
  if ((candidate->flags & XAIR_FUNCTION_ENTRY_CALL_TARGET) != 0)
    return 4;
  return 5;
}

static int compare_candidate_budget_priority(const void *lhs, const void *rhs) {
  const xair_function_candidate *a = (const xair_function_candidate *)lhs;
  const xair_function_candidate *b = (const xair_function_candidate *)rhs;
  const unsigned a_priority = candidate_budget_priority(a);
  const unsigned b_priority = candidate_budget_priority(b);
  if (a_priority < b_priority)
    return -1;
  if (a_priority > b_priority)
    return 1;
  if (a->confidence < b->confidence)
    return -1;
  if (a->confidence > b->confidence)
    return 1;
  return compare_candidate_entry(lhs, rhs);
}

static xair_status grow_candidates(xair_function_candidate **items, size_t *cap,
                                   size_t required) {
  xair_function_candidate *next;
  size_t next_cap = *cap == 0 ? 8u : *cap * 2u;

  while (next_cap < required) {
    if (next_cap > SIZE_MAX / 2u) {
      return XAIR_ERR_RANGE;
    }
    next_cap *= 2u;
  }
  if (next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next = (xair_function_candidate *)realloc(*items, next_cap * sizeof(**items));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  *items = next;
  *cap = next_cap;
  return XAIR_OK;
}

static xair_status add_candidate(const xair_cfg *cfg,
                                 xair_function_candidate **items, size_t *count,
                                 size_t *cap, xair_cfg_node_id node,
                                 uint32_t flags,
                                 xair_edge_confidence confidence) {
  xair_function_candidate *candidate;
  size_t i;

  if (node >= cfg->node_count) {
    return XAIR_OK;
  }
  for (i = 0; i < *count; ++i) {
    if ((*items)[i].node == node) {
      (*items)[i].flags |= flags;
      if (confidence < (*items)[i].confidence) {
        (*items)[i].confidence = confidence;
      }
      return XAIR_OK;
    }
  }
  if (*count == *cap) {
    xair_status status = grow_candidates(items, cap, *count + 1u);

    if (status != XAIR_OK) {
      return status;
    }
  }
  candidate = &(*items)[(*count)++];
  candidate->entry = cfg->nodes[node].start;
  candidate->node = node;
  candidate->flags = flags;
  if ((cfg->nodes[node].flags & XAIR_CFG_NODE_EXTERNAL) != 0) {
    candidate->flags |= XAIR_FUNCTION_ENTRY_EXTERNAL;
  }
  candidate->confidence = confidence;
  return XAIR_OK;
}

static int
node_is_foreign_function_entry(const xair_function_candidate *candidates,
                               size_t candidate_count, size_t current,
                               xair_cfg_node_id node) {
  size_t i;

  for (i = 0; i < candidate_count; ++i) {
    if (i != current && candidates[i].node == node) {
      return 1;
    }
  }
  return 0;
}

static int edge_is_intra_function(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_FALLTHROUGH || kind == XAIR_EDGE_JUMP ||
         kind == XAIR_EDGE_CBRANCH_TRUE || kind == XAIR_EDGE_CBRANCH_FALSE ||
         kind == XAIR_EDGE_CALL_RETURN;
}

static int edge_is_function_call_record(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_CALL || kind == XAIR_EDGE_INDIRECT_CALL ||
         kind == XAIR_EDGE_TAILCALL;
}

static uint32_t function_flags_from_root(uint32_t root_flag) {
  uint32_t flags = XAIR_FUNCTION_ENTRY_ROOT;

  if ((root_flag & XAIR_CFG_ROOT_DETAIL_USER) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_USER_ROOT;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_ENTRY) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_POINT;
  }

  if ((root_flag & XAIR_CFG_BUILD_ROOT_DIRECT_CALLS) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_CALL_TARGET;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_EXEC_SEGMENTS) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_EXEC_SEGMENT;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_METADATA) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_METADATA;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_PROLOGUES) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_PROLOGUE;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_IMPORT_STUBS) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_IMPORT_STUB;
  }
  if ((root_flag & XAIR_CFG_ROOT_DETAIL_EXPORT) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_EXPORT;
  }
  if ((root_flag & XAIR_CFG_ROOT_DETAIL_UNWIND) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_UNWIND;
  }
  if ((root_flag & XAIR_CFG_ROOT_DETAIL_INIT) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_INIT;
  }
  if ((root_flag & XAIR_CFG_ROOT_DETAIL_NORETURN) != 0) {
    flags |= XAIR_FUNCTION_NO_RETURN;
  }
  if ((root_flag & XAIR_CFG_ROOT_DETAIL_GUARD_CF) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_GUARD_CF;
  }
  if ((root_flag & XAIR_CFG_ROOT_DETAIL_TLS_CALLBACK) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_TLS_CALLBACK;
  }
  if ((root_flag & XAIR_CFG_ROOT_DETAIL_SYMBOL) != 0) {
    flags |= XAIR_FUNCTION_ENTRY_SYMBOL;
  }
  return flags;
}

static xair_edge_confidence root_confidence(uint32_t root_flag) {
  if ((root_flag &
       (XAIR_CFG_BUILD_ROOT_ENTRY | XAIR_CFG_BUILD_ROOT_DIRECT_CALLS)) != 0 ||
      (root_flag & XAIR_CFG_ROOT_DETAIL_USER) != 0) {
    return XAIR_EDGE_EXACT;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_METADATA) != 0) {
    return XAIR_EDGE_SYMBOL;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_IMPORT_STUBS) != 0) {
    return XAIR_EDGE_RELOCATION;
  }
  return XAIR_EDGE_HEURISTIC;
}

static xair_status append_u32(uint32_t **items, size_t *count, size_t *cap,
                              uint32_t value) {
  uint32_t *next;
  size_t next_cap;

  if (*count != *cap) {
    (*items)[(*count)++] = value;
    return XAIR_OK;
  }
  next_cap = *cap == 0 ? 32u : *cap * 2u;
  if (next_cap < *cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next = (uint32_t *)realloc(*items, next_cap * sizeof(**items));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  *items = next;
  *cap = next_cap;
  (*items)[(*count)++] = value;
  return XAIR_OK;
}

static xair_status recover_one_function(
    xair_cfg *cfg, const xair_function_candidate *candidates,
    size_t candidate_count, size_t function_index, uint8_t *visited,
    xair_cfg_node_id *queue, size_t queue_cap, uint32_t **function_nodes,
    size_t *function_node_count, size_t *function_node_cap,
    uint32_t **function_call_edges, size_t *function_call_edge_count,
    size_t *function_call_edge_cap, const xair_analysis_options *analysis) {
  const xair_function_candidate *candidate = &candidates[function_index];
  xair_function *function = &cfg->functions[function_index];
  size_t head = 0;
  size_t tail = 0;
  size_t node_start;
  size_t call_start;
  size_t i;
  char generated_name[40];
  size_t generated_length;
  char *owned_name;

  memset(visited, 0, cfg->node_count == 0 ? 1u : cfg->node_count);
  if (candidate->node >= cfg->node_count || queue_cap == 0) {
    return XAIR_ERR_VERIFY;
  }
  queue[tail++] = candidate->node;
  visited[candidate->node] = 1;
  node_start = *function_node_count;
  call_start = *function_call_edge_count;

  while (head < tail) {
    if (analysis != NULL &&
        xair_cancel_token_requested(analysis->cancel_token))
      return XAIR_ERR_CANCELED;
    xair_cfg_node_id node_id = queue[head++];
    const xair_cfg_node *node = &cfg->nodes[node_id];
    xair_status status = append_u32(function_nodes, function_node_count,
                                    function_node_cap, node_id);

    if (status != XAIR_OK) {
      return status;
    }
    for (i = 0; i < node->edge_count; ++i) {
      size_t edge_index = (size_t)node->edge_offset + i;
      xair_cfg_edge *edge = &cfg->edges[edge_index];

      if (edge->kind == XAIR_EDGE_JUMP && edge->dst < cfg->node_count &&
          node_is_foreign_function_entry(candidates, candidate_count,
                                         function_index, edge->dst)) {
        edge->kind = XAIR_EDGE_TAILCALL;
        edge->confidence = XAIR_EDGE_EXACT;
      }

      if (edge_is_function_call_record(edge->kind)) {
        if (edge_index > (size_t)UINT32_MAX) {
          return XAIR_ERR_RANGE;
        }
        status = append_u32(function_call_edges, function_call_edge_count,
                            function_call_edge_cap, (uint32_t)edge_index);
        if (status != XAIR_OK) {
          return status;
        }
      }
      if (!edge_is_intra_function(edge->kind) || edge->dst >= cfg->node_count) {
        continue;
      }
      if (node_is_foreign_function_entry(candidates, candidate_count,
                                         function_index, edge->dst)) {
        continue;
      }
      if (!visited[edge->dst]) {
        if (tail == queue_cap) {
          return XAIR_ERR_RANGE;
        }
        visited[edge->dst] = 1;
        queue[tail++] = edge->dst;
      }
    }
  }
  if (node_start > (size_t)UINT32_MAX ||
      *function_node_count - node_start > (size_t)UINT32_MAX ||
      call_start > (size_t)UINT32_MAX ||
      *function_call_edge_count - call_start > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  function->entry = candidate->entry;
  (void)snprintf(generated_name, sizeof(generated_name), "sub_%llx",
                 (unsigned long long)candidate->entry);
  generated_length = strlen(generated_name);
  owned_name = (char *)malloc(generated_length + 1u);
  if (owned_name == NULL)
    return XAIR_ERR_OOM;
  memcpy(owned_name, generated_name, generated_length + 1u);
  function->name = owned_name;
  function->node_offset = (uint32_t)node_start;
  function->node_count = (uint32_t)(*function_node_count - node_start);
  function->call_edge_offset = (uint32_t)call_start;
  function->call_edge_count =
      (uint32_t)(*function_call_edge_count - call_start);
  function->flags = candidate->flags;
  function->confidence = candidate->confidence;
  return XAIR_OK;
}

static int function_has_edge_kind(const xair_cfg *cfg,
                                  const xair_function *function,
                                  xair_cfg_edge_kind kind) {
  uint32_t i;

  for (i = 0; i < function->node_count; ++i) {
    xair_cfg_node_id node_id = cfg->function_nodes[function->node_offset + i];
    const xair_cfg_node *node;
    uint16_t edge_i;

    if (node_id >= cfg->node_count) {
      continue;
    }
    node = &cfg->nodes[node_id];
    for (edge_i = 0; edge_i < node->edge_count; ++edge_i) {
      const xair_cfg_edge *edge = &cfg->edges[node->edge_offset + edge_i];

      if (edge->kind == kind) {
        return 1;
      }
    }
  }
  return 0;
}

static void repair_function_flags(xair_cfg *cfg) {
  size_t i;

  for (i = 0; i < cfg->function_count; ++i) {
    xair_function *function = &cfg->functions[i];

    if (function->node_count == 1u) {
      xair_cfg_node_id node_id = cfg->function_nodes[function->node_offset];
      const xair_cfg_node *node =
          node_id < cfg->node_count ? &cfg->nodes[node_id] : NULL;

      if (node != NULL && node->edge_count == 1u) {
        const xair_cfg_edge *edge = &cfg->edges[node->edge_offset];

        if (edge->kind == XAIR_EDGE_TAILCALL ||
            edge->kind == XAIR_EDGE_INDIRECT_JUMP ||
            edge->kind == XAIR_EDGE_EXTERNAL) {
          function->flags |= XAIR_FUNCTION_THUNK;
        }
      }
    }
    if (!function_has_edge_kind(cfg, function, XAIR_EDGE_RETURN) &&
        !function_has_edge_kind(cfg, function, XAIR_EDGE_CALL_RETURN) &&
        !function_has_edge_kind(cfg, function, XAIR_EDGE_TAILCALL) &&
        !function_has_edge_kind(cfg, function, XAIR_EDGE_INDIRECT_JUMP) &&
        !function_has_edge_kind(cfg, function, XAIR_EDGE_JUMP) &&
        !function_has_edge_kind(cfg, function, XAIR_EDGE_CBRANCH_TRUE) &&
        !function_has_edge_kind(cfg, function, XAIR_EDGE_CBRANCH_FALSE) &&
        !function_has_edge_kind(cfg, function, XAIR_EDGE_FALLTHROUGH)) {
      function->flags |= XAIR_FUNCTION_NO_RETURN;
    }
  }
}

xair_status xair_cfg_recover_functions_from_roots(xair_cfg *cfg,
                                                  const uint64_t *roots,
                                                  const uint32_t *root_flags,
                                                  size_t root_count,
                                                  const xair_analysis_options *analysis,
                                                  xair_error *error) {
  xair_function_candidate *candidates = NULL;
  uint32_t *function_nodes = NULL;
  uint32_t *function_call_edges = NULL;
  uint8_t *visited = NULL;
  xair_cfg_node_id *queue = NULL;
  size_t candidate_count = 0;
  size_t candidate_cap = 0;
  size_t function_node_count = 0;
  size_t function_node_cap = 0;
  size_t function_call_edge_count = 0;
  size_t function_call_edge_cap = 0;
  size_t omitted_candidate_count = 0;
  size_t i;
  xair_status status = XAIR_OK;

  if (cfg == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  for (i = 0; i < root_count; ++i) {
    xair_cfg_node_id root_node = xair_cfg_find_node_start(cfg, roots[i]);
    uint32_t flags = root_flags == NULL ? 0 : root_flags[i];

    if (root_node == XAIR_CFG_INVALID_ID) {
      continue;
    }
    status = add_candidate(cfg, &candidates, &candidate_count, &candidate_cap,
                           root_node, function_flags_from_root(flags),
                           root_confidence(flags));
    if (status != XAIR_OK) {
      goto done;
    }
  }
  if (root_count == 0 && cfg->node_count != 0) {
    status = add_candidate(cfg, &candidates, &candidate_count, &candidate_cap,
                           0,
                           XAIR_FUNCTION_ENTRY_ROOT |
                               XAIR_FUNCTION_ENTRY_DISCOVERED,
                           XAIR_EDGE_HEURISTIC);
    if (status != XAIR_OK) {
      goto done;
    }
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];

    if (edge->kind == XAIR_EDGE_CALL && edge->dst < cfg->node_count) {
      uint32_t call_flags =
          edge->confidence >= XAIR_EDGE_JUMPTABLE
              ? XAIR_FUNCTION_ENTRY_INDIRECT_TARGET
              : XAIR_FUNCTION_ENTRY_CALL_TARGET;
      status = add_candidate(cfg, &candidates, &candidate_count, &candidate_cap,
                             edge->dst, call_flags, edge->confidence);
      if (status != XAIR_OK) {
        goto done;
      }
    }
  }
  if (candidate_count == 0) {
    goto done;
  }
  qsort(candidates, candidate_count, sizeof(*candidates),
        compare_candidate_entry);
  if (analysis != NULL && analysis->max_functions != 0 &&
      candidate_count > analysis->max_functions) {
    omitted_candidate_count = candidate_count - analysis->max_functions;
    qsort(candidates, candidate_count, sizeof(*candidates),
          compare_candidate_budget_priority);
    candidate_count = analysis->max_functions;
    qsort(candidates, candidate_count, sizeof(*candidates),
          compare_candidate_entry);
    cfg->completeness.skipped_items = omitted_candidate_count;
  }
  cfg->functions =
      (xair_function *)calloc(candidate_count, sizeof(*cfg->functions));
  visited = (uint8_t *)calloc(cfg->node_count == 0 ? 1u : cfg->node_count,
                              sizeof(*visited));
  queue = (xair_cfg_node_id *)calloc(
      cfg->node_count == 0 ? 1u : cfg->node_count, sizeof(*queue));
  if (cfg->functions == NULL || visited == NULL || queue == NULL) {
    status = XAIR_ERR_OOM;
    goto done;
  }
  cfg->function_count = candidate_count;
  for (i = 0; i < candidate_count; ++i) {
    if (analysis != NULL &&
        xair_cancel_token_requested(analysis->cancel_token)) {
      status = XAIR_ERR_CANCELED;
      goto done;
    }
    status = recover_one_function(
        cfg, candidates, candidate_count, i, visited, queue, cfg->node_count,
        &function_nodes, &function_node_count, &function_node_cap,
        &function_call_edges, &function_call_edge_count,
        &function_call_edge_cap, analysis);
    if (status != XAIR_OK) {
      goto done;
    }
  }
  cfg->function_nodes = function_nodes;
  cfg->function_node_count = function_node_count;
  function_nodes = NULL;
  cfg->function_call_edges = function_call_edges;
  cfg->function_call_edge_count = function_call_edge_count;
  function_call_edges = NULL;
  repair_function_flags(cfg);
  if (cfg->function_count != 0) {
    size_t max_evidence;
    size_t evidence_count = 0;
    if (cfg->function_count > SIZE_MAX / 14u) {
      status = XAIR_ERR_RANGE;
      goto done;
    }
    max_evidence = cfg->function_count * 14u;
    cfg->function_evidence = (xair_function_evidence *)calloc(
        max_evidence, sizeof(*cfg->function_evidence));
    if (cfg->function_evidence == NULL) {
      status = XAIR_ERR_OOM;
      goto done;
    }
#define ADD_EVIDENCE(bit, evidence_kind, evidence_confidence)                  \
  do {                                                                         \
    if ((function->flags & (bit)) != 0) {                                      \
      xair_function_evidence *e = &cfg->function_evidence[evidence_count++];   \
      e->kind = (evidence_kind);                                               \
      e->confidence = (evidence_confidence);                                   \
      e->address = function->entry;                                            \
      e->source_flags = (bit);                                                 \
    }                                                                          \
  } while (0)
    for (i = 0; i < cfg->function_count; ++i) {
      xair_function *function = &cfg->functions[i];
      size_t j;
      function->evidence_offset = (uint32_t)evidence_count;
      function->semantic_coverage = XAIR_CFG_SEMANTICS_EXACT;
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_POINT,
                   XAIR_FUNCTION_EVIDENCE_ENTRY_POINT, XAIR_EDGE_EXACT);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_EXPORT, XAIR_FUNCTION_EVIDENCE_EXPORT,
                   XAIR_EDGE_SYMBOL);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_UNWIND, XAIR_FUNCTION_EVIDENCE_UNWIND,
                   XAIR_EDGE_SYMBOL);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_GUARD_CF,
                   XAIR_FUNCTION_EVIDENCE_GUARD_CF, XAIR_EDGE_SYMBOL);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_CALL_TARGET,
                   XAIR_FUNCTION_EVIDENCE_DIRECT_CALL, XAIR_EDGE_EXACT);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_TLS_CALLBACK,
                   XAIR_FUNCTION_EVIDENCE_TLS_CALLBACK, XAIR_EDGE_SYMBOL);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_INIT,
                   XAIR_FUNCTION_EVIDENCE_INITIALIZER, XAIR_EDGE_SYMBOL);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_PROLOGUE,
                   XAIR_FUNCTION_EVIDENCE_PROLOGUE, XAIR_EDGE_HEURISTIC);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_USER_ROOT,
                   XAIR_FUNCTION_EVIDENCE_USER_ROOT, XAIR_EDGE_EXACT);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_INDIRECT_TARGET,
                   XAIR_FUNCTION_EVIDENCE_INDIRECT_TARGET,
                   function->confidence);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_IMPORT_STUB,
                   XAIR_FUNCTION_EVIDENCE_IMPORT_STUB, XAIR_EDGE_RELOCATION);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_SYMBOL, XAIR_FUNCTION_EVIDENCE_SYMBOL,
                   XAIR_EDGE_SYMBOL);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_EXEC_SEGMENT,
                   XAIR_FUNCTION_EVIDENCE_EXEC_SEGMENT, XAIR_EDGE_HEURISTIC);
      ADD_EVIDENCE(XAIR_FUNCTION_ENTRY_DISCOVERED,
                   XAIR_FUNCTION_EVIDENCE_DISCOVERED, XAIR_EDGE_HEURISTIC);
      function->evidence_count =
          (uint16_t)(evidence_count - function->evidence_offset);
      function->chunk_count = function->node_count == 0 ? 0 : 1;
      for (j = 0; j < function->node_count; ++j) {
        xair_cfg_node_id node = cfg->function_nodes[function->node_offset + j];
        if (cfg->nodes[node].semantic_coverage > function->semantic_coverage)
          function->semantic_coverage = cfg->nodes[node].semantic_coverage;
      }
    }
#undef ADD_EVIDENCE
    cfg->function_evidence_count = evidence_count;
    cfg->function_chunks = (xair_function_chunk *)calloc(
        cfg->function_node_count == 0 ? 1u : cfg->function_node_count,
        sizeof(*cfg->function_chunks));
    cfg->function_chunk_nodes = (xair_cfg_node_id *)calloc(
        cfg->function_node_count == 0 ? 1u : cfg->function_node_count,
        sizeof(*cfg->function_chunk_nodes));
    if (cfg->function_chunks == NULL || cfg->function_chunk_nodes == NULL) {
      status = XAIR_ERR_OOM;
      goto done;
    }
    for (i = 0; i < cfg->function_count; ++i) {
      xair_function *function = &cfg->functions[i];
      xair_function_chunk_node *ordered;
      size_t j;
      function->chunk_offset = (uint32_t)cfg->function_chunk_count;
      function->chunk_count = 0;
      if (function->node_count == 0)
        continue;
      ordered = (xair_function_chunk_node *)calloc(function->node_count,
                                                   sizeof(*ordered));
      if (ordered == NULL) {
        status = XAIR_ERR_OOM;
        goto done;
      }
      for (j = 0; j < function->node_count; ++j) {
        xair_cfg_node_id node = cfg->function_nodes[function->node_offset + j];
        ordered[j].node = node;
        ordered[j].start = cfg->nodes[node].start;
        ordered[j].end = cfg->nodes[node].end;
      }
      qsort(ordered, function->node_count, sizeof(*ordered),
            compare_chunk_node);
      for (j = 0; j < function->node_count; ++j) {
        xair_function_chunk *chunk;
        if (j != 0 &&
            ordered[j].start <=
                cfg->function_chunks[cfg->function_chunk_count - 1u].end) {
          chunk = &cfg->function_chunks[cfg->function_chunk_count - 1u];
          if (ordered[j].end > chunk->end)
            chunk->end = ordered[j].end;
          cfg->function_chunk_nodes[cfg->function_chunk_node_count++] =
              ordered[j].node;
          ++chunk->node_count;
          continue;
        }
        if (function->chunk_count == UINT16_MAX) {
          free(ordered);
          status = XAIR_ERR_RANGE;
          goto done;
        }
        chunk = &cfg->function_chunks[cfg->function_chunk_count++];
        chunk->first_node = ordered[j].node;
        chunk->node_offset = (uint32_t)cfg->function_chunk_node_count;
        chunk->node_count = 1;
        chunk->start = ordered[j].start;
        chunk->end = ordered[j].end;
        cfg->function_chunk_nodes[cfg->function_chunk_node_count++] =
            ordered[j].node;
        ++function->chunk_count;
      }
      free(ordered);
    }
  }

done:
  if (status != XAIR_OK) {
    xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "function recovery failed");
  }
  free(candidates);
  free(function_nodes);
  free(function_call_edges);
  free(visited);
  free(queue);
  return status;
}

xair_status xair_cfg_recover_functions(xair_cfg *cfg, uint64_t root,
                                       xair_error *error) {
  return xair_cfg_recover_functions_from_roots(cfg, &root, NULL, 1u, NULL,
                                               error);
}
