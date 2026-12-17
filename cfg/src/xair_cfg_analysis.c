#include "xair_cfg_internal.h"

#include <stdlib.h>
#include <string.h>

struct xair_cfg_function_analysis {
  const xair_cfg *cfg;
  xair_function_id function;
  xair_analysis_options limits;
  uint64_t started_ms;
  size_t memory_used;
  uint8_t *member;
  uint8_t *reachable;
  uint32_t *pred_offsets;
  xair_cfg_node_id *pred_nodes;
  uint32_t *rpo_index;
  xair_cfg_node_id *rpo;
  size_t rpo_count;
  xair_cfg_node_id *idom;
  xair_cfg_node_id *ipdom;
  uint32_t *frontier_offsets;
  xair_cfg_node_id *frontier_nodes;
  size_t frontier_count;
  uint32_t *control_offsets;
  xair_cfg_node_id *control_nodes;
  size_t control_count;
  xair_cfg_node_pair *back_edges;
  size_t back_edge_count;
  xair_cfg_loop *loops;
  xair_cfg_node_id *loop_nodes;
  size_t loop_count;
  size_t loop_node_count;
  uint32_t *scc;
  size_t scc_count;
  uint8_t irreducible;
  xair_cfg_sese_region *regions;
  size_t region_count;
};

typedef struct {
  xair_cfg_node_id node;
  uint32_t edge;
} dfs_frame;

typedef struct {
  xair_cfg_node_id owner;
  xair_cfg_node_id node;
  uint64_t node_address;
} relation_pair;

static xair_status analysis_poll(const xair_cfg_function_analysis *a) {
  if (xair_cancel_token_requested(a->limits.cancel_token))
    return XAIR_ERR_CANCELED;
  if (a->limits.max_wall_time != 0 &&
      xair_monotonic_milliseconds() - a->started_ms >=
          a->limits.max_wall_time)
    return XAIR_ERR_RESOURCE_LIMIT;
  return XAIR_OK;
}

static xair_status analysis_account(xair_cfg_function_analysis *a,
                                    size_t bytes) {
  if (bytes > SIZE_MAX - a->memory_used)
    return XAIR_ERR_RESOURCE_LIMIT;
  if (a->limits.max_memory != 0 &&
      bytes > a->limits.max_memory -
                  (a->memory_used > a->limits.max_memory
                       ? a->limits.max_memory
                       : a->memory_used))
    return XAIR_ERR_RESOURCE_LIMIT;
  a->memory_used += bytes;
  return XAIR_OK;
}

static xair_status analysis_alloc(xair_cfg_function_analysis *a, size_t count,
                                  size_t size, int zero, void **out) {
  size_t bytes;
  void *allocation;
  *out = NULL;
  if (count != 0 && size > SIZE_MAX / count)
    return XAIR_ERR_RESOURCE_LIMIT;
  bytes = count * size;
  if (analysis_account(a, bytes) != XAIR_OK)
    return XAIR_ERR_RESOURCE_LIMIT;
  allocation = zero ? calloc(count == 0 ? 1u : count, size)
                    : malloc(bytes == 0 ? 1u : bytes);
  if (allocation == NULL) {
    a->memory_used -= bytes;
    return XAIR_ERR_OOM;
  }
  *out = allocation;
  return XAIR_OK;
}

static void analysis_free(xair_cfg_function_analysis *a, void *allocation,
                          size_t count, size_t size) {
  if (allocation != NULL) {
    size_t bytes = count * size;
    a->memory_used = bytes <= a->memory_used ? a->memory_used - bytes : 0;
    free(allocation);
  }
}

static int intra_edge(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_FALLTHROUGH || kind == XAIR_EDGE_JUMP ||
         kind == XAIR_EDGE_CBRANCH_TRUE || kind == XAIR_EDGE_CBRANCH_FALSE ||
         kind == XAIR_EDGE_CALL_RETURN;
}

static xair_status build_rpo(xair_cfg_function_analysis *a,
                             xair_cfg_node_id entry) {
  const xair_cfg *cfg = a->cfg;
  dfs_frame *stack;
  xair_cfg_node_id *post;
  xair_status status;
  size_t depth = 0, post_count = 0, i;
  status = analysis_alloc(a, cfg->node_count, sizeof(*stack), 1,
                          (void **)&stack);
  if (status != XAIR_OK)
    return status;
  status = analysis_alloc(a, cfg->node_count, sizeof(*post), 1,
                          (void **)&post);
  if (status != XAIR_OK) {
    analysis_free(a, stack, cfg->node_count, sizeof(*stack));
    return status;
  }
  a->reachable[entry] = 1;
  stack[depth++].node = entry;
  while (depth != 0) {
    dfs_frame *frame = &stack[depth - 1u];
    const xair_cfg_node *node = &cfg->nodes[frame->node];
    int advanced = 0;
    while (frame->edge < node->edge_count) {
      const xair_cfg_edge *edge =
          &cfg->edges[node->edge_offset + frame->edge++];
      if (!intra_edge(edge->kind) || edge->dst >= cfg->node_count ||
          !a->member[edge->dst] || a->reachable[edge->dst])
        continue;
      a->reachable[edge->dst] = 1;
      /* Reusing a depth after a sibling finished must restart its cursor. */
      stack[depth].edge = 0;
      stack[depth++].node = edge->dst;
      advanced = 1;
      break;
    }
    if (!advanced) {
      post[post_count++] = frame->node;
      --depth;
    }
    if ((post_count & 1023u) == 0 &&
        (status = analysis_poll(a)) != XAIR_OK) {
      analysis_free(a, stack, cfg->node_count, sizeof(*stack));
      analysis_free(a, post, cfg->node_count, sizeof(*post));
      return status;
    }
  }
  status = analysis_alloc(a, post_count, sizeof(*a->rpo), 0,
                          (void **)&a->rpo);
  if (status != XAIR_OK) {
    analysis_free(a, stack, cfg->node_count, sizeof(*stack));
    analysis_free(a, post, cfg->node_count, sizeof(*post));
    return status;
  }
  a->rpo_count = post_count;
  for (i = 0; i < post_count; ++i) {
    a->rpo[i] = post[post_count - i - 1u];
    a->rpo_index[a->rpo[i]] = (uint32_t)i;
  }
  analysis_free(a, stack, cfg->node_count, sizeof(*stack));
  analysis_free(a, post, cfg->node_count, sizeof(*post));
  return XAIR_OK;
}

static xair_status build_predecessors(xair_cfg_function_analysis *a) {
  const xair_cfg *cfg = a->cfg;
  uint32_t *cursor;
  size_t e, count = 0, i;
  xair_status status;
  status = analysis_alloc(a, cfg->node_count + 1u, sizeof(*a->pred_offsets), 1,
                          (void **)&a->pred_offsets);
  if (status != XAIR_OK)
    return status;
  for (e = 0; e < cfg->edge_count; ++e) {
    const xair_cfg_edge *edge = &cfg->edges[e];
    if (intra_edge(edge->kind) && edge->src < cfg->node_count &&
        edge->dst < cfg->node_count && a->reachable[edge->src] &&
        a->reachable[edge->dst]) {
      if (a->pred_offsets[edge->dst + 1u] == UINT32_MAX)
        return XAIR_ERR_RESOURCE_LIMIT;
      ++a->pred_offsets[edge->dst + 1u];
      ++count;
    }
    if ((e & 4095u) == 0 && (status = analysis_poll(a)) != XAIR_OK)
      return status;
  }
  for (i = 1; i <= cfg->node_count; ++i) {
    if (a->pred_offsets[i] > UINT32_MAX - a->pred_offsets[i - 1u])
      return XAIR_ERR_RESOURCE_LIMIT;
    a->pred_offsets[i] += a->pred_offsets[i - 1u];
  }
  status = analysis_alloc(a, count, sizeof(*a->pred_nodes), 0,
                          (void **)&a->pred_nodes);
  if (status != XAIR_OK)
    return status;
  status = analysis_alloc(a, cfg->node_count, sizeof(*cursor), 0,
                          (void **)&cursor);
  if (status != XAIR_OK)
    return status;
  memcpy(cursor, a->pred_offsets, cfg->node_count * sizeof(*cursor));
  for (e = 0; e < cfg->edge_count; ++e) {
    const xair_cfg_edge *edge = &cfg->edges[e];
    if (intra_edge(edge->kind) && edge->src < cfg->node_count &&
        edge->dst < cfg->node_count && a->reachable[edge->src] &&
        a->reachable[edge->dst])
      a->pred_nodes[cursor[edge->dst]++] = edge->src;
    if ((e & 4095u) == 0 && (status = analysis_poll(a)) != XAIR_OK) {
      analysis_free(a, cursor, cfg->node_count, sizeof(*cursor));
      return status;
    }
  }
  analysis_free(a, cursor, cfg->node_count, sizeof(*cursor));
  return analysis_poll(a);
}

static xair_cfg_node_id intersect_idom(const xair_cfg_function_analysis *a,
                                       xair_cfg_node_id lhs,
                                       xair_cfg_node_id rhs) {
  while (lhs != rhs) {
    while (a->rpo_index[lhs] > a->rpo_index[rhs])
      lhs = a->idom[lhs];
    while (a->rpo_index[rhs] > a->rpo_index[lhs])
      rhs = a->idom[rhs];
  }
  return lhs;
}

static xair_status build_idom(xair_cfg_function_analysis *a) {
  xair_cfg_node_id entry = a->rpo[0];
  int changed = 1;
  size_t i;
  xair_status status;
  a->idom[entry] = entry;
  while (changed) {
    changed = 0;
    for (i = 1; i < a->rpo_count; ++i) {
      xair_cfg_node_id node = a->rpo[i], next = XAIR_CFG_INVALID_ID;
      uint32_t p;
      for (p = a->pred_offsets[node]; p < a->pred_offsets[node + 1u]; ++p) {
        xair_cfg_node_id pred = a->pred_nodes[p];
        if (a->idom[pred] == XAIR_CFG_INVALID_ID)
          continue;
        next = next == XAIR_CFG_INVALID_ID ? pred
                                           : intersect_idom(a, pred, next);
      }
      if (next != XAIR_CFG_INVALID_ID && a->idom[node] != next) {
        a->idom[node] = next;
        changed = 1;
      }
    }
    status = analysis_poll(a);
    if (status != XAIR_OK)
      return status;
  }
  return XAIR_OK;
}

static int analysis_dominates(const xair_cfg_function_analysis *a,
                              xair_cfg_node_id dom, xair_cfg_node_id node) {
  if (dom >= a->cfg->node_count || node >= a->cfg->node_count ||
      !a->reachable[node])
    return 0;
  while (node != XAIR_CFG_INVALID_ID && a->idom[node] != node) {
    if (node == dom)
      return 1;
    node = a->idom[node];
  }
  return node == dom;
}

static xair_cfg_node_id intersect_tree(const uint32_t *order,
                                       const xair_cfg_node_id *parent,
                                       xair_cfg_node_id lhs,
                                       xair_cfg_node_id rhs) {
  while (lhs != rhs) {
    while (order[lhs] > order[rhs])
      lhs = parent[lhs];
    while (order[rhs] > order[lhs])
      rhs = parent[rhs];
  }
  return lhs;
}

/* Compute dominators on the reversed graph rooted at a synthetic exit.  This
 * is linear-space, handles multiple exits, and deliberately leaves nodes that
 * cannot reach any exit without a postdominator. */
static xair_status build_postdom(xair_cfg_function_analysis *a) {
  const xair_cfg *cfg = a->cfg;
  const xair_cfg_node_id virtual_exit = (xair_cfg_node_id)cfg->node_count;
  const size_t slots = cfg->node_count + 1u;
  uint8_t *seen = NULL, *is_exit = NULL;
  uint32_t *order = NULL;
  xair_cfg_node_id *exits = NULL, *post = NULL, *rpo = NULL, *parent = NULL;
  dfs_frame *frames = NULL;
  size_t exit_count = 0, post_count = 0, depth = 0, i;
  int changed = 1;
  xair_status status;

#define POST_ALLOC(ptr, count, zero)                                           \
  do {                                                                         \
    status = analysis_alloc(a, (count), sizeof(*(ptr)), (zero),                \
                            (void **)&(ptr));                                   \
    if (status != XAIR_OK)                                                     \
      goto done;                                                               \
  } while (0)
  POST_ALLOC(seen, slots, 1);
  POST_ALLOC(is_exit, cfg->node_count, 1);
  POST_ALLOC(order, slots, 0);
  POST_ALLOC(exits, a->rpo_count, 0);
  POST_ALLOC(post, slots, 0);
  POST_ALLOC(rpo, slots, 0);
  POST_ALLOC(parent, slots, 0);
  POST_ALLOC(frames, slots, 1);
  for (i = 0; i < slots; ++i) {
    order[i] = UINT32_MAX;
    parent[i] = XAIR_CFG_INVALID_ID;
  }
  for (i = 0; i < a->rpo_count; ++i) {
    xair_cfg_node_id node_id = a->rpo[i];
    const xair_cfg_node *node = &cfg->nodes[node_id];
    size_t j, successors = 0;
    for (j = 0; j < node->edge_count; ++j) {
      const xair_cfg_edge *edge = &cfg->edges[node->edge_offset + j];
      if (intra_edge(edge->kind) && edge->dst < cfg->node_count &&
          a->reachable[edge->dst])
        ++successors;
    }
    if (successors == 0) {
      is_exit[node_id] = 1;
      exits[exit_count++] = node_id;
    }
  }
  seen[virtual_exit] = 1;
  frames[depth++].node = virtual_exit;
  while (depth != 0) {
    dfs_frame *frame = &frames[depth - 1u];
    xair_cfg_node_id next = XAIR_CFG_INVALID_ID;
    if (frame->node == virtual_exit) {
      if (frame->edge < exit_count)
        next = exits[frame->edge++];
    } else {
      uint32_t begin = a->pred_offsets[frame->node];
      uint32_t count = a->pred_offsets[frame->node + 1u] - begin;
      if (frame->edge < count)
        next = a->pred_nodes[begin + frame->edge++];
    }
    if (next != XAIR_CFG_INVALID_ID && !seen[next]) {
      seen[next] = 1;
      frames[depth].edge = 0;
      frames[depth++].node = next;
    } else if (next == XAIR_CFG_INVALID_ID) {
      post[post_count++] = frame->node;
      --depth;
    }
    if ((post_count & 1023u) == 0 &&
        (status = analysis_poll(a)) != XAIR_OK)
      goto done;
  }
  for (i = 0; i < post_count; ++i) {
    rpo[i] = post[post_count - i - 1u];
    order[rpo[i]] = (uint32_t)i;
  }
  parent[virtual_exit] = virtual_exit;
  while (changed) {
    changed = 0;
    for (i = 1; i < post_count; ++i) {
      xair_cfg_node_id node_id = rpo[i];
      xair_cfg_node_id next_parent = XAIR_CFG_INVALID_ID;
      const xair_cfg_node *node = &cfg->nodes[node_id];
      size_t j;
      if (is_exit[node_id])
        next_parent = virtual_exit;
      for (j = 0; j < node->edge_count; ++j) {
        const xair_cfg_edge *edge = &cfg->edges[node->edge_offset + j];
        xair_cfg_node_id successor = edge->dst;
        if (!intra_edge(edge->kind) || successor >= cfg->node_count ||
            !seen[successor] || parent[successor] == XAIR_CFG_INVALID_ID)
          continue;
        next_parent = next_parent == XAIR_CFG_INVALID_ID
                          ? successor
                          : intersect_tree(order, parent, successor,
                                           next_parent);
      }
      if (next_parent != XAIR_CFG_INVALID_ID && parent[node_id] != next_parent) {
        parent[node_id] = next_parent;
        changed = 1;
      }
    }
    if ((status = analysis_poll(a)) != XAIR_OK)
      goto done;
  }
  for (i = 0; i < a->rpo_count; ++i) {
    xair_cfg_node_id node_id = a->rpo[i];
    a->ipdom[node_id] = parent[node_id] == virtual_exit
                            ? XAIR_CFG_INVALID_ID
                            : parent[node_id];
  }
  status = XAIR_OK;
done:
  analysis_free(a, seen, slots, sizeof(*seen));
  analysis_free(a, is_exit, cfg->node_count, sizeof(*is_exit));
  analysis_free(a, order, slots, sizeof(*order));
  analysis_free(a, exits, a->rpo_count, sizeof(*exits));
  analysis_free(a, post, slots, sizeof(*post));
  analysis_free(a, rpo, slots, sizeof(*rpo));
  analysis_free(a, parent, slots, sizeof(*parent));
  analysis_free(a, frames, slots, sizeof(*frames));
#undef POST_ALLOC
  return status;
}

static int analysis_postdominates(const xair_cfg_function_analysis *a,
                                  xair_cfg_node_id dom, xair_cfg_node_id node) {
  size_t guard = 0;
  if (dom >= a->cfg->node_count || node >= a->cfg->node_count ||
      !a->reachable[node])
    return 0;
  while (node != XAIR_CFG_INVALID_ID && guard++ <= a->cfg->node_count) {
    if (node == dom)
      return 1;
    node = a->ipdom[node];
  }
  return 0;
}

static int relation_pair_compare(const void *lhs, const void *rhs) {
  const relation_pair *a = (const relation_pair *)lhs;
  const relation_pair *b = (const relation_pair *)rhs;
  if (a->owner != b->owner)
    return a->owner < b->owner ? -1 : 1;
  if (a->node_address != b->node_address)
    return a->node_address < b->node_address ? -1 : 1;
  if (a->node != b->node)
    return a->node < b->node ? -1 : 1;
  return 0;
}

static xair_status append_relation_pair(xair_cfg_function_analysis *a,
                                        relation_pair **pairs, size_t *count,
                                        size_t *capacity,
                                        xair_cfg_node_id owner,
                                        xair_cfg_node_id node) {
  if (*count == *capacity) {
    size_t old_capacity = *capacity;
    size_t new_capacity = old_capacity == 0 ? 64u : old_capacity * 2u;
    relation_pair *next;
    size_t bytes;
    if (new_capacity < old_capacity ||
        new_capacity > SIZE_MAX / sizeof(**pairs))
      return XAIR_ERR_RESOURCE_LIMIT;
    bytes = (new_capacity - old_capacity) * sizeof(**pairs);
    if (analysis_account(a, bytes) != XAIR_OK)
      return XAIR_ERR_RESOURCE_LIMIT;
    next = (relation_pair *)realloc(*pairs,
                                    new_capacity * sizeof(**pairs));
    if (next == NULL) {
      a->memory_used -= bytes;
      return XAIR_ERR_OOM;
    }
    *pairs = next;
    *capacity = new_capacity;
  }
  (*pairs)[*count].owner = owner;
  (*pairs)[*count].node = node;
  (*pairs)[*count].node_address = a->cfg->nodes[node].start;
  ++*count;
  return XAIR_OK;
}

static xair_status build_relation_lists(xair_cfg_function_analysis *a,
                                        int control) {
  const xair_cfg *cfg = a->cfg;
  relation_pair *pairs = NULL;
  size_t pair_count = 0, pair_capacity = 0, i;
  uint32_t *offsets = NULL;
  uint32_t *pred_seen = NULL;
  uint32_t generation = 0;
  xair_cfg_node_id *flat = NULL;
  xair_status status = XAIR_OK;
  if (control) {
    for (i = 0; i < a->rpo_count; ++i) {
      xair_cfg_node_id controller = a->rpo[i];
      const xair_cfg_node *source = &cfg->nodes[controller];
      size_t e;
      for (e = 0; e < source->edge_count; ++e) {
        const xair_cfg_edge *edge = &cfg->edges[source->edge_offset + e];
        xair_cfg_node_id runner, stop;
        size_t guard = 0;
        if (!intra_edge(edge->kind) || edge->dst >= cfg->node_count ||
            !a->reachable[edge->dst] ||
            analysis_postdominates(a, edge->dst, controller))
          continue;
        runner = edge->dst;
        stop = a->ipdom[controller];
        while (runner != XAIR_CFG_INVALID_ID && runner != stop &&
               guard++ <= a->rpo_count) {
          status = append_relation_pair(a, &pairs, &pair_count, &pair_capacity,
                                        controller, runner);
          if (status != XAIR_OK)
            goto done;
          runner = a->ipdom[runner];
        }
      }
      if ((i & 255u) == 0 && (status = analysis_poll(a)) != XAIR_OK)
        goto done;
    }
  } else {
    status = analysis_alloc(a, cfg->node_count, sizeof(*pred_seen), 1,
                            (void **)&pred_seen);
    if (status != XAIR_OK)
      goto done;
    for (i = 0; i < a->rpo_count; ++i) {
      xair_cfg_node_id join = a->rpo[i];
      uint32_t begin = a->pred_offsets[join], end = a->pred_offsets[join + 1u];
      uint32_t p, unique_predecessors = 0;
      if (++generation == 0) {
        memset(pred_seen, 0, cfg->node_count * sizeof(*pred_seen));
        generation = 1;
      }
      for (p = begin; p < end; ++p) {
        xair_cfg_node_id predecessor = a->pred_nodes[p];
        if (pred_seen[predecessor] != generation) {
          pred_seen[predecessor] = generation;
          ++unique_predecessors;
        }
      }
      if (unique_predecessors < 2)
        continue;
      if (++generation == 0) {
        memset(pred_seen, 0, cfg->node_count * sizeof(*pred_seen));
        generation = 1;
      }
      for (p = begin; p < end; ++p) {
        xair_cfg_node_id runner = a->pred_nodes[p];
        xair_cfg_node_id stop = a->idom[join];
        size_t guard = 0;
        if (pred_seen[runner] == generation)
          continue;
        pred_seen[runner] = generation;
        while (runner != XAIR_CFG_INVALID_ID && runner != stop &&
               guard++ <= a->rpo_count) {
          status = append_relation_pair(a, &pairs, &pair_count, &pair_capacity,
                                        runner, join);
          if (status != XAIR_OK)
            goto done;
          runner = a->idom[runner];
        }
      }
      if ((i & 255u) == 0 && (status = analysis_poll(a)) != XAIR_OK)
        goto done;
    }
  }
  if (pair_count > 1)
    qsort(pairs, pair_count, sizeof(*pairs), relation_pair_compare);
  if (pair_count != 0) {
    size_t write = 1;
    for (i = 1; i < pair_count; ++i)
      if (relation_pair_compare(&pairs[i - 1u], &pairs[i]) != 0)
        pairs[write++] = pairs[i];
    pair_count = write;
  }
  if (pair_count > UINT32_MAX) {
    status = XAIR_ERR_RESOURCE_LIMIT;
    goto done;
  }
  status = analysis_alloc(a, cfg->node_count + 1u, sizeof(*offsets), 1,
                          (void **)&offsets);
  if (status != XAIR_OK)
    goto done;
  status = analysis_alloc(a, pair_count, sizeof(*flat), 0, (void **)&flat);
  if (status != XAIR_OK)
    goto done;
  for (i = 0; i < pair_count; ++i)
    ++offsets[pairs[i].owner + 1u];
  for (i = 1; i <= cfg->node_count; ++i)
    offsets[i] += offsets[i - 1u];
  for (i = 0; i < pair_count; ++i)
    flat[i] = pairs[i].node;
  if (control) {
    a->control_offsets = offsets;
    a->control_nodes = flat;
    a->control_count = pair_count;
  } else {
    a->frontier_offsets = offsets;
    a->frontier_nodes = flat;
    a->frontier_count = pair_count;
  }
done:
  analysis_free(a, pairs, pair_capacity, sizeof(*pairs));
  analysis_free(a, pred_seen, cfg->node_count, sizeof(*pred_seen));
  if (status != XAIR_OK) {
    analysis_free(a, offsets, cfg->node_count + 1u, sizeof(*offsets));
    analysis_free(a, flat, pair_count, sizeof(*flat));
  }
  return status;
}

static xair_status build_loops(xair_cfg_function_analysis *a) {
  const xair_cfg *cfg = a->cfg;
  size_t e, i, loop_node_capacity = 0;
  xair_status status;
  status = analysis_alloc(a, cfg->edge_count, sizeof(*a->back_edges), 0,
                          (void **)&a->back_edges);
  if (status != XAIR_OK)
    return status;
  for (e = 0; e < cfg->edge_count; ++e) {
    const xair_cfg_edge *edge = &cfg->edges[e];
    size_t prior;
    int duplicate = 0;
    if ((e & 4095u) == 0 && (status = analysis_poll(a)) != XAIR_OK)
      return status;
    if (!intra_edge(edge->kind) || edge->src >= cfg->node_count ||
        edge->dst >= cfg->node_count || !a->reachable[edge->src] ||
        !a->reachable[edge->dst] ||
        !analysis_dominates(a, edge->dst, edge->src))
      continue;
    for (prior = 0; prior < a->back_edge_count; ++prior)
      if (a->back_edges[prior].src == edge->src &&
          a->back_edges[prior].dst == edge->dst) {
        duplicate = 1;
        break;
      }
    if (duplicate)
      continue;
    a->back_edges[a->back_edge_count].src = edge->src;
    a->back_edges[a->back_edge_count].dst = edge->dst;
    ++a->back_edge_count;
  }
  status = analysis_alloc(a, a->rpo_count, sizeof(*a->loops), 0,
                          (void **)&a->loops);
  if (status != XAIR_OK)
    return status;
  for (i = 0; i < a->rpo_count; ++i) {
    xair_cfg_node_id header = a->rpo[i];
    uint8_t *in_loop = NULL;
    xair_cfg_node_id *queue = NULL;
    size_t head = 0, tail = 0, member_count = 0, b;
    xair_cfg_loop loop;
    int have_latch = 0;
    for (b = 0; b < a->back_edge_count; ++b)
      if (a->back_edges[b].dst == header) {
        have_latch = 1;
        break;
      }
    if (!have_latch)
      continue;
    status = analysis_alloc(a, cfg->node_count, sizeof(*in_loop), 1,
                            (void **)&in_loop);
    if (status != XAIR_OK)
      return status;
    status = analysis_alloc(a, cfg->node_count, sizeof(*queue), 0,
                            (void **)&queue);
    if (status != XAIR_OK) {
      analysis_free(a, in_loop, cfg->node_count, sizeof(*in_loop));
      return status;
    }
    in_loop[header] = 1;
    for (b = 0; b < a->back_edge_count; ++b) {
      xair_cfg_node_id latch = a->back_edges[b].src;
      if (a->back_edges[b].dst == header && !in_loop[latch]) {
        in_loop[latch] = 1;
        queue[tail++] = latch;
      }
    }
    while (head < tail) {
      xair_cfg_node_id node = queue[head++];
      uint32_t p;
      for (p = a->pred_offsets[node]; p < a->pred_offsets[node + 1u]; ++p) {
        xair_cfg_node_id predecessor = a->pred_nodes[p];
        if (!in_loop[predecessor]) {
          in_loop[predecessor] = 1;
          queue[tail++] = predecessor;
        }
      }
      if ((head & 1023u) == 0 && (status = analysis_poll(a)) != XAIR_OK) {
        analysis_free(a, in_loop, cfg->node_count, sizeof(*in_loop));
        analysis_free(a, queue, cfg->node_count, sizeof(*queue));
        return status;
      }
    }
    memset(&loop, 0, sizeof(loop));
    loop.header = header;
    loop.node_offset = (uint32_t)a->loop_node_count;
    for (b = 0; b < a->rpo_count; ++b)
      if (in_loop[a->rpo[b]])
        ++member_count;
    if (member_count > UINT32_MAX ||
        a->loop_node_count > UINT32_MAX - member_count) {
      analysis_free(a, in_loop, cfg->node_count, sizeof(*in_loop));
      analysis_free(a, queue, cfg->node_count, sizeof(*queue));
      return XAIR_ERR_RESOURCE_LIMIT;
    }
    if (a->loop_node_count + member_count > loop_node_capacity) {
      size_t old_capacity = loop_node_capacity;
      size_t next_capacity = old_capacity == 0 ? 16u : old_capacity;
      xair_cfg_node_id *next;
      size_t bytes;
      while (next_capacity < a->loop_node_count + member_count) {
        if (next_capacity > SIZE_MAX / 2u) {
          analysis_free(a, in_loop, cfg->node_count, sizeof(*in_loop));
          analysis_free(a, queue, cfg->node_count, sizeof(*queue));
          return XAIR_ERR_RESOURCE_LIMIT;
        }
        next_capacity *= 2u;
      }
      bytes = (next_capacity - old_capacity) * sizeof(*next);
      if (analysis_account(a, bytes) != XAIR_OK) {
        analysis_free(a, in_loop, cfg->node_count, sizeof(*in_loop));
        analysis_free(a, queue, cfg->node_count, sizeof(*queue));
        return XAIR_ERR_RESOURCE_LIMIT;
      }
      next = (xair_cfg_node_id *)realloc(
          a->loop_nodes, next_capacity * sizeof(*next));
      if (next == NULL) {
        a->memory_used -= bytes;
        analysis_free(a, in_loop, cfg->node_count, sizeof(*in_loop));
        analysis_free(a, queue, cfg->node_count, sizeof(*queue));
        return XAIR_ERR_OOM;
      }
      a->loop_nodes = next;
      loop_node_capacity = next_capacity;
    }
    for (b = 0; b < a->rpo_count; ++b)
      if (in_loop[a->rpo[b]]) {
        a->loop_nodes[a->loop_node_count++] = a->rpo[b];
        ++loop.node_count;
      }
    a->loops[a->loop_count++] = loop;
    analysis_free(a, in_loop, cfg->node_count, sizeof(*in_loop));
    analysis_free(a, queue, cfg->node_count, sizeof(*queue));
  }
  return XAIR_OK;
}

static xair_status build_scc(xair_cfg_function_analysis *a) {
  const xair_cfg *cfg = a->cfg;
  uint32_t *index, *low, next = 0;
  uint8_t *on, *entry_node;
  size_t *members_by_scc = NULL, *entries_by_scc = NULL;
  xair_cfg_node_id *stack;
  dfs_frame *frames;
  size_t sc = 0, depth = 0, i;
  xair_status status;
#define SCC_ALLOC(ptr, zero)                                                   \
  do {                                                                         \
    status = analysis_alloc(a, cfg->node_count, sizeof(*(ptr)), (zero),        \
                            (void **)&(ptr));                                   \
    if (status != XAIR_OK)                                                     \
      goto done;                                                               \
  } while (0)
  index = NULL;
  low = NULL;
  on = NULL;
  entry_node = NULL;
  stack = NULL;
  frames = NULL;
  SCC_ALLOC(index, 1);
  SCC_ALLOC(low, 1);
  SCC_ALLOC(on, 1);
  SCC_ALLOC(entry_node, 1);
  SCC_ALLOC(stack, 0);
  SCC_ALLOC(frames, 1);
  for (i = 0; i < cfg->node_count; ++i)
    a->scc[i] = UINT32_MAX;
  for (i = 0; i < a->rpo_count; ++i) {
    xair_cfg_node_id root = a->rpo[i];
    if (index[root] != 0)
      continue;
    index[root] = low[root] = ++next;
    stack[sc++] = root;
    on[root] = 1;
    frames[depth].edge = 0;
    frames[depth++].node = root;
    while (depth != 0) {
      dfs_frame *frame = &frames[depth - 1u];
      xair_cfg_node_id v = frame->node;
      const xair_cfg_node *node = &cfg->nodes[v];
      int descended = 0;
      while (frame->edge < node->edge_count) {
        const xair_cfg_edge *edge =
            &cfg->edges[node->edge_offset + frame->edge++];
        xair_cfg_node_id w = edge->dst;
        if (!intra_edge(edge->kind) || w >= cfg->node_count ||
            !a->reachable[w])
          continue;
        if (index[w] == 0) {
          index[w] = low[w] = ++next;
          stack[sc++] = w;
          on[w] = 1;
          frames[depth].node = w;
          frames[depth].edge = 0;
          ++depth;
          descended = 1;
          break;
        }
        if (on[w] && index[w] < low[v])
          low[v] = index[w];
      }
      if (descended)
        continue;
      if (low[v] == index[v]) {
        xair_cfg_node_id w;
        do {
          w = stack[--sc];
          on[w] = 0;
          a->scc[w] = (uint32_t)a->scc_count;
        } while (w != v);
        ++a->scc_count;
      }
      --depth;
      if (depth != 0) {
        xair_cfg_node_id parent = frames[depth - 1u].node;
        if (low[v] < low[parent])
          low[parent] = low[v];
      }
      if ((next & 1023u) == 0 && (status = analysis_poll(a)) != XAIR_OK)
        goto done;
    }
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    if (intra_edge(edge->kind) && edge->src < cfg->node_count &&
        edge->dst < cfg->node_count && a->reachable[edge->src] &&
        a->reachable[edge->dst] && a->scc[edge->src] != a->scc[edge->dst])
      entry_node[edge->dst] = 1;
    if ((i & 4095u) == 0 && (status = analysis_poll(a)) != XAIR_OK)
      goto done;
  }
  status = analysis_alloc(a, a->scc_count, sizeof(*members_by_scc), 1,
                          (void **)&members_by_scc);
  if (status != XAIR_OK)
    goto done;
  status = analysis_alloc(a, a->scc_count, sizeof(*entries_by_scc), 1,
                          (void **)&entries_by_scc);
  if (status != XAIR_OK)
    goto done;
  for (i = 0; i < cfg->node_count; ++i)
    if (a->scc[i] != UINT32_MAX) {
      ++members_by_scc[a->scc[i]];
      if (entry_node[i])
        ++entries_by_scc[a->scc[i]];
    }
  for (i = 0; i < a->scc_count; ++i) {
    if (members_by_scc[i] >= 2 && entries_by_scc[i] > 1) {
      a->irreducible = 1;
      break;
    }
  }
  status = XAIR_OK;
done:
  analysis_free(a, index, cfg->node_count, sizeof(*index));
  analysis_free(a, low, cfg->node_count, sizeof(*low));
  analysis_free(a, on, cfg->node_count, sizeof(*on));
  analysis_free(a, entry_node, cfg->node_count, sizeof(*entry_node));
  analysis_free(a, stack, cfg->node_count, sizeof(*stack));
  analysis_free(a, frames, cfg->node_count, sizeof(*frames));
  analysis_free(a, members_by_scc, a->scc_count, sizeof(*members_by_scc));
  analysis_free(a, entries_by_scc, a->scc_count, sizeof(*entries_by_scc));
#undef SCC_ALLOC
  return status;
}

static xair_status build_regions(xair_cfg_function_analysis *a) {
  size_t i;
  xair_status status = analysis_alloc(a, a->rpo_count, sizeof(*a->regions), 0,
                                      (void **)&a->regions);
  if (status != XAIR_OK)
    return status;
  for (i = 0; i < a->rpo_count; ++i) {
    xair_cfg_node_id entry = a->rpo[i], exit = a->ipdom[entry];
    if ((i & 1023u) == 0 && (status = analysis_poll(a)) != XAIR_OK)
      return status;
    if (exit == XAIR_CFG_INVALID_ID || a->idom[exit] != entry)
      continue;
    a->regions[a->region_count].entry = entry;
    a->regions[a->region_count].exit = exit;
    ++a->region_count;
  }
  return XAIR_OK;
}

xair_status xair_cfg_analyze_function_ex(
    const xair_cfg *cfg, xair_function_id function,
    const xair_analysis_options *options,
    xair_cfg_function_analysis **out_analysis) {
  xair_cfg_function_analysis *a;
  const xair_function *fn;
  xair_analysis_options effective;
  size_t i;
  xair_status status;
  if (cfg == NULL || out_analysis == NULL || function >= cfg->function_count)
    return XAIR_ERR_BAD_ARG;
  *out_analysis = NULL;
  if (cfg->node_count >= UINT32_MAX)
    return XAIR_ERR_RESOURCE_LIMIT;
  if (options == NULL) {
    xair_analysis_options_init(&effective);
    options = &effective;
  }
  if ((options->max_blocks != 0 &&
       cfg->functions[function].node_count > options->max_blocks) ||
      (options->max_edges != 0 && cfg->edge_count > options->max_edges))
    return XAIR_ERR_RESOURCE_LIMIT;
  if (xair_cancel_token_requested(options->cancel_token))
    return XAIR_ERR_CANCELED;
  fn = &cfg->functions[function];
  a = (xair_cfg_function_analysis *)calloc(1, sizeof(*a));
  if (a == NULL)
    return XAIR_ERR_OOM;
  a->cfg = cfg;
  a->function = function;
  a->limits = *options;
  a->started_ms = xair_monotonic_milliseconds();
  a->memory_used = sizeof(*a);
  if (a->limits.max_memory != 0 &&
      a->memory_used > a->limits.max_memory) {
    free(a);
    return XAIR_ERR_RESOURCE_LIMIT;
  }
#define ANALYSIS_ALLOC_FIELD(field, zero)                                      \
  do {                                                                         \
    status = analysis_alloc(a, cfg->node_count, sizeof(*a->field), (zero),     \
                            (void **)&a->field);                                \
    if (status != XAIR_OK) {                                                   \
      xair_cfg_function_analysis_destroy(a);                                   \
      return status;                                                           \
    }                                                                          \
  } while (0)
  ANALYSIS_ALLOC_FIELD(member, 1);
  ANALYSIS_ALLOC_FIELD(reachable, 1);
  ANALYSIS_ALLOC_FIELD(rpo_index, 0);
  ANALYSIS_ALLOC_FIELD(idom, 0);
  ANALYSIS_ALLOC_FIELD(ipdom, 0);
  ANALYSIS_ALLOC_FIELD(scc, 0);
#undef ANALYSIS_ALLOC_FIELD
  for (i = 0; i < cfg->node_count; ++i) {
    a->rpo_index[i] = UINT32_MAX;
    a->idom[i] = XAIR_CFG_INVALID_ID;
    a->ipdom[i] = XAIR_CFG_INVALID_ID;
  }
  for (i = 0; i < fn->node_count; ++i)
    a->member[cfg->function_nodes[fn->node_offset + i]] = 1;
  {
    xair_cfg_node_id entry = xair_cfg_find_node_start(cfg, fn->entry);
    if (entry == XAIR_CFG_INVALID_ID) {
      xair_cfg_function_analysis_destroy(a);
      return XAIR_ERR_VERIFY;
    }
    status = build_rpo(a, entry);
  }
  if (status == XAIR_OK)
    status = build_predecessors(a);
  if (status == XAIR_OK && a->rpo_count != 0)
    status = build_idom(a);
  if (status == XAIR_OK)
    status = build_postdom(a);
  if (status == XAIR_OK)
    status = build_relation_lists(a, 0);
  if (status == XAIR_OK)
    status = build_relation_lists(a, 1);
  if (status == XAIR_OK)
    status = build_loops(a);
  if (status == XAIR_OK)
    status = build_scc(a);
  if (status == XAIR_OK)
    status = build_regions(a);
  if (status != XAIR_OK) {
    xair_cfg_function_analysis_destroy(a);
    return status;
  }
  *out_analysis = a;
  return XAIR_OK;
}

xair_status
xair_cfg_analyze_function(const xair_cfg *cfg, xair_function_id function,
                          xair_cfg_function_analysis **out_analysis) {
  xair_analysis_options options;
  xair_analysis_options_init(&options);
  options.max_blocks = 1000000u;
  options.max_edges = 4000000u;
  options.max_memory = (size_t)512u * 1024u * 1024u;
  options.max_wall_time = 30000u;
  return xair_cfg_analyze_function_ex(cfg, function, &options, out_analysis);
}

void xair_cfg_function_analysis_destroy(xair_cfg_function_analysis *a) {
  if (a == NULL)
    return;
  free(a->member);
  free(a->reachable);
  free(a->pred_offsets);
  free(a->pred_nodes);
  free(a->rpo_index);
  free(a->rpo);
  free(a->idom);
  free(a->ipdom);
  free(a->frontier_offsets);
  free(a->frontier_nodes);
  free(a->control_offsets);
  free(a->control_nodes);
  free(a->back_edges);
  free(a->loops);
  free(a->loop_nodes);
  free(a->scc);
  free(a->regions);
  free(a);
}

size_t xair_cfg_analysis_reverse_postorder(const xair_cfg_function_analysis *a,
                                           const xair_cfg_node_id **out) {
  if (out)
    *out = a ? a->rpo : NULL;
  return a ? a->rpo_count : 0;
}
int xair_cfg_analysis_is_reachable(const xair_cfg_function_analysis *a,
                                   xair_cfg_node_id n) {
  return a && n < a->cfg->node_count && a->reachable[n];
}
xair_cfg_node_id
xair_cfg_analysis_immediate_dominator(const xair_cfg_function_analysis *a,
                                      xair_cfg_node_id n) {
  if (!a || n >= a->cfg->node_count || a->idom[n] == n)
    return XAIR_CFG_INVALID_ID;
  return a->idom[n];
}
xair_cfg_node_id
xair_cfg_analysis_immediate_postdominator(const xair_cfg_function_analysis *a,
                                          xair_cfg_node_id n) {
  return !a || n >= a->cfg->node_count ? XAIR_CFG_INVALID_ID : a->ipdom[n];
}
int xair_cfg_analysis_dominates(const xair_cfg_function_analysis *a,
                                xair_cfg_node_id d, xair_cfg_node_id n) {
  return a ? analysis_dominates(a, d, n) : 0;
}
int xair_cfg_analysis_postdominates(const xair_cfg_function_analysis *a,
                                    xair_cfg_node_id d, xair_cfg_node_id n) {
  return a ? analysis_postdominates(a, d, n) : 0;
}
size_t xair_cfg_analysis_dominance_frontier(const xair_cfg_function_analysis *a,
                                            xair_cfg_node_id n,
                                            const xair_cfg_node_id **out) {
  size_t c = 0;
  if (out)
    *out = NULL;
  if (a && n < a->cfg->node_count) {
    c = a->frontier_offsets[n + 1u] - a->frontier_offsets[n];
    if (out && c)
      *out = &a->frontier_nodes[a->frontier_offsets[n]];
  }
  return c;
}
size_t xair_cfg_analysis_control_dependents(const xair_cfg_function_analysis *a,
                                            xair_cfg_node_id n,
                                            const xair_cfg_node_id **out) {
  size_t c = 0;
  if (out)
    *out = NULL;
  if (a && n < a->cfg->node_count) {
    c = a->control_offsets[n + 1u] - a->control_offsets[n];
    if (out && c)
      *out = &a->control_nodes[a->control_offsets[n]];
  }
  return c;
}
size_t xair_cfg_analysis_back_edges(const xair_cfg_function_analysis *a,
                                    const xair_cfg_node_pair **out) {
  if (out)
    *out = a ? a->back_edges : NULL;
  return a ? a->back_edge_count : 0;
}
size_t xair_cfg_analysis_loops(const xair_cfg_function_analysis *a,
                               const xair_cfg_loop **l,
                               const xair_cfg_node_id **n) {
  if (l)
    *l = a ? a->loops : NULL;
  if (n)
    *n = a ? a->loop_nodes : NULL;
  return a ? a->loop_count : 0;
}
size_t xair_cfg_analysis_scc_count(const xair_cfg_function_analysis *a) {
  return a ? a->scc_count : 0;
}
uint32_t xair_cfg_analysis_scc_for_node(const xair_cfg_function_analysis *a,
                                        xair_cfg_node_id n) {
  return !a || n >= a->cfg->node_count ? UINT32_MAX : a->scc[n];
}
int xair_cfg_analysis_is_irreducible(const xair_cfg_function_analysis *a) {
  return a && a->irreducible;
}
size_t xair_cfg_analysis_sese_regions(const xair_cfg_function_analysis *a,
                                      const xair_cfg_sese_region **out) {
  if (out)
    *out = a ? a->regions : NULL;
  return a ? a->region_count : 0;
}
