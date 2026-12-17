#include "xair_cfg_internal.h"

#include <stdlib.h>
#include <string.h>

#define XAIR_CFG_INVALID_INTERVAL UINT32_MAX
#define XAIR_CFG_INTERVAL_PAGE_SHIFT 12u

static uint64_t hash_u64(uint64_t value) {
  value ^= value >> 33u;
  value *= UINT64_C(0xff51afd7ed558ccd);
  value ^= value >> 33u;
  value *= UINT64_C(0xc4ceb9fe1a85ec53);
  value ^= value >> 33u;
  return value;
}

static void account_bytes(uint64_t *total, size_t count, size_t unit) {
  uint64_t amount;
  if (count != 0 && unit > UINT64_MAX / count) {
    *total = UINT64_MAX;
    return;
  }
  amount = (uint64_t)count * (uint64_t)unit;
  if (amount > UINT64_MAX - *total)
    *total = UINT64_MAX;
  else
    *total += amount;
}

static size_t next_pow2(size_t value) {
  size_t cap = 16;

  while (cap < value && cap <= SIZE_MAX / 2u) {
    cap *= 2u;
  }
  return cap < value ? 0 : cap;
}

static uint64_t hash_edge_key(xair_cfg_node_id src, xair_cfg_node_id dst,
                              xair_cfg_edge_kind kind, uint64_t raw_target) {
  uint64_t hash = hash_u64(raw_target);

  hash ^= hash_u64(((uint64_t)src << 32u) ^ (uint64_t)dst);
  hash ^= hash_u64(((uint64_t)(uint32_t)kind << 32u) ^ (uint64_t)src);
  return hash;
}

static xair_status grow_nodes(xair_cfg_builder *builder) {
  xair_cfg_node *next;
  uint32_t *next_interval;
  size_t old_cap = builder->node_cap;
  size_t next_cap = builder->node_cap == 0 ? 32u : builder->node_cap * 2u;
  size_t i;

  if (next_cap < builder->node_cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next_interval = (uint32_t *)realloc(
      builder->node_interval, next_cap * sizeof(*builder->node_interval));
  if (next_interval == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->node_interval = next_interval;
  next = (xair_cfg_node *)realloc(builder->nodes,
                                  next_cap * sizeof(*builder->nodes));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->nodes = next;
  for (i = old_cap; i < next_cap; ++i) {
    builder->node_interval[i] = XAIR_CFG_INVALID_INTERVAL;
  }
  builder->node_cap = next_cap;
  return XAIR_OK;
}

static xair_status grow_edges(xair_cfg_builder *builder) {
  xair_cfg_mut_edge *next;
  size_t next_cap = builder->edge_cap == 0 ? 64u : builder->edge_cap * 2u;

  if (next_cap < builder->edge_cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next = (xair_cfg_mut_edge *)realloc(builder->edges,
                                      next_cap * sizeof(*builder->edges));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->edges = next;
  builder->edge_cap = next_cap;
  return XAIR_OK;
}

static xair_status grow_worklist(xair_cfg_builder *builder) {
  uint32_t *next;
  size_t next_cap =
      builder->worklist_cap == 0 ? 64u : builder->worklist_cap * 2u;

  if (next_cap < builder->worklist_cap) {
    return XAIR_ERR_RANGE;
  }
  next = (uint32_t *)realloc(builder->worklist,
                             next_cap * sizeof(*builder->worklist));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->worklist = next;
  builder->worklist_cap = next_cap;
  return XAIR_OK;
}

static xair_status grow_intervals(xair_cfg_builder *builder) {
  xair_cfg_interval *next;
  size_t next_cap =
      builder->interval_cap == 0 ? 64u : builder->interval_cap * 2u;

  if (next_cap < builder->interval_cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next = (xair_cfg_interval *)realloc(builder->intervals,
                                      next_cap * sizeof(*builder->intervals));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->intervals = next;
  builder->interval_cap = next_cap;
  return XAIR_OK;
}

static xair_status grow_interval_links(xair_cfg_builder *builder) {
  xair_cfg_interval_link *next;
  size_t next_cap =
      builder->interval_link_cap == 0 ? 128u : builder->interval_link_cap * 2u;

  if (next_cap < builder->interval_link_cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next = (xair_cfg_interval_link *)realloc(
      builder->interval_links, next_cap * sizeof(*builder->interval_links));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->interval_links = next;
  builder->interval_link_cap = next_cap;
  return XAIR_OK;
}

static xair_status grow_reserved_ranges(xair_cfg_builder *builder) {
  xair_cfg_reserved_range *next;
  size_t next_cap =
      builder->reserved_cap == 0 ? 32u : builder->reserved_cap * 2u;

  if (next_cap < builder->reserved_cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next = (xair_cfg_reserved_range *)realloc(
      builder->reserved_ranges, next_cap * sizeof(*builder->reserved_ranges));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->reserved_ranges = next;
  builder->reserved_cap = next_cap;
  return XAIR_OK;
}

static xair_status grow_roots(xair_cfg_builder *builder) {
  uint64_t *next;
  uint32_t *next_flags;
  size_t next_cap = builder->root_cap == 0 ? 32u : builder->root_cap * 2u;

  if (next_cap < builder->root_cap || next_cap > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  next =
      (uint64_t *)realloc(builder->roots, next_cap * sizeof(*builder->roots));
  if (next == NULL) {
    return XAIR_ERR_OOM;
  }
  next_flags = (uint32_t *)realloc(builder->root_flags,
                                   next_cap * sizeof(*builder->root_flags));
  if (next_flags == NULL) {
    builder->roots = next;
    return XAIR_ERR_OOM;
  }
  builder->roots = next;
  builder->root_flags = next_flags;
  builder->root_cap = next_cap;
  return XAIR_OK;
}

static xair_status start_map_rehash(xair_cfg_builder *builder,
                                    size_t requested_cap) {
  xair_cfg_start_entry *old_entries = builder->start_map;
  size_t old_cap = builder->start_map_cap;
  size_t next_cap = next_pow2(requested_cap);
  size_t i;

  if (next_cap == 0) {
    return XAIR_ERR_RANGE;
  }
  builder->start_map =
      (xair_cfg_start_entry *)calloc(next_cap, sizeof(*builder->start_map));
  if (builder->start_map == NULL) {
    builder->start_map = old_entries;
    return XAIR_ERR_OOM;
  }
  builder->start_map_cap = next_cap;
  builder->start_map_count = 0;
  for (i = 0; i < old_cap; ++i) {
    if (old_entries[i].used) {
      uint64_t key = old_entries[i].key;
      size_t mask = builder->start_map_cap - 1u;
      size_t pos = (size_t)hash_u64(key) & mask;

      while (builder->start_map[pos].used) {
        pos = (pos + 1u) & mask;
      }
      builder->start_map[pos] = old_entries[i];
      ++builder->start_map_count;
    }
  }
  free(old_entries);
  return XAIR_OK;
}

static xair_status root_map_rehash(xair_cfg_builder *builder,
                                   size_t requested_cap) {
  xair_cfg_start_entry *old_entries = builder->root_map;
  size_t old_cap = builder->root_map_cap;
  size_t next_cap = next_pow2(requested_cap);
  size_t i;

  if (next_cap == 0) {
    return XAIR_ERR_RANGE;
  }
  builder->root_map =
      (xair_cfg_start_entry *)calloc(next_cap, sizeof(*builder->root_map));
  if (builder->root_map == NULL) {
    builder->root_map = old_entries;
    return XAIR_ERR_OOM;
  }
  builder->root_map_cap = next_cap;
  builder->root_map_count = 0;
  for (i = 0; i < old_cap; ++i) {
    if (old_entries[i].used) {
      uint64_t key = old_entries[i].key;
      size_t mask = builder->root_map_cap - 1u;
      size_t pos = (size_t)hash_u64(key) & mask;

      while (builder->root_map[pos].used) {
        pos = (pos + 1u) & mask;
      }
      builder->root_map[pos] = old_entries[i];
      ++builder->root_map_count;
    }
  }
  free(old_entries);
  return XAIR_OK;
}

static xair_status interval_map_rehash(xair_cfg_builder *builder,
                                       size_t requested_cap) {
  xair_cfg_interval_bucket *old_entries = builder->interval_map;
  size_t old_cap = builder->interval_map_cap;
  size_t next_cap = next_pow2(requested_cap);
  size_t i;

  if (next_cap == 0) {
    return XAIR_ERR_RANGE;
  }
  builder->interval_map = (xair_cfg_interval_bucket *)calloc(
      next_cap, sizeof(*builder->interval_map));
  if (builder->interval_map == NULL) {
    builder->interval_map = old_entries;
    return XAIR_ERR_OOM;
  }
  builder->interval_map_cap = next_cap;
  builder->interval_map_count = 0;
  for (i = 0; i < old_cap; ++i) {
    if (old_entries[i].used) {
      uint64_t key = old_entries[i].key;
      size_t mask = builder->interval_map_cap - 1u;
      size_t pos = (size_t)hash_u64(key) & mask;

      while (builder->interval_map[pos].used) {
        pos = (pos + 1u) & mask;
      }
      builder->interval_map[pos] = old_entries[i];
      ++builder->interval_map_count;
    }
  }
  free(old_entries);
  return XAIR_OK;
}

static int edge_matches_key(const xair_cfg_builder *builder,
                            xair_cfg_edge_id edge_id, xair_cfg_node_id src,
                            xair_cfg_node_id dst, xair_cfg_edge_kind kind,
                            uint64_t raw_target) {
  const xair_cfg_mut_edge *mut_edge;
  const xair_cfg_edge *edge;

  if ((size_t)edge_id >= builder->edge_count) {
    return 0;
  }
  mut_edge = &builder->edges[edge_id];
  if (!mut_edge->active) {
    return 0;
  }
  edge = &mut_edge->edge;
  return edge->src == src && edge->dst == dst && edge->kind == kind &&
         edge->raw_target == raw_target;
}

static void edge_map_insert_no_grow(xair_cfg_builder *builder,
                                    xair_cfg_edge_id edge_id) {
  const xair_cfg_edge *edge = &builder->edges[edge_id].edge;
  uint64_t hash =
      hash_edge_key(edge->src, edge->dst, edge->kind, edge->raw_target);
  size_t mask = builder->edge_map_cap - 1u;
  size_t pos = (size_t)hash & mask;

  while (builder->edge_map[pos].used) {
    pos = (pos + 1u) & mask;
  }
  builder->edge_map[pos].used = 1;
  builder->edge_map[pos].hash = hash;
  builder->edge_map[pos].edge = edge_id;
  ++builder->edge_map_count;
}

static xair_status edge_map_rehash(xair_cfg_builder *builder,
                                   size_t requested_cap) {
  xair_cfg_edge_entry *old_entries = builder->edge_map;
  size_t next_cap = next_pow2(requested_cap);
  size_t i;

  if (next_cap == 0) {
    return XAIR_ERR_RANGE;
  }
  builder->edge_map =
      (xair_cfg_edge_entry *)calloc(next_cap, sizeof(*builder->edge_map));
  if (builder->edge_map == NULL) {
    builder->edge_map = old_entries;
    return XAIR_ERR_OOM;
  }
  builder->edge_map_cap = next_cap;
  builder->edge_map_count = 0;
  for (i = 0; i < builder->edge_count; ++i) {
    if (builder->edges[i].active) {
      edge_map_insert_no_grow(builder, (xair_cfg_edge_id)i);
    }
  }
  free(old_entries);
  return XAIR_OK;
}

static xair_status edge_map_reserve(xair_cfg_builder *builder) {
  if (builder->edge_count >= (size_t)XAIR_CFG_INVALID_ID) {
    return XAIR_ERR_RANGE;
  }
  if (builder->edge_map_cap == 0 ||
      builder->edge_map_count + 1u > (builder->edge_map_cap / 10u) * 7u) {
    size_t requested_cap;

    if (builder->edge_map_cap != 0 && builder->edge_map_cap > SIZE_MAX / 2u) {
      return XAIR_ERR_RANGE;
    }
    requested_cap =
        builder->edge_map_cap == 0 ? 128u : builder->edge_map_cap * 2u;
    return edge_map_rehash(builder, requested_cap);
  }
  return XAIR_OK;
}

static xair_status start_map_put(xair_cfg_builder *builder, uint64_t va,
                                 xair_cfg_node_id node) {
  size_t mask;
  size_t pos;

  if (builder->start_map_cap == 0 ||
      (builder->start_map_count + 1u) * 10u >= builder->start_map_cap * 7u) {
    xair_status status = start_map_rehash(
        builder,
        builder->start_map_cap == 0 ? 64u : builder->start_map_cap * 2u);

    if (status != XAIR_OK) {
      return status;
    }
  }
  mask = builder->start_map_cap - 1u;
  pos = (size_t)hash_u64(va) & mask;
  while (builder->start_map[pos].used) {
    if (builder->start_map[pos].key == va) {
      builder->start_map[pos].value = node;
      return XAIR_OK;
    }
    pos = (pos + 1u) & mask;
  }
  builder->start_map[pos].key = va;
  builder->start_map[pos].value = node;
  builder->start_map[pos].used = 1;
  ++builder->start_map_count;
  return XAIR_OK;
}

static xair_status root_map_put(xair_cfg_builder *builder, uint64_t va,
                                uint32_t index) {
  size_t mask;
  size_t pos;

  if (builder->root_map_cap == 0 ||
      (builder->root_map_count + 1u) * 10u >= builder->root_map_cap * 7u) {
    xair_status status = root_map_rehash(
        builder, builder->root_map_cap == 0 ? 64u : builder->root_map_cap * 2u);

    if (status != XAIR_OK) {
      return status;
    }
  }
  mask = builder->root_map_cap - 1u;
  pos = (size_t)hash_u64(va) & mask;
  while (builder->root_map[pos].used) {
    if (builder->root_map[pos].key == va) {
      builder->root_map[pos].value = index;
      return XAIR_OK;
    }
    pos = (pos + 1u) & mask;
  }
  builder->root_map[pos].used = 1;
  builder->root_map[pos].key = va;
  builder->root_map[pos].value = index;
  ++builder->root_map_count;
  return XAIR_OK;
}

static xair_status interval_bucket_head(xair_cfg_builder *builder,
                                        uint64_t page, int create,
                                        uint32_t **out_head) {
  size_t mask;
  size_t pos;

  *out_head = NULL;
  if (!create && builder->interval_map_cap == 0) {
    return XAIR_OK;
  }
  if (builder->interval_map_cap == 0 ||
      (create && (builder->interval_map_count + 1u) * 10u >=
                     builder->interval_map_cap * 7u)) {
    xair_status status = interval_map_rehash(
        builder,
        builder->interval_map_cap == 0 ? 64u : builder->interval_map_cap * 2u);

    if (status != XAIR_OK) {
      return status;
    }
  }
  if (builder->interval_map_cap == 0) {
    return XAIR_OK;
  }
  mask = builder->interval_map_cap - 1u;
  pos = (size_t)hash_u64(page) & mask;
  while (builder->interval_map[pos].used) {
    if (builder->interval_map[pos].key == page) {
      *out_head = &builder->interval_map[pos].head;
      return XAIR_OK;
    }
    pos = (pos + 1u) & mask;
  }
  if (!create) {
    return XAIR_OK;
  }
  builder->interval_map[pos].used = 1;
  builder->interval_map[pos].key = page;
  builder->interval_map[pos].head = XAIR_CFG_INVALID_INTERVAL;
  ++builder->interval_map_count;
  *out_head = &builder->interval_map[pos].head;
  return XAIR_OK;
}

static xair_cfg_node_id start_map_get(const xair_cfg_builder *builder,
                                      uint64_t va) {
  size_t mask;
  size_t pos;

  if (builder->start_map_cap == 0) {
    return XAIR_CFG_INVALID_ID;
  }
  mask = builder->start_map_cap - 1u;
  pos = (size_t)hash_u64(va) & mask;
  while (builder->start_map[pos].used) {
    if (builder->start_map[pos].key == va) {
      return builder->start_map[pos].value;
    }
    pos = (pos + 1u) & mask;
  }
  return XAIR_CFG_INVALID_ID;
}

static size_t root_list_find(const xair_cfg_builder *builder, uint64_t va) {
  size_t mask;
  size_t pos;

  if (builder->root_map_cap == 0) {
    return SIZE_MAX;
  }
  mask = builder->root_map_cap - 1u;
  pos = (size_t)hash_u64(va) & mask;
  while (builder->root_map[pos].used) {
    if (builder->root_map[pos].key == va) {
      return builder->root_map[pos].value;
    }
    pos = (pos + 1u) & mask;
  }
  return SIZE_MAX;
}

static xair_status append_root_record(xair_cfg_builder *builder, uint64_t va,
                                      uint32_t root_flag) {
  xair_status status;

  if (builder->root_count >= builder->options.max_roots) {
    builder->limited = 1;
    builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
    if (builder->limited_skipped_items != UINT64_MAX)
      ++builder->limited_skipped_items;
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  if (builder->root_count > (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  if (builder->root_count == builder->root_cap) {
    status = grow_roots(builder);

    if (status != XAIR_OK) {
      return status;
    }
  }
  builder->roots[builder->root_count] = va;
  builder->root_flags[builder->root_count] = root_flag;
  status = root_map_put(builder, va, (uint32_t)builder->root_count);
  if (status != XAIR_OK) {
    return status;
  }
  ++builder->root_count;
  ++builder->stats.roots_added;
  return XAIR_OK;
}

static xair_cfg_node_id
interval_find_containing(const xair_cfg_builder *builder, uint64_t va) {
  uint64_t page = va >> XAIR_CFG_INTERVAL_PAGE_SHIFT;
  size_t mask;
  size_t pos;
  uint32_t link;

  if (builder->interval_map_cap == 0) {
    return XAIR_CFG_INVALID_ID;
  }
  mask = builder->interval_map_cap - 1u;
  pos = (size_t)hash_u64(page) & mask;
  while (builder->interval_map[pos].used) {
    if (builder->interval_map[pos].key == page) {
      link = builder->interval_map[pos].head;
      while (link != XAIR_CFG_INVALID_INTERVAL) {
        const xair_cfg_interval_link *link_entry;
        const xair_cfg_interval *interval;

        if (link >= builder->interval_link_count) {
          return XAIR_CFG_INVALID_ID;
        }
        link_entry = &builder->interval_links[link];
        if (link_entry->interval < builder->interval_count) {
          interval = &builder->intervals[link_entry->interval];
          if (interval->node != XAIR_CFG_INVALID_ID && interval->start <= va &&
              va < interval->end) {
            return interval->node;
          }
        }
        link = link_entry->next;
      }
      return XAIR_CFG_INVALID_ID;
    }
    pos = (pos + 1u) & mask;
  }
  return XAIR_CFG_INVALID_ID;
}

static xair_cfg_node_id start_map_find_between(const xair_cfg_builder *builder,
                                               uint64_t start, uint64_t end) {
  uint64_t candidate;

  if (end <= start || start == UINT64_MAX) {
    return XAIR_CFG_INVALID_ID;
  }
  candidate = start + 1u;
  while (candidate < end) {
    xair_cfg_node_id node = start_map_get(builder, candidate);

    if (node != XAIR_CFG_INVALID_ID) {
      return node;
    }
    ++candidate;
  }
  return XAIR_CFG_INVALID_ID;
}

static void remove_interval_for_node(xair_cfg_builder *builder,
                                     xair_cfg_node_id node) {
  uint32_t interval_id;

  if (node >= builder->node_cap || builder->node_interval == NULL) {
    return;
  }
  interval_id = builder->node_interval[node];
  if (interval_id < builder->interval_count &&
      builder->intervals[interval_id].node == node) {
    builder->intervals[interval_id].node = XAIR_CFG_INVALID_ID;
  }
  builder->node_interval[node] = XAIR_CFG_INVALID_INTERVAL;
}

static xair_status add_interval_page_link(xair_cfg_builder *builder,
                                          uint64_t page, uint32_t interval_id) {
  uint32_t *head;
  uint32_t link_id;
  xair_status status;

  status = interval_bucket_head(builder, page, 1, &head);
  if (status != XAIR_OK) {
    return status;
  }
  if (head == NULL) {
    return XAIR_ERR_OOM;
  }
  if (builder->interval_link_count == builder->interval_link_cap) {
    status = grow_interval_links(builder);
    if (status != XAIR_OK) {
      return status;
    }
  }
  if (builder->interval_link_count >= (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  link_id = (uint32_t)builder->interval_link_count++;
  builder->interval_links[link_id].interval = interval_id;
  builder->interval_links[link_id].next = *head;
  *head = link_id;
  return XAIR_OK;
}

static xair_status index_interval_pages(xair_cfg_builder *builder,
                                        uint32_t interval_id, uint64_t start,
                                        uint64_t end) {
  uint64_t page = start >> XAIR_CFG_INTERVAL_PAGE_SHIFT;
  uint64_t last_page = (end - 1u) >> XAIR_CFG_INTERVAL_PAGE_SHIFT;

  for (;;) {
    xair_status status = add_interval_page_link(builder, page, interval_id);

    if (status != XAIR_OK) {
      return status;
    }
    if (page == last_page) {
      return XAIR_OK;
    }
    if (page == UINT64_MAX) {
      return XAIR_ERR_RANGE;
    }
    ++page;
  }
}

static xair_status set_interval(xair_cfg_builder *builder,
                                xair_cfg_node_id node, uint64_t start,
                                uint64_t end) {
  uint32_t interval_id;

  remove_interval_for_node(builder, node);
  if (end <= start) {
    return XAIR_OK;
  }
  if (builder->interval_count == builder->interval_cap) {
    xair_status status = grow_intervals(builder);

    if (status != XAIR_OK) {
      return status;
    }
  }
  if (builder->interval_count >= (size_t)UINT32_MAX) {
    return XAIR_ERR_RANGE;
  }
  interval_id = (uint32_t)builder->interval_count++;
  builder->intervals[interval_id].start = start;
  builder->intervals[interval_id].end = end;
  builder->intervals[interval_id].node = node;
  if (node < builder->node_cap && builder->node_interval != NULL) {
    builder->node_interval[node] = interval_id;
  }
  return index_interval_pages(builder, interval_id, start, end);
}

static int node_has_interval(const xair_cfg_node *node) {
  return (node->flags & XAIR_CFG_NODE_EXTERNAL) == 0 && node->start < node->end;
}

static int compare_intervals_by_start(const void *lhs, const void *rhs) {
  const xair_cfg_interval *left = (const xair_cfg_interval *)lhs;
  const xair_cfg_interval *right = (const xair_cfg_interval *)rhs;

  if (left->start < right->start) {
    return -1;
  }
  if (left->start > right->start) {
    return 1;
  }
  if (left->end < right->end) {
    return -1;
  }
  if (left->end > right->end) {
    return 1;
  }
  if (left->node < right->node) {
    return -1;
  }
  if (left->node > right->node) {
    return 1;
  }
  return 0;
}

xair_status xair_cfg_reserve_data_range(xair_cfg_builder *builder,
                                        uint64_t start, uint64_t size) {
  uint64_t end;
  size_t pos = 0;

  if (builder == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  if (size == 0 || size > UINT64_MAX - start) {
    return XAIR_ERR_RANGE;
  }
  end = start + size;
  while (pos < builder->reserved_count &&
         builder->reserved_ranges[pos].end < start) {
    ++pos;
  }
  if (pos < builder->reserved_count &&
      builder->reserved_ranges[pos].start <= end) {
    size_t remove_at = pos + 1u;

    if (builder->reserved_ranges[pos].start > start) {
      builder->reserved_ranges[pos].start = start;
    }
    if (builder->reserved_ranges[pos].end < end) {
      builder->reserved_ranges[pos].end = end;
    }
    while (remove_at < builder->reserved_count &&
           builder->reserved_ranges[remove_at].start <=
               builder->reserved_ranges[pos].end) {
      if (builder->reserved_ranges[pos].end <
          builder->reserved_ranges[remove_at].end) {
        builder->reserved_ranges[pos].end =
            builder->reserved_ranges[remove_at].end;
      }
      ++remove_at;
    }
    if (remove_at != pos + 1u) {
      memmove(&builder->reserved_ranges[pos + 1u],
              &builder->reserved_ranges[remove_at],
              (builder->reserved_count - remove_at) *
                  sizeof(*builder->reserved_ranges));
      builder->reserved_count -= remove_at - (pos + 1u);
    }
    return XAIR_OK;
  }
  if (builder->reserved_count == builder->reserved_cap) {
    xair_status status = grow_reserved_ranges(builder);

    if (status != XAIR_OK) {
      return status;
    }
  }
  memmove(&builder->reserved_ranges[pos + 1u], &builder->reserved_ranges[pos],
          (builder->reserved_count - pos) * sizeof(*builder->reserved_ranges));
  builder->reserved_ranges[pos].start = start;
  builder->reserved_ranges[pos].end = end;
  ++builder->reserved_count;
  return XAIR_OK;
}

int xair_cfg_reserved_range_containing(const xair_cfg_builder *builder,
                                       uint64_t va, uint64_t *out_end) {
  size_t lo;
  size_t hi;

  if (builder == NULL) {
    return 0;
  }
  lo = 0;
  hi = builder->reserved_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2u;
    const xair_cfg_reserved_range *range = &builder->reserved_ranges[mid];

    if (va < range->start) {
      hi = mid;
    } else if (va >= range->end) {
      lo = mid + 1u;
    } else {
      if (out_end != NULL) {
        *out_end = range->end;
      }
      return 1;
    }
  }
  return 0;
}

static xair_status push_node(xair_cfg_builder *builder, xair_cfg_node_id node) {
  if (builder->worklist_count == builder->worklist_cap) {
    xair_status status = grow_worklist(builder);

    if (status != XAIR_OK) {
      return status;
    }
  }
  builder->worklist[builder->worklist_count++] = node;
  return XAIR_OK;
}

static xair_status create_node(xair_cfg_builder *builder, uint64_t va,
                               xair_cfg_node_id *out_node) {
  xair_cfg_node_id id;
  xair_cfg_node *node;
  xair_status status;

  if (builder->options.analysis.max_blocks != 0 &&
      builder->node_count >= builder->options.analysis.max_blocks) {
    builder->limited = 1;
    builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
    if (builder->limited_skipped_items != UINT64_MAX)
      ++builder->limited_skipped_items;
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  if (builder->node_count >= builder->options.max_blocks) {
    builder->limited = 1;
    builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
    if (builder->limited_skipped_items != UINT64_MAX)
      ++builder->limited_skipped_items;
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  if (builder->node_count >= (size_t)XAIR_CFG_INVALID_ID) {
    return XAIR_ERR_RANGE;
  }
  if (builder->node_count == builder->node_cap) {
    status = grow_nodes(builder);
    if (status != XAIR_OK) {
      return status;
    }
  }
  id = (xair_cfg_node_id)builder->node_count++;
  node = &builder->nodes[id];
  memset(node, 0, sizeof(*node));
  node->start = va;
  node->end = va;
  node->ir_block = XAIR_INVALID_ID;
  status = start_map_put(builder, va, id);
  if (status != XAIR_OK) {
    return status;
  }
  ++builder->stats.blocks_created;
  *out_node = id;
  return XAIR_OK;
}

static xair_status add_edge(xair_cfg_builder *builder, xair_cfg_node_id src,
                            xair_cfg_node_id dst, xair_cfg_edge_kind kind,
                            uint64_t raw_target);

static int edge_is_indirect_flow_kind(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_INDIRECT_JUMP || kind == XAIR_EDGE_INDIRECT_CALL;
}

static int builder_has_indirect_edges(const xair_cfg_builder *builder) {
  size_t i;

  for (i = 0; i < builder->edge_count; ++i) {
    if (builder->edges[i].active &&
        edge_is_indirect_flow_kind(builder->edges[i].edge.kind)) {
      return 1;
    }
  }
  return 0;
}

static int builder_has_edge(const xair_cfg_builder *builder,
                            xair_cfg_node_id src, xair_cfg_node_id dst,
                            xair_cfg_edge_kind kind, uint64_t raw_target) {
  uint64_t hash;
  size_t mask;
  size_t pos;

  if (builder->edge_map_cap == 0) {
    return 0;
  }
  hash = hash_edge_key(src, dst, kind, raw_target);
  mask = builder->edge_map_cap - 1u;
  pos = (size_t)hash & mask;
  while (builder->edge_map[pos].used) {
    if (builder->edge_map[pos].hash == hash &&
        edge_matches_key(builder, builder->edge_map[pos].edge, src, dst, kind,
                         raw_target)) {
      return 1;
    }
    pos = (pos + 1u) & mask;
  }
  return 0;
}

static xair_status add_edge_internal(xair_cfg_builder *builder,
                                     xair_cfg_node_id src, xair_cfg_node_id dst,
                                     xair_cfg_edge_kind kind,
                                     uint64_t raw_target,
                                     xair_edge_confidence confidence) {
  xair_cfg_mut_edge *edge;
  xair_cfg_edge_id edge_id;
  xair_status status;

  if (builder->options.analysis.max_edges != 0 &&
      builder->edge_count >= builder->options.analysis.max_edges)
    return XAIR_ERR_RESOURCE_LIMIT;
  status = edge_map_reserve(builder);
  if (status != XAIR_OK) {
    return status;
  }
  if (builder->edge_count == builder->edge_cap) {
    status = grow_edges(builder);
    if (status != XAIR_OK) {
      return status;
    }
  }
  edge_id = (xair_cfg_edge_id)builder->edge_count;
  edge = &builder->edges[builder->edge_count++];
  memset(edge, 0, sizeof(*edge));
  edge->active = 1;
  edge->edge.src = src;
  edge->edge.dst = dst;
  edge->edge.kind = kind;
  edge->edge.confidence = confidence;
  edge->edge.condition = XAIR_INVALID_ID;
  edge->edge.target_expr = XAIR_INVALID_ID;
  edge->edge.raw_target = raw_target;
  ++builder->stats.edges_created;
  if (edge_is_indirect_flow_kind(kind)) {
    ++builder->stats.indirect_edges;
    ++builder->stats.unresolved_edges;
  } else if (kind != XAIR_EDGE_RETURN && kind != XAIR_EDGE_EXTERNAL &&
             kind != XAIR_EDGE_EXCEPTION && kind != XAIR_EDGE_UNRESOLVED) {
    ++builder->stats.direct_edges;
  }
  edge_map_insert_no_grow(builder, edge_id);
  return XAIR_OK;
}

static xair_status add_edge(xair_cfg_builder *builder, xair_cfg_node_id src,
                            xair_cfg_node_id dst, xair_cfg_edge_kind kind,
                            uint64_t raw_target) {
  return add_edge_internal(builder, src, dst, kind, raw_target,
                           XAIR_EDGE_EXACT);
}

static void disable_edges_from(xair_cfg_builder *builder,
                               xair_cfg_node_id src) {
  size_t i;

  for (i = 0; i < builder->edge_count; ++i) {
    if (builder->edges[i].active && builder->edges[i].edge.src == src) {
      builder->edges[i].active = 0;
    }
  }
}

static xair_status split_block_at(xair_cfg_builder *builder,
                                  xair_cfg_node_id old_id, uint64_t split_va,
                                  xair_cfg_node_id *out_node) {
  xair_cfg_node *old_node = &builder->nodes[old_id];
  xair_cfg_node_id new_id;
  uint64_t old_end;
  xair_status status;

  if (!(old_node->start < split_va && split_va < old_node->end)) {
    return XAIR_ERR_BAD_ARG;
  }
  old_end = old_node->end;
  status = create_node(builder, split_va, &new_id);
  if (status != XAIR_OK) {
    return status;
  }
  old_node = &builder->nodes[old_id];
  builder->nodes[new_id].end = old_end;
  builder->nodes[new_id].flags = XAIR_CFG_NODE_RESERVED_RANGE;
  old_node->end = split_va;
  old_node->instruction_count = 0;
  old_node->flags = (uint16_t)(
      old_node->flags & (uint16_t)(UINT16_MAX ^ XAIR_CFG_NODE_DISCOVERED));
  old_node->flags = (uint16_t)(
      old_node->flags & (uint16_t)(UINT16_MAX ^ XAIR_CFG_NODE_UNSUPPORTED));
  status = set_interval(builder, old_id, old_node->start, old_node->end);
  if (status != XAIR_OK) {
    return status;
  }
  status = set_interval(builder, new_id, builder->nodes[new_id].start,
                        builder->nodes[new_id].end);
  if (status != XAIR_OK) {
    return status;
  }
  disable_edges_from(builder, old_id);
  status = push_node(builder, old_id);
  if (status != XAIR_OK) {
    return status;
  }
  status = push_node(builder, new_id);
  if (status != XAIR_OK) {
    return status;
  }
  ++builder->stats.blocks_split;
  *out_node = new_id;
  return XAIR_OK;
}

static xair_status ensure_node_for_target(xair_cfg_builder *builder,
                                          uint64_t va,
                                          xair_cfg_node_id *out_node) {
  xair_cfg_node_id id = start_map_get(builder, va);

  if (id != XAIR_CFG_INVALID_ID) {
    *out_node = id;
    return XAIR_OK;
  }
  id = interval_find_containing(builder, va);
  if (id != XAIR_CFG_INVALID_ID && builder->nodes[id].start < va &&
      va < builder->nodes[id].end) {
    return split_block_at(builder, id, va, out_node);
  }
  return create_node(builder, va, out_node);
}

static int is_executable_va(const xair_cfg_builder *builder, uint64_t va) {
  return xair_binary_view_find_segment(builder->binary, va,
                                       XAIR_BINARY_PERM_EXEC) != NULL;
}

static int target_is_noreturn(const xair_cfg_builder *builder, uint64_t va) {
  size_t i;
  for (i = 0; i < builder->binary->symbol_count; ++i) {
    const xair_binary_symbol *symbol = &builder->binary->symbols[i];
    if (symbol->va == va && (symbol->flags & XAIR_BINARY_SYMBOL_NO_RETURN) != 0)
      return 1;
  }
  return 0;
}

static xair_status finish_node_interval(xair_cfg_builder *builder,
                                        xair_cfg_node_id node_id, uint64_t end,
                                        uint32_t instruction_count) {
  xair_cfg_node *node = &builder->nodes[node_id];

  node->end = end;
  node->instruction_count = instruction_count;
  node->flags = (uint16_t)(
      node->flags & (uint16_t)(UINT16_MAX ^ XAIR_CFG_NODE_RESERVED_RANGE));
  node->flags |= XAIR_CFG_NODE_DISCOVERED;
  return set_interval(builder, node_id, node->start, node->end);
}

static int target_splits_decoded_prefix(const xair_cfg_node *node,
                                        uint64_t target, uint64_t decoded_end) {
  return node->start < target && target < decoded_end;
}

static xair_status restart_node_split_at(xair_cfg_builder *builder,
                                         xair_cfg_node_id node_id,
                                         uint64_t split_va,
                                         uint64_t decoded_end) {
  xair_cfg_node *node = &builder->nodes[node_id];
  xair_cfg_node_id ignored;
  xair_status status;

  node->end = decoded_end;
  status = set_interval(builder, node_id, node->start, node->end);
  if (status != XAIR_OK) {
    return status;
  }
  return split_block_at(builder, node_id, split_va, &ignored);
}

static xair_status add_target_edge(xair_cfg_builder *builder,
                                   xair_cfg_node_id src, uint64_t target,
                                   xair_cfg_edge_kind kind) {
  xair_cfg_node_id dst;
  xair_status status;

  status = ensure_node_for_target(builder, target, &dst);
  if (status != XAIR_OK) {
    return status;
  }
  status = add_edge(builder, src, dst, kind, target);
  if (status != XAIR_OK) {
    return status;
  }
  return push_node(builder, dst);
}

static xair_status degrade_partial_transfer_at_limit(
    xair_cfg_builder *builder, xair_cfg_node_id node_id, xair_status status) {
  xair_cfg_node *node;
  if (status != XAIR_ERR_RESOURCE_LIMIT || node_id >= builder->node_count)
    return status;
  node = &builder->nodes[node_id];
  disable_edges_from(builder, node_id);
  if ((node->flags & XAIR_CFG_NODE_UNSUPPORTED) == 0) {
    node->flags |= XAIR_CFG_NODE_UNSUPPORTED;
    ++builder->stats.unsupported_blocks;
  }
  return status;
}

xair_status xair_cfg_add_root_kind(xair_cfg_builder *builder, uint64_t va,
                                   uint32_t root_flag) {
  xair_cfg_node_id node;
  xair_status status;
  size_t existing;

  existing = root_list_find(builder, va);
  if (existing != SIZE_MAX) {
    builder->root_flags[existing] |= root_flag;
    ++builder->stats.root_duplicates;
    return XAIR_OK;
  }
  if (builder->root_count >= builder->options.max_roots) {
    builder->limited = 1;
    builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
    if (builder->limited_skipped_items != UINT64_MAX)
      ++builder->limited_skipped_items;
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  status = ensure_node_for_target(builder, va, &node);
  if (status != XAIR_OK) {
    return status;
  }
  status = append_root_record(builder, va, root_flag);
  if (status != XAIR_OK) {
    return status;
  }
  if ((root_flag & XAIR_CFG_BUILD_ROOT_ENTRY) != 0) {
    ++builder->stats.root_entry;
  } else if ((root_flag & XAIR_CFG_BUILD_ROOT_EXEC_SEGMENTS) != 0) {
    ++builder->stats.root_exec_segment;
  } else if ((root_flag & XAIR_CFG_BUILD_ROOT_DIRECT_CALLS) != 0) {
    ++builder->stats.root_direct_call;
  } else if ((root_flag & XAIR_CFG_BUILD_ROOT_METADATA) != 0) {
    ++builder->stats.root_metadata;
  } else if ((root_flag & XAIR_CFG_BUILD_ROOT_PROLOGUES) != 0) {
    ++builder->stats.root_prologue;
  } else if ((root_flag & XAIR_CFG_BUILD_ROOT_IMPORT_STUBS) != 0) {
    ++builder->stats.root_import_stub;
  } else {
    ++builder->stats.root_manual;
  }
  return push_node(builder, node);
}

static xair_status process_node(xair_cfg_builder *builder,
                                xair_cfg_node_id node_id) {
  xair_cfg_node *node;
  uint64_t pc;
  uint32_t decoded_bytes = 0;
  uint32_t decoded_instructions = 0;
  uint32_t max_block_bytes;
  xair_status status;

  if (node_id >= builder->node_count) {
    return XAIR_ERR_RANGE;
  }
  node = &builder->nodes[node_id];
  if ((node->flags & XAIR_CFG_NODE_DISCOVERED) != 0) {
    return XAIR_OK;
  }
  if (!is_executable_va(builder, node->start)) {
    node->flags |= XAIR_CFG_NODE_DISCOVERED | XAIR_CFG_NODE_EXTERNAL;
    return XAIR_OK;
  }
  remove_interval_for_node(builder, node_id);
  pc = node->start;
  max_block_bytes = builder->options.max_block_bytes == 0
                        ? 64u
                        : builder->options.max_block_bytes;

  while (decoded_bytes < max_block_bytes) {
    xair_cfg_node_id boundary;
    xair_cfg_decoded_inst inst;

    if (pc != node->start) {
      boundary = start_map_get(builder, pc);
      if (boundary != XAIR_CFG_INVALID_ID && boundary != node_id) {
        status =
            finish_node_interval(builder, node_id, pc, decoded_instructions);
        if (status != XAIR_OK) {
          return status;
        }
        status =
            add_edge(builder, node_id, boundary, XAIR_EDGE_FALLTHROUGH, pc);
        if (status != XAIR_OK) {
          return status;
        }
        return push_node(builder, boundary);
      }
    }
    status =
        xair_cfg_decoder_decode(&builder->decoder, builder->binary, pc, &inst);
    if (status != XAIR_OK) {
      node->flags |= XAIR_CFG_NODE_UNSUPPORTED;
      ++builder->stats.unsupported_blocks;
      return finish_node_interval(builder, node_id,
                                  pc == node->start ? node->start + 1u : pc,
                                  decoded_instructions);
    }
    if (inst.length == 0 || inst.length > UINT32_MAX - decoded_bytes) {
      return XAIR_ERR_RANGE;
    }
    boundary = start_map_find_between(builder, pc, inst.fallthrough);
    if (boundary != XAIR_CFG_INVALID_ID && boundary != node_id) {
      node->flags |= XAIR_CFG_NODE_UNSUPPORTED;
      ++builder->stats.unsupported_blocks;
      return finish_node_interval(builder, node_id,
                                  builder->nodes[boundary].start,
                                  decoded_instructions);
    }
    decoded_bytes += (uint32_t)inst.length;
    ++decoded_instructions;
    ++builder->stats.instructions_decoded;
    builder->stats.bytes_decoded += inst.length;
    pc = inst.fallthrough;

    switch (inst.kind) {
    case XAIR_CFG_DECODE_NORMAL:
      break;
    case XAIR_CFG_DECODE_DIRECT_JUMP:
      if (target_splits_decoded_prefix(node, inst.target, inst.fallthrough)) {
        return restart_node_split_at(builder, node_id, inst.target,
                                     inst.fallthrough);
      }
      status = finish_node_interval(builder, node_id, inst.fallthrough,
                                    decoded_instructions);
      if (status != XAIR_OK) {
        return status;
      }
      return add_target_edge(builder, node_id, inst.target, XAIR_EDGE_JUMP);
    case XAIR_CFG_DECODE_DIRECT_CBRANCH:
      if (target_splits_decoded_prefix(node, inst.target, inst.fallthrough)) {
        return restart_node_split_at(builder, node_id, inst.target,
                                     inst.fallthrough);
      }
      status = finish_node_interval(builder, node_id, inst.fallthrough,
                                    decoded_instructions);
      if (status != XAIR_OK) {
        return status;
      }
      status = add_target_edge(builder, node_id, inst.target,
                               XAIR_EDGE_CBRANCH_TRUE);
      if (status != XAIR_OK) {
        return status;
      }
      status = add_target_edge(builder, node_id, inst.fallthrough,
                               XAIR_EDGE_CBRANCH_FALSE);
      if (status != XAIR_OK)
        return degrade_partial_transfer_at_limit(builder, node_id, status);
      return XAIR_OK;
    case XAIR_CFG_DECODE_DIRECT_CALL:
      if (target_splits_decoded_prefix(node, inst.target, inst.fallthrough)) {
        return restart_node_split_at(builder, node_id, inst.target,
                                     inst.fallthrough);
      }
      status = finish_node_interval(builder, node_id, inst.fallthrough,
                                    decoded_instructions);
      if (status != XAIR_OK) {
        return status;
      }
      status = add_target_edge(builder, node_id, inst.target, XAIR_EDGE_CALL);
      if (status != XAIR_OK) {
        return status;
      }
      if (target_is_noreturn(builder, inst.target))
        return XAIR_OK;
      status = add_target_edge(builder, node_id, inst.fallthrough,
                               XAIR_EDGE_CALL_RETURN);
      if (status != XAIR_OK)
        return degrade_partial_transfer_at_limit(builder, node_id, status);
      return XAIR_OK;
    case XAIR_CFG_DECODE_RETURN:
      status = finish_node_interval(builder, node_id, inst.fallthrough,
                                    decoded_instructions);
      if (status != XAIR_OK) {
        return status;
      }
      return add_edge(builder, node_id, XAIR_CFG_INVALID_ID, XAIR_EDGE_RETURN,
                      0);
    case XAIR_CFG_DECODE_INDIRECT_JUMP:
      status = finish_node_interval(builder, node_id, inst.fallthrough,
                                    decoded_instructions);
      if (status != XAIR_OK) {
        return status;
      }
      return add_edge(builder, node_id, XAIR_CFG_INVALID_ID,
                      XAIR_EDGE_INDIRECT_JUMP, 0);
    case XAIR_CFG_DECODE_INDIRECT_CALL:
      status = finish_node_interval(builder, node_id, inst.fallthrough,
                                    decoded_instructions);
      if (status != XAIR_OK) {
        return status;
      }
      status = add_edge(builder, node_id, XAIR_CFG_INVALID_ID,
                        XAIR_EDGE_INDIRECT_CALL, 0);
      if (status != XAIR_OK) {
        return status;
      }
      return add_target_edge(builder, node_id, inst.fallthrough,
                             XAIR_EDGE_CALL_RETURN);
    case XAIR_CFG_DECODE_TRAP:
      status = finish_node_interval(builder, node_id, inst.fallthrough,
                                    decoded_instructions);
      if (status != XAIR_OK) {
        return status;
      }
      return add_edge(builder, node_id, XAIR_CFG_INVALID_ID,
                      XAIR_EDGE_EXCEPTION, inst.opcode);
    case XAIR_CFG_DECODE_UNSUPPORTED:
    default:
      /* The decoder still supplied a trustworthy length and fallthrough.
       * Preserve the block and let the semantic frontend emit an opaque
       * operation rather than turning an unknown operation into unknown
       * control flow. */
      node->flags |= XAIR_CFG_NODE_SEMANTIC_PARTIAL;
      node->semantic_coverage = XAIR_CFG_SEMANTICS_PARTIAL;
      node->incomplete_address = pc - inst.length;
      ++builder->stats.unsupported_blocks;
      break;
    }
  }
  status = finish_node_interval(builder, node_id, pc, decoded_instructions);
  if (status != XAIR_OK) {
    return status;
  }
  return add_target_edge(builder, node_id, pc, XAIR_EDGE_FALLTHROUGH);
}

static xair_status pack_graph(xair_cfg_builder *builder, xair_cfg **out_cfg) {
  xair_cfg *cfg;
  uint32_t *cursor;
  size_t active_edges = 0;
  size_t active_intervals = 0;
  size_t i;

  cfg = (xair_cfg *)calloc(1, sizeof(*cfg));
  if (cfg == NULL) {
    return XAIR_ERR_OOM;
  }
  cfg->node_count = builder->node_count;
  for (i = 0; i < builder->node_count; ++i) {
    if (node_has_interval(&builder->nodes[i])) {
      ++active_intervals;
    }
  }
  cfg->interval_count = active_intervals;
  cfg->nodes = (xair_cfg_node *)calloc(
      cfg->node_count == 0 ? 1u : cfg->node_count, sizeof(*cfg->nodes));
  cfg->intervals = (xair_cfg_interval *)calloc(
      cfg->interval_count == 0 ? 1u : cfg->interval_count,
      sizeof(*cfg->intervals));
  if (cfg->nodes == NULL || cfg->intervals == NULL) {
    xair_cfg_destroy(cfg);
    return XAIR_ERR_OOM;
  }
  memcpy(cfg->nodes, builder->nodes, cfg->node_count * sizeof(*cfg->nodes));
  active_intervals = 0;
  for (i = 0; i < builder->node_count; ++i) {
    if (node_has_interval(&builder->nodes[i])) {
      cfg->intervals[active_intervals].start = builder->nodes[i].start;
      cfg->intervals[active_intervals].end = builder->nodes[i].end;
      cfg->intervals[active_intervals].node = (xair_cfg_node_id)i;
      ++active_intervals;
    }
  }
  qsort(cfg->intervals, cfg->interval_count, sizeof(*cfg->intervals),
        compare_intervals_by_start);
  for (i = 0; i < cfg->node_count; ++i) {
    cfg->nodes[i].edge_offset = 0;
    cfg->nodes[i].edge_count = 0;
  }
  for (i = 0; i < builder->edge_count; ++i) {
    if (builder->edges[i].active) {
      xair_cfg_node_id src = builder->edges[i].edge.src;

      if (src >= cfg->node_count || cfg->nodes[src].edge_count == UINT16_MAX) {
        xair_cfg_destroy(cfg);
        return XAIR_ERR_RANGE;
      }
      ++cfg->nodes[src].edge_count;
      ++active_edges;
    }
  }
  cfg->edge_count = active_edges;
  cfg->edges = (xair_cfg_edge *)calloc(active_edges == 0 ? 1u : active_edges,
                                       sizeof(*cfg->edges));
  cursor = (uint32_t *)calloc(cfg->node_count == 0 ? 1u : cfg->node_count,
                              sizeof(*cursor));
  if (cfg->edges == NULL || cursor == NULL) {
    free(cursor);
    xair_cfg_destroy(cfg);
    return XAIR_ERR_OOM;
  }
  active_edges = 0;
  for (i = 0; i < cfg->node_count; ++i) {
    cfg->nodes[i].edge_offset = (uint32_t)active_edges;
    cursor[i] = cfg->nodes[i].edge_offset;
    active_edges += cfg->nodes[i].edge_count;
  }
  for (i = 0; i < builder->edge_count; ++i) {
    if (builder->edges[i].active) {
      xair_cfg_node_id src = builder->edges[i].edge.src;

      cfg->edges[cursor[src]++] = builder->edges[i].edge;
    }
  }
  free(cursor);
  *out_cfg = cfg;
  return XAIR_OK;
}

static xair_cfg_edge_kind
candidate_edge_kind_for_indirect(xair_cfg_edge_kind kind) {
  return kind == XAIR_EDGE_INDIRECT_CALL ? XAIR_EDGE_CALL : XAIR_EDGE_TAILCALL;
}

static uint32_t confidence_mask_bit(xair_edge_confidence confidence) {
  if (confidence < XAIR_EDGE_EXACT || confidence > XAIR_EDGE_SPECULATIVE) {
    return 0;
  }
  return (uint32_t)(UINT32_C(1) << (uint32_t)confidence);
}

static int indirect_confidence_is_expandable(const xair_cfg_builder *builder,
                                             xair_edge_confidence confidence) {
  uint32_t bit = confidence_mask_bit(confidence);

  return bit != 0 &&
         (builder->options.indirect_expansion_confidence_mask & bit) != 0;
}

static int
indirect_candidate_count_is_expandable(const xair_cfg_builder *builder,
                                       uint32_t candidate_count) {
  uint32_t max_count = builder->options.max_indirect_candidates_per_edge;

  return max_count == XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED ||
         candidate_count <= max_count;
}

static int indirect_budget_allows(const xair_cfg_builder *builder,
                                  uint32_t candidate_count) {
  uint32_t max_edges = builder->options.max_indirect_candidate_edges;

  if (max_edges == XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED) {
    return 1;
  }
  if (builder->stats.indirect_candidate_edges > (uint64_t)max_edges) {
    return 0;
  }
  return (uint64_t)candidate_count <=
         (uint64_t)max_edges - builder->stats.indirect_candidate_edges;
}

static void record_indirect_expansion_skip(xair_cfg_builder *builder,
                                           uint32_t candidate_count) {
  ++builder->stats.indirect_expansion_skipped_edges;
  builder->stats.indirect_expansion_skipped_candidates +=
      (uint64_t)candidate_count;
}

static xair_status expand_resolved_indirect_edges(xair_cfg_builder *builder,
                                                  int *out_added,
                                                  xair_error *error) {
  xair_cfg *probe = NULL;
  size_t i;
  xair_status status;
  int added = 0;

  *out_added = 0;
  if (!builder_has_indirect_edges(builder)) {
    return XAIR_OK;
  }
  status = pack_graph(builder, &probe);
  if (status != XAIR_OK) {
    return status;
  }
  status = xair_cfg_resolve_indirects(builder, probe, error);
  if (status != XAIR_OK) {
    xair_cfg_destroy(probe);
    return status;
  }
  ++builder->stats.indirect_expansion_passes;
  for (i = 0; i < probe->indirect_count; ++i) {
    const xair_indirect_resolution *resolution = &probe->indirects[i];
    const xair_cfg_edge *indirect_edge;
    const uint64_t *candidates;
    xair_cfg_edge_kind candidate_kind;
    size_t j;

    if (resolution->candidate_count == 0 ||
        resolution->candidate_offset > probe->indirect_candidate_count ||
        resolution->candidate_count >
            probe->indirect_candidate_count - resolution->candidate_offset ||
        resolution->edge >= probe->edge_count) {
      continue;
    }
    indirect_edge = &probe->edges[resolution->edge];
    if (!indirect_confidence_is_expandable(builder,
                                           indirect_edge->confidence) ||
        !indirect_candidate_count_is_expandable(builder,
                                                resolution->candidate_count) ||
        !indirect_budget_allows(builder, resolution->candidate_count)) {
      record_indirect_expansion_skip(builder, resolution->candidate_count);
      continue;
    }
    candidate_kind = candidate_edge_kind_for_indirect(indirect_edge->kind);
    candidates = &probe->indirect_candidates[resolution->candidate_offset];
    for (j = 0; j < resolution->candidate_count; ++j) {
      xair_cfg_node_id dst;
      uint64_t target = candidates[j];

      if (!is_executable_va(builder, target)) {
        continue;
      }
      status = ensure_node_for_target(builder, target, &dst);
      if (status != XAIR_OK) {
        xair_cfg_destroy(probe);
        return status;
      }
      if (builder_has_edge(builder, indirect_edge->src, dst, candidate_kind,
                           target)) {
        continue;
      }
      status =
          add_edge_internal(builder, indirect_edge->src, dst, candidate_kind,
                            target, indirect_edge->confidence);
      if (status != XAIR_OK) {
        xair_cfg_destroy(probe);
        return status;
      }
      ++builder->stats.indirect_candidate_edges;
      added = 1;
      status = push_node(builder, dst);
      if (status != XAIR_OK) {
        xair_cfg_destroy(probe);
        return status;
      }
    }
  }
  xair_cfg_destroy(probe);
  *out_added = added;
  return XAIR_OK;
}

static xair_status drain_worklist(xair_cfg_builder *builder,
                                  xair_error *error) {
  xair_status status;

  while (builder->worklist_count != 0) {
    xair_cfg_node_id node = builder->worklist[--builder->worklist_count];

    ++builder->stats.canceled_checks;
    if (xair_cancel_token_requested(builder->options.analysis.cancel_token)) {
      xair_cfg_set_error(error, XAIR_ERR_CANCELED, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG construction canceled");
      return XAIR_ERR_CANCELED;
    }
    if (builder->options.analysis.max_wall_time != 0 &&
        xair_monotonic_milliseconds() - builder->started_ms >=
            builder->options.analysis.max_wall_time) {
      builder->limited = 1;
      builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
      if (builder->limited_skipped_items != UINT64_MAX)
        ++builder->limited_skipped_items;
      xair_cfg_set_error(error, XAIR_ERR_RESOURCE_LIMIT, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "CFG wall-time budget reached");
      return XAIR_ERR_RESOURCE_LIMIT;
    }

    if (builder->node_count > builder->options.max_blocks) {
      builder->limited = 1;
      builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
      if (builder->limited_skipped_items != UINT64_MAX)
        ++builder->limited_skipped_items;
      xair_cfg_set_error(error, XAIR_ERR_RESOURCE_LIMIT, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "maximum block count reached");
      return XAIR_ERR_RESOURCE_LIMIT;
    }
    status = process_node(builder, node);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "CFG discovery failed");
      return status;
    }
    if (builder->options.analysis.progress_callback != NULL) {
      builder->options.analysis.progress_callback(
          XAIR_STAGE_CFG, builder->stats.blocks_created,
          builder->options.max_blocks, builder->options.analysis.progress_user);
    }
  }
  return XAIR_OK;
}

static xair_status expand_indirects_to_fixed_point(xair_cfg_builder *builder,
                                                   xair_error *error) {
  xair_status status;
  uint64_t expanded_indirect_edges = UINT64_MAX;
  uint32_t passes = 0;

  for (;;) {
    int added = 0;

    status = drain_worklist(builder, error);
    if (status != XAIR_OK) {
      return status;
    }
    if (builder->stats.indirect_edges == expanded_indirect_edges) {
      return XAIR_OK;
    }
    status = expand_resolved_indirect_edges(builder, &added, error);
    if (status != XAIR_OK) {
      return status;
    }
    expanded_indirect_edges = builder->stats.indirect_edges;
    if (!added) {
      return XAIR_OK;
    }
    ++passes;
    if (passes > builder->options.max_blocks ||
        builder->node_count > builder->options.max_blocks) {
      builder->limited = 1;
      builder->limited_status = XAIR_ERR_RESOURCE_LIMIT;
      if (builder->limited_skipped_items != UINT64_MAX)
        ++builder->limited_skipped_items;
      xair_cfg_set_error(error, XAIR_ERR_RESOURCE_LIMIT, XAIR_INVALID_ID,
                         XAIR_INVALID_ID, "maximum block count reached");
      return XAIR_ERR_RESOURCE_LIMIT;
    }
  }
}

static xair_status mark_undiscovered_nodes_limited(xair_cfg_builder *builder) {
  size_t i;

  for (i = 0; i < builder->node_count; ++i) {
    xair_cfg_node *node = &builder->nodes[i];

    if ((node->flags & XAIR_CFG_NODE_DISCOVERED) != 0) {
      continue;
    }
    if (!is_executable_va(builder, node->start)) {
      node->flags |= XAIR_CFG_NODE_DISCOVERED | XAIR_CFG_NODE_EXTERNAL;
      continue;
    }
    if (node->start == UINT64_MAX) {
      return XAIR_ERR_RANGE;
    }
    node->flags |= XAIR_CFG_NODE_UNSUPPORTED | XAIR_CFG_NODE_SEMANTIC_PARTIAL;
    node->semantic_coverage = XAIR_CFG_SEMANTICS_OPAQUE;
    node->opaque_instruction_count = node->instruction_count;
    node->incomplete_address = node->start;
    {
      xair_status status =
          finish_node_interval(builder, (xair_cfg_node_id)i, node->start + 1u,
                               node->instruction_count);
      if (status != XAIR_OK) {
        return status;
      }
    }
  }
  return XAIR_OK;
}

static xair_status pack_cfg(xair_cfg_builder *builder, xair_cfg **out_cfg,
                            xair_error *error) {
  xair_cfg *cfg;
  xair_status status;
  size_t i;
  uint64_t function_recovery_skipped;

  status = pack_graph(builder, &cfg);
  if (status != XAIR_OK) {
    return status;
  }
  ++builder->stats.canceled_checks;
  if (xair_cancel_token_requested(builder->options.analysis.cancel_token)) {
    xair_cfg_destroy(cfg);
    return XAIR_ERR_CANCELED;
  }
  if (builder->options.analysis.progress_callback != NULL)
    builder->options.analysis.progress_callback(
        XAIR_STAGE_CFG, 2, 6, builder->options.analysis.progress_user);
  if ((builder->options.flags & XAIR_CFG_BUILD_SKIP_INDIRECT_ANALYSIS) != 0) {
    status = xair_cfg_record_indirects_only(cfg, error);
  } else {
    status = xair_cfg_resolve_indirects(builder, cfg, error);
  }
  if (status != XAIR_OK) {
    xair_cfg_destroy(cfg);
    return status;
  }
  status = xair_cfg_apply_late_noreturn(builder->binary, cfg, error);
  if (status != XAIR_OK) {
    xair_cfg_destroy(cfg);
    return status;
  }
  ++builder->stats.canceled_checks;
  if (xair_cancel_token_requested(builder->options.analysis.cancel_token)) {
    xair_cfg_destroy(cfg);
    return XAIR_ERR_CANCELED;
  }
  if (builder->options.analysis.progress_callback != NULL)
    builder->options.analysis.progress_callback(
        XAIR_STAGE_CFG, 3, 6, builder->options.analysis.progress_user);
  status = xair_cfg_recover_functions_from_roots(
      cfg, builder->roots, builder->root_flags, builder->root_count,
      &builder->options.analysis, error);
  if (status != XAIR_OK) {
    xair_cfg_destroy(cfg);
    return status;
  }
  if (builder->options.analysis.progress_callback != NULL)
    builder->options.analysis.progress_callback(
        XAIR_STAGE_CFG, 4, 6, builder->options.analysis.progress_user);
  if ((builder->options.flags & XAIR_CFG_BUILD_SKIP_IR) == 0) {
    status = xair_cfg_integrate_ir(builder->binary, builder->options.arch, cfg,
                                   &builder->options.analysis, error);
    if (status != XAIR_OK) {
      xair_cfg_destroy(cfg);
      return status;
    }
  } else {
    for (i = 0; i < cfg->node_count; ++i) {
      xair_cfg_node *node = &cfg->nodes[i];
      if ((node->flags & XAIR_CFG_NODE_EXTERNAL) == 0) {
        node->semantic_coverage = XAIR_CFG_SEMANTICS_OPAQUE;
        node->opaque_instruction_count = node->instruction_count;
        node->flags |= XAIR_CFG_NODE_SEMANTIC_PARTIAL;
        node->incomplete_address = node->start;
      }
    }
    cfg->frozen = 1;
  }
  ++builder->stats.canceled_checks;
  if (xair_cancel_token_requested(builder->options.analysis.cancel_token)) {
    xair_cfg_destroy(cfg);
    return XAIR_ERR_CANCELED;
  }
  if (builder->options.analysis.progress_callback != NULL)
    builder->options.analysis.progress_callback(
        XAIR_STAGE_CFG, 5, 6, builder->options.analysis.progress_user);
  status = xair_cfg_recover_call_sites(builder->binary, cfg,
                                       &builder->options.analysis, error);
  if (status != XAIR_OK) {
    xair_cfg_destroy(cfg);
    return status;
  }
  for (i = 0; i < cfg->indirect_count; ++i) {
    xair_indirect_resolution *resolution = &cfg->indirects[i];
    const xair_cfg_edge *indirect_edge = resolution->edge < cfg->edge_count
                                             ? &cfg->edges[resolution->edge]
                                             : NULL;
    size_t j;
    size_t expanded = 0;
    if (indirect_edge == NULL)
      continue;
    resolution->target_expr = indirect_edge->target_expr;
    for (j = 0; j < cfg->edge_count; ++j) {
      const xair_cfg_edge *edge = &cfg->edges[j];
      if (edge->src == indirect_edge->src &&
          (edge->kind == XAIR_EDGE_TAILCALL || edge->kind == XAIR_EDGE_CALL))
        ++expanded;
      if (edge->dst == indirect_edge->src && edge->src < cfg->node_count &&
          (edge->kind == XAIR_EDGE_CBRANCH_TRUE ||
           edge->kind == XAIR_EDGE_CBRANCH_FALSE)) {
        const xair_cfg_node *pred = &cfg->nodes[edge->src];
        size_t k;
        resolution->constraint_expr = edge->condition;
        for (k = 0; k < pred->edge_count; ++k) {
          const xair_cfg_edge *other = &cfg->edges[pred->edge_offset + k];
          if (other->dst != indirect_edge->src &&
              other->dst < cfg->node_count &&
              (other->kind == XAIR_EDGE_CBRANCH_TRUE ||
               other->kind == XAIR_EDGE_CBRANCH_FALSE)) {
            resolution->default_target = cfg->nodes[other->dst].start;
            resolution->flags |= XAIR_INDIRECT_RESOLUTION_HAS_DEFAULT;
          }
        }
      }
    }
    if (expanded < resolution->candidate_count)
      resolution->flags |= XAIR_INDIRECT_RESOLUTION_BUDGET_LIMITED;
  }
  if (builder->options.analysis.max_ir_values != 0 && cfg->module != NULL &&
       xair_module_value_count(cfg->module) >
           builder->options.analysis.max_ir_values) {
    xair_cfg_destroy(cfg);
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  cfg->binary_hash = xair_cfg_binary_view_hash(builder->binary);
  cfg->options_fingerprint = xair_cfg_options_hash(&builder->options);
  function_recovery_skipped = cfg->completeness.skipped_items;
  memset(&cfg->completeness, 0, sizeof(cfg->completeness));
  cfg->completeness.nodes_total = cfg->node_count;
  cfg->completeness.edges_total = cfg->edge_count;
  cfg->completeness.functions_total = cfg->function_count;
  cfg->completeness.complete = 1;
  for (i = 0; i < cfg->node_count; ++i) {
    xair_cfg_node *node = &cfg->nodes[i];
    if ((node->flags & XAIR_CFG_NODE_UNSUPPORTED) != 0 &&
        node->semantic_coverage == XAIR_CFG_SEMANTICS_EXACT)
      node->semantic_coverage = XAIR_CFG_SEMANTICS_OPAQUE;
    if (node->semantic_coverage == XAIR_CFG_SEMANTICS_EXACT)
      ++cfg->completeness.nodes_exact;
    else if (node->semantic_coverage == XAIR_CFG_SEMANTICS_PARTIAL)
      ++cfg->completeness.nodes_partial;
    else
      ++cfg->completeness.nodes_opaque;
    if (node->semantic_coverage != XAIR_CFG_SEMANTICS_EXACT)
      cfg->completeness.complete = 0;
  }
  for (i = 0; i < cfg->function_count; ++i) {
    xair_function *function = &cfg->functions[i];
    size_t j;
    function->semantic_coverage = XAIR_CFG_SEMANTICS_EXACT;
    for (j = 0; j < function->node_count; ++j) {
      xair_cfg_node_id node = cfg->function_nodes[function->node_offset + j];
      if (cfg->nodes[node].semantic_coverage > function->semantic_coverage)
        function->semantic_coverage = cfg->nodes[node].semantic_coverage;
    }
    if (function->semantic_coverage != XAIR_CFG_SEMANTICS_EXACT)
      ++cfg->completeness.functions_partial;
  }
  for (i = 0; i < cfg->indirect_count; ++i)
    if (cfg->indirects[i].candidate_count == 0 ||
        (cfg->indirects[i].flags & XAIR_INDIRECT_RESOLUTION_OPEN_TARGET_SET) != 0) {
      ++cfg->completeness.unresolved_indirects;
      cfg->completeness.complete = 0;
    }
  cfg->completeness.skipped_items =
      builder->stats.indirect_expansion_skipped_candidates +
      builder->limited_skipped_items + function_recovery_skipped;
  if (cfg->completeness.skipped_items != 0)
    cfg->completeness.complete = 0;
  builder->stats.final_blocks = cfg->node_count;
  builder->stats.final_edges = cfg->edge_count;
  builder->stats.final_functions = cfg->function_count;
  builder->stats.exact_blocks = cfg->completeness.nodes_exact;
  builder->stats.partial_blocks = cfg->completeness.nodes_partial;
  builder->stats.opaque_blocks = cfg->completeness.nodes_opaque;
  builder->stats.call_sites = cfg->call_site_count;
  builder->stats.memory_bytes = 0;
  account_bytes(&builder->stats.memory_bytes, 1u, sizeof(*cfg));
  account_bytes(&builder->stats.memory_bytes, cfg->node_count,
                sizeof(*cfg->nodes));
  account_bytes(&builder->stats.memory_bytes, cfg->edge_count,
                sizeof(*cfg->edges));
  account_bytes(&builder->stats.memory_bytes, cfg->interval_count,
                sizeof(*cfg->intervals));
  account_bytes(&builder->stats.memory_bytes, cfg->function_count,
                sizeof(*cfg->functions));
  account_bytes(&builder->stats.memory_bytes, cfg->function_node_count,
                sizeof(*cfg->function_nodes));
  account_bytes(&builder->stats.memory_bytes, cfg->function_call_edge_count,
                sizeof(*cfg->function_call_edges));
  account_bytes(&builder->stats.memory_bytes, cfg->function_evidence_count,
                sizeof(*cfg->function_evidence));
  account_bytes(&builder->stats.memory_bytes, cfg->indirect_count,
                sizeof(*cfg->indirects));
  account_bytes(&builder->stats.memory_bytes, cfg->function_chunk_count,
                sizeof(*cfg->function_chunks));
  account_bytes(&builder->stats.memory_bytes, cfg->function_chunk_node_count,
                sizeof(*cfg->function_chunk_nodes));
  account_bytes(&builder->stats.memory_bytes, cfg->call_site_count,
                sizeof(*cfg->call_sites));
  account_bytes(&builder->stats.memory_bytes, cfg->indirect_candidate_count,
                sizeof(*cfg->indirect_candidates));
  for (i = 0; i < cfg->function_count; ++i)
    if (cfg->functions[i].name != NULL)
      account_bytes(&builder->stats.memory_bytes,
                    strlen(cfg->functions[i].name) + 1u, 1u);
  for (i = 0; i < cfg->call_site_count; ++i) {
    if (cfg->call_sites[i].import_module != NULL)
      account_bytes(&builder->stats.memory_bytes,
                    strlen(cfg->call_sites[i].import_module) + 1u, 1u);
    if (cfg->call_sites[i].import_name != NULL)
      account_bytes(&builder->stats.memory_bytes,
                    strlen(cfg->call_sites[i].import_name) + 1u, 1u);
  }
  builder->stats.peak_memory_bytes = builder->stats.memory_bytes;
  account_bytes(&builder->stats.peak_memory_bytes, 1u, sizeof(*builder));
  account_bytes(&builder->stats.peak_memory_bytes, builder->node_cap,
                sizeof(*builder->nodes));
  account_bytes(&builder->stats.peak_memory_bytes, builder->edge_cap,
                sizeof(*builder->edges));
  account_bytes(&builder->stats.peak_memory_bytes, builder->edge_map_cap,
                sizeof(*builder->edge_map));
  account_bytes(&builder->stats.peak_memory_bytes, builder->worklist_cap,
                sizeof(*builder->worklist));
  account_bytes(&builder->stats.peak_memory_bytes, builder->start_map_cap,
                sizeof(*builder->start_map));
  account_bytes(&builder->stats.peak_memory_bytes, builder->root_map_cap,
                sizeof(*builder->root_map));
  account_bytes(&builder->stats.peak_memory_bytes, builder->interval_cap,
                sizeof(*builder->intervals));
  account_bytes(&builder->stats.peak_memory_bytes, builder->node_cap,
                sizeof(*builder->node_interval));
  account_bytes(&builder->stats.peak_memory_bytes, builder->interval_map_cap,
                sizeof(*builder->interval_map));
  account_bytes(&builder->stats.peak_memory_bytes, builder->interval_link_cap,
                sizeof(*builder->interval_links));
  account_bytes(&builder->stats.peak_memory_bytes, builder->reserved_cap,
                sizeof(*builder->reserved_ranges));
  account_bytes(&builder->stats.peak_memory_bytes, builder->root_cap,
                sizeof(*builder->roots));
  account_bytes(&builder->stats.peak_memory_bytes, builder->root_cap,
                sizeof(*builder->root_flags));
  account_bytes(&builder->stats.peak_memory_bytes,
                builder->import_index.count,
                sizeof(*builder->import_index.slots));
  if (builder->options.analysis.max_memory != 0 &&
      builder->stats.peak_memory_bytes > builder->options.analysis.max_memory) {
    xair_cfg_destroy(cfg);
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  status = xair_cfg_fingerprint(cfg, &cfg->fingerprint);
  if (status != XAIR_OK) {
    xair_cfg_destroy(cfg);
    return status;
  }
  *out_cfg = cfg;
  if (builder->options.analysis.progress_callback != NULL)
    builder->options.analysis.progress_callback(
        XAIR_STAGE_CFG, 6, 6, builder->options.analysis.progress_user);
  return XAIR_OK;
}

xair_status xair_cfg_builder_create(const xair_binary_view *binary,
                                    const xair_cfg_options *options,
                                    xair_cfg_builder **out_builder) {
  xair_cfg_builder *builder;
  xair_status status;

  if (binary == NULL || out_builder == NULL || binary->segment_count == 0) {
    return XAIR_ERR_BAD_ARG;
  }
  builder = (xair_cfg_builder *)calloc(1, sizeof(*builder));
  if (builder == NULL) {
    return XAIR_ERR_OOM;
  }
  builder->binary = binary;
  builder->started_ms = xair_monotonic_milliseconds();
  if (options != NULL) {
    builder->options = *options;
  }
  if (builder->options.flags == 0) {
    xair_cfg_options profile_options;

    xair_cfg_options_init(&profile_options, XAIR_CFG_PROFILE_BALANCED);
    builder->options.flags = profile_options.flags;
    if (builder->options.max_blocks == 0) {
      builder->options.max_blocks = profile_options.max_blocks;
    }
    if (builder->options.max_block_bytes == 0) {
      builder->options.max_block_bytes = profile_options.max_block_bytes;
    }
    if (builder->options.max_roots == 0) {
      builder->options.max_roots = profile_options.max_roots;
    }
    if (builder->options.max_indirect_candidates_per_edge == 0) {
      builder->options.max_indirect_candidates_per_edge =
          profile_options.max_indirect_candidates_per_edge;
    }
    if (builder->options.max_indirect_candidate_edges == 0) {
      builder->options.max_indirect_candidate_edges =
          profile_options.max_indirect_candidate_edges;
    }
    if (builder->options.indirect_expansion_confidence_mask == 0) {
      builder->options.indirect_expansion_confidence_mask =
          profile_options.indirect_expansion_confidence_mask;
    }
  }
  if (builder->options.arch == 0) {
    builder->options.arch = binary->arch;
  }
  if (builder->options.entry == 0) {
    builder->options.entry = binary->entry;
  }
  if (builder->options.max_blocks == 0) {
    builder->options.max_blocks = 1000000u;
  }
  if (builder->options.max_block_bytes == 0) {
    builder->options.max_block_bytes = 64u;
  }
  if (builder->options.max_roots == 0) {
    builder->options.max_roots = 1000000u;
  }
  if (builder->options.max_indirect_candidates_per_edge == 0) {
    builder->options.max_indirect_candidates_per_edge =
        XAIR_CFG_DEFAULT_MAX_INDIRECT_CANDIDATES_PER_EDGE;
  }
  if (builder->options.max_indirect_candidate_edges == 0) {
    builder->options.max_indirect_candidate_edges =
        XAIR_CFG_DEFAULT_MAX_INDIRECT_CANDIDATE_EDGES;
  }
  if (builder->options.indirect_expansion_confidence_mask == 0) {
    builder->options.indirect_expansion_confidence_mask =
        XAIR_CFG_INDIRECT_CONFIDENCE_DEFAULT;
  }
  status = xair_cfg_import_index_init(binary, &builder->import_index);
  if (status != XAIR_OK) {
    free(builder);
    return status;
  }
  if (xair_cfg_decoder_init(&builder->decoder, builder->binary,
                            builder->options.decoder) != XAIR_OK) {
    xair_cfg_import_index_destroy(&builder->import_index);
    free(builder);
    return XAIR_ERR_UNSUPPORTED;
  }
  *out_builder = builder;
  return XAIR_OK;
}

void xair_cfg_builder_destroy(xair_cfg_builder *builder) {
  if (builder == NULL) {
    return;
  }
  free(builder->nodes);
  free(builder->edges);
  free(builder->edge_map);
  free(builder->worklist);
  free(builder->start_map);
  free(builder->root_map);
  free(builder->intervals);
  free(builder->node_interval);
  free(builder->interval_map);
  free(builder->interval_links);
  free(builder->reserved_ranges);
  free(builder->roots);
  free(builder->root_flags);
  xair_cfg_import_index_destroy(&builder->import_index);
  xair_cfg_decoder_destroy(&builder->decoder);
  free(builder);
}

xair_status xair_cfg_add_root(xair_cfg_builder *builder, uint64_t va) {
  if (builder == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  return xair_cfg_add_root_kind(builder, va, XAIR_CFG_ROOT_DETAIL_USER);
}

xair_status xair_cfg_build(xair_cfg_builder *builder, xair_cfg **out_cfg,
                           xair_cfg_stats *out_stats, xair_error *error) {
  xair_status status;

  if (builder == NULL || out_cfg == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
#define RETURN_BUILD(value)                                                    \
  do {                                                                         \
    xair_status return_status_ = (value);                                      \
    if (out_stats != NULL)                                                     \
      *out_stats = builder->stats;                                             \
    return return_status_;                                                     \
  } while (0)
  *out_cfg = NULL;
  if ((builder->options.flags & XAIR_CFG_BUILD_BINARY_WIDE) != 0) {
    status = xair_cfg_add_binary_roots(builder, error);
    if (status != XAIR_OK) {
      if (!builder->limited || builder->node_count == 0) {
        xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                           "failed to discover binary roots");
        RETURN_BUILD(status);
      }
    }
  }
  if (builder->node_count == 0) {
    status = xair_cfg_add_root_kind(builder, builder->options.entry,
                                    XAIR_CFG_BUILD_ROOT_ENTRY);
    if (status != XAIR_OK) {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "failed to add entry root");
      RETURN_BUILD(status);
    }
  }
  if ((builder->options.flags & (XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION |
                                 XAIR_CFG_BUILD_SKIP_INDIRECT_ANALYSIS)) != 0) {
    status = drain_worklist(builder, error);
    if (status != XAIR_OK) {
      if (!builder->limited || builder->node_count == 0)
        RETURN_BUILD(status);
    }
  } else {
    status = expand_indirects_to_fixed_point(builder, error);
    if (status != XAIR_OK) {
      if (!builder->limited || builder->node_count == 0)
        RETURN_BUILD(status);
    }
  }
  if (builder->limited) {
    status = mark_undiscovered_nodes_limited(builder);
    if (status != XAIR_OK) {
      RETURN_BUILD(status);
    }
  }
  status = pack_cfg(builder, out_cfg, error);
  if (status != XAIR_OK) {
    if (error == NULL || error->message[0] == '\0') {
      xair_cfg_set_error(error, status, XAIR_INVALID_ID, XAIR_INVALID_ID,
                         "CFG packing failed");
    }
    RETURN_BUILD(status);
  }
  if (out_stats != NULL) {
    *out_stats = builder->stats;
  }
  RETURN_BUILD(XAIR_OK);
#undef RETURN_BUILD
}

xair_status xair_cfg_build_ex(xair_cfg_builder *builder, xair_cfg **out_cfg,
                              xair_cfg_stats *out_stats,
                              xair_analysis_result *result,
                              xair_diagnostic *diagnostic) {
  xair_error legacy_error;
  xair_status status;
  uint64_t started = xair_monotonic_milliseconds();
  memset(&legacy_error, 0, sizeof(legacy_error));
  if (result != NULL) {
    memset(result, 0, sizeof(*result));
    result->state = XAIR_ANALYSIS_FAILED;
  }
  xair_diagnostic_init(diagnostic);
  status = xair_cfg_build(builder, out_cfg, out_stats, &legacy_error);
  if (status != XAIR_OK) {
    xair_diagnostic_set(diagnostic, status, XAIR_STAGE_CFG,
                        builder == NULL ? 0 : builder->options.entry, 0,
                        legacy_error.block, XAIR_INVALID_ID,
                        legacy_error.message[0] == '\0'
                            ? xair_status_name(status)
                            : legacy_error.message);
  }
  if (result != NULL) {
    const xair_cfg_completeness *completeness =
        status == XAIR_OK && out_cfg != NULL && *out_cfg != NULL
            ? &(*out_cfg)->completeness
            : NULL;
    result->state =
        status == XAIR_OK && completeness != NULL && !completeness->complete
            ? (completeness->skipped_items != 0 ? XAIR_ANALYSIS_LIMITED
                                                : XAIR_ANALYSIS_PARTIAL)
        : status == XAIR_OK           ? XAIR_ANALYSIS_COMPLETE
        : status == XAIR_ERR_CANCELED ? XAIR_ANALYSIS_CANCELED
        : status == XAIR_ERR_RESOURCE_LIMIT || status == XAIR_ERR_RANGE
            ? XAIR_ANALYSIS_LIMITED
            : XAIR_ANALYSIS_FAILED;
    result->reason =
        status == XAIR_OK && completeness != NULL && !completeness->complete
            ? (completeness->skipped_items != 0 ? XAIR_ERR_RESOURCE_LIMIT
                                                : XAIR_ERR_INCOMPLETE)
            : status;
    result->elapsed_ms = xair_monotonic_milliseconds() - started;
    if (builder != NULL) {
      result->completed = builder->stats.blocks_created;
      result->total = builder->options.max_blocks;
    }
  }
  return status;
}

#if defined(XAIR_CFG_TEST_COVERAGE_DRIVERS)
void xair_cfg_test_drive_builder_primitives(void) {
  xair_cfg_builder builder;
  xair_cfg_mut_edge mutable_edge;
  xair_cfg_node node;
  xair_cfg_interval lhs = {1, 3, 0};
  xair_cfg_interval rhs = {2, 4, 1};
  uint32_t *head = NULL;
  uint64_t total;
  volatile uint64_t value;
  volatile int result;

  memset(&builder, 0, sizeof(builder));
  memset(&mutable_edge, 0, sizeof(mutable_edge));
  memset(&node, 0, sizeof(node));
  total = 0;
  account_bytes(&total, 0, 0);
  account_bytes(&total, SIZE_MAX, SIZE_MAX);
  total = UINT64_MAX;
  account_bytes(&total, 1, 1);
  value = next_pow2(0);
  value = next_pow2(1);
  value = next_pow2(SIZE_MAX);
  value = hash_edge_key(1, 2, XAIR_EDGE_CALL, 3);

  builder.edges = &mutable_edge;
  builder.edge_count = 1;
  mutable_edge.active = 1;
  mutable_edge.edge.src = 1;
  mutable_edge.edge.dst = 2;
  mutable_edge.edge.kind = XAIR_EDGE_CALL;
  mutable_edge.edge.confidence = XAIR_EDGE_EXACT;
  mutable_edge.edge.raw_target = 3;
  result = edge_matches_key(&builder, 0, 1, 2, XAIR_EDGE_CALL, 3);
  mutable_edge.active = 0;
  result = edge_matches_key(&builder, 0, 1, 2, XAIR_EDGE_CALL, 3);
  mutable_edge.active = 1; mutable_edge.edge.src = 0;
  result = edge_matches_key(&builder, 0, 1, 2, XAIR_EDGE_CALL, 3);
  mutable_edge.edge.src = 1; mutable_edge.edge.dst = 0;
  result = edge_matches_key(&builder, 0, 1, 2, XAIR_EDGE_CALL, 3);
  mutable_edge.edge.dst = 2; mutable_edge.edge.kind = XAIR_EDGE_JUMP;
  result = edge_matches_key(&builder, 0, 1, 2, XAIR_EDGE_CALL, 3);
  mutable_edge.edge.kind = XAIR_EDGE_CALL;
  mutable_edge.edge.confidence = XAIR_EDGE_SYMBOL;
  result = edge_matches_key(&builder, 0, 1, 2, XAIR_EDGE_CALL, 3);
  mutable_edge.edge.confidence = XAIR_EDGE_EXACT;
  mutable_edge.edge.raw_target = 4;
  result = edge_matches_key(&builder, 0, 1, 2, XAIR_EDGE_CALL, 3);

  node.start = 1; node.end = 2;
  result = node_has_interval(&node);
  node.flags = XAIR_CFG_NODE_EXTERNAL;
  result = node_has_interval(&node);
  node.flags = 0; node.end = node.start;
  result = node_has_interval(&node);
  result = compare_intervals_by_start(&lhs, &rhs);
  result = compare_intervals_by_start(&rhs, &lhs);
  rhs.start = lhs.start;
  result = compare_intervals_by_start(&lhs, &rhs);
  result = compare_intervals_by_start(&rhs, &lhs);
  rhs.end = lhs.end; rhs.node = 1;
  result = compare_intervals_by_start(&lhs, &rhs);
  result = compare_intervals_by_start(&rhs, &lhs);
  rhs.node = lhs.node;
  result = compare_intervals_by_start(&lhs, &rhs);

  result = edge_is_indirect_flow_kind(XAIR_EDGE_INDIRECT_JUMP);
  result = edge_is_indirect_flow_kind(XAIR_EDGE_INDIRECT_CALL);
  result = edge_is_indirect_flow_kind(XAIR_EDGE_RETURN);
  value = candidate_edge_kind_for_indirect(XAIR_EDGE_INDIRECT_CALL);
  value = candidate_edge_kind_for_indirect(XAIR_EDGE_INDIRECT_JUMP);
  value = confidence_mask_bit((xair_edge_confidence)99);
  value = confidence_mask_bit(XAIR_EDGE_EXACT);
  builder.options.indirect_expansion_confidence_mask = 0;
  result = indirect_confidence_is_expandable(&builder, XAIR_EDGE_EXACT);
  builder.options.indirect_expansion_confidence_mask = UINT32_MAX;
  result = indirect_confidence_is_expandable(&builder, XAIR_EDGE_EXACT);
  builder.options.max_indirect_candidates_per_edge =
      XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED;
  result = indirect_candidate_count_is_expandable(&builder, UINT32_MAX);
  builder.options.max_indirect_candidates_per_edge = 1;
  result = indirect_candidate_count_is_expandable(&builder, 2);
  result = indirect_candidate_count_is_expandable(&builder, 1);
  builder.options.max_indirect_candidate_edges =
      XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED;
  result = indirect_budget_allows(&builder, UINT32_MAX);
  builder.options.max_indirect_candidate_edges = 1;
  builder.stats.indirect_candidate_edges = 2;
  result = indirect_budget_allows(&builder, 0);
  builder.stats.indirect_candidate_edges = 0;
  result = indirect_budget_allows(&builder, 2);
  result = indirect_budget_allows(&builder, 1);
  builder.node_cap = SIZE_MAX;
  value = grow_nodes(&builder);
  builder.edge_cap = SIZE_MAX;
  value = grow_edges(&builder);
  builder.worklist_cap = SIZE_MAX;
  value = grow_worklist(&builder);
  builder.interval_cap = SIZE_MAX;
  value = grow_intervals(&builder);
  builder.interval_link_cap = SIZE_MAX;
  value = grow_interval_links(&builder);
  builder.reserved_cap = SIZE_MAX;
  value = grow_reserved_ranges(&builder);
  builder.root_cap = SIZE_MAX;
  value = grow_roots(&builder);
  memset(&builder, 0, sizeof(builder));
  value = start_map_rehash(&builder, SIZE_MAX);
  value = root_map_rehash(&builder, SIZE_MAX);
  value = interval_map_rehash(&builder, SIZE_MAX);
  value = edge_map_rehash(&builder, SIZE_MAX);
  result = interval_bucket_head(&builder, 0, 0, &head);
  result = interval_bucket_head(&builder, 0, 1, &head);
  (void)value;
  (void)result;
}
#endif
