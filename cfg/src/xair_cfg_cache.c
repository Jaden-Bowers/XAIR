#include "xair_cfg_internal.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  uint8_t *data;
  size_t count;
  size_t cap;
} cache_writer;
typedef struct {
  const uint8_t *data;
  size_t size;
  size_t offset;
  uint64_t string_bytes;
  uint64_t max_string_bytes;
} cache_reader;

void xair_cfg_cache_options_init(xair_cfg_cache_options *options) {
  if (options == NULL)
    return;
  memset(options, 0, sizeof(*options));
  options->max_bytes = XAIR_CFG_CACHE_DEFAULT_MAX_BYTES;
  options->max_memory = XAIR_CFG_CACHE_DEFAULT_MAX_MEMORY;
  options->max_module_bytes = XAIR_CFG_CACHE_DEFAULT_MAX_MODULE_BYTES;
  options->max_string_bytes = XAIR_CFG_CACHE_DEFAULT_MAX_STRING_BYTES;
  options->max_nodes = 1000000u;
  options->max_edges = 4000000u;
  options->max_functions = 1000000u;
  options->max_function_nodes = 4000000u;
  options->max_function_call_edges = 4000000u;
  options->max_function_evidence = 4000000u;
  options->max_function_chunks = 4000000u;
  options->max_function_chunk_nodes = 4000000u;
  options->max_call_sites = 4000000u;
  options->max_indirects = 4000000u;
  options->max_indirect_candidates = 8000000u;
}

static int memory_add(uint64_t *total, uint32_t count, size_t unit,
                      uint64_t limit) {
  uint64_t bytes;
  if (unit != 0 && (uint64_t)count > UINT64_MAX / (uint64_t)unit)
    return 0;
  bytes = (uint64_t)count * (uint64_t)unit;
  if (bytes > UINT64_MAX - *total)
    return 0;
  *total += bytes;
  return *total <= limit;
}

static xair_status put(cache_writer *w, const void *data, size_t size) {
  uint8_t *next;
  size_t cap;
  if (size > SIZE_MAX - w->count)
    return XAIR_ERR_RANGE;
  if (w->count + size > w->cap) {
    cap = w->cap == 0 ? 1024u : w->cap;
    while (cap < w->count + size) {
      if (cap > SIZE_MAX / 2u)
        return XAIR_ERR_RANGE;
      cap *= 2u;
    }
    next = (uint8_t *)realloc(w->data, cap);
    if (next == NULL)
      return XAIR_ERR_OOM;
    w->data = next;
    w->cap = cap;
  }
  memcpy(w->data + w->count, data, size);
  w->count += size;
  return XAIR_OK;
}
static xair_status put_u16(cache_writer *w, uint16_t v) {
  uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
  return put(w, b, 2);
}
static xair_status put_u32(cache_writer *w, uint32_t v) {
  uint8_t b[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16),
                  (uint8_t)(v >> 24)};
  return put(w, b, 4);
}
static xair_status put_u64(cache_writer *w, uint64_t v) {
  uint8_t b[8];
  size_t i;
  for (i = 0; i < 8; ++i)
    b[i] = (uint8_t)(v >> (i * 8u));
  return put(w, b, 8);
}
static xair_status put_string(cache_writer *w, const char *s) {
  size_t n;
  if (s == NULL)
    return put_u32(w, UINT32_MAX);
  n = strlen(s);
  if (n > UINT32_MAX)
    return XAIR_ERR_RANGE;
  if (put_u32(w, (uint32_t)n) != XAIR_OK)
    return XAIR_ERR_OOM;
  return put(w, s, n);
}
static int get(cache_reader *r, void *out, size_t n) {
  if (n > r->size - r->offset)
    return 0;
  memcpy(out, r->data + r->offset, n);
  r->offset += n;
  return 1;
}
static int get_u16(cache_reader *r, uint16_t *v) {
  uint8_t b[2];
  if (!get(r, b, 2))
    return 0;
  *v = (uint16_t)(b[0] | ((uint16_t)b[1] << 8));
  return 1;
}
static int get_u32(cache_reader *r, uint32_t *v) {
  uint8_t b[4];
  if (!get(r, b, 4))
    return 0;
  *v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
       ((uint32_t)b[3] << 24);
  return 1;
}
static int get_u64(cache_reader *r, uint64_t *v) {
  uint8_t b[8];
  size_t i;
  if (!get(r, b, 8))
    return 0;
  *v = 0;
  for (i = 0; i < 8; ++i)
    *v |= (uint64_t)b[i] << (i * 8u);
  return 1;
}
static int sane(cache_reader *r, uint32_t count, size_t unit) {
  return unit == 0 || (size_t)count <= r->size / unit;
}
static int span_ok(uint32_t offset, uint32_t count, size_t total) {
  return (size_t)offset <= total && (size_t)count <= total - (size_t)offset;
}
static int compare_intervals(const void *lhs, const void *rhs) {
  const xair_cfg_interval *a = (const xair_cfg_interval *)lhs;
  const xair_cfg_interval *b = (const xair_cfg_interval *)rhs;
  if (a->start < b->start)
    return -1;
  if (a->start > b->start)
    return 1;
  if (a->end < b->end)
    return -1;
  if (a->end > b->end)
    return 1;
  return 0;
}
static int get_string(cache_reader *r, char **out) {
  uint32_t n;
  char *s;
  if (!get_u32(r, &n))
    return 0;
  if (n == UINT32_MAX) {
    *out = NULL;
    return 1;
  }
  if (!sane(r, n, 1) || n > r->size - r->offset ||
      (uint64_t)n > UINT64_MAX - r->string_bytes ||
      r->string_bytes + (uint64_t)n > r->max_string_bytes)
    return 0;
  s = (char *)malloc((size_t)n + 1u);
  if (!s)
    return 0;
  if (!get(r, s, n)) {
    free(s);
    return 0;
  }
  s[n] = '\0';
  r->string_bytes += n;
  *out = s;
  return 1;
}

#define W(call)                                                                \
  do {                                                                         \
    status = (call);                                                           \
    if (status != XAIR_OK)                                                     \
      goto fail;                                                               \
  } while (0)
xair_status xair_cfg_serialize(const xair_cfg *cfg, xair_blob *out) {
  cache_writer w = {0};
  xair_blob module_blob = {0};
  xair_status status;
  uint64_t fingerprint = 0;
  size_t i;
  if (!cfg || !out)
    return XAIR_ERR_BAD_ARG;
  status = xair_cfg_verify(cfg, NULL);
  if (status != XAIR_OK)
    return status;
  status = xair_cfg_fingerprint(cfg, &fingerprint);
  if (status != XAIR_OK || fingerprint != cfg->fingerprint)
    return XAIR_ERR_VERIFY;
  if (cfg->node_count >= XAIR_CFG_INVALID_ID || cfg->edge_count > UINT32_MAX ||
      cfg->function_count >= XAIR_CFG_INVALID_FUNCTION ||
      cfg->function_node_count > UINT32_MAX ||
      cfg->function_call_edge_count > UINT32_MAX ||
      cfg->function_evidence_count > UINT32_MAX ||
      cfg->function_chunk_count > UINT32_MAX ||
      cfg->function_chunk_node_count > UINT32_MAX ||
      cfg->call_site_count > UINT32_MAX || cfg->indirect_count > UINT32_MAX ||
      cfg->indirect_candidate_count > UINT32_MAX)
    return XAIR_ERR_RANGE;
  memset(out, 0, sizeof(*out));
  W(put_u32(&w, XAIR_CFG_CACHE_MAGIC));
  W(put_u32(&w, XAIR_CFG_CACHE_SCHEMA));
  W(put_u64(&w, cfg->binary_hash));
  W(put_u64(&w, cfg->options_fingerprint));
  W(put_u64(&w, cfg->fingerprint));
  W(put_u32(&w, (uint32_t)cfg->node_count));
  W(put_u32(&w, (uint32_t)cfg->edge_count));
  W(put_u32(&w, (uint32_t)cfg->function_count));
  W(put_u32(&w, (uint32_t)cfg->function_node_count));
  W(put_u32(&w, (uint32_t)cfg->function_call_edge_count));
  W(put_u32(&w, (uint32_t)cfg->function_evidence_count));
  W(put_u32(&w, (uint32_t)cfg->function_chunk_count));
  W(put_u32(&w, (uint32_t)cfg->function_chunk_node_count));
  W(put_u32(&w, (uint32_t)cfg->call_site_count));
  W(put_u32(&w, (uint32_t)cfg->indirect_count));
  W(put_u32(&w, (uint32_t)cfg->indirect_candidate_count));
  W(put_u64(&w, cfg->completeness.nodes_total));
  W(put_u64(&w, cfg->completeness.nodes_exact));
  W(put_u64(&w, cfg->completeness.nodes_partial));
  W(put_u64(&w, cfg->completeness.nodes_opaque));
  W(put_u64(&w, cfg->completeness.edges_total));
  W(put_u64(&w, cfg->completeness.functions_total));
  W(put_u64(&w, cfg->completeness.functions_partial));
  W(put_u64(&w, cfg->completeness.unresolved_indirects));
  W(put_u64(&w, cfg->completeness.skipped_items));
  W(put_u32(&w, cfg->completeness.complete));
  for (i = 0; i < cfg->node_count; ++i) {
    const xair_cfg_node *n = &cfg->nodes[i];
    W(put_u64(&w, n->start));
    W(put_u64(&w, n->end));
    W(put_u32(&w, n->ir_block));
    W(put_u32(&w, n->edge_offset));
    W(put_u32(&w, n->instruction_count));
    W(put_u16(&w, n->edge_count));
    W(put_u16(&w, n->flags));
    W(put_u32(&w, (uint32_t)n->semantic_coverage));
    W(put_u32(&w, n->opaque_instruction_count));
    W(put_u64(&w, n->incomplete_address));
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *e = &cfg->edges[i];
    W(put_u32(&w, e->src));
    W(put_u32(&w, e->dst));
    W(put_u32(&w, (uint32_t)e->kind));
    W(put_u32(&w, (uint32_t)e->confidence));
    W(put_u32(&w, e->condition));
    W(put_u32(&w, e->target_expr));
    W(put_u64(&w, e->raw_target));
  }
  for (i = 0; i < cfg->function_count; ++i) {
    const xair_function *f = &cfg->functions[i];
    W(put_u64(&w, f->entry));
    W(put_u32(&w, f->node_offset));
    W(put_u32(&w, f->node_count));
    W(put_u32(&w, f->call_edge_offset));
    W(put_u32(&w, f->call_edge_count));
    W(put_u32(&w, f->flags));
    W(put_u32(&w, (uint32_t)f->confidence));
    W(put_u32(&w, f->evidence_offset));
    W(put_u32(&w, f->chunk_offset));
    W(put_u16(&w, f->evidence_count));
    W(put_u16(&w, f->chunk_count));
    W(put_u32(&w, (uint32_t)f->semantic_coverage));
    W(put_string(&w, f->name));
  }
  for (i = 0; i < cfg->function_node_count; ++i)
    W(put_u32(&w, cfg->function_nodes[i]));
  for (i = 0; i < cfg->function_call_edge_count; ++i)
    W(put_u32(&w, cfg->function_call_edges[i]));
  for (i = 0; i < cfg->function_evidence_count; ++i) {
    const xair_function_evidence *e = &cfg->function_evidence[i];
    W(put_u32(&w, (uint32_t)e->kind));
    W(put_u32(&w, (uint32_t)e->confidence));
    W(put_u64(&w, e->address));
    W(put_u32(&w, e->source_flags));
  }
  for (i = 0; i < cfg->function_chunk_count; ++i) {
    const xair_function_chunk *chunk = &cfg->function_chunks[i];
    W(put_u32(&w, chunk->first_node));
    W(put_u32(&w, chunk->node_offset));
    W(put_u32(&w, chunk->node_count));
    W(put_u64(&w, chunk->start));
    W(put_u64(&w, chunk->end));
  }
  for (i = 0; i < cfg->function_chunk_node_count; ++i)
    W(put_u32(&w, cfg->function_chunk_nodes[i]));
  for (i = 0; i < cfg->call_site_count; ++i) {
    const xair_cfg_call_site *site = &cfg->call_sites[i];
    W(put_u32(&w, site->node));
    W(put_u32(&w, site->edge));
    W(put_u32(&w, site->ir_op));
    W(put_u32(&w, (uint32_t)site->kind));
    W(put_u32(&w, (uint32_t)site->confidence));
    W(put_u32(&w, site->flags));
    W(put_u64(&w, site->target));
    W(put_u64(&w, site->continuation));
    W(put_u32(&w, (uint32_t)site->calling_convention));
    W(put(&w, &site->register_argument_count, 1));
    W(put_u32(&w, site->stack_argument_base));
    W(put_u32(&w, site->shadow_space_size));
    W(put_string(&w, site->import_module));
    W(put_string(&w, site->import_name));
    W(put_u32(&w, site->import_ordinal));
  }
  for (i = 0; i < cfg->indirect_count; ++i) {
    const xair_indirect_resolution *r = &cfg->indirects[i];
    W(put_u32(&w, r->edge));
    W(put_u32(&w, r->target_expr));
    W(put_u32(&w, (uint32_t)r->abstract_target.kind));
    W(put_u64(&w, r->abstract_target.lo));
    W(put_u64(&w, r->abstract_target.hi));
    W(put_u64(&w, r->abstract_target.stride));
    W(put_u32(&w, r->abstract_target.candidate_offset));
    W(put_u32(&w, r->abstract_target.candidate_count));
    W(put_u32(&w, r->candidate_offset));
    W(put_u32(&w, r->candidate_count));
    W(put_u32(&w, (uint32_t)r->kind));
    W(put_u32(&w, (uint32_t)r->method));
    W(put_u32(&w, (uint32_t)r->confidence));
    W(put_u32(&w, r->flags));
    W(put_u64(&w, r->table_address));
    W(put(&w, &r->entry_width, 1));
    W(put(&w, &r->index_register, 1));
    W(put_u32(&w, r->index_expr));
    W(put_u64(&w, (uint64_t)r->lower_bound));
    W(put_u64(&w, (uint64_t)r->upper_bound));
    W(put_u64(&w, r->default_target));
    W(put_u64(&w, r->relocation_address));
    W(put_u32(&w, r->constraint_expr));
  }
  for (i = 0; i < cfg->indirect_candidate_count; ++i)
    W(put_u64(&w, cfg->indirect_candidates[i]));
  if (cfg->module != NULL) {
    W(xair_module_serialize(cfg->module, &module_blob));
  }
  W(put_u64(&w, (uint64_t)module_blob.size));
  W(put(&w, module_blob.data, module_blob.size));
  xair_blob_destroy(&module_blob);
  out->data = w.data;
  out->size = w.count;
  return XAIR_OK;
fail:
  xair_blob_destroy(&module_blob);
  free(w.data);
  return status;
}
#undef W

#define R(call)                                                                \
  do {                                                                         \
    if (!(call))                                                               \
      goto malformed;                                                          \
  } while (0)
xair_status xair_cfg_deserialize_ex(
    const uint8_t *data, size_t size, uint64_t expected_binary,
    uint64_t expected_options, const xair_cfg_cache_options *cache_options,
    xair_cfg **out, xair_error *error) {
  xair_cfg_cache_options defaults;
  const xair_cfg_cache_options *limits = cache_options;
  cache_reader r = {0};
  xair_cfg *cfg = NULL;
  uint32_t magic, schema, nodes, edges, functions, fnodes, fedges, evidence,
      chunks, chunk_nodes, calls, indirects, candidates, u;
  uint64_t module_size;
  uint64_t memory = sizeof(*cfg);
  uint64_t computed_fingerprint = 0;
  xair_status verify_status;
  size_t i;
  if (!data || !out)
    return XAIR_ERR_BAD_ARG;
  *out = NULL;
  if (limits == NULL) {
    xair_cfg_cache_options_init(&defaults);
    limits = &defaults;
  }
  if ((uint64_t)size > limits->max_bytes) {
    xair_cfg_set_error(error, XAIR_ERR_RESOURCE_LIMIT, XAIR_INVALID_ID,
                       XAIR_INVALID_ID,
                       "CFG cache exceeds configured byte limit");
    return XAIR_ERR_RESOURCE_LIMIT;
  }
  r.data = data;
  r.size = size;
  r.max_string_bytes = limits->max_string_bytes;
  R(get_u32(&r, &magic));
  R(get_u32(&r, &schema));
  if (magic != XAIR_CFG_CACHE_MAGIC || schema != XAIR_CFG_CACHE_SCHEMA)
    goto malformed;
  cfg = (xair_cfg *)calloc(1, sizeof(*cfg));
  if (!cfg)
    return XAIR_ERR_OOM;
  R(get_u64(&r, &cfg->binary_hash));
  R(get_u64(&r, &cfg->options_fingerprint));
  R(get_u64(&r, &cfg->fingerprint));
  if (cfg->binary_hash != expected_binary ||
      cfg->options_fingerprint != expected_options) {
    xair_cfg_destroy(cfg);
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                       "CFG cache identity mismatch");
    return XAIR_ERR_VERIFY;
  }
  R(get_u32(&r, &nodes));
  R(get_u32(&r, &edges));
  R(get_u32(&r, &functions));
  R(get_u32(&r, &fnodes));
  R(get_u32(&r, &fedges));
  R(get_u32(&r, &evidence));
  R(get_u32(&r, &chunks));
  R(get_u32(&r, &chunk_nodes));
  R(get_u32(&r, &calls));
  R(get_u32(&r, &indirects));
  R(get_u32(&r, &candidates));
  R(sane(&r, nodes, sizeof(xair_cfg_node)));
  R(sane(&r, edges, sizeof(xair_cfg_edge)));
  R(sane(&r, functions, sizeof(xair_function)));
  R(sane(&r, fnodes, sizeof(xair_cfg_node_id)));
  R(sane(&r, fedges, sizeof(xair_cfg_edge_id)));
  R(sane(&r, evidence, sizeof(xair_function_evidence)));
  R(sane(&r, chunks, sizeof(xair_function_chunk)));
  R(sane(&r, chunk_nodes, sizeof(xair_cfg_node_id)));
  R(sane(&r, calls, sizeof(xair_cfg_call_site)));
  R(sane(&r, indirects, sizeof(xair_indirect_resolution)));
  R(sane(&r, candidates, sizeof(uint64_t)));
  R(nodes < XAIR_CFG_INVALID_ID && functions < XAIR_CFG_INVALID_FUNCTION);
  if (nodes > limits->max_nodes || edges > limits->max_edges ||
      functions > limits->max_functions ||
      fnodes > limits->max_function_nodes ||
      fedges > limits->max_function_call_edges ||
      evidence > limits->max_function_evidence ||
      chunks > limits->max_function_chunks ||
      chunk_nodes > limits->max_function_chunk_nodes ||
      calls > limits->max_call_sites || indirects > limits->max_indirects ||
      candidates > limits->max_indirect_candidates)
    goto limit;
  if (!memory_add(&memory, nodes, sizeof(xair_cfg_node), limits->max_memory) ||
      !memory_add(&memory, nodes, sizeof(xair_cfg_interval),
                  limits->max_memory) ||
      !memory_add(&memory, edges, sizeof(xair_cfg_edge), limits->max_memory) ||
      !memory_add(&memory, functions, sizeof(xair_function),
                  limits->max_memory) ||
      !memory_add(&memory, fnodes, sizeof(xair_cfg_node_id),
                  limits->max_memory) ||
      !memory_add(&memory, fedges, sizeof(xair_cfg_edge_id),
                  limits->max_memory) ||
      !memory_add(&memory, evidence, sizeof(xair_function_evidence),
                  limits->max_memory) ||
      !memory_add(&memory, chunks, sizeof(xair_function_chunk),
                  limits->max_memory) ||
      !memory_add(&memory, chunk_nodes, sizeof(xair_cfg_node_id),
                  limits->max_memory) ||
      !memory_add(&memory, calls, sizeof(xair_cfg_call_site),
                  limits->max_memory) ||
      !memory_add(&memory, indirects, sizeof(xair_indirect_resolution),
                  limits->max_memory) ||
      !memory_add(&memory, candidates, sizeof(uint64_t), limits->max_memory))
    goto limit;
  R(get_u64(&r, &cfg->completeness.nodes_total));
  R(get_u64(&r, &cfg->completeness.nodes_exact));
  R(get_u64(&r, &cfg->completeness.nodes_partial));
  R(get_u64(&r, &cfg->completeness.nodes_opaque));
  R(get_u64(&r, &cfg->completeness.edges_total));
  R(get_u64(&r, &cfg->completeness.functions_total));
  R(get_u64(&r, &cfg->completeness.functions_partial));
  R(get_u64(&r, &cfg->completeness.unresolved_indirects));
  R(get_u64(&r, &cfg->completeness.skipped_items));
  R(get_u32(&r, &cfg->completeness.complete));
  cfg->node_count = nodes;
  cfg->edge_count = edges;
  cfg->function_count = functions;
  cfg->function_node_count = fnodes;
  cfg->function_call_edge_count = fedges;
  cfg->function_evidence_count = evidence;
  cfg->function_chunk_count = chunks;
  cfg->function_chunk_node_count = chunk_nodes;
  cfg->call_site_count = calls;
  cfg->indirect_count = indirects;
  cfg->indirect_candidate_count = candidates;
  cfg->nodes = (xair_cfg_node *)calloc(nodes ? nodes : 1, sizeof(*cfg->nodes));
  cfg->edges = (xair_cfg_edge *)calloc(edges ? edges : 1, sizeof(*cfg->edges));
  cfg->functions = (xair_function *)calloc(functions ? functions : 1,
                                           sizeof(*cfg->functions));
  cfg->function_nodes = (xair_cfg_node_id *)calloc(
      fnodes ? fnodes : 1, sizeof(*cfg->function_nodes));
  cfg->function_call_edges = (xair_cfg_edge_id *)calloc(
      fedges ? fedges : 1, sizeof(*cfg->function_call_edges));
  cfg->function_evidence = (xair_function_evidence *)calloc(
      evidence ? evidence : 1, sizeof(*cfg->function_evidence));
  cfg->function_chunks = (xair_function_chunk *)calloc(
      chunks ? chunks : 1, sizeof(*cfg->function_chunks));
  cfg->function_chunk_nodes = (xair_cfg_node_id *)calloc(
      chunk_nodes ? chunk_nodes : 1, sizeof(*cfg->function_chunk_nodes));
  cfg->call_sites =
      (xair_cfg_call_site *)calloc(calls ? calls : 1, sizeof(*cfg->call_sites));
  cfg->indirects = (xair_indirect_resolution *)calloc(indirects ? indirects : 1,
                                                      sizeof(*cfg->indirects));
  cfg->indirect_candidates = (uint64_t *)calloc(
      candidates ? candidates : 1, sizeof(*cfg->indirect_candidates));
  if (!cfg->nodes || !cfg->edges || !cfg->functions || !cfg->function_nodes ||
      !cfg->function_call_edges || !cfg->function_evidence ||
      !cfg->function_chunks || !cfg->function_chunk_nodes || !cfg->call_sites ||
      !cfg->indirects ||
      !cfg->indirect_candidates)
    goto oom;
  for (i = 0; i < nodes; ++i) {
    xair_cfg_node *n = &cfg->nodes[i];
    R(get_u64(&r, &n->start));
    R(get_u64(&r, &n->end));
    R(get_u32(&r, &n->ir_block));
    R(get_u32(&r, &n->edge_offset));
    R(get_u32(&r, &n->instruction_count));
    R(get_u16(&r, &n->edge_count));
    R(get_u16(&r, &n->flags));
    R(get_u32(&r, &u));
    R(u <= XAIR_CFG_SEMANTICS_OPAQUE);
    n->semantic_coverage = (xair_cfg_semantic_coverage)u;
    R(get_u32(&r, &n->opaque_instruction_count));
    R(get_u64(&r, &n->incomplete_address));
  }
  for (i = 0; i < edges; ++i) {
    xair_cfg_edge *e = &cfg->edges[i];
    R(get_u32(&r, &e->src));
    R(get_u32(&r, &e->dst));
    R(get_u32(&r, &u));
    R(u <= XAIR_EDGE_TAILCALL);
    e->kind = (xair_cfg_edge_kind)u;
    R(get_u32(&r, &u));
    R(u <= XAIR_EDGE_SPECULATIVE);
    e->confidence = (xair_edge_confidence)u;
    R(get_u32(&r, &e->condition));
    R(get_u32(&r, &e->target_expr));
    R(get_u64(&r, &e->raw_target));
  }
  for (i = 0; i < functions; ++i) {
    xair_function *f = &cfg->functions[i];
    char *name = NULL;
    R(get_u64(&r, &f->entry));
    R(get_u32(&r, &f->node_offset));
    R(get_u32(&r, &f->node_count));
    R(get_u32(&r, &f->call_edge_offset));
    R(get_u32(&r, &f->call_edge_count));
    R(get_u32(&r, &f->flags));
    R(get_u32(&r, &u));
    R(u <= XAIR_EDGE_SPECULATIVE);
    f->confidence = (xair_edge_confidence)u;
    R(get_u32(&r, &f->evidence_offset));
    R(get_u32(&r, &f->chunk_offset));
    R(get_u16(&r, &f->evidence_count));
    R(get_u16(&r, &f->chunk_count));
    R(get_u32(&r, &u));
    R(u <= XAIR_CFG_SEMANTICS_OPAQUE);
    f->semantic_coverage = (xair_cfg_semantic_coverage)u;
    R(get_string(&r, &name));
    f->name = name;
  }
  for (i = 0; i < fnodes; ++i)
    R(get_u32(&r, &cfg->function_nodes[i]));
  for (i = 0; i < fedges; ++i)
    R(get_u32(&r, &cfg->function_call_edges[i]));
  for (i = 0; i < evidence; ++i) {
    xair_function_evidence *e = &cfg->function_evidence[i];
    R(get_u32(&r, &u));
    R(u <= XAIR_FUNCTION_EVIDENCE_DISCOVERED);
    e->kind = (xair_function_evidence_kind)u;
    R(get_u32(&r, &u));
    R(u <= XAIR_EDGE_SPECULATIVE);
    e->confidence = (xair_edge_confidence)u;
    R(get_u64(&r, &e->address));
    R(get_u32(&r, &e->source_flags));
  }
  for (i = 0; i < chunks; ++i) {
    xair_function_chunk *chunk = &cfg->function_chunks[i];
    R(get_u32(&r, &chunk->first_node));
    R(get_u32(&r, &chunk->node_offset));
    R(get_u32(&r, &chunk->node_count));
    R(get_u64(&r, &chunk->start));
    R(get_u64(&r, &chunk->end));
  }
  for (i = 0; i < chunk_nodes; ++i)
    R(get_u32(&r, &cfg->function_chunk_nodes[i]));
  for (i = 0; i < calls; ++i) {
    xair_cfg_call_site *site = &cfg->call_sites[i];
    char *parsed = NULL;
    R(get_u32(&r, &site->node));
    R(get_u32(&r, &site->edge));
    R(get_u32(&r, &site->ir_op));
    R(get_u32(&r, &u));
    R(u <= XAIR_CALL_UNKNOWN_EXTERNAL);
    site->kind = (xair_call_kind)u;
    R(get_u32(&r, &u));
    R(u <= XAIR_EDGE_SPECULATIVE);
    site->confidence = (xair_edge_confidence)u;
    R(get_u32(&r, &site->flags));
    R(get_u64(&r, &site->target));
    R(get_u64(&r, &site->continuation));
    R(get_u32(&r, &u));
    R(u <= XAIR_CC_STDCALL_X86);
    site->calling_convention = (xair_calling_convention)u;
    R(get(&r, &site->register_argument_count, 1));
    R(get_u32(&r, &site->stack_argument_base));
    R(get_u32(&r, &site->shadow_space_size));
    R(get_string(&r, &parsed));
    site->import_module = parsed;
    parsed = NULL;
    R(get_string(&r, &parsed));
    site->import_name = parsed;
    R(get_u32(&r, &site->import_ordinal));
  }
  for (i = 0; i < indirects; ++i) {
    xair_indirect_resolution *x = &cfg->indirects[i];
    uint64_t signed_value;
    R(get_u32(&r, &x->edge));
    R(get_u32(&r, &x->target_expr));
    R(get_u32(&r, &u));
    R(u <= XAIR_ABS_EXTERNAL);
    x->abstract_target.kind = (xair_abs_kind)u;
    R(get_u64(&r, &x->abstract_target.lo));
    R(get_u64(&r, &x->abstract_target.hi));
    R(get_u64(&r, &x->abstract_target.stride));
    R(get_u32(&r, &x->abstract_target.candidate_offset));
    R(get_u32(&r, &x->abstract_target.candidate_count));
    R(get_u32(&r, &x->candidate_offset));
    R(get_u32(&r, &x->candidate_count));
    R(get_u32(&r, &u));
    R(u <= XAIR_INDIRECT_SWITCH);
    x->kind = (xair_indirect_kind)u;
    R(get_u32(&r, &u));
    R(u <= XAIR_INDIRECT_METHOD_RELATIVE_TABLE);
    x->method = (xair_indirect_method)u;
    R(get_u32(&r, &u));
    R(u <= XAIR_EDGE_SPECULATIVE);
    x->confidence = (xair_edge_confidence)u;
    R(get_u32(&r, &x->flags));
    R(get_u64(&r, &x->table_address));
    R(get(&r, &x->entry_width, 1));
    R(get(&r, &x->index_register, 1));
    R(get_u32(&r, &x->index_expr));
    R(get_u64(&r, &signed_value));
    x->lower_bound = (int64_t)signed_value;
    R(get_u64(&r, &signed_value));
    x->upper_bound = (int64_t)signed_value;
    R(get_u64(&r, &x->default_target));
    R(get_u64(&r, &x->relocation_address));
    R(get_u32(&r, &x->constraint_expr));
  }
  for (i = 0; i < candidates; ++i)
    R(get_u64(&r, &cfg->indirect_candidates[i]));
  R(get_u64(&r, &module_size));
  if (module_size > limits->max_module_bytes)
    goto limit;
  R(module_size <= SIZE_MAX && (size_t)module_size <= r.size - r.offset);
  if (r.string_bytes > limits->max_memory - memory)
    goto limit;
  memory += r.string_bytes;
  if (module_size > limits->max_memory - memory)
    goto limit;
  memory += module_size;
  if (module_size != 0) {
    xair_status module_status = xair_module_deserialize(
        r.data + r.offset, (size_t)module_size, &cfg->module, error);
    if (module_status == XAIR_ERR_OOM)
      goto oom;
    R(module_status == XAIR_OK);
    r.offset += (size_t)module_size;
  }
  R(r.offset == r.size);
  for (i = 0; i < nodes; ++i) {
    const xair_cfg_node *node = &cfg->nodes[i];
    R(node->start <= node->end);
    R(span_ok(node->edge_offset, node->edge_count, cfg->edge_count));
  }
  for (i = 0; i < edges; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];
    R(edge->src < cfg->node_count);
    R(edge->dst == XAIR_CFG_INVALID_ID || edge->dst < cfg->node_count);
    R(i >= cfg->nodes[edge->src].edge_offset &&
      i < (size_t)cfg->nodes[edge->src].edge_offset +
              cfg->nodes[edge->src].edge_count);
  }
  for (i = 0; i < functions; ++i) {
    const xair_function *function = &cfg->functions[i];
    R(span_ok(function->node_offset, function->node_count,
              cfg->function_node_count));
    R(span_ok(function->call_edge_offset, function->call_edge_count,
              cfg->function_call_edge_count));
    R(span_ok(function->evidence_offset, function->evidence_count,
              cfg->function_evidence_count));
    R(span_ok(function->chunk_offset, function->chunk_count,
              cfg->function_chunk_count));
  }
  for (i = 0; i < fnodes; ++i)
    R(cfg->function_nodes[i] < cfg->node_count);
  for (i = 0; i < fedges; ++i)
    R(cfg->function_call_edges[i] < cfg->edge_count);
  for (i = 0; i < indirects; ++i) {
    const xair_indirect_resolution *indirect = &cfg->indirects[i];
    R(indirect->edge < cfg->edge_count);
    R(span_ok(indirect->candidate_offset, indirect->candidate_count,
              cfg->indirect_candidate_count));
    R(span_ok(indirect->abstract_target.candidate_offset,
              indirect->abstract_target.candidate_count,
              cfg->indirect_candidate_count));
  }
  for (i = 0; i < chunks; ++i) {
    const xair_function_chunk *chunk = &cfg->function_chunks[i];
    R(chunk->first_node < cfg->node_count);
    R(chunk->start < chunk->end ||
      (chunk->start == chunk->end &&
       (cfg->nodes[chunk->first_node].flags & XAIR_CFG_NODE_EXTERNAL) != 0 &&
       cfg->nodes[chunk->first_node].start ==
           cfg->nodes[chunk->first_node].end));
    R(span_ok(chunk->node_offset, chunk->node_count,
              cfg->function_chunk_node_count));
    R(chunk->node_count != 0 &&
      cfg->function_chunk_nodes[chunk->node_offset] == chunk->first_node);
  }
  for (i = 0; i < chunk_nodes; ++i)
    R(cfg->function_chunk_nodes[i] < cfg->node_count);
  for (i = 0; i < calls; ++i) {
    R(cfg->call_sites[i].node < cfg->node_count);
    R(cfg->call_sites[i].edge < cfg->edge_count);
  }
  cfg->interval_count = 0;
  for (i = 0; i < nodes; ++i)
    if (cfg->nodes[i].end > cfg->nodes[i].start)
      ++cfg->interval_count;
  cfg->intervals = (xair_cfg_interval *)calloc(
      cfg->interval_count ? cfg->interval_count : 1, sizeof(*cfg->intervals));
  if (!cfg->intervals)
    goto oom;
  {
    size_t interval = 0;
    for (i = 0; i < nodes; ++i) {
      if (cfg->nodes[i].end <= cfg->nodes[i].start)
        continue;
      cfg->intervals[interval].start = cfg->nodes[i].start;
      cfg->intervals[interval].end = cfg->nodes[i].end;
      cfg->intervals[interval].node = (xair_cfg_node_id)i;
      ++interval;
    }
  }
  qsort(cfg->intervals, cfg->interval_count, sizeof(*cfg->intervals),
        compare_intervals);
  cfg->frozen = 1;
  verify_status = xair_cfg_verify(cfg, error);
  if (verify_status != XAIR_OK)
    goto malformed_preserve_error;
  verify_status = xair_cfg_fingerprint(cfg, &computed_fingerprint);
  if (verify_status != XAIR_OK || computed_fingerprint != cfg->fingerprint) {
    xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID,
                       XAIR_INVALID_ID,
                       "CFG cache fingerprint does not match its contents");
    goto malformed_preserve_error;
  }
  *out = cfg;
  return XAIR_OK;
oom:
  xair_cfg_destroy(cfg);
  return XAIR_ERR_OOM;
limit:
  xair_cfg_destroy(cfg);
  xair_cfg_set_error(error, XAIR_ERR_RESOURCE_LIMIT, XAIR_INVALID_ID,
                     XAIR_INVALID_ID,
                     "CFG cache exceeds configured resource limits");
  return XAIR_ERR_RESOURCE_LIMIT;
malformed:
  xair_cfg_destroy(cfg);
  xair_cfg_set_error(error, XAIR_ERR_VERIFY, XAIR_INVALID_ID, XAIR_INVALID_ID,
                     "malformed CFG cache");
  return XAIR_ERR_VERIFY;
malformed_preserve_error:
  xair_cfg_destroy(cfg);
  return XAIR_ERR_VERIFY;
}
#undef R

xair_status xair_cfg_deserialize(const uint8_t *data, size_t size,
                                 uint64_t expected_binary,
                                 uint64_t expected_options, xair_cfg **out,
                                 xair_error *error) {
  return xair_cfg_deserialize_ex(data, size, expected_binary, expected_options,
                                 NULL, out, error);
}

#if defined(XAIR_CFG_TEST_COVERAGE_DRIVERS)
void xair_cfg_test_drive_cache_primitives(void) {
  uint64_t total;
  cache_reader reader;
  cache_writer writer = {0};
  xair_cfg_interval lhs = {1, 3, 0};
  xair_cfg_interval rhs = {2, 4, 1};
  uint8_t encoded[] = {3, 0, 0, 0, 'a', 'b', 'c'};
  uint8_t length_only[] = {3, 0, 0, 0};
  uint8_t null_encoded[] = {0xff, 0xff, 0xff, 0xff};
  char *string = NULL;
  uint8_t byte = 0;
  uint16_t short_value = 0;
  uint32_t word_value = 0;
  volatile int result;

  total = 0;
  result = memory_add(&total, UINT32_MAX, SIZE_MAX, UINT64_MAX);
  total = UINT64_MAX;
  result = memory_add(&total, 1, 1, UINT64_MAX);
  total = 0;
  result = memory_add(&total, 0, 0, 0);
  result = memory_add(&total, 1, 1, 0);

  memset(&reader, 0, sizeof(reader));
  reader.data = &byte;
  reader.size = 1;
  result = get_u16(&reader, &short_value);
  reader.offset = 0;
  result = get_u32(&reader, &word_value);
  reader.offset = 0;
  result = get_u64(&reader, &total);
  reader.offset = 0;
  result = sane(&reader, UINT32_MAX, 0);
  result = sane(&reader, UINT32_MAX, SIZE_MAX);
  result = sane(&reader, 1, 1);
  result = span_ok(0, 0, 0);
  result = span_ok(1, 0, 0);
  result = span_ok(0, 1, 0);
  result = span_ok(1, 1, 2);

  result = compare_intervals(&lhs, &rhs);
  result = compare_intervals(&rhs, &lhs);
  rhs.start = lhs.start;
  result = compare_intervals(&lhs, &rhs);
  result = compare_intervals(&rhs, &lhs);
  rhs.end = lhs.end;
  result = compare_intervals(&lhs, &rhs);

  memset(&reader, 0, sizeof(reader));
  result = get_string(&reader, &string);
  reader.data = length_only;
  reader.size = sizeof(length_only);
  reader.max_string_bytes = UINT64_MAX;
  result = get_string(&reader, &string);
  memset(&reader, 0, sizeof(reader));
  reader.data = encoded;
  reader.size = sizeof(encoded);
  reader.max_string_bytes = 2;
  result = get_string(&reader, &string);
  reader.offset = 0;
  reader.max_string_bytes = 3;
  result = get_string(&reader, &string);
  free(string);
  string = NULL;
  memset(&reader, 0, sizeof(reader));
  reader.data = null_encoded;
  reader.size = sizeof(null_encoded);
  result = get_string(&reader, &string);

  writer.count = SIZE_MAX;
  writer.cap = SIZE_MAX;
  result = put(&writer, &byte, 1);
  writer.count = SIZE_MAX / 2u + 2u;
  writer.cap = SIZE_MAX / 2u + 1u;
  result = put(&writer, &byte, 1);
  memset(&writer, 0, sizeof(writer));
  result = put_string(&writer, NULL);
  result = put_string(&writer, "cache-driver");
  free(writer.data);
  (void)result;
}
#endif
