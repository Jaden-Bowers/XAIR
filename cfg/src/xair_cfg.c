#include "xair_cfg_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t hash_mix(uint64_t hash, uint64_t value) {
  hash ^= value;
  hash *= UINT64_C(1099511628211);
  return hash;
}

static uint64_t identity_hash_byte(uint64_t hash, uint8_t value) {
  hash ^= value;
  hash *= UINT64_C(1099511628211);
  return hash;
}

static uint64_t identity_hash_u64(uint64_t hash, uint64_t value) {
  size_t i;
  for (i = 0; i < 8u; ++i)
    hash = identity_hash_byte(hash, (uint8_t)(value >> (i * 8u)));
  return hash;
}

static uint64_t identity_hash_bytes(uint64_t hash, const void *data,
                                    size_t size) {
  const uint8_t *bytes = (const uint8_t *)data;
  size_t i;
  hash = identity_hash_u64(hash, (uint64_t)size);
  for (i = 0; i < size; ++i)
    hash = identity_hash_byte(hash, bytes[i]);
  return hash;
}

static uint64_t identity_hash_string(uint64_t hash, const char *text) {
  if (text == NULL)
    return identity_hash_u64(hash, UINT64_MAX);
  return identity_hash_bytes(hash, text, strlen(text));
}

void xair_cfg_set_error(xair_error *error, xair_status status,
                        xair_block_id block, xair_value_id value,
                        const char *message) {
  if (error == NULL) {
    return;
  }
  error->status = status;
  error->block = block;
  error->value = value;
  if (message == NULL) {
    message = "";
  }
  (void)snprintf(error->message, sizeof(error->message), "%s", message);
}

const char *xair_cfg_edge_kind_name(xair_cfg_edge_kind kind) {
  switch (kind) {
  case XAIR_EDGE_FALLTHROUGH:
    return "fallthrough";
  case XAIR_EDGE_JUMP:
    return "jump";
  case XAIR_EDGE_CBRANCH_TRUE:
    return "cbranch_true";
  case XAIR_EDGE_CBRANCH_FALSE:
    return "cbranch_false";
  case XAIR_EDGE_CALL:
    return "call";
  case XAIR_EDGE_CALL_RETURN:
    return "call_return";
  case XAIR_EDGE_RETURN:
    return "return";
  case XAIR_EDGE_INDIRECT_JUMP:
    return "indirect_jump";
  case XAIR_EDGE_INDIRECT_CALL:
    return "indirect_call";
  case XAIR_EDGE_EXCEPTION:
    return "exception";
  case XAIR_EDGE_UNRESOLVED:
    return "unresolved";
  case XAIR_EDGE_EXTERNAL:
    return "external";
  case XAIR_EDGE_TAILCALL:
    return "tailcall";
  default:
    return "unknown";
  }
}

const char *xair_cfg_edge_confidence_name(xair_edge_confidence confidence) {
  switch (confidence) {
  case XAIR_EDGE_EXACT:
    return "exact";
  case XAIR_EDGE_RELOCATION:
    return "relocation";
  case XAIR_EDGE_SYMBOL:
    return "symbol";
  case XAIR_EDGE_JUMPTABLE:
    return "jumptable";
  case XAIR_EDGE_ABSTRACT_INTERP:
    return "abstract_interp";
  case XAIR_EDGE_HEURISTIC:
    return "heuristic";
  case XAIR_EDGE_SPECULATIVE:
    return "speculative";
  default:
    return "unknown";
  }
}

const char *xair_abs_kind_name(xair_abs_kind kind) {
  switch (kind) {
  case XAIR_ABS_BOTTOM:
    return "bottom";
  case XAIR_ABS_TOP:
    return "top";
  case XAIR_ABS_CONST:
    return "const";
  case XAIR_ABS_INTERVAL:
    return "interval";
  case XAIR_ABS_STRIDED_INTERVAL:
    return "strided_interval";
  case XAIR_ABS_FINITE_SET:
    return "finite_set";
  case XAIR_ABS_MEM_TABLE:
    return "mem_table";
  case XAIR_ABS_EXTERNAL:
    return "external";
  default:
    return "unknown";
  }
}

const char *xair_cfg_decoder_backend_name(xair_cfg_decoder_backend backend) {
  switch (backend) {
  case XAIR_CFG_DECODER_AUTO:
    return "auto";
  case XAIR_CFG_DECODER_FAST_X86:
    return "fast_x86";
  case XAIR_CFG_DECODER_ZYDIS_MINI:
    return "zydis_mini";
  case XAIR_CFG_DECODER_ZYDIS:
    return "zydis";
  default:
    return "unknown";
  }
}

const char *xair_cfg_profile_name(xair_cfg_profile profile) {
  switch (profile) {
  case XAIR_CFG_PROFILE_FAST:
    return "fast";
  case XAIR_CFG_PROFILE_BALANCED:
    return "balanced";
  case XAIR_CFG_PROFILE_EXHAUSTIVE:
    return "exhaustive";
  default:
    return "unknown";
  }
}

void xair_cfg_options_init(xair_cfg_options *options,
                           xair_cfg_profile profile) {
  if (options == NULL) {
    return;
  }
  memset(options, 0, sizeof(*options));
  xair_analysis_options_init(&options->analysis);
  options->max_blocks = 1000000u;
  options->max_block_bytes = 64u;
  options->max_roots = 1000000u;
  options->max_indirect_candidates_per_edge =
      XAIR_CFG_DEFAULT_MAX_INDIRECT_CANDIDATES_PER_EDGE;
  options->max_indirect_candidate_edges =
      XAIR_CFG_DEFAULT_MAX_INDIRECT_CANDIDATE_EDGES;
  options->indirect_expansion_confidence_mask =
      XAIR_CFG_INDIRECT_CONFIDENCE_DEFAULT;
  options->decoder = XAIR_CFG_DECODER_AUTO;
  switch (profile) {
  case XAIR_CFG_PROFILE_FAST:
    options->flags = XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_ROOT_ENTRY |
                     XAIR_CFG_BUILD_SKIP_INDIRECT_EXPANSION;
    options->max_blocks = 250000u;
    options->max_roots = 250000u;
    options->analysis.max_wall_time = 30000u;
    break;
  case XAIR_CFG_PROFILE_EXHAUSTIVE:
    options->flags =
        XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_BINARY_WIDE_FULL;
    options->max_blocks = 4000000u;
    options->max_roots = 4000000u;
    options->analysis.max_wall_time = 600000u;
    options->indirect_expansion_confidence_mask =
        XAIR_CFG_INDIRECT_CONFIDENCE_ALL;
    options->max_indirect_candidates_per_edge =
        XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED;
    options->max_indirect_candidate_edges =
        XAIR_CFG_INDIRECT_EXPANSION_UNLIMITED;
    break;
  case XAIR_CFG_PROFILE_BALANCED:
  default:
    options->flags =
        XAIR_CFG_BUILD_FAST_DIRECT | XAIR_CFG_BUILD_BINARY_WIDE_RECURSIVE;
    options->analysis.max_wall_time = 120000u;
    break;
  }
}

void xair_cfg_destroy(xair_cfg *cfg) {
  if (cfg == NULL) {
    return;
  }
  xair_module_destroy(cfg->module);
  free(cfg->nodes);
  free(cfg->edges);
  free(cfg->intervals);
  if (cfg->functions != NULL) {
    size_t function_i;
    for (function_i = 0; function_i < cfg->function_count; ++function_i) {
      free((void *)cfg->functions[function_i].name);
    }
  }
  free(cfg->functions);
  free(cfg->function_nodes);
  free(cfg->function_call_edges);
  free(cfg->function_evidence);
  free(cfg->function_chunks);
  free(cfg->function_chunk_nodes);
  free(cfg->indirects);
  free(cfg->indirect_candidates);
  if (cfg->call_sites != NULL) {
    size_t call_i;
    for (call_i = 0; call_i < cfg->call_site_count; ++call_i) {
      free((void *)cfg->call_sites[call_i].import_module);
      free((void *)cfg->call_sites[call_i].import_name);
    }
  }
  free(cfg->call_sites);
  free(cfg);
}

int xair_cfg_is_frozen(const xair_cfg *cfg) {
  return cfg != NULL && cfg->frozen;
}

const xair_module *xair_cfg_module(const xair_cfg *cfg) {
  return cfg == NULL ? NULL : cfg->module;
}

uint64_t xair_cfg_stored_fingerprint(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->fingerprint;
}

size_t xair_cfg_node_count(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->node_count;
}

size_t xair_cfg_edge_count(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->edge_count;
}

xair_cfg_node_id xair_cfg_find_node_start(const xair_cfg *cfg, uint64_t va) {
  size_t lo;
  size_t hi;

  if (cfg == NULL) {
    return XAIR_CFG_INVALID_ID;
  }
  lo = 0;
  hi = cfg->interval_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2u;
    const xair_cfg_interval *interval = &cfg->intervals[mid];

    if (va < interval->start) {
      hi = mid;
    } else if (va > interval->start) {
      lo = mid + 1u;
    } else if (interval->node < cfg->node_count &&
               cfg->nodes[interval->node].start == va) {
      return interval->node;
    } else {
      break;
    }
  }
  for (lo = 0; lo < cfg->node_count; ++lo) {
    if (cfg->nodes[lo].start == va) {
      return (xair_cfg_node_id)lo;
    }
  }
  return XAIR_CFG_INVALID_ID;
}

xair_cfg_node_id xair_cfg_find_node_containing(const xair_cfg *cfg,
                                               uint64_t va) {
  size_t lo;
  size_t hi;

  if (cfg == NULL) {
    return XAIR_CFG_INVALID_ID;
  }
  lo = 0;
  hi = cfg->interval_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2u;
    const xair_cfg_interval *interval = &cfg->intervals[mid];

    if (va < interval->start) {
      hi = mid;
    } else if (va >= interval->end) {
      lo = mid + 1u;
    } else {
      return interval->node;
    }
  }
  return XAIR_CFG_INVALID_ID;
}

const xair_cfg_node *xair_cfg_get_node(const xair_cfg *cfg,
                                       xair_cfg_node_id id) {
  if (cfg == NULL || id >= cfg->node_count) {
    return NULL;
  }
  return &cfg->nodes[id];
}

const xair_cfg_edge *xair_cfg_get_edge(const xair_cfg *cfg,
                                       xair_cfg_edge_id id) {
  if (cfg == NULL || id >= cfg->edge_count) {
    return NULL;
  }
  return &cfg->edges[id];
}

const xair_cfg_edge *xair_cfg_node_edges(const xair_cfg *cfg,
                                         xair_cfg_node_id id,
                                         size_t *out_count) {
  const xair_cfg_node *node;

  if (out_count != NULL) {
    *out_count = 0;
  }
  node = xair_cfg_get_node(cfg, id);
  if (cfg == NULL || node == NULL || node->edge_offset > cfg->edge_count ||
      node->edge_count > cfg->edge_count - node->edge_offset) {
    return NULL;
  }
  if (out_count != NULL) {
    *out_count = node->edge_count;
  }
  return &cfg->edges[node->edge_offset];
}

size_t xair_cfg_function_count(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->function_count;
}

const xair_function *xair_cfg_get_function(const xair_cfg *cfg,
                                           xair_function_id id) {
  if (cfg == NULL || id >= cfg->function_count) {
    return NULL;
  }
  return &cfg->functions[id];
}

const xair_cfg_node_id *xair_cfg_function_nodes(const xair_cfg *cfg,
                                                xair_function_id id,
                                                size_t *out_count) {
  const xair_function *function;

  if (out_count != NULL) {
    *out_count = 0;
  }
  function = xair_cfg_get_function(cfg, id);
  if (cfg == NULL || function == NULL ||
      function->node_offset > cfg->function_node_count ||
      function->node_count > cfg->function_node_count - function->node_offset) {
    return NULL;
  }
  if (out_count != NULL) {
    *out_count = function->node_count;
  }
  if (function->node_count == 0) {
    return NULL;
  }
  return &cfg->function_nodes[function->node_offset];
}

const xair_cfg_edge_id *xair_cfg_function_call_edges(const xair_cfg *cfg,
                                                     xair_function_id id,
                                                     size_t *out_count) {
  const xair_function *function;

  if (out_count != NULL) {
    *out_count = 0;
  }
  function = xair_cfg_get_function(cfg, id);
  if (cfg == NULL || function == NULL ||
      function->call_edge_offset > cfg->function_call_edge_count ||
      function->call_edge_count >
          cfg->function_call_edge_count - function->call_edge_offset) {
    return NULL;
  }
  if (out_count != NULL) {
    *out_count = function->call_edge_count;
  }
  if (function->call_edge_count == 0) {
    return NULL;
  }
  return &cfg->function_call_edges[function->call_edge_offset];
}

const xair_function_evidence *xair_cfg_function_evidence(const xair_cfg *cfg,
                                                         xair_function_id id,
                                                         size_t *out_count) {
  const xair_function *function;
  if (out_count != NULL)
    *out_count = 0;
  function = xair_cfg_get_function(cfg, id);
  if (cfg == NULL || function == NULL ||
      function->evidence_offset > cfg->function_evidence_count ||
      function->evidence_count >
          cfg->function_evidence_count - function->evidence_offset)
    return NULL;
  if (out_count != NULL)
    *out_count = function->evidence_count;
  return function->evidence_count == 0
             ? NULL
             : &cfg->function_evidence[function->evidence_offset];
}

const xair_function_chunk *xair_cfg_function_chunks(const xair_cfg *cfg,
                                                    xair_function_id id,
                                                    size_t *out_count) {
  const xair_function *function;
  if (out_count != NULL)
    *out_count = 0;
  function = xair_cfg_get_function(cfg, id);
  if (cfg == NULL || function == NULL ||
      function->chunk_offset > cfg->function_chunk_count ||
      function->chunk_count >
          cfg->function_chunk_count - function->chunk_offset)
    return NULL;
  if (out_count != NULL)
    *out_count = function->chunk_count;
  return function->chunk_count == 0
             ? NULL
             : &cfg->function_chunks[function->chunk_offset];
}

const xair_cfg_node_id *xair_cfg_function_chunk_nodes(
    const xair_cfg *cfg, xair_function_id id, size_t chunk_index,
    size_t *out_count) {
  const xair_function *function;
  const xair_function_chunk *chunk;
  if (out_count != NULL)
    *out_count = 0;
  if (cfg == NULL || id >= cfg->function_count)
    return NULL;
  function = &cfg->functions[id];
  if (chunk_index >= function->chunk_count)
    return NULL;
  chunk = &cfg->function_chunks[function->chunk_offset + chunk_index];
  if (chunk->node_offset > cfg->function_chunk_node_count ||
      chunk->node_count > cfg->function_chunk_node_count - chunk->node_offset)
    return NULL;
  if (out_count != NULL)
    *out_count = chunk->node_count;
  return chunk->node_count == 0
             ? NULL
             : &cfg->function_chunk_nodes[chunk->node_offset];
}

size_t xair_cfg_node_function_owners(const xair_cfg *cfg, xair_cfg_node_id node,
                                     xair_function_id *out_ids,
                                     size_t capacity) {
  size_t count = 0, i, j;
  if (cfg == NULL || node >= cfg->node_count)
    return 0;
  for (i = 0; i < cfg->function_count; ++i) {
    const xair_function *function = &cfg->functions[i];
    for (j = 0; j < function->node_count; ++j) {
      if (cfg->function_nodes[function->node_offset + j] != node)
        continue;
      if (out_ids != NULL && count < capacity)
        out_ids[count] = (xair_function_id)i;
      ++count;
      break;
    }
  }
  return count;
}

size_t xair_cfg_indirect_count(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->indirect_count;
}

const xair_indirect_resolution *xair_cfg_get_indirect(const xair_cfg *cfg,
                                                      size_t index) {
  if (cfg == NULL || index >= cfg->indirect_count) {
    return NULL;
  }
  return &cfg->indirects[index];
}

const uint64_t *xair_cfg_indirect_candidates(const xair_cfg *cfg, size_t index,
                                             size_t *out_count) {
  const xair_indirect_resolution *resolution;

  if (out_count != NULL) {
    *out_count = 0;
  }
  resolution = xair_cfg_get_indirect(cfg, index);
  if (cfg == NULL || resolution == NULL ||
      resolution->candidate_offset > cfg->indirect_candidate_count ||
      resolution->candidate_count >
          cfg->indirect_candidate_count - resolution->candidate_offset) {
    return NULL;
  }
  if (out_count != NULL) {
    *out_count = resolution->candidate_count;
  }
  if (resolution->candidate_count == 0) {
    return NULL;
  }
  return &cfg->indirect_candidates[resolution->candidate_offset];
}

xair_status xair_cfg_indirect_operand_get(
    const xair_cfg *cfg, const xair_binary_view *binary, size_t index,
    xair_cfg_indirect_operand *out_operand) {
  const xair_indirect_resolution *resolution;
  const xair_cfg_edge *edge;
  const xair_cfg_node *node;
  xair_cfg_decoder decoder;
  xair_cfg_decoded_inst inst;
  xair_status status;
  uint64_t pc;
  if (out_operand != NULL) memset(out_operand, 0, sizeof(*out_operand));
  if (cfg == NULL || binary == NULL || out_operand == NULL ||
      index >= cfg->indirect_count)
    return XAIR_ERR_BAD_ARG;
  resolution = &cfg->indirects[index];
  if (resolution->edge >= cfg->edge_count)
    return XAIR_ERR_VERIFY;
  edge = &cfg->edges[resolution->edge];
  if (edge->src >= cfg->node_count ||
      (edge->kind != XAIR_EDGE_INDIRECT_CALL &&
       edge->kind != XAIR_EDGE_INDIRECT_JUMP))
    return XAIR_ERR_VERIFY;
  node = &cfg->nodes[edge->src];
  if (node->end <= node->start) return XAIR_ERR_INCOMPLETE;
  memset(&inst, 0, sizeof(inst));
  status = xair_cfg_decoder_init(&decoder, binary, XAIR_CFG_DECODER_AUTO);
  if (status != XAIR_OK) return status;
  pc = node->start;
  while (pc < node->end) {
    status = xair_cfg_decoder_decode(&decoder, binary, pc, &inst);
    if (status != XAIR_OK || inst.length == 0 ||
        inst.fallthrough <= pc || inst.fallthrough > node->end) {
      xair_cfg_decoder_destroy(&decoder);
      return status == XAIR_OK ? XAIR_ERR_INCOMPLETE : status;
    }
    pc = inst.fallthrough;
  }
  xair_cfg_decoder_destroy(&decoder);
  if (!inst.has_modrm ||
      (edge->kind == XAIR_EDGE_INDIRECT_CALL &&
       (inst.kind != XAIR_CFG_DECODE_INDIRECT_CALL ||
        ((inst.modrm >> 3u) & 7u) != 2u)) ||
      (edge->kind == XAIR_EDGE_INDIRECT_JUMP &&
       (inst.kind != XAIR_CFG_DECODE_INDIRECT_JUMP ||
        ((inst.modrm >> 3u) & 7u) != 4u)))
    return XAIR_ERR_INCOMPLETE;
  if (!inst.mem_is_reg &&
      (inst.prefix_flags & XAIR_CFG_PREFIX_SEGMENT) != 0)
    return XAIR_ERR_UNSUPPORTED;
  out_operand->is_memory = inst.mem_is_reg ? 0u : 1u;
  out_operand->has_base = inst.mem_is_reg ? 1u : inst.mem_has_base;
  out_operand->base_register = inst.mem_is_reg
      ? (uint8_t)((inst.modrm & 7u) |
                  (binary->arch == XAIR_ARCH_X86_64 && (inst.rex & 1u)
                       ? 8u : 0u))
      : inst.mem_base_reg;
  out_operand->has_index = inst.mem_is_reg ? 0u : inst.mem_has_index;
  out_operand->index_register = inst.mem_index_reg;
  out_operand->scale = inst.mem_scale;
  out_operand->address_bits = inst.address_bits;
  out_operand->pointer_bytes = binary->arch == XAIR_ARCH_X86_64 ? 8u : 4u;
  out_operand->rip_relative = inst.mem_rip_relative;
  out_operand->displacement = inst.mem_disp;
  out_operand->instruction_end = inst.fallthrough;
  return XAIR_OK;
}

xair_status xair_cfg_indirect_resolve_bound(
    const xair_cfg *cfg, const xair_binary_view *binary, size_t index,
    const xair_cfg_indirect_bindings *bindings, uint64_t *out_target,
    uint64_t *out_memory_address) {
  xair_cfg_indirect_operand operand;
  xair_status status;
  uint64_t address = 0;
  uint8_t bytes[8];
  size_t i;
  if (out_target != NULL) *out_target = 0;
  if (out_memory_address != NULL) *out_memory_address = 0;
  if (bindings == NULL || out_target == NULL ||
      (bindings->known_register_mask & ~UINT32_C(0xffff)) != 0)
    return XAIR_ERR_BAD_ARG;
  status = xair_cfg_indirect_operand_get(cfg, binary, index, &operand);
  if (status != XAIR_OK) return status;
  if (!operand.is_memory) {
    if (operand.base_register >= XAIR_X86_REG_COUNT ||
        (bindings->known_register_mask &
         (UINT32_C(1) << operand.base_register)) == 0)
      return XAIR_ERR_UNKNOWN_VALUE_REQUIRED;
    *out_target = bindings->registers[operand.base_register];
    return XAIR_OK;
  }
  if (bindings->read_memory == NULL || operand.pointer_bytes == 0 ||
      operand.pointer_bytes > sizeof(bytes))
    return XAIR_ERR_UNKNOWN_VALUE_REQUIRED;
  if (operand.rip_relative) {
    address = operand.instruction_end;
  } else if (operand.has_base) {
    if (operand.base_register >= XAIR_X86_REG_COUNT ||
        (bindings->known_register_mask &
         (UINT32_C(1) << operand.base_register)) == 0)
      return XAIR_ERR_UNKNOWN_VALUE_REQUIRED;
    address = bindings->registers[operand.base_register];
  }
  address += (uint64_t)operand.displacement;
  if (operand.has_index) {
    if (operand.index_register >= XAIR_X86_REG_COUNT ||
        (bindings->known_register_mask &
         (UINT32_C(1) << operand.index_register)) == 0 ||
        operand.scale == 0)
      return XAIR_ERR_UNKNOWN_VALUE_REQUIRED;
    address += bindings->registers[operand.index_register] * operand.scale;
  }
  if (operand.address_bits == 32u) address = (uint32_t)address;
  else if (operand.address_bits != 64u)
    return XAIR_ERR_UNSUPPORTED;
  if (out_memory_address != NULL) *out_memory_address = address;
  status = bindings->read_memory(bindings->user, address, bytes,
                                 operand.pointer_bytes);
  if (status != XAIR_OK) return status;
  for (i = 0; i < operand.pointer_bytes; ++i)
    *out_target |= (uint64_t)bytes[i] << (8u * i);
  return XAIR_OK;
}

size_t xair_cfg_call_site_count(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->call_site_count;
}
const xair_cfg_call_site *xair_cfg_get_call_site(const xair_cfg *cfg,
                                                 size_t index) {
  return cfg == NULL || index >= cfg->call_site_count ? NULL
                                                      : &cfg->call_sites[index];
}

const xair_cfg_completeness *
xair_cfg_completeness_summary(const xair_cfg *cfg) {
  return cfg == NULL ? NULL : &cfg->completeness;
}

uint64_t xair_cfg_binary_hash(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->binary_hash;
}
uint64_t xair_cfg_options_fingerprint(const xair_cfg *cfg) {
  return cfg == NULL ? 0 : cfg->options_fingerprint;
}

uint64_t xair_cfg_binary_view_hash(const xair_binary_view *binary) {
  uint64_t hash = UINT64_C(1469598103934665603);
  size_t i;
  if (binary == NULL)
    return 0;
  if ((binary->segment_count != 0 && binary->segments == NULL) ||
      (binary->symbol_count != 0 && binary->symbols == NULL) ||
      (binary->metadata_count != 0 && binary->metadata == NULL))
    return 0;
  hash = identity_hash_string(hash, "xair.cfg.binary.identity.v2");
  hash = identity_hash_u64(hash, binary->format);
  hash = identity_hash_u64(hash, binary->arch);
  hash = identity_hash_u64(hash, binary->entry);
  hash = identity_hash_u64(hash, binary->image_base);
  hash = identity_hash_u64(hash, binary->flags);
  hash = identity_hash_u64(hash, (uint64_t)binary->segment_count);
  hash = identity_hash_u64(hash, (uint64_t)binary->symbol_count);
  hash = identity_hash_u64(hash, (uint64_t)binary->metadata_count);
  for (i = 0; i < 16u; ++i)
    hash = identity_hash_u64(hash, binary->pe_directory_status[i]);
  for (i = 0; i < binary->segment_count; ++i) {
    const xair_binary_segment *segment = &binary->segments[i];
    if (segment->file_size > (uint64_t)SIZE_MAX ||
        (segment->file_size != 0 && segment->bytes == NULL))
      return 0;
    hash = identity_hash_u64(hash, segment->va);
    hash = identity_hash_u64(hash, segment->mem_size);
    hash = identity_hash_u64(hash, segment->file_size);
    hash = identity_hash_u64(hash, segment->file_offset);
    hash = identity_hash_u64(hash, segment->perms);
    hash = identity_hash_u64(hash, segment->section_id);
    hash = identity_hash_bytes(hash, segment->bytes,
                               (size_t)segment->file_size);
  }
  for (i = 0; i < binary->symbol_count; ++i) {
    const xair_binary_symbol *symbol = &binary->symbols[i];
    hash = identity_hash_u64(hash, symbol->va);
    hash = identity_hash_u64(hash, symbol->size);
    hash = identity_hash_u64(hash, symbol->flags);
    hash = identity_hash_u64(hash, symbol->section_id);
    hash = identity_hash_u64(hash, symbol->ordinal);
    hash = identity_hash_string(hash, symbol->name);
    hash = identity_hash_string(hash, symbol->library);
  }
  for (i = 0; i < binary->metadata_count; ++i) {
    const xair_binary_metadata *metadata = &binary->metadata[i];
    hash = identity_hash_u64(hash, metadata->id);
    hash = identity_hash_u64(hash, metadata->kind);
    hash = identity_hash_u64(hash, metadata->source);
    hash = identity_hash_u64(hash, metadata->confidence);
    hash = identity_hash_u64(hash, metadata->flags);
    hash = identity_hash_u64(hash, metadata->section_id);
    hash = identity_hash_u64(hash, metadata->va);
    hash = identity_hash_u64(hash, metadata->size);
    hash = identity_hash_u64(hash, metadata->file_offset);
    hash = identity_hash_u64(hash, metadata->auxiliary);
    hash = identity_hash_u64(hash, metadata->ordinal);
    hash = identity_hash_string(hash, metadata->name);
    hash = identity_hash_string(hash, metadata->module);
    hash = identity_hash_string(hash, metadata->forwarder);
  }
  return hash;
}

uint64_t xair_cfg_options_hash(const xair_cfg_options *options) {
  uint64_t hash = UINT64_C(1469598103934665603);
  if (options == NULL)
    return 0;
#define MIX_OPTION(value) hash = identity_hash_u64(hash, (uint64_t)(value))
  hash = identity_hash_string(hash, "xair.cfg.options.identity.v2");
  MIX_OPTION(options->arch);
  MIX_OPTION(options->entry);
  MIX_OPTION(options->max_blocks);
  MIX_OPTION(options->max_block_bytes);
  MIX_OPTION(options->max_roots);
  MIX_OPTION(options->max_indirect_candidates_per_edge);
  MIX_OPTION(options->max_indirect_candidate_edges);
  MIX_OPTION(options->indirect_expansion_confidence_mask);
  MIX_OPTION(options->flags);
  MIX_OPTION(options->decoder);
  MIX_OPTION(options->analysis.max_bytes);
  MIX_OPTION(options->analysis.max_segments);
  MIX_OPTION(options->analysis.max_symbols);
  MIX_OPTION(options->analysis.max_functions);
  MIX_OPTION(options->analysis.max_blocks);
  MIX_OPTION(options->analysis.max_edges);
  MIX_OPTION(options->analysis.max_ir_values);
  MIX_OPTION(options->analysis.max_memory);
  MIX_OPTION(options->analysis.max_wall_time);
#undef MIX_OPTION
  return hash;
}

typedef struct {
  char *data;
  size_t count;
  size_t cap;
} xair_cfg_json_writer;

static xair_status json_append(xair_cfg_json_writer *writer, const char *format,
                               ...) {
  va_list args;
  va_list copy;
  int needed;
  char *next;
  va_start(args, format);
  va_copy(copy, args);
  needed = vsnprintf(NULL, 0, format, copy);
  va_end(copy);
  if (needed < 0) {
    va_end(args);
    return XAIR_ERR_INTERNAL;
  }
  if ((size_t)needed > SIZE_MAX - writer->count - 1u) {
    va_end(args);
    return XAIR_ERR_RANGE;
  }
  if (writer->count + (size_t)needed + 1u > writer->cap) {
    size_t cap = writer->cap == 0 ? 1024u : writer->cap;
    while (cap < writer->count + (size_t)needed + 1u) {
      if (cap > SIZE_MAX / 2u) {
        va_end(args);
        return XAIR_ERR_RANGE;
      }
      cap *= 2u;
    }
    next = (char *)realloc(writer->data, cap);
    if (next == NULL) {
      va_end(args);
      return XAIR_ERR_OOM;
    }
    writer->data = next;
    writer->cap = cap;
  }
  (void)vsnprintf(writer->data + writer->count, writer->cap - writer->count,
                  format, args);
  va_end(args);
  writer->count += (size_t)needed;
  return XAIR_OK;
}

xair_status xair_cfg_serialize_json(const xair_cfg *cfg, xair_blob *out_blob) {
  xair_cfg_json_writer writer = {0};
  xair_status status;
  size_t i;
  if (cfg == NULL || out_blob == NULL)
    return XAIR_ERR_BAD_ARG;
  memset(out_blob, 0, sizeof(*out_blob));
#define JA(...)                                                                \
  do {                                                                         \
    status = json_append(&writer, __VA_ARGS__);                                \
    if (status != XAIR_OK)                                                     \
      goto fail;                                                               \
  } while (0)
  JA("{\"schema\":\"%s\",\"fingerprint\":%llu,\"binary_hash\":%llu,\"options_"
     "fingerprint\":%llu,",
     XAIR_CFG_SCHEMA_VERSION, (unsigned long long)cfg->fingerprint,
     (unsigned long long)cfg->binary_hash,
     (unsigned long long)cfg->options_fingerprint);
  JA("\"complete\":%u,\"nodes\":[", cfg->completeness.complete);
  for (i = 0; i < cfg->node_count; ++i) {
    const xair_cfg_node *n = &cfg->nodes[i];
    JA("%s{\"id\":%llu,\"start\":%llu,\"end\":%llu,\"flags\":%u,\"coverage\":%"
       "u,\"opaque\":%u}",
       i == 0 ? "" : ",", (unsigned long long)i, (unsigned long long)n->start,
       (unsigned long long)n->end, n->flags, (unsigned)n->semantic_coverage,
       n->opaque_instruction_count);
  }
  JA("],\"edges\":[");
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *e = &cfg->edges[i];
    JA("%s{\"id\":%llu,\"src\":%u,\"dst\":%u,\"kind\":%u,\"confidence\":%u,"
       "\"target\":%llu}",
       i == 0 ? "" : ",", (unsigned long long)i, e->src, e->dst,
       (unsigned)e->kind, (unsigned)e->confidence,
       (unsigned long long)e->raw_target);
  }
  JA("],\"functions\":[");
  for (i = 0; i < cfg->function_count; ++i) {
    const xair_function *f = &cfg->functions[i];
    JA("%s{\"id\":%llu,\"entry\":%llu,\"flags\":%u,\"confidence\":%u,"
       "\"coverage\":%u,\"nodes\":[",
       i == 0 ? "" : ",", (unsigned long long)i, (unsigned long long)f->entry,
       f->flags, (unsigned)f->confidence, (unsigned)f->semantic_coverage);
    {
      size_t j;
      for (j = 0; j < f->node_count; ++j)
        JA("%s%u", j == 0 ? "" : ",", cfg->function_nodes[f->node_offset + j]);
    }
    JA("]}");
  }
  JA("],\"indirects\":[");
  for (i = 0; i < cfg->indirect_count; ++i) {
    const xair_indirect_resolution *r = &cfg->indirects[i];
    JA("%s{\"edge\":%u,\"kind\":%u,\"method\":%u,\"confidence\":%u,\"flags\":%"
       "u,\"table\":%llu,\"width\":%u,\"lower\":%lld,\"upper\":%lld,"
       "\"default\":%llu,\"candidates\":[",
       i == 0 ? "" : ",", r->edge, (unsigned)r->kind, (unsigned)r->method,
       (unsigned)r->confidence, r->flags, (unsigned long long)r->table_address,
       (unsigned)r->entry_width, (long long)r->lower_bound,
       (long long)r->upper_bound, (unsigned long long)r->default_target);
    {
      size_t j;
      for (j = 0; j < r->candidate_count; ++j)
        JA("%s%llu", j == 0 ? "" : ",",
           (unsigned long long)
               cfg->indirect_candidates[r->candidate_offset + j]);
    }
    JA("]}");
  }
  JA("]}");
#undef JA
  out_blob->data = (uint8_t *)writer.data;
  out_blob->size = writer.count;
  return XAIR_OK;
fail:
#undef JA
  free(writer.data);
  return status;
}

xair_status xair_cfg_fingerprint(const xair_cfg *cfg, uint64_t *out_hash) {
  uint64_t hash = UINT64_C(1469598103934665603);
  size_t i;

  if (cfg == NULL || out_hash == NULL) {
    return XAIR_ERR_BAD_ARG;
  }
  hash = identity_hash_string(hash, "xair.cfg.fingerprint.v2");
  hash = hash_mix(hash, cfg->node_count);
  hash = hash_mix(hash, cfg->edge_count);
  hash = hash_mix(hash, cfg->function_count);
  hash = hash_mix(hash, cfg->function_node_count);
  hash = hash_mix(hash, cfg->function_call_edge_count);
  hash = hash_mix(hash, cfg->function_evidence_count);
  hash = hash_mix(hash, cfg->function_chunk_count);
  hash = hash_mix(hash, cfg->function_chunk_node_count);
  hash = hash_mix(hash, cfg->call_site_count);
  hash = hash_mix(hash, cfg->indirect_count);
  hash = hash_mix(hash, cfg->indirect_candidate_count);
  for (i = 0; i < cfg->node_count; ++i) {
    const xair_cfg_node *node = &cfg->nodes[i];

    hash = hash_mix(hash, node->start);
    hash = hash_mix(hash, node->end);
    hash = hash_mix(hash, node->ir_block);
    hash = hash_mix(hash, node->edge_offset);
    hash = hash_mix(hash, node->instruction_count);
    hash = hash_mix(hash, node->edge_count);
    hash = hash_mix(hash, node->flags);
    hash = hash_mix(hash, node->semantic_coverage);
    hash = hash_mix(hash, node->opaque_instruction_count);
    hash = hash_mix(hash, node->incomplete_address);
  }
  for (i = 0; i < cfg->edge_count; ++i) {
    const xair_cfg_edge *edge = &cfg->edges[i];

    hash = hash_mix(hash, edge->src);
    hash = hash_mix(hash, edge->dst);
    hash = hash_mix(hash, (uint64_t)edge->kind);
    hash = hash_mix(hash, (uint64_t)edge->confidence);
    hash = hash_mix(hash, edge->condition);
    hash = hash_mix(hash, edge->target_expr);
    hash = hash_mix(hash, edge->raw_target);
  }
  for (i = 0; i < cfg->function_count; ++i) {
    const xair_function *function = &cfg->functions[i];

    hash = hash_mix(hash, function->entry);
    hash = hash_mix(hash, function->node_offset);
    hash = hash_mix(hash, function->node_count);
    hash = hash_mix(hash, function->call_edge_offset);
    hash = hash_mix(hash, function->call_edge_count);
    hash = hash_mix(hash, function->flags);
    hash = hash_mix(hash, (uint64_t)function->confidence);
    hash = hash_mix(hash, function->evidence_offset);
    hash = hash_mix(hash, function->evidence_count);
    hash = hash_mix(hash, function->chunk_offset);
    hash = hash_mix(hash, function->chunk_count);
    hash = hash_mix(hash, function->semantic_coverage);
    hash = identity_hash_string(hash, function->name);
  }
  for (i = 0; i < cfg->function_node_count; ++i) {
    hash = hash_mix(hash, cfg->function_nodes[i]);
  }
  for (i = 0; i < cfg->function_call_edge_count; ++i) {
    hash = hash_mix(hash, cfg->function_call_edges[i]);
  }
  for (i = 0; i < cfg->function_evidence_count; ++i) {
    const xair_function_evidence *evidence = &cfg->function_evidence[i];
    hash = hash_mix(hash, evidence->kind);
    hash = hash_mix(hash, evidence->confidence);
    hash = hash_mix(hash, evidence->address);
    hash = hash_mix(hash, evidence->source_flags);
  }
  for (i = 0; i < cfg->function_chunk_count; ++i) {
    const xair_function_chunk *chunk = &cfg->function_chunks[i];
    hash = hash_mix(hash, chunk->first_node);
    hash = hash_mix(hash, chunk->node_offset);
    hash = hash_mix(hash, chunk->node_count);
    hash = hash_mix(hash, chunk->start);
    hash = hash_mix(hash, chunk->end);
  }
  for (i = 0; i < cfg->function_chunk_node_count; ++i)
    hash = hash_mix(hash, cfg->function_chunk_nodes[i]);
  for (i = 0; i < cfg->call_site_count; ++i) {
    const xair_cfg_call_site *site = &cfg->call_sites[i];
    hash = hash_mix(hash, site->node);
    hash = hash_mix(hash, site->edge);
    hash = hash_mix(hash, site->ir_op);
    hash = hash_mix(hash, site->kind);
    hash = hash_mix(hash, site->confidence);
    hash = hash_mix(hash, site->flags);
    hash = hash_mix(hash, site->target);
    hash = hash_mix(hash, site->continuation);
    hash = hash_mix(hash, site->calling_convention);
    hash = hash_mix(hash, site->register_argument_count);
    hash = hash_mix(hash, site->stack_argument_base);
    hash = hash_mix(hash, site->shadow_space_size);
    hash = identity_hash_string(hash, site->import_module);
    hash = identity_hash_string(hash, site->import_name);
    hash = hash_mix(hash, site->import_ordinal);
  }
  for (i = 0; i < cfg->indirect_count; ++i) {
    const xair_indirect_resolution *resolution = &cfg->indirects[i];

    hash = hash_mix(hash, resolution->edge);
    hash = hash_mix(hash, resolution->target_expr);
    hash = hash_mix(hash, (uint64_t)resolution->abstract_target.kind);
    hash = hash_mix(hash, resolution->abstract_target.lo);
    hash = hash_mix(hash, resolution->abstract_target.hi);
    hash = hash_mix(hash, resolution->abstract_target.stride);
    hash = hash_mix(hash, resolution->abstract_target.candidate_offset);
    hash = hash_mix(hash, resolution->abstract_target.candidate_count);
    hash = hash_mix(hash, resolution->candidate_offset);
    hash = hash_mix(hash, resolution->candidate_count);
    hash = hash_mix(hash, resolution->kind);
    hash = hash_mix(hash, resolution->method);
    hash = hash_mix(hash, resolution->confidence);
    hash = hash_mix(hash, resolution->flags);
    hash = hash_mix(hash, resolution->table_address);
    hash = hash_mix(hash, resolution->entry_width);
    hash = hash_mix(hash, resolution->index_register);
    hash = hash_mix(hash, resolution->index_expr);
    hash = hash_mix(hash, (uint64_t)resolution->lower_bound);
    hash = hash_mix(hash, (uint64_t)resolution->upper_bound);
    hash = hash_mix(hash, resolution->default_target);
    hash = hash_mix(hash, resolution->relocation_address);
    hash = hash_mix(hash, resolution->constraint_expr);
  }
  for (i = 0; i < cfg->indirect_candidate_count; ++i) {
    hash = hash_mix(hash, cfg->indirect_candidates[i]);
  }
  hash = hash_mix(hash, cfg->completeness.nodes_total);
  hash = hash_mix(hash, cfg->completeness.nodes_exact);
  hash = hash_mix(hash, cfg->completeness.nodes_partial);
  hash = hash_mix(hash, cfg->completeness.nodes_opaque);
  hash = hash_mix(hash, cfg->completeness.edges_total);
  hash = hash_mix(hash, cfg->completeness.functions_total);
  hash = hash_mix(hash, cfg->completeness.functions_partial);
  hash = hash_mix(hash, cfg->completeness.unresolved_indirects);
  hash = hash_mix(hash, cfg->completeness.skipped_items);
  hash = hash_mix(hash, cfg->completeness.complete);
  hash = hash_mix(hash, cfg->module != NULL);
  if (cfg->module != NULL) {
    uint64_t module_hash = 0;

    if (xair_module_fingerprint(cfg->module, &module_hash) != XAIR_OK)
      return XAIR_ERR_BAD_ARG;
    hash = hash_mix(hash, module_hash);
  }
  hash = hash_mix(hash, cfg->binary_hash);
  hash = hash_mix(hash, cfg->options_fingerprint);
  *out_hash = hash;
  return XAIR_OK;
}
