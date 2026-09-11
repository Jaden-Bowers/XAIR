#include "xair/xair.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define XAIR_IR_VERSION_TEXT "0.3.0"

typedef enum {
    XAIR_TERM_NONE = 0,
    XAIR_TERM_JUMP,
    XAIR_TERM_CBRANCH,
    XAIR_TERM_RETURN,
    XAIR_TERM_TRAP,
    XAIR_TERM_FAULT
} xair_term_kind;

typedef struct {
    xair_type type;
    xair_block_id block;
    xair_op_id op;
    char *name;
} xair_value_rec;

typedef struct {
    xair_opcode opcode;
    xair_value_id dst;
    xair_value_id src[3];
    uint8_t src_count;
    uint8_t endian;
    uint64_t imm;
    uint64_t imm_hi;
    uint32_t input_offset;
    uint16_t input_count;
    uint32_t result_offset;
    uint16_t result_count;
    uint32_t attribute_offset;
    uint32_t source_offset;
    uint16_t source_count;
} xair_op_rec;

typedef struct {
    xair_term_kind kind;
    xair_value_id condition;
    xair_block_id true_target;
    xair_block_id false_target;
    size_t true_arg_offset;
    size_t true_arg_count;
    size_t false_arg_offset;
    size_t false_arg_count;
    uint32_t code;
    uint32_t source_offset;
    uint16_t source_count;
} xair_term_rec;

typedef struct {
    xair_source_record view;
    char *decoder_name;
    char *decoder_version;
    char *semantic_id;
} xair_source_owned;

typedef struct {
    xair_op_attributes view;
    char *semantic_id;
    char *import_module;
    char *import_name;
} xair_attribute_owned;

typedef struct {
    char *name;
    xair_value_id *params;
    size_t param_count;
    size_t param_cap;
    xair_op_id *ops;
    size_t op_count;
    size_t op_cap;
    xair_term_rec term;
} xair_block_rec;

typedef struct {
    uint64_t hash;
    xair_value_id value;
    unsigned char used;
} xair_value_number_entry;

struct xair_module {
    xair_value_rec *values;
    size_t value_count;
    size_t value_cap;
    xair_op_rec *ops;
    size_t op_count;
    size_t op_cap;
    xair_block_rec *blocks;
    size_t block_count;
    size_t block_cap;
    xair_value_id *term_args;
    size_t term_arg_count;
    size_t term_arg_cap;
    xair_value_id *op_inputs;
    size_t op_input_count;
    size_t op_input_cap;
    xair_value_id *op_results;
    size_t op_result_count;
    size_t op_result_cap;
    xair_source_id *op_sources;
    size_t op_source_count;
    size_t op_source_cap;
    xair_source_owned *sources;
    size_t source_count;
    size_t source_cap;
    xair_attribute_owned *attributes;
    size_t attribute_count;
    size_t attribute_cap;
    uint8_t *wide_constants;
    size_t wide_constant_count;
    size_t wide_constant_cap;
    xair_source_id current_source;
    char *target_architecture;
    char *target_abi;
    char *analysis_fingerprint;
    xair_value_number_entry *value_numbers;
    size_t value_number_count;
    size_t value_number_cap;
    xair_value_numbering_stats value_number_stats;
    int frozen;
};

struct xair_builder {
    xair_module *module;
};

typedef struct {
    char *data;
    size_t size;
    size_t used;
    int truncated;
} xair_printer;

static xair_status grow_array(void **ptr, size_t elem_size, size_t *cap, size_t need) {
    size_t next_cap;
    void *next;

    if (need <= *cap) {
        return XAIR_OK;
    }
    next_cap = *cap ? *cap : 8;
    while (next_cap < need) {
        if (next_cap > SIZE_MAX / 2) {
            return XAIR_ERR_OOM;
        }
        next_cap *= 2;
    }
    if (elem_size != 0 && next_cap > SIZE_MAX / elem_size) {
        return XAIR_ERR_OOM;
    }
    next = realloc(*ptr, next_cap * elem_size);
    if (next == NULL) {
        return XAIR_ERR_OOM;
    }
    *ptr = next;
    *cap = next_cap;
    return XAIR_OK;
}

static xair_status shrink_array(void **ptr, size_t elem_size, size_t *cap, size_t count) {
    void *next;

    if (ptr == NULL || cap == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    if (count == 0) {
        free(*ptr);
        *ptr = NULL;
        *cap = 0;
        return XAIR_OK;
    }
    if (*cap == count) {
        return XAIR_OK;
    }
    if (elem_size != 0 && count > SIZE_MAX / elem_size) {
        return XAIR_ERR_OOM;
    }
    next = realloc(*ptr, count * elem_size);
    if (next == NULL) {
        return XAIR_ERR_OOM;
    }
    *ptr = next;
    *cap = count;
    return XAIR_OK;
}

static char *copy_name(const char *src, const char *prefix, uint32_t id) {
    char generated[48];
    const char *selected = src;
    size_t length;
    char *copy;

    if (selected == NULL || selected[0] == '\0') {
        (void)snprintf(generated, sizeof(generated), "%s%u", prefix, id);
        selected = generated;
    }
    length = strlen(selected);
    copy = (char *)malloc(length + 1u);
    if (copy != NULL) memcpy(copy, selected, length + 1u);
    return copy;
}

static char *copy_string(const char *src) {
    size_t length;
    char *copy;
    if (src == NULL) return NULL;
    length = strlen(src);
    copy = (char *)malloc(length + 1u);
    if (copy != NULL) memcpy(copy, src, length + 1u);
    return copy;
}

static int valid_block(const xair_module *module, xair_block_id block) {
    return module != NULL && block < module->block_count;
}

static int valid_value(const xair_module *module, xair_value_id value) {
    return module != NULL && value < module->value_count;
}

static int span_fits(size_t offset, size_t count, size_t total) {
    return offset <= total && count <= total - offset;
}

static int value_is_global_const(const xair_module *module, xair_value_id value) {
    xair_op_id op_id;

    if (!valid_value(module, value)) {
        return 0;
    }
    op_id = module->values[value].op;
    return op_id != XAIR_INVALID_ID &&
        op_id < module->op_count &&
        (module->ops[op_id].opcode == XAIR_OP_CONST_U64 ||
         module->ops[op_id].opcode == XAIR_OP_CONST_WIDE);
}

static int value_is_available(const xair_module *module, const unsigned char *available, xair_value_id value) {
    return valid_value(module, value) && (available[value] || value_is_global_const(module, value));
}

static const xair_value_id *term_args_const(
    const xair_module *module,
    const xair_term_rec *term,
    int false_args) {
    size_t count;
    size_t offset;

    if (module == NULL || term == NULL) {
        return NULL;
    }
    count = false_args ? term->false_arg_count : term->true_arg_count;
    offset = false_args ? term->false_arg_offset : term->true_arg_offset;
    if (count == 0) {
        return NULL;
    }
    return module->term_args + offset;
}

static xair_value_id *term_args_mut(xair_module *module, xair_term_rec *term, int false_args) {
    return (xair_value_id *)term_args_const(module, term, false_args);
}

static xair_status append_term_args(
    xair_module *module,
    const xair_value_id *args,
    size_t arg_count,
    size_t *out_offset) {
    xair_status status;

    if (module == NULL || out_offset == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    *out_offset = module->term_arg_count;
    if (arg_count == 0) {
        return XAIR_OK;
    }
    if (args == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    status = grow_array(
        (void **)&module->term_args,
        sizeof(*module->term_args),
        &module->term_arg_cap,
        module->term_arg_count + arg_count);
    if (status != XAIR_OK) {
        return status;
    }
    memcpy(module->term_args + module->term_arg_count, args, arg_count * sizeof(*args));
    module->term_arg_count += arg_count;
    return XAIR_OK;
}

static xair_status append_param(xair_block_rec *block, xair_value_id value) {
    xair_status status = grow_array(
        (void **)&block->params,
        sizeof(*block->params),
        &block->param_cap,
        block->param_count + 1);
    if (status == XAIR_OK) {
        block->params[block->param_count++] = value;
    }
    return status;
}

static xair_status append_op(xair_block_rec *block, xair_op_id op) {
    xair_status status = grow_array(
        (void **)&block->ops,
        sizeof(*block->ops),
        &block->op_cap,
        block->op_count + 1);
    if (status == XAIR_OK) {
        block->ops[block->op_count++] = op;
    }
    return status;
}

static xair_status append_ids(
    xair_value_id **values, size_t *count, size_t *cap,
    const xair_value_id *items, size_t item_count, uint32_t *out_offset) {
    xair_status status;
    if (values == NULL || count == NULL || cap == NULL || out_offset == NULL ||
        item_count > UINT16_MAX || *count > UINT32_MAX ||
        (item_count != 0 && items == NULL)) return XAIR_ERR_BAD_ARG;
    if (item_count > UINT32_MAX - *count) return XAIR_ERR_RANGE;
    *out_offset = (uint32_t)*count;
    status = grow_array((void **)values, sizeof(**values), cap, *count + item_count);
    if (status != XAIR_OK) return status;
    if (item_count != 0) memcpy(*values + *count, items, item_count * sizeof(**values));
    *count += item_count;
    return XAIR_OK;
}

static xair_status append_op_source(xair_module *module, xair_op_rec *op, xair_source_id source) {
    xair_status status;
    size_t i;
    if (source == XAIR_INVALID_SOURCE_ID) return XAIR_OK;
    if (source >= module->source_count) return XAIR_ERR_BAD_ARG;
    for (i = 0; i < op->source_count; ++i) {
        if (module->op_sources[op->source_offset + i] == source) return XAIR_OK;
    }
    if (op->source_count == 0) {
        if (module->op_source_count > UINT32_MAX) return XAIR_ERR_RANGE;
        op->source_offset = (uint32_t)module->op_source_count;
    } else if ((size_t)op->source_offset + op->source_count != module->op_source_count) {
        size_t old_count = op->source_count;
        status = grow_array((void **)&module->op_sources, sizeof(*module->op_sources),
            &module->op_source_cap, module->op_source_count + old_count + 1u);
        if (status != XAIR_OK) return status;
        memcpy(module->op_sources + module->op_source_count,
            module->op_sources + op->source_offset, old_count * sizeof(*module->op_sources));
        op->source_offset = (uint32_t)module->op_source_count;
        module->op_source_count += old_count;
    }
    status = grow_array((void **)&module->op_sources, sizeof(*module->op_sources),
        &module->op_source_cap, module->op_source_count + 1u);
    if (status != XAIR_OK) return status;
    module->op_sources[module->op_source_count++] = source;
    ++op->source_count;
    return XAIR_OK;
}

static int opcode_is_effectful(xair_opcode opcode, const xair_op_attributes *attributes) {
    if (opcode == XAIR_OP_STORE || opcode == XAIR_OP_OPAQUE_EFFECT || opcode == XAIR_OP_CALL ||
        opcode == XAIR_OP_INTRINSIC || opcode == XAIR_OP_MEMORY_BARRIER) return 1;
    return attributes != NULL && (attributes->effects &
        (XAIR_EFFECT_WRITE_MEMORY | XAIR_EFFECT_VOLATILE | XAIR_EFFECT_ATOMIC |
         XAIR_EFFECT_BARRIER | XAIR_EFFECT_MAY_FAULT | XAIR_EFFECT_MAY_THROW)) != 0;
}

static xair_status add_attributes(
    xair_module *module, const xair_op_attributes *attributes, uint32_t *out_index) {
    xair_attribute_owned *owned;
    xair_status status;
    if (module == NULL || out_index == NULL) return XAIR_ERR_BAD_ARG;
    if (attributes == NULL) { *out_index = XAIR_INVALID_ATTRIBUTE_ID; return XAIR_OK; }
    if (module->attribute_count >= UINT32_MAX) return XAIR_ERR_RANGE;
    status = grow_array((void **)&module->attributes, sizeof(*module->attributes),
        &module->attribute_cap, module->attribute_count + 1u);
    if (status != XAIR_OK) return status;
    owned = &module->attributes[module->attribute_count];
    memset(owned, 0, sizeof(*owned));
    owned->view = *attributes;
    owned->semantic_id = copy_string(attributes->semantic_id);
    owned->import_module = copy_string(attributes->import_module);
    owned->import_name = copy_string(attributes->import_name);
    if ((attributes->semantic_id != NULL && owned->semantic_id == NULL) ||
        (attributes->import_module != NULL && owned->import_module == NULL) ||
        (attributes->import_name != NULL && owned->import_name == NULL)) {
        free(owned->semantic_id); free(owned->import_module); free(owned->import_name);
        return XAIR_ERR_OOM;
    }
    owned->view.semantic_id = owned->semantic_id;
    owned->view.import_module = owned->import_module;
    owned->view.import_name = owned->import_name;
    *out_index = (uint32_t)module->attribute_count++;
    return XAIR_OK;
}

static uint64_t hash_mix_u64(uint64_t hash, uint64_t value) {
    hash ^= value + UINT64_C(0x9e3779b97f4a7c15) + (hash << 6u) + (hash >> 2u);
    return hash == 0 ? UINT64_C(0x9e3779b97f4a7c15) : hash;
}

static uint64_t hash_type(uint64_t hash, xair_type type) {
    hash = hash_mix_u64(hash, (uint64_t)type.kind);
    hash = hash_mix_u64(hash, (uint64_t)type.bits);
    return hash_mix_u64(hash, (uint64_t)type.aux);
}

static int type_same(xair_type lhs, xair_type rhs) {
    return lhs.kind == rhs.kind && lhs.bits == rhs.bits && lhs.aux == rhs.aux;
}

static int value_number_is_global(xair_opcode opcode) {
    return opcode == XAIR_OP_CONST_U64 || opcode == XAIR_OP_CONST_WIDE;
}

static int opcode_is_value_numbered(xair_opcode opcode) {
    return opcode != XAIR_OP_UNKNOWN && opcode != XAIR_OP_UNDEF &&
        opcode != XAIR_OP_OPAQUE_PURE && opcode != XAIR_OP_OPAQUE_EFFECT &&
        opcode != XAIR_OP_CALL && opcode != XAIR_OP_INTRINSIC &&
        opcode != XAIR_OP_MEMORY_BARRIER && opcode != XAIR_OP_LOAD && opcode != XAIR_OP_STORE;
}

/*
 * Provenance lists are stored contiguously. Extending an older list therefore
 * copies it to the end of the pool. Bound the number of distinct instruction
 * sources merged into one value-numbered operation so repeated constants do
 * not make that pool grow quadratically on large binaries. Source IDs are
 * assigned monotonically, so include their fixed-size bucket in the value
 * number key. A later bucket gets an equivalent operation without linearly
 * probing every earlier bucket for the same ubiquitous constant.
 */
#define XAIR_VALUE_NUMBER_SOURCE_BUCKET 64u

static int value_number_accepts_source(
    const xair_module *module,
    const xair_op_rec *op,
    xair_source_id source) {
    size_t i;

    if (source == XAIR_INVALID_SOURCE_ID) return op->source_count == 0;
    if (op->source_count == 0 ||
        module->op_sources[op->source_offset] /
                XAIR_VALUE_NUMBER_SOURCE_BUCKET !=
            source / XAIR_VALUE_NUMBER_SOURCE_BUCKET) {
        return 0;
    }
    for (i = 0; i < op->source_count; ++i) {
        if (module->op_sources[op->source_offset + i] == source) return 1;
    }
    return op->source_count < XAIR_VALUE_NUMBER_SOURCE_BUCKET;
}

static uint64_t value_number_hash(
    xair_block_id block,
    xair_opcode opcode,
    xair_type type,
    const xair_value_id *srcs,
    uint8_t src_count,
    uint64_t imm,
    xair_endian endian,
    xair_source_id source) {
    uint64_t hash = UINT64_C(1469598103934665603);
    uint8_t i;

    hash = hash_mix_u64(hash, value_number_is_global(opcode) ? UINT64_MAX : (uint64_t)block);
    hash = hash_mix_u64(hash, (uint64_t)opcode);
    hash = hash_type(hash, type);
    hash = hash_mix_u64(hash, (uint64_t)src_count);
    for (i = 0; i < src_count; ++i) {
        hash = hash_mix_u64(hash, (uint64_t)srcs[i]);
    }
    hash = hash_mix_u64(hash, imm);
    hash = hash_mix_u64(hash, (uint64_t)endian);
    hash = hash_mix_u64(
        hash, source == XAIR_INVALID_SOURCE_ID
                  ? UINT64_MAX
                  : (uint64_t)(source / XAIR_VALUE_NUMBER_SOURCE_BUCKET));
    return hash;
}

static int value_number_matches(
    const xair_module *module,
    xair_value_id value,
    xair_block_id block,
    xair_opcode opcode,
    xair_type type,
    const xair_value_id *srcs,
    uint8_t src_count,
    uint64_t imm,
    xair_endian endian) {
    const xair_op_rec *op;
    xair_op_id op_id;
    uint8_t i;

    if (!valid_value(module, value) || !type_same(module->values[value].type, type)) {
        return 0;
    }
    if (!value_number_is_global(opcode) && module->values[value].block != block) {
        return 0;
    }
    op_id = module->values[value].op;
    if (op_id == XAIR_INVALID_ID || op_id >= module->op_count) {
        return 0;
    }
    op = &module->ops[op_id];
    if (op->opcode != opcode || op->src_count != src_count ||
        op->imm != imm || op->endian != (uint8_t)endian ||
        !value_number_accepts_source(module, op, module->current_source)) {
        return 0;
    }
    for (i = 0; i < src_count; ++i) {
        if (op->src[i] != srcs[i]) {
            return 0;
        }
    }
    return 1;
}

static int value_number_lookup(
    xair_module *module,
    uint64_t hash,
    xair_block_id block,
    xair_opcode opcode,
    xair_type type,
    const xair_value_id *srcs,
    uint8_t src_count,
    uint64_t imm,
    xair_endian endian,
    xair_value_id *out_value) {
    size_t index;
    size_t probes;

    if (module->value_number_cap == 0 || out_value == NULL) {
        return 0;
    }
    index = (size_t)(hash & (module->value_number_cap - 1u));
    for (probes = 0; probes < module->value_number_cap; ++probes) {
        const xair_value_number_entry *entry = &module->value_numbers[index];
        if (!entry->used) {
            return 0;
        }
        if (entry->hash == hash &&
            value_number_matches(module, entry->value, block, opcode, type, srcs, src_count, imm, endian)) {
            *out_value = entry->value;
            ++module->value_number_stats.reused;
            return 1;
        }
        ++module->value_number_stats.collisions;
        index = (index + 1u) & (module->value_number_cap - 1u);
    }
    return 0;
}

static xair_status value_number_grow(xair_module *module, size_t next_cap) {
    xair_value_number_entry *old_entries = module->value_numbers;
    size_t old_cap = module->value_number_cap;
    size_t i;

    module->value_numbers = (xair_value_number_entry *)calloc(next_cap, sizeof(*module->value_numbers));
    if (module->value_numbers == NULL) {
        module->value_numbers = old_entries;
        return XAIR_ERR_OOM;
    }
    module->value_number_cap = next_cap;
    module->value_number_count = 0;
    for (i = 0; i < old_cap; ++i) {
        if (old_entries[i].used) {
            size_t index = (size_t)(old_entries[i].hash & (module->value_number_cap - 1u));
            while (module->value_numbers[index].used) {
                index = (index + 1u) & (module->value_number_cap - 1u);
            }
            module->value_numbers[index] = old_entries[i];
            ++module->value_number_count;
        }
    }
    free(old_entries);
    return XAIR_OK;
}

static xair_status value_number_prepare_insert(xair_module *module) {
    size_t next_cap;

    if (module->value_number_cap != 0 && (module->value_number_count + 1u) * 2u < module->value_number_cap) {
        return XAIR_OK;
    }
    next_cap = module->value_number_cap == 0 ? 64u : module->value_number_cap * 2u;
    if (next_cap < module->value_number_cap || next_cap > SIZE_MAX / sizeof(*module->value_numbers)) {
        return XAIR_ERR_OOM;
    }
    return value_number_grow(module, next_cap);
}

static void value_number_insert(xair_module *module, uint64_t hash, xair_value_id value) {
    size_t index = (size_t)(hash & (module->value_number_cap - 1u));

    while (module->value_numbers[index].used) {
        index = (index + 1u) & (module->value_number_cap - 1u);
    }
    module->value_numbers[index].used = 1u;
    module->value_numbers[index].hash = hash;
    module->value_numbers[index].value = value;
    ++module->value_number_count;
    ++module->value_number_stats.created;
}

static void value_number_clear(xair_module *module) {
    if (module == NULL) {
        return;
    }
    free(module->value_numbers);
    module->value_numbers = NULL;
    module->value_number_count = 0;
    module->value_number_cap = 0;
}

static int is_int(xair_type type) {
    return type.kind == XAIR_TYPE_INT;
}

static int is_addr(xair_type type) {
    return type.kind == XAIR_TYPE_ADDR;
}

static int is_mem(xair_type type) {
    return type.kind == XAIR_TYPE_MEM;
}

static int is_flags(xair_type type) {
    return type.kind == XAIR_TYPE_FLAGS;
}

static int is_i1(xair_type type) {
    return type.kind == XAIR_TYPE_INT && type.bits == 1;
}

static int is_value_type(xair_type type) {
    return xair_type_is_valid(type) && type.kind != XAIR_TYPE_VOID && type.kind != XAIR_TYPE_INVALID;
}

static int valid_int_bits(uint16_t bits) {
    return bits >= 1 && bits <= 128;
}

static int valid_addr_bits(uint16_t bits) {
    return bits == 32 || bits == 64;
}

static xair_status add_value(
    xair_module *module,
    xair_block_id block,
    xair_type type,
    const char *name,
    xair_value_id *out_value) {
    xair_status status;
    xair_value_id id;
    xair_value_rec *value;

    if (module == NULL || out_value == NULL || module->frozen ||
        !valid_block(module, block) || !is_value_type(type)) {
        return XAIR_ERR_BAD_ARG;
    }
    if (module->value_count >= UINT32_MAX) {
        return XAIR_ERR_RANGE;
    }
    status = grow_array(
        (void **)&module->values,
        sizeof(*module->values),
        &module->value_cap,
        module->value_count + 1);
    if (status != XAIR_OK) {
        return status;
    }
    id = (xair_value_id)module->value_count;
    value = &module->values[id];
    memset(value, 0, sizeof(*value));
    value->name = copy_name(name, "v", id);
    if (value->name == NULL) return XAIR_ERR_OOM;
    value->type = type;
    value->block = block;
    value->op = XAIR_INVALID_ID;
    module->value_count++;
    *out_value = id;
    return XAIR_OK;
}

static xair_status add_op(
    xair_module *module,
    xair_block_id block_id,
    xair_opcode opcode,
    xair_type type,
    const xair_value_id *srcs,
    uint8_t src_count,
    uint64_t imm,
    xair_endian endian,
    const char *name,
    xair_value_id *out_value) {
    xair_status status;
    xair_value_id value_id;
    xair_op_id op_id;
    xair_op_rec *op;
    xair_block_rec *block;
    uint64_t structural_hash;

    if (module == NULL || out_value == NULL || module->frozen ||
        !valid_block(module, block_id) || src_count > 3) {
        return XAIR_ERR_BAD_ARG;
    }
    if (src_count != 0 && srcs == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    block = &module->blocks[block_id];
    if (block->term.kind != XAIR_TERM_NONE) {
        return XAIR_ERR_BAD_ARG;
    }
    if (module->op_count >= UINT32_MAX) {
        return XAIR_ERR_RANGE;
    }

    structural_hash = value_number_hash(
        block_id, opcode, type, srcs, src_count, imm, endian,
        module->current_source);
    if (opcode_is_value_numbered(opcode) && value_number_lookup(
        module,
        structural_hash,
        block_id,
        opcode,
        type,
        srcs,
        src_count,
        imm,
        endian,
        out_value)) {
        xair_op_id reused_op = module->values[*out_value].op;
        if (reused_op < module->op_count) {
            status = append_op_source(module, &module->ops[reused_op], module->current_source);
            if (status != XAIR_OK) return status;
        }
        return XAIR_OK;
    }
    if (opcode_is_value_numbered(opcode)) {
        status = value_number_prepare_insert(module);
        if (status != XAIR_OK) return status;
    }

    status = add_value(module, block_id, type, name, &value_id);
    if (status != XAIR_OK) {
        return status;
    }
    status = grow_array((void **)&module->ops, sizeof(*module->ops), &module->op_cap, module->op_count + 1);
    if (status != XAIR_OK) {
        module->value_count--;
        return status;
    }

    op_id = (xair_op_id)module->op_count++;
    op = &module->ops[op_id];
    memset(op, 0, sizeof(*op));
    op->opcode = opcode;
    op->dst = value_id;
    op->src_count = src_count;
    op->endian = (uint8_t)endian;
    op->imm = imm;
    if (src_count != 0) {
        memcpy(op->src, srcs, src_count * sizeof(*srcs));
    }
    status = append_ids(&module->op_inputs, &module->op_input_count, &module->op_input_cap,
        srcs, src_count, &op->input_offset);
    if (status != XAIR_OK) return status;
    op->input_count = src_count;
    status = append_ids(&module->op_results, &module->op_result_count, &module->op_result_cap,
        &value_id, 1u, &op->result_offset);
    if (status != XAIR_OK) return status;
    op->result_count = 1u;
    op->attribute_offset = XAIR_INVALID_ATTRIBUTE_ID;
    status = append_op_source(module, op, module->current_source);
    if (status != XAIR_OK) return status;
    module->values[value_id].op = op_id;

    status = append_op(block, op_id);
    if (status != XAIR_OK) {
        module->values[value_id].op = XAIR_INVALID_ID;
        module->op_count--;
        module->value_count--;
        return status;
    }
    if (opcode_is_value_numbered(opcode)) value_number_insert(module, structural_hash, value_id);
    *out_value = value_id;
    return XAIR_OK;
}

static xair_status set_error(
    xair_error *error,
    xair_block_id block,
    xair_value_id value,
    const char *fmt,
    ...) {
    va_list ap;

    if (error != NULL) {
        error->status = XAIR_ERR_VERIFY;
        error->block = block;
        error->value = value;
        va_start(ap, fmt);
        (void)vsnprintf(error->message, sizeof(error->message), fmt, ap);
        va_end(ap);
    }
    return XAIR_ERR_VERIFY;
}

xair_type xair_type_void(void) {
    xair_type type = {XAIR_TYPE_VOID, 0, 0};
    return type;
}

xair_type xair_type_i(uint16_t bits) {
    xair_type type = {XAIR_TYPE_INT, bits, 0};
    return type;
}

xair_type xair_type_addr(uint16_t bits) {
    xair_type type = {XAIR_TYPE_ADDR, bits, 0};
    return type;
}

xair_type xair_type_flags(uint16_t count) {
    xair_type type = {XAIR_TYPE_FLAGS, count, 0};
    return type;
}

xair_type xair_type_mem(uint16_t space, uint16_t addr_bits) {
    xair_type type = {XAIR_TYPE_MEM, addr_bits, space};
    return type;
}

xair_type xair_type_label8(void) {
    xair_type type = {XAIR_TYPE_LABEL8, 8, 0};
    return type;
}

xair_type xair_type_labelset(void) {
    xair_type type = {XAIR_TYPE_LABELSET, 0, 0};
    return type;
}

int xair_type_equal(xair_type lhs, xair_type rhs) {
    return lhs.kind == rhs.kind && lhs.bits == rhs.bits && lhs.aux == rhs.aux;
}

int xair_type_is_valid(xair_type type) {
    switch (type.kind) {
    case XAIR_TYPE_VOID:
        return type.bits == 0 && type.aux == 0;
    case XAIR_TYPE_INT:
        return valid_int_bits(type.bits) && type.aux == 0;
    case XAIR_TYPE_ADDR:
        return valid_addr_bits(type.bits) && type.aux == 0;
    case XAIR_TYPE_FLAGS:
        return type.bits > 0 && type.bits <= 32 && type.aux == 0;
    case XAIR_TYPE_MEM:
        return valid_addr_bits(type.bits);
    case XAIR_TYPE_LABEL8:
        return type.bits == 8 && type.aux == 0;
    case XAIR_TYPE_LABELSET:
        return type.bits == 0 && type.aux == 0;
    default:
        return 0;
    }
}

const char *xair_status_name(xair_status status) {
    switch (status) {
    case XAIR_OK:
        return "ok";
    case XAIR_ERR_OOM:
        return "out of memory";
    case XAIR_ERR_BAD_ARG:
        return "bad argument";
    case XAIR_ERR_RANGE:
        return "range error";
    case XAIR_ERR_VERIFY:
        return "verification failed";
    case XAIR_ERR_UNSUPPORTED:
        return "unsupported operation";
    case XAIR_ERR_MALFORMED_BINARY: return "malformed binary";
    case XAIR_ERR_RESOURCE_LIMIT: return "resource limit";
    case XAIR_ERR_UNSUPPORTED_ARCH: return "unsupported architecture";
    case XAIR_ERR_UNSUPPORTED_INSTRUCTION: return "unsupported instruction";
    case XAIR_ERR_INCOMPLETE: return "incomplete analysis";
    case XAIR_ERR_SOLVER_TIMEOUT: return "solver timeout";
    case XAIR_ERR_SOLVER_UNKNOWN: return "solver unknown";
    case XAIR_ERR_CANCELED: return "canceled";
    case XAIR_ERR_INTERNAL: return "internal invariant failure";
    case XAIR_ERR_UNKNOWN_VALUE_REQUIRED: return "unknown value required";
    case XAIR_ERR_SCHEMA_MISMATCH: return "serialization schema mismatch";
    case XAIR_ERR_EXEC_FAULT: return "execution fault";
    default:
        return "unknown status";
    }
}

const char *xair_stage_name(xair_stage stage) {
    static const char *names[] = {
        "none", "input", "loader", "decode", "lift", "cfg",
        "verify", "symbolic", "solver", "execution"
    };
    return (unsigned)stage < sizeof(names) / sizeof(names[0]) ? names[stage] : "unknown";
}

const char *xair_analysis_state_name(xair_analysis_state state) {
    static const char *names[] = {"complete", "partial", "limited", "canceled", "failed"};
    return (unsigned)state < sizeof(names) / sizeof(names[0]) ? names[state] : "unknown";
}

const char *xair_opcode_name(xair_opcode opcode) {
    switch (opcode) {
    case XAIR_OP_CONST_U64: return "const";
    case XAIR_OP_ADD: return "add";
    case XAIR_OP_SUB: return "sub";
    case XAIR_OP_MUL: return "mul";
    case XAIR_OP_UDIV: return "udiv";
    case XAIR_OP_SDIV: return "sdiv";
    case XAIR_OP_UREM: return "urem";
    case XAIR_OP_SREM: return "srem";
    case XAIR_OP_AND: return "and";
    case XAIR_OP_OR: return "or";
    case XAIR_OP_XOR: return "xor";
    case XAIR_OP_SHL: return "shl";
    case XAIR_OP_LSHR: return "lshr";
    case XAIR_OP_ASHR: return "ashr";
    case XAIR_OP_ROL: return "rol";
    case XAIR_OP_ROR: return "ror";
    case XAIR_OP_EQ: return "eq";
    case XAIR_OP_NE: return "ne";
    case XAIR_OP_ULT: return "ult";
    case XAIR_OP_ULE: return "ule";
    case XAIR_OP_SLT: return "slt";
    case XAIR_OP_SLE: return "sle";
    case XAIR_OP_ZEXT: return "zext";
    case XAIR_OP_SEXT: return "sext";
    case XAIR_OP_TRUNC: return "trunc";
    case XAIR_OP_EXTRACT: return "extract";
    case XAIR_OP_CONCAT: return "concat";
    case XAIR_OP_SELECT: return "select";
    case XAIR_OP_ADDR_ADD: return "addr_add";
    case XAIR_OP_ADDR_SUB: return "addr_sub";
    case XAIR_OP_INT_TO_ADDR: return "int_to_addr";
    case XAIR_OP_ADDR_TO_INT: return "addr_to_int";
    case XAIR_OP_FLAGS_ADD: return "flags_add";
    case XAIR_OP_FLAGS_SUB: return "flags_sub";
    case XAIR_OP_FLAGS_LOGIC: return "flags_logic";
    case XAIR_OP_FLAGS_SHL: return "flags_shl";
    case XAIR_OP_FLAG_ZF: return "flag_zf";
    case XAIR_OP_FLAG_CF: return "flag_cf";
    case XAIR_OP_FLAG_OF: return "flag_of";
    case XAIR_OP_FLAG_SF: return "flag_sf";
    case XAIR_OP_FLAG_PF: return "flag_pf";
    case XAIR_OP_FLAG_AF: return "flag_af";
    case XAIR_OP_LOAD: return "load";
    case XAIR_OP_STORE: return "store";
    case XAIR_OP_CONST_WIDE: return "const_wide";
    case XAIR_OP_UNKNOWN: return "unknown";
    case XAIR_OP_UNDEF: return "undef";
    case XAIR_OP_OPAQUE_PURE: return "opaque_pure";
    case XAIR_OP_OPAQUE_EFFECT: return "opaque_effect";
    case XAIR_OP_CALL: return "call";
    case XAIR_OP_INTRINSIC: return "intrinsic";
    case XAIR_OP_MEMORY_BARRIER: return "memory_barrier";
    default: return "unknown";
    }
}

const char *xair_ir_version_string(void) {
    return XAIR_IR_VERSION_TEXT;
}

uint32_t xair_ir_version_u32(void) {
    return (XAIR_IR_VERSION_MAJOR << 16u) |
        (XAIR_IR_VERSION_MINOR << 8u) |
        XAIR_IR_VERSION_PATCH;
}

xair_status xair_module_create(xair_module **out_module) {
    xair_module *module;

    if (out_module == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    module = (xair_module *)calloc(1, sizeof(*module));
    if (module == NULL) {
        return XAIR_ERR_OOM;
    }
    module->current_source = XAIR_INVALID_SOURCE_ID;
    *out_module = module;
    return XAIR_OK;
}

xair_status xair_builder_create(xair_builder **out_builder) {
    xair_builder *builder;
    xair_status status;

    if (out_builder == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    builder = (xair_builder *)calloc(1, sizeof(*builder));
    if (builder == NULL) {
        return XAIR_ERR_OOM;
    }
    status = xair_module_create(&builder->module);
    if (status != XAIR_OK) {
        free(builder);
        return status;
    }
    *out_builder = builder;
    return XAIR_OK;
}

void xair_builder_destroy(xair_builder *builder) {
    if (builder == NULL) {
        return;
    }
    xair_module_destroy(builder->module);
    free(builder);
}

xair_module *xair_builder_module(xair_builder *builder) {
    return builder == NULL ? NULL : builder->module;
}

static xair_status finalize_block_storage(xair_block_rec *block) {
    xair_status status;

    status = shrink_array((void **)&block->params, sizeof(*block->params), &block->param_cap, block->param_count);
    if (status != XAIR_OK) {
        return status;
    }
    return shrink_array((void **)&block->ops, sizeof(*block->ops), &block->op_cap, block->op_count);
}

static xair_status compact_module_sources(xair_module *module) {
    xair_source_id *compacted = NULL;
    size_t total = 0;
    size_t offset = 0;
    size_t i;

    for (i = 0; i < module->op_count; ++i) {
        const xair_op_rec *op = &module->ops[i];
        if ((size_t)op->source_offset + op->source_count >
                module->op_source_count ||
            op->source_count > SIZE_MAX - total) {
            return XAIR_ERR_RANGE;
        }
        total += op->source_count;
    }
    for (i = 0; i < module->block_count; ++i) {
        const xair_term_rec *term = &module->blocks[i].term;
        if ((size_t)term->source_offset + term->source_count >
                module->op_source_count ||
            term->source_count > SIZE_MAX - total) {
            return XAIR_ERR_RANGE;
        }
        total += term->source_count;
    }
    if (total > UINT32_MAX ||
        (total != 0 && total > SIZE_MAX / sizeof(*compacted))) {
        return XAIR_ERR_RANGE;
    }
    if (total != 0) {
        compacted = (xair_source_id *)malloc(total * sizeof(*compacted));
        if (compacted == NULL) return XAIR_ERR_OOM;
    }
    for (i = 0; i < module->op_count; ++i) {
        xair_op_rec *op = &module->ops[i];
        if (op->source_count != 0) {
            memcpy(compacted + offset, module->op_sources + op->source_offset,
                op->source_count * sizeof(*compacted));
            op->source_offset = (uint32_t)offset;
            offset += op->source_count;
        } else {
            op->source_offset = 0;
        }
    }
    for (i = 0; i < module->block_count; ++i) {
        xair_term_rec *term = &module->blocks[i].term;
        if (term->source_count != 0) {
            memcpy(compacted + offset,
                module->op_sources + term->source_offset,
                term->source_count * sizeof(*compacted));
            term->source_offset = (uint32_t)offset;
            offset += term->source_count;
        } else {
            term->source_offset = 0;
        }
    }
    free(module->op_sources);
    module->op_sources = compacted;
    module->op_source_count = total;
    module->op_source_cap = total;
    return XAIR_OK;
}

static xair_status finalize_module_storage(xair_module *module) {
    xair_status status;
    size_t i;

    for (i = 0; i < module->block_count; ++i) {
        status = finalize_block_storage(&module->blocks[i]);
        if (status != XAIR_OK) {
            return status;
        }
    }
    status = shrink_array((void **)&module->term_args, sizeof(*module->term_args), &module->term_arg_cap, module->term_arg_count);
    if (status != XAIR_OK) {
        return status;
    }
    status = shrink_array((void **)&module->op_inputs, sizeof(*module->op_inputs), &module->op_input_cap, module->op_input_count);
    if (status != XAIR_OK) return status;
    status = shrink_array((void **)&module->op_results, sizeof(*module->op_results), &module->op_result_cap, module->op_result_count);
    if (status != XAIR_OK) return status;
    status = compact_module_sources(module);
    if (status != XAIR_OK) return status;
    status = shrink_array((void **)&module->values, sizeof(*module->values), &module->value_cap, module->value_count);
    if (status != XAIR_OK) {
        return status;
    }
    status = shrink_array((void **)&module->ops, sizeof(*module->ops), &module->op_cap, module->op_count);
    if (status != XAIR_OK) {
        return status;
    }
    status = shrink_array((void **)&module->blocks, sizeof(*module->blocks), &module->block_cap, module->block_count);
    if (status != XAIR_OK) {
        return status;
    }
    value_number_clear(module);
    return XAIR_OK;
}

xair_status xair_builder_freeze(xair_builder *builder, xair_module **out_module) {
    xair_status status;

    if (builder == NULL || out_module == NULL || builder->module == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    status = xair_module_freeze(builder->module);
    if (status != XAIR_OK) {
        return status;
    }
    *out_module = builder->module;
    builder->module = NULL;
    return XAIR_OK;
}

xair_status xair_module_freeze(xair_module *module) {
    xair_status status;

    if (module == NULL || module->frozen) {
        return XAIR_ERR_BAD_ARG;
    }
    status = finalize_module_storage(module);
    if (status != XAIR_OK) {
        return status;
    }
    module->frozen = 1;
    return XAIR_OK;
}

int xair_module_is_frozen(const xair_module *module) {
    return module != NULL && module->frozen;
}

void xair_module_destroy(xair_module *module) {
    size_t i;

    if (module == NULL) {
        return;
    }
    for (i = 0; i < module->block_count; ++i) {
        free(module->blocks[i].name);
        free(module->blocks[i].params);
        free(module->blocks[i].ops);
    }
    for (i = 0; i < module->value_count; ++i) free(module->values[i].name);
    for (i = 0; i < module->source_count; ++i) {
        free(module->sources[i].decoder_name);
        free(module->sources[i].decoder_version);
        free(module->sources[i].semantic_id);
    }
    for (i = 0; i < module->attribute_count; ++i) {
        free(module->attributes[i].semantic_id);
        free(module->attributes[i].import_module);
        free(module->attributes[i].import_name);
    }
    free(module->term_args);
    free(module->op_inputs);
    free(module->op_results);
    free(module->op_sources);
    free(module->sources);
    free(module->attributes);
    free(module->wide_constants);
    free(module->target_architecture);
    free(module->target_abi);
    free(module->analysis_fingerprint);
    free(module->value_numbers);
    free(module->blocks);
    free(module->ops);
    free(module->values);
    free(module);
}

size_t xair_module_block_count(const xair_module *module) {
    return module == NULL ? 0 : module->block_count;
}

size_t xair_module_value_count(const xair_module *module) {
    return module == NULL ? 0 : module->value_count;
}

size_t xair_module_op_count(const xair_module *module) {
    return module == NULL ? 0 : module->op_count;
}

xair_status xair_module_get_op(const xair_module *module, xair_op_id op, xair_op_view *out_op) {
    const xair_op_rec *record;

    if (module == NULL || out_op == NULL || op >= module->op_count) {
        return XAIR_ERR_BAD_ARG;
    }
    record = &module->ops[op];
    memset(out_op, 0, sizeof(*out_op));
    out_op->opcode = record->opcode;
    out_op->dst = record->dst;
    memcpy(out_op->src, record->src, sizeof(out_op->src));
    out_op->src_count = record->src_count;
    out_op->endian = (xair_endian)record->endian;
    out_op->immediate = record->imm;
    return XAIR_OK;
}

xair_status xair_module_get_op_v3(const xair_module *module, xair_op_id op, xair_op_view_v3 *out_op) {
    const xair_op_rec *record;
    if (module == NULL || out_op == NULL || op >= module->op_count) return XAIR_ERR_BAD_ARG;
    record = &module->ops[op];
    out_op->opcode = record->opcode;
    out_op->input_offset = record->input_offset;
    out_op->input_count = record->input_count;
    out_op->result_offset = record->result_offset;
    out_op->result_count = record->result_count;
    out_op->attribute_offset = record->attribute_offset;
    out_op->source = record->source_count == 0 ? XAIR_INVALID_SOURCE_ID : module->op_sources[record->source_offset];
    return XAIR_OK;
}

xair_status xair_op_inputs(const xair_module *module, xair_op_id op,
    const xair_value_id **out_inputs, size_t *out_count) {
    const xair_op_rec *record;
    if (module == NULL || out_inputs == NULL || out_count == NULL || op >= module->op_count) return XAIR_ERR_BAD_ARG;
    record = &module->ops[op];
    *out_count = record->input_count;
    *out_inputs = record->input_count == 0 ? NULL : module->op_inputs + record->input_offset;
    return XAIR_OK;
}

xair_status xair_op_results(const xair_module *module, xair_op_id op,
    const xair_value_id **out_results, size_t *out_count) {
    const xair_op_rec *record;
    if (module == NULL || out_results == NULL || out_count == NULL || op >= module->op_count) return XAIR_ERR_BAD_ARG;
    record = &module->ops[op];
    *out_count = record->result_count;
    *out_results = record->result_count == 0 ? NULL : module->op_results + record->result_offset;
    return XAIR_OK;
}

xair_status xair_op_attributes_get(const xair_module *module, xair_op_id op,
    xair_op_attributes *out_attributes) {
    uint32_t index;
    if (module == NULL || out_attributes == NULL || op >= module->op_count) return XAIR_ERR_BAD_ARG;
    index = module->ops[op].attribute_offset;
    if (index == XAIR_INVALID_ATTRIBUTE_ID) { memset(out_attributes, 0, sizeof(*out_attributes)); return XAIR_OK; }
    if (index >= module->attribute_count) return XAIR_ERR_INTERNAL;
    *out_attributes = module->attributes[index].view;
    return XAIR_OK;
}

xair_status xair_op_immediate_wide(const xair_module *module, xair_op_id op,
    uint64_t *out_lo, uint64_t *out_hi) {
    if (module == NULL || out_lo == NULL || out_hi == NULL || op >= module->op_count) return XAIR_ERR_BAD_ARG;
    *out_lo = module->ops[op].imm; *out_hi = module->ops[op].imm_hi; return XAIR_OK;
}

xair_status xair_op_sources(const xair_module *module, xair_op_id op,
    const xair_source_id **out_sources, size_t *out_count) {
    const xair_op_rec *record;
    if (module == NULL || out_sources == NULL || out_count == NULL || op >= module->op_count) return XAIR_ERR_BAD_ARG;
    record = &module->ops[op];
    *out_count = record->source_count;
    *out_sources = record->source_count == 0 ? NULL : module->op_sources + record->source_offset;
    return XAIR_OK;
}

xair_status xair_source_operations(const xair_module *module, xair_source_id source,
    xair_op_id *out_ops, size_t capacity, size_t *out_count) {
    size_t i, count = 0;
    if (module == NULL || source >= module->source_count || out_count == NULL ||
        (capacity != 0 && out_ops == NULL)) return XAIR_ERR_BAD_ARG;
    for (i = 0; i < module->op_count; ++i) {
        const xair_op_rec *op = &module->ops[i]; size_t j;
        for (j = 0; j < op->source_count; ++j) {
            if (module->op_sources[op->source_offset + j] == source) {
                if (count < capacity) out_ops[count] = (xair_op_id)i;
                ++count; break;
            }
        }
    }
    *out_count = count;
    return count > capacity ? XAIR_ERR_RANGE : XAIR_OK;
}

xair_status xair_module_add_source(xair_module *module, const xair_source_record *record,
    xair_source_id *out_source) {
    xair_source_owned *owned;
    xair_status status;
    if (module == NULL || record == NULL || out_source == NULL || module->frozen ||
        module->source_count >= UINT32_MAX) return XAIR_ERR_BAD_ARG;
    status = grow_array((void **)&module->sources, sizeof(*module->sources),
        &module->source_cap, module->source_count + 1u);
    if (status != XAIR_OK) return status;
    owned = &module->sources[module->source_count];
    memset(owned, 0, sizeof(*owned));
    owned->view = *record;
    owned->decoder_name = copy_string(record->decoder_name);
    owned->decoder_version = copy_string(record->decoder_version);
    owned->semantic_id = copy_string(record->semantic_id);
    if ((record->decoder_name != NULL && owned->decoder_name == NULL) ||
        (record->decoder_version != NULL && owned->decoder_version == NULL) ||
        (record->semantic_id != NULL && owned->semantic_id == NULL)) {
        free(owned->decoder_name); free(owned->decoder_version); free(owned->semantic_id);
        return XAIR_ERR_OOM;
    }
    owned->view.decoder_name = owned->decoder_name;
    owned->view.decoder_version = owned->decoder_version;
    owned->view.semantic_id = owned->semantic_id;
    *out_source = (xair_source_id)module->source_count++;
    return XAIR_OK;
}

xair_status xair_module_get_source(const xair_module *module, xair_source_id source,
    xair_source_record *out_record) {
    if (module == NULL || out_record == NULL || source >= module->source_count) return XAIR_ERR_BAD_ARG;
    *out_record = module->sources[source].view;
    return XAIR_OK;
}

xair_status xair_module_set_current_source(xair_module *module, xair_source_id source) {
    if (module == NULL || module->frozen ||
        (source != XAIR_INVALID_SOURCE_ID && source >= module->source_count)) return XAIR_ERR_BAD_ARG;
    module->current_source = source;
    return XAIR_OK;
}

xair_source_id xair_module_current_source(const xair_module *module) {
    return module == NULL ? XAIR_INVALID_SOURCE_ID : module->current_source;
}

xair_status xair_terminator_sources(const xair_module *module, xair_block_id block,
    const xair_source_id **out_sources, size_t *out_count) {
    const xair_term_rec *term;
    if (!valid_block(module, block) || out_sources == NULL || out_count == NULL) return XAIR_ERR_BAD_ARG;
    term = &module->blocks[block].term;
    *out_count = term->source_count;
    *out_sources = term->source_count == 0 ? NULL : module->op_sources + term->source_offset;
    return XAIR_OK;
}

xair_status xair_block_ops(
    const xair_module *module,
    xair_block_id block,
    const xair_op_id **out_ops,
    size_t *out_count) {
    if (!valid_block(module, block) || out_ops == NULL || out_count == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    *out_ops = module->blocks[block].ops;
    *out_count = module->blocks[block].op_count;
    return XAIR_OK;
}

xair_status xair_block_terminator(
    const xair_module *module,
    xair_block_id block,
    xair_term_view *out_term) {
    const xair_term_rec *record;

    if (!valid_block(module, block) || out_term == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    record = &module->blocks[block].term;
    memset(out_term, 0, sizeof(*out_term));
    out_term->kind = (xair_term_kind_view)record->kind;
    out_term->condition = record->condition;
    out_term->true_target = record->true_target;
    out_term->false_target = record->false_target;
    out_term->true_args = term_args_const(module, record, 0);
    out_term->true_arg_count = record->true_arg_count;
    out_term->false_args = term_args_const(module, record, 1);
    out_term->false_arg_count = record->false_arg_count;
    out_term->code = record->code;
    out_term->source = record->source_count == 0 ? XAIR_INVALID_SOURCE_ID :
        module->op_sources[record->source_offset];
    return XAIR_OK;
}

xair_status xair_block_create(xair_module *module, const char *name, xair_block_id *out_block) {
    xair_status status;
    xair_block_id id;
    xair_block_rec *block;

    if (module == NULL || out_block == NULL || module->frozen) {
        return XAIR_ERR_BAD_ARG;
    }
    if (module->block_count >= UINT32_MAX) {
        return XAIR_ERR_RANGE;
    }
    status = grow_array((void **)&module->blocks, sizeof(*module->blocks), &module->block_cap, module->block_count + 1);
    if (status != XAIR_OK) {
        return status;
    }
    id = (xair_block_id)module->block_count;
    block = &module->blocks[id];
    memset(block, 0, sizeof(*block));
    block->name = copy_name(name, "bb", id);
    if (block->name == NULL) return XAIR_ERR_OOM;
    module->block_count++;
    block->term.condition = XAIR_INVALID_ID;
    block->term.true_target = XAIR_INVALID_ID;
    block->term.false_target = XAIR_INVALID_ID;
    *out_block = id;
    return XAIR_OK;
}

xair_status xair_block_add_param(
    xair_module *module,
    xair_block_id block,
    xair_type type,
    const char *name,
    xair_value_id *out_value) {
    xair_status status;
    xair_value_id value;
    xair_block_rec *bb;

    if (module == NULL || out_value == NULL || !valid_block(module, block) || !is_value_type(type)) {
        return XAIR_ERR_BAD_ARG;
    }
    bb = &module->blocks[block];
    if (bb->term.kind != XAIR_TERM_NONE) {
        return XAIR_ERR_BAD_ARG;
    }
    status = add_value(module, block, type, name, &value);
    if (status != XAIR_OK) {
        return status;
    }
    status = append_param(bb, value);
    if (status != XAIR_OK) {
        module->value_count--;
        return status;
    }
    *out_value = value;
    return XAIR_OK;
}

size_t xair_block_param_count(const xair_module *module, xair_block_id block) {
    if (module == NULL || !valid_block(module, block)) {
        return 0;
    }
    return module->blocks[block].param_count;
}

xair_status xair_block_param_value(
    const xair_module *module,
    xair_block_id block,
    size_t index,
    xair_value_id *out_value) {
    const xair_block_rec *bb;

    if (module == NULL || out_value == NULL || !valid_block(module, block)) {
        return XAIR_ERR_BAD_ARG;
    }
    bb = &module->blocks[block];
    if (index >= bb->param_count) {
        return XAIR_ERR_RANGE;
    }
    *out_value = bb->params[index];
    return XAIR_OK;
}

xair_status xair_build_const_u64(
    xair_module *module,
    xair_block_id block,
    xair_type type,
    uint64_t value,
    const char *name,
    xair_value_id *out_value) {
    if (!(type.kind == XAIR_TYPE_INT || type.kind == XAIR_TYPE_ADDR) || type.bits > 64) {
        return XAIR_ERR_BAD_ARG;
    }
    return add_op(module, block, XAIR_OP_CONST_U64, type, NULL, 0, value, XAIR_ENDIAN_LE, name, out_value);
}

xair_status xair_build_unary(
    xair_module *module,
    xair_block_id block,
    xair_opcode opcode,
    xair_type result_type,
    xair_value_id src,
    const char *name,
    xair_value_id *out_value) {
    xair_value_id srcs[1];

    if (!valid_value(module, src)) {
        return XAIR_ERR_BAD_ARG;
    }
    srcs[0] = src;
    return add_op(module, block, opcode, result_type, srcs, 1, 0, XAIR_ENDIAN_LE, name, out_value);
}

xair_status xair_build_binary(
    xair_module *module,
    xair_block_id block,
    xair_opcode opcode,
    xair_type result_type,
    xair_value_id lhs,
    xair_value_id rhs,
    const char *name,
    xair_value_id *out_value) {
    xair_value_id srcs[2];

    if (!valid_value(module, lhs) || !valid_value(module, rhs) || opcode == XAIR_OP_FLAGS_SHL) {
        return XAIR_ERR_BAD_ARG;
    }
    srcs[0] = lhs;
    srcs[1] = rhs;
    return add_op(module, block, opcode, result_type, srcs, 2, 0, XAIR_ENDIAN_LE, name, out_value);
}

xair_status xair_build_shift_flags(
    xair_module *module,
    xair_block_id block,
    xair_value_id value,
    xair_value_id count,
    xair_value_id prior_flags,
    const char *name,
    xair_value_id *out_value) {
    xair_value_id inputs[3];
    xair_type result_type = xair_type_flags(6);
    xair_op_spec_v3 spec;
    const char *names[1];

    if (!valid_value(module, value) || !valid_value(module, count) ||
        !valid_value(module, prior_flags)) return XAIR_ERR_BAD_ARG;
    inputs[0] = value; inputs[1] = count; inputs[2] = prior_flags;
    names[0] = name;
    memset(&spec, 0, sizeof(spec));
    spec.opcode = XAIR_OP_FLAGS_SHL;
    spec.inputs = inputs; spec.input_count = 3u;
    spec.result_types = &result_type; spec.result_names = names; spec.result_count = 1u;
    spec.source = module->current_source;
    return xair_build_op_v3(module, block, &spec, out_value);
}

xair_status xair_build_extract(
    xair_module *module,
    xair_block_id block,
    xair_type result_type,
    xair_value_id src,
    uint16_t lsb,
    const char *name,
    xair_value_id *out_value) {
    xair_value_id srcs[1];

    if (!valid_value(module, src)) {
        return XAIR_ERR_BAD_ARG;
    }
    srcs[0] = src;
    return add_op(module, block, XAIR_OP_EXTRACT, result_type, srcs, 1,
        (uint64_t)lsb, XAIR_ENDIAN_LE, name, out_value);
}

xair_status xair_build_select(
    xair_module *module,
    xair_block_id block,
    xair_value_id condition,
    xair_value_id true_value,
    xair_value_id false_value,
    const char *name,
    xair_value_id *out_value) {
    xair_value_id srcs[3];

    if (!valid_value(module, condition) || !valid_value(module, true_value) ||
        !valid_value(module, false_value)) {
        return XAIR_ERR_BAD_ARG;
    }
    srcs[0] = condition;
    srcs[1] = true_value;
    srcs[2] = false_value;
    return add_op(module, block, XAIR_OP_SELECT, module->values[true_value].type,
        srcs, 3, 0, XAIR_ENDIAN_LE, name, out_value);
}

xair_status xair_build_load(
    xair_module *module,
    xair_block_id block,
    xair_type result_type,
    xair_value_id memory,
    xair_value_id address,
    xair_endian endian,
    const char *name,
    xair_value_id *out_value) {
    xair_value_id srcs[2];
    xair_op_attributes attr;
    xair_op_spec_v3 spec;
    const char *names[1];

    if (!valid_value(module, memory) || !valid_value(module, address) ||
        (endian != XAIR_ENDIAN_LE && endian != XAIR_ENDIAN_BE)) {
        return XAIR_ERR_BAD_ARG;
    }
    srcs[0] = memory;
    srcs[1] = address;
    memset(&attr, 0, sizeof(attr)); attr.kind = XAIR_ATTR_MEMORY;
    attr.effects = XAIR_EFFECT_READ_MEMORY | XAIR_EFFECT_MAY_FAULT;
    attr.width_bits = result_type.bits; attr.address_space = module->values[memory].type.aux;
    attr.endian = endian; attr.access_category = XAIR_ACCESS_UNKNOWN;
    memset(&spec, 0, sizeof(spec)); names[0] = name; spec.opcode = XAIR_OP_LOAD;
    spec.inputs = srcs; spec.input_count = 2u; spec.result_types = &result_type;
    spec.result_names = names; spec.result_count = 1u; spec.attributes = &attr;
    spec.source = module->current_source;
    return xair_build_op_v3(module, block, &spec, out_value);
}

xair_status xair_build_store(
    xair_module *module,
    xair_block_id block,
    xair_value_id memory,
    xair_value_id address,
    xair_value_id data,
    xair_endian endian,
    const char *name,
    xair_value_id *out_memory) {
    xair_value_id srcs[3];
    xair_op_attributes attr;
    xair_op_spec_v3 spec;
    xair_type result_type;
    const char *names[1];

    if (!valid_value(module, memory) || !valid_value(module, address) || !valid_value(module, data) ||
        (endian != XAIR_ENDIAN_LE && endian != XAIR_ENDIAN_BE)) {
        return XAIR_ERR_BAD_ARG;
    }
    srcs[0] = memory;
    srcs[1] = address;
    srcs[2] = data;
    result_type = module->values[memory].type;
    memset(&attr, 0, sizeof(attr)); attr.kind = XAIR_ATTR_MEMORY;
    attr.effects = XAIR_EFFECT_WRITE_MEMORY | XAIR_EFFECT_MAY_FAULT;
    attr.width_bits = module->values[data].type.bits; attr.address_space = result_type.aux;
    attr.endian = endian; attr.access_category = XAIR_ACCESS_UNKNOWN;
    memset(&spec, 0, sizeof(spec)); names[0] = name; spec.opcode = XAIR_OP_STORE;
    spec.inputs = srcs; spec.input_count = 3u; spec.result_types = &result_type;
    spec.result_names = names; spec.result_count = 1u; spec.attributes = &attr;
    spec.source = module->current_source;
    return xair_build_op_v3(module, block, &spec, out_memory);
}

xair_status xair_build_op_v3(
    xair_module *module, xair_block_id block, const xair_op_spec_v3 *spec,
    xair_value_id *out_results) {
    xair_op_rec *op;
    xair_block_rec *bb;
    xair_op_id op_id;
    xair_status status;
    size_t i;
    if (module == NULL || spec == NULL || module->frozen || !valid_block(module, block) ||
        spec->input_count > UINT16_MAX || spec->result_count > UINT16_MAX ||
        (spec->input_count != 0 && spec->inputs == NULL) ||
        (spec->result_count != 0 && (spec->result_types == NULL || out_results == NULL)) ||
        (spec->source != XAIR_INVALID_SOURCE_ID && spec->source >= module->source_count) ||
        module->op_count >= UINT32_MAX) return XAIR_ERR_BAD_ARG;
    bb = &module->blocks[block];
    if (bb->term.kind != XAIR_TERM_NONE) return XAIR_ERR_BAD_ARG;
    for (i = 0; i < spec->input_count; ++i) if (!valid_value(module, spec->inputs[i])) return XAIR_ERR_BAD_ARG;
    for (i = 0; i < spec->result_count; ++i) if (!is_value_type(spec->result_types[i])) return XAIR_ERR_BAD_ARG;
    status = grow_array((void **)&module->ops, sizeof(*module->ops), &module->op_cap, module->op_count + 1u);
    if (status != XAIR_OK) return status;
    op_id = (xair_op_id)module->op_count++;
    op = &module->ops[op_id];
    memset(op, 0, sizeof(*op));
    op->opcode = spec->opcode;
    op->dst = XAIR_INVALID_ID;
    op->attribute_offset = XAIR_INVALID_ATTRIBUTE_ID;
    status = append_ids(&module->op_inputs, &module->op_input_count, &module->op_input_cap,
        spec->inputs, spec->input_count, &op->input_offset);
    if (status != XAIR_OK) goto fail;
    op->input_count = (uint16_t)spec->input_count;
    op->src_count = (uint8_t)(spec->input_count > 3u ? 3u : spec->input_count);
    for (i = 0; i < op->src_count; ++i) op->src[i] = spec->inputs[i];
    if (spec->attributes != NULL) op->endian = (uint8_t)spec->attributes->endian;
    for (i = 0; i < spec->result_count; ++i) {
        const char *name = spec->result_names == NULL ? NULL : spec->result_names[i];
        status = add_value(module, block, spec->result_types[i], name, &out_results[i]);
        if (status != XAIR_OK) goto fail;
        module->values[out_results[i]].op = op_id;
    }
    status = append_ids(&module->op_results, &module->op_result_count, &module->op_result_cap,
        out_results, spec->result_count, &op->result_offset);
    if (status != XAIR_OK) goto fail;
    op->result_count = (uint16_t)spec->result_count;
    if (spec->result_count != 0) op->dst = out_results[0];
    status = add_attributes(module, spec->attributes, &op->attribute_offset);
    if (status != XAIR_OK) goto fail;
    status = append_op_source(module, op,
        spec->source == XAIR_INVALID_SOURCE_ID ? module->current_source : spec->source);
    if (status != XAIR_OK) goto fail;
    status = append_op(bb, op_id);
    if (status != XAIR_OK) goto fail;
    return XAIR_OK;
fail:
    module->op_count--;
    return status;
}

xair_status xair_build_const_wide(
    xair_module *module, xair_block_id block, xair_type type,
    const uint8_t *bytes, size_t byte_count, const char *name, xair_value_id *out_value) {
    xair_op_spec_v3 spec;
    const char *names[1];
    xair_status status;
    xair_op_rec *op;
    size_t expected;
    if (module == NULL || !is_int(type) || type.bits == 0 || type.bits > 128 || bytes == NULL) return XAIR_ERR_BAD_ARG;
    expected = (type.bits + 7u) / 8u;
    if (byte_count != expected || (type.bits % 8u != 0u &&
        (bytes[byte_count - 1u] >> (type.bits % 8u)) != 0u)) return XAIR_ERR_RANGE;
    memset(&spec, 0, sizeof(spec)); names[0] = name;
    spec.opcode = XAIR_OP_CONST_WIDE; spec.result_types = &type; spec.result_names = names;
    spec.result_count = 1u; spec.source = module->current_source;
    status = xair_build_op_v3(module, block, &spec, out_value);
    if (status != XAIR_OK) return status;
    op = &module->ops[module->values[*out_value].op];
    for (expected = 0; expected < byte_count && expected < 8u; ++expected)
        op->imm |= ((uint64_t)bytes[expected]) << (expected * 8u);
    for (; expected < byte_count; ++expected)
        op->imm_hi |= ((uint64_t)bytes[expected]) << ((expected - 8u) * 8u);
    return XAIR_OK;
}

static xair_status build_origin_value(xair_module *module, xair_block_id block,
    xair_opcode opcode, xair_type type, const char *origin, const char *name,
    xair_value_id *out_value) {
    xair_op_attributes attr;
    xair_op_spec_v3 spec;
    const char *names[1];
    memset(&attr, 0, sizeof(attr)); attr.semantic_id = origin; attr.kind = XAIR_ATTR_OPAQUE;
    memset(&spec, 0, sizeof(spec)); names[0] = name; spec.opcode = opcode;
    spec.result_types = &type; spec.result_names = names; spec.result_count = 1u;
    spec.attributes = &attr; spec.source = module == NULL ? XAIR_INVALID_SOURCE_ID : module->current_source;
    return xair_build_op_v3(module, block, &spec, out_value);
}

xair_status xair_build_unknown(xair_module *module, xair_block_id block, xair_type type,
    const char *origin, const char *name, xair_value_id *out_value) {
    return build_origin_value(module, block, XAIR_OP_UNKNOWN, type, origin, name, out_value);
}

xair_status xair_build_undef(xair_module *module, xair_block_id block, xair_type type,
    const char *origin, const char *name, xair_value_id *out_value) {
    return build_origin_value(module, block, XAIR_OP_UNDEF, type, origin, name, out_value);
}

xair_status xair_build_opaque(xair_module *module, xair_block_id block, int effectful,
    const xair_value_id *inputs, size_t input_count, const xair_type *result_types,
    const char *const *result_names, size_t result_count,
    const xair_op_attributes *attributes, xair_value_id *out_results) {
    xair_op_spec_v3 spec;
    memset(&spec, 0, sizeof(spec));
    spec.opcode = effectful ? XAIR_OP_OPAQUE_EFFECT : XAIR_OP_OPAQUE_PURE;
    spec.inputs = inputs; spec.input_count = input_count; spec.result_types = result_types;
    spec.result_names = result_names; spec.result_count = result_count;
    spec.attributes = attributes; spec.source = module == NULL ? XAIR_INVALID_SOURCE_ID : module->current_source;
    return xair_build_op_v3(module, block, &spec, out_results);
}

xair_status xair_build_call(xair_module *module, xair_block_id block,
    const xair_value_id *inputs, size_t input_count, const xair_type *result_types,
    const char *const *result_names, size_t result_count,
    const xair_op_attributes *attributes, xair_value_id *out_results) {
    xair_op_spec_v3 spec;
    if (attributes == NULL || attributes->kind != XAIR_ATTR_CALL) return XAIR_ERR_BAD_ARG;
    memset(&spec, 0, sizeof(spec)); spec.opcode = XAIR_OP_CALL;
    spec.inputs = inputs; spec.input_count = input_count; spec.result_types = result_types;
    spec.result_names = result_names; spec.result_count = result_count;
    spec.attributes = attributes; spec.source = module == NULL ? XAIR_INVALID_SOURCE_ID : module->current_source;
    return xair_build_op_v3(module, block, &spec, out_results);
}

xair_status xair_block_reopen(xair_module *module, xair_block_id block) {
    xair_term_rec *term;
    if (module == NULL || module->frozen || !valid_block(module, block)) return XAIR_ERR_BAD_ARG;
    term = &module->blocks[block].term;
    memset(term, 0, sizeof(*term));
    term->kind = XAIR_TERM_NONE;
    term->condition = term->true_target = term->false_target = XAIR_INVALID_ID;
    return XAIR_OK;
}

static xair_status set_term(xair_module *module, xair_block_id block, const xair_term_rec *term) {
    xair_status status;
    xair_term_rec copy;
    if (module == NULL || module->frozen || !valid_block(module, block) ||
        term == NULL || module->blocks[block].term.kind != XAIR_TERM_NONE) {
        return XAIR_ERR_BAD_ARG;
    }
    copy = *term;
    if (module->current_source != XAIR_INVALID_SOURCE_ID) {
        if (module->op_source_count > UINT32_MAX) return XAIR_ERR_RANGE;
        status = grow_array((void **)&module->op_sources, sizeof(*module->op_sources),
            &module->op_source_cap, module->op_source_count + 1u);
        if (status != XAIR_OK) return status;
        copy.source_offset = (uint32_t)module->op_source_count;
        copy.source_count = 1u;
        module->op_sources[module->op_source_count++] = module->current_source;
    }
    module->blocks[block].term = copy;
    return XAIR_OK;
}

xair_status xair_set_jump(
    xair_module *module,
    xair_block_id block,
    xair_block_id target,
    const xair_value_id *args,
    size_t arg_count) {
    xair_term_rec term;
    xair_status status;

    if (module == NULL || module->frozen || !valid_block(module, block) ||
        module->blocks[block].term.kind != XAIR_TERM_NONE || !valid_block(module, target)) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(&term, 0, sizeof(term));
    term.kind = XAIR_TERM_JUMP;
    term.condition = XAIR_INVALID_ID;
    term.true_target = target;
    term.false_target = XAIR_INVALID_ID;
    status = append_term_args(module, args, arg_count, &term.true_arg_offset);
    if (status != XAIR_OK) {
        return status;
    }
    term.true_arg_count = arg_count;
    return set_term(module, block, &term);
}

xair_status xair_set_cbranch(
    xair_module *module,
    xair_block_id block,
    xair_value_id condition,
    xair_block_id true_target,
    const xair_value_id *true_args,
    size_t true_arg_count,
    xair_block_id false_target,
    const xair_value_id *false_args,
    size_t false_arg_count) {
    xair_term_rec term;
    xair_status status;

    if (module == NULL || module->frozen || !valid_block(module, block) ||
        module->blocks[block].term.kind != XAIR_TERM_NONE ||
        !valid_value(module, condition) || !valid_block(module, true_target) ||
        !valid_block(module, false_target)) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(&term, 0, sizeof(term));
    term.kind = XAIR_TERM_CBRANCH;
    term.condition = condition;
    term.true_target = true_target;
    term.false_target = false_target;
    status = append_term_args(module, true_args, true_arg_count, &term.true_arg_offset);
    if (status != XAIR_OK) {
        return status;
    }
    term.true_arg_count = true_arg_count;
    status = append_term_args(module, false_args, false_arg_count, &term.false_arg_offset);
    if (status != XAIR_OK) {
        return status;
    }
    term.false_arg_count = false_arg_count;
    return set_term(module, block, &term);
}

xair_status xair_set_return(
    xair_module *module,
    xair_block_id block,
    const xair_value_id *values,
    size_t value_count) {
    xair_term_rec term;
    xair_status status;

    if (module == NULL || module->frozen || !valid_block(module, block) ||
        module->blocks[block].term.kind != XAIR_TERM_NONE) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(&term, 0, sizeof(term));
    term.kind = XAIR_TERM_RETURN;
    term.condition = XAIR_INVALID_ID;
    term.true_target = XAIR_INVALID_ID;
    term.false_target = XAIR_INVALID_ID;
    status = append_term_args(module, values, value_count, &term.true_arg_offset);
    if (status != XAIR_OK) {
        return status;
    }
    term.true_arg_count = value_count;
    return set_term(module, block, &term);
}

xair_status xair_set_trap(xair_module *module, xair_block_id block, uint32_t code) {
    xair_term_rec term;
    if (module == NULL || module->frozen || !valid_block(module, block) ||
        module->blocks[block].term.kind != XAIR_TERM_NONE) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(&term, 0, sizeof(term));
    term.kind = XAIR_TERM_TRAP;
    term.condition = XAIR_INVALID_ID;
    term.true_target = XAIR_INVALID_ID;
    term.false_target = XAIR_INVALID_ID;
    term.code = code;
    return set_term(module, block, &term);
}

xair_status xair_set_fault(xair_module *module, xair_block_id block, uint32_t code) {
    xair_term_rec term;
    if (module == NULL || module->frozen || !valid_block(module, block) ||
        module->blocks[block].term.kind != XAIR_TERM_NONE) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(&term, 0, sizeof(term));
    term.kind = XAIR_TERM_FAULT;
    term.condition = XAIR_INVALID_ID;
    term.true_target = XAIR_INVALID_ID;
    term.false_target = XAIR_INVALID_ID;
    term.code = code;
    return set_term(module, block, &term);
}

xair_type xair_value_type(const xair_module *module, xair_value_id value) {
    xair_type invalid = {XAIR_TYPE_INVALID, 0, 0};
    return valid_value(module, value) ? module->values[value].type : invalid;
}

const char *xair_value_name(const xair_module *module, xair_value_id value) {
    return valid_value(module, value) ? module->values[value].name : NULL;
}

static xair_status verify_binary_op(const xair_module *module, const xair_op_rec *op, xair_block_id block, xair_error *error) {
    xair_type out = module->values[op->dst].type;
    xair_type lhs = module->values[op->src[0]].type;
    xair_type rhs = module->values[op->src[1]].type;

    switch (op->opcode) {
    case XAIR_OP_ADD:
    case XAIR_OP_SUB:
        if (!xair_type_equal(lhs, rhs) || !is_int(lhs) || !xair_type_equal(out, lhs)) {
            return set_error(error, block, op->dst, "%s requires matching integer operands", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_MUL:
    case XAIR_OP_UDIV:
    case XAIR_OP_SDIV:
    case XAIR_OP_UREM:
    case XAIR_OP_SREM:
    case XAIR_OP_AND:
    case XAIR_OP_OR:
    case XAIR_OP_XOR:
        if (!xair_type_equal(lhs, rhs) || !is_int(lhs) || !xair_type_equal(out, lhs)) {
            return set_error(error, block, op->dst, "%s requires matching integer operands", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_SHL:
    case XAIR_OP_LSHR:
    case XAIR_OP_ASHR:
    case XAIR_OP_ROL:
    case XAIR_OP_ROR:
        if (!is_int(lhs) || !is_int(rhs) || !xair_type_equal(out, lhs)) {
            return set_error(error, block, op->dst, "%s requires integer operands and lhs result type", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_EQ:
    case XAIR_OP_NE:
    case XAIR_OP_ULT:
    case XAIR_OP_ULE:
        if (!xair_type_equal(lhs, rhs) || !(is_int(lhs) || is_addr(lhs)) || !is_i1(out)) {
            return set_error(error, block, op->dst, "%s requires matching int or addr operands and i1 result", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_SLT:
    case XAIR_OP_SLE:
        if (!xair_type_equal(lhs, rhs) || !is_int(lhs) || !is_i1(out)) {
            return set_error(error, block, op->dst, "%s requires matching integer operands and i1 result", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_CONCAT:
        if (!is_int(lhs) || !is_int(rhs) || !is_int(out) || out.bits != (uint16_t)(lhs.bits + rhs.bits)) {
            return set_error(error, block, op->dst, "concat result width must equal input width sum");
        }
        return XAIR_OK;
    case XAIR_OP_ADDR_ADD:
    case XAIR_OP_ADDR_SUB:
        if (!is_addr(lhs) || !is_int(rhs) || lhs.bits != rhs.bits || !xair_type_equal(out, lhs)) {
            return set_error(error, block, op->dst, "%s requires addrN, iN -> addrN", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_FLAGS_ADD:
    case XAIR_OP_FLAGS_SUB:
        if (!xair_type_equal(lhs, rhs) || !is_int(lhs) || !is_flags(out)) {
            return set_error(error, block, op->dst, "%s requires matching integer operands and flags result", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_FLAGS_SHL:
        if (!xair_type_equal(lhs, rhs) || !is_int(lhs) || !is_flags(out) ||
            op->src_count != 3u || !is_flags(module->values[op->src[2]].type) ||
            !xair_type_equal(out, module->values[op->src[2]].type)) {
            return set_error(error, block, op->dst,
                "flags_shl requires matching integer value/count and explicit prior flags");
        }
        return XAIR_OK;
    default:
        return set_error(error, block, op->dst, "opcode is not a binary operation");
    }
}

static xair_status verify_unary_op(const xair_module *module, const xair_op_rec *op, xair_block_id block, xair_error *error) {
    xair_type out = module->values[op->dst].type;
    xair_type src = module->values[op->src[0]].type;

    switch (op->opcode) {
    case XAIR_OP_ZEXT:
    case XAIR_OP_SEXT:
        if (!is_int(src) || !is_int(out) || out.bits <= src.bits) {
            return set_error(error, block, op->dst, "%s requires widening integer result", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    case XAIR_OP_TRUNC:
        if (!is_int(src) || !is_int(out) || out.bits >= src.bits) {
            return set_error(error, block, op->dst, "trunc requires narrowing integer result");
        }
        return XAIR_OK;
    case XAIR_OP_EXTRACT:
        if (!is_int(src) || !is_int(out) || op->imm >= src.bits ||
            out.bits > (uint16_t)(src.bits - (uint16_t)op->imm)) {
            return set_error(error, block, op->dst, "extract requires an in-range integer bit slice");
        }
        return XAIR_OK;
    case XAIR_OP_INT_TO_ADDR:
        if (!is_int(src) || !is_addr(out) || src.bits != out.bits) {
            return set_error(error, block, op->dst, "int_to_addr requires iN -> addrN");
        }
        return XAIR_OK;
    case XAIR_OP_ADDR_TO_INT:
        if (!is_addr(src) || !is_int(out) || src.bits != out.bits) {
            return set_error(error, block, op->dst, "addr_to_int requires addrN -> iN");
        }
        return XAIR_OK;
    case XAIR_OP_FLAGS_LOGIC:
        if (!is_int(src) || !is_flags(out)) {
            return set_error(error, block, op->dst, "flags_logic requires integer input and flags result");
        }
        return XAIR_OK;
    case XAIR_OP_FLAG_ZF:
    case XAIR_OP_FLAG_CF:
    case XAIR_OP_FLAG_OF:
    case XAIR_OP_FLAG_SF:
    case XAIR_OP_FLAG_PF:
    case XAIR_OP_FLAG_AF:
        if (!is_flags(src) || !is_i1(out)) {
            return set_error(error, block, op->dst, "%s requires flags input and i1 result", xair_opcode_name(op->opcode));
        }
        return XAIR_OK;
    default:
        return set_error(error, block, op->dst, "opcode is not a unary operation");
    }
}

static xair_status verify_memory_op(const xair_module *module, const xair_op_rec *op, xair_block_id block, xair_error *error) {
    xair_type out = module->values[op->dst].type;
    xair_type mem = module->values[op->src[0]].type;
    xair_type addr = module->values[op->src[1]].type;

    if (op->endian != XAIR_ENDIAN_LE && op->endian != XAIR_ENDIAN_BE) {
        return set_error(error, block, op->dst, "invalid memory endianness");
    }
    if (!is_mem(mem) || !is_addr(addr) || mem.bits != addr.bits) {
        return set_error(error, block, op->dst, "memory operation requires mem<space,N> and addrN");
    }
    if (op->opcode == XAIR_OP_LOAD) {
        if (!is_value_type(out) || is_mem(out)) {
            return set_error(error, block, op->dst, "load result must be a non-memory value type");
        }
        return XAIR_OK;
    }
    if (op->opcode == XAIR_OP_STORE) {
        xair_type data = module->values[op->src[2]].type;
        if (!xair_type_equal(out, mem) || !is_value_type(data) || is_mem(data)) {
            return set_error(error, block, op->dst, "store result must be the input memory type and data must be non-memory");
        }
        return XAIR_OK;
    }
    return set_error(error, block, op->dst, "opcode is not a memory operation");
}

static xair_status verify_select_op(
    const xair_module *module,
    const xair_op_rec *op,
    xair_block_id block,
    xair_error *error) {
    xair_type out = module->values[op->dst].type;
    xair_type condition = module->values[op->src[0]].type;
    xair_type true_type = module->values[op->src[1]].type;
    xair_type false_type = module->values[op->src[2]].type;

    if (!is_i1(condition) || !xair_type_equal(true_type, false_type) ||
        !xair_type_equal(out, true_type) || is_mem(out)) {
        return set_error(error, block, op->dst,
            "select requires i1 condition and matching non-memory value operands");
    }
    return XAIR_OK;
}

static xair_status verify_op(const xair_module *module, const xair_op_rec *op, xair_block_id block, xair_error *error) {
    xair_type out;
    size_t i;

    if (op->src_count > 3 ||
        !span_fits(op->input_offset, op->input_count, module->op_input_count) ||
        !span_fits(op->result_offset, op->result_count, module->op_result_count) ||
        !span_fits(op->source_offset, op->source_count, module->op_source_count) ||
        (op->attribute_offset != XAIR_INVALID_ATTRIBUTE_ID && op->attribute_offset >= module->attribute_count))
        return set_error(error, block, XAIR_INVALID_ID, "operation span is out of bounds");
    for (i = 0; i < op->src_count; ++i) {
        if (!valid_value(module, op->src[i])) {
            return set_error(error, block, op->src[i], "operation fixed source id is invalid");
        }
    }
    for (i = 0; i < op->result_count; ++i) {
        if (!valid_value(module, module->op_results[op->result_offset + i])) {
            return set_error(error, block, XAIR_INVALID_ID, "operation result id is invalid");
        }
    }
    if (op->result_count == 0) {
        if (op->dst != XAIR_INVALID_ID) {
            return set_error(error, block, op->dst, "resultless operation has destination");
        }
    } else if (op->dst != module->op_results[op->result_offset]) {
        return set_error(error, block, op->dst, "operation destination does not match first result");
    }
    for (i = 0; i < op->source_count; ++i) {
        if (module->op_sources[op->source_offset + i] >= module->source_count) {
            return set_error(error, block, XAIR_INVALID_ID, "operation source id is invalid");
        }
    }
    switch (op->opcode) {
    case XAIR_OP_CONST_WIDE:
        if (op->input_count != 0 || op->result_count != 1 ||
            !is_int(module->values[module->op_results[op->result_offset]].type))
            return set_error(error, block, op->dst, "const_wide requires one integer result");
        return XAIR_OK;
    case XAIR_OP_UNKNOWN:
    case XAIR_OP_UNDEF:
        if (op->input_count != 0 || op->result_count != 1)
            return set_error(error, block, op->dst, "unknown/undef requires exactly one result");
        return XAIR_OK;
    case XAIR_OP_OPAQUE_PURE:
    case XAIR_OP_OPAQUE_EFFECT:
    case XAIR_OP_CALL:
    case XAIR_OP_INTRINSIC:
        if (op->attribute_offset == XAIR_INVALID_ATTRIBUTE_ID)
            return set_error(error, block, op->dst, "opaque/call operation requires attributes");
        if (op->opcode == XAIR_OP_OPAQUE_EFFECT &&
            !opcode_is_effectful(op->opcode, &module->attributes[op->attribute_offset].view))
            return set_error(error, block, op->dst, "effectful opaque operation has no effects");
        return XAIR_OK;
    case XAIR_OP_MEMORY_BARRIER:
        if (op->result_count != 0 || op->attribute_offset == XAIR_INVALID_ATTRIBUTE_ID)
            return set_error(error, block, XAIR_INVALID_ID, "memory barrier requires attributes and no results");
        return XAIR_OK;
    default:
        break;
    }

    if (op->dst >= module->value_count) {
        return set_error(error, block, XAIR_INVALID_ID, "operation has invalid destination");
    }
    out = module->values[op->dst].type;
    if (!is_value_type(out)) {
        return set_error(error, block, op->dst, "operation destination has invalid type");
    }
    switch (op->opcode) {
    case XAIR_OP_CONST_U64:
        if (op->src_count != 0 || !((is_int(out) || is_addr(out)) && out.bits <= 64)) {
            return set_error(error, block, op->dst, "const requires iN/addrN result up to 64 bits");
        }
        return XAIR_OK;
    case XAIR_OP_ZEXT:
    case XAIR_OP_SEXT:
    case XAIR_OP_TRUNC:
    case XAIR_OP_EXTRACT:
    case XAIR_OP_INT_TO_ADDR:
    case XAIR_OP_ADDR_TO_INT:
    case XAIR_OP_FLAGS_LOGIC:
    case XAIR_OP_FLAG_ZF:
    case XAIR_OP_FLAG_CF:
    case XAIR_OP_FLAG_OF:
    case XAIR_OP_FLAG_SF:
    case XAIR_OP_FLAG_PF:
    case XAIR_OP_FLAG_AF:
        if (op->src_count != 1) {
            return set_error(error, block, op->dst, "unary operation has wrong source count");
        }
        return verify_unary_op(module, op, block, error);
    case XAIR_OP_SELECT:
        if (op->src_count != 3) {
            return set_error(error, block, op->dst, "select has wrong source count");
        }
        return verify_select_op(module, op, block, error);
    case XAIR_OP_FLAGS_SHL:
        if (op->src_count != 3) {
            return set_error(error, block, op->dst,
                "flags_shl requires value, count and prior-flags operands");
        }
        return verify_binary_op(module, op, block, error);
    case XAIR_OP_LOAD:
        if (op->src_count != 2) {
            return set_error(error, block, op->dst, "load has wrong source count");
        }
        return verify_memory_op(module, op, block, error);
    case XAIR_OP_STORE:
        if (op->src_count != 3) {
            return set_error(error, block, op->dst, "store has wrong source count");
        }
        return verify_memory_op(module, op, block, error);
    default:
        if (op->src_count != 2) {
            return set_error(error, block, op->dst, "binary operation has wrong source count");
        }
        return verify_binary_op(module, op, block, error);
    }
}

static xair_status verify_target_args(
    const xair_module *module,
    xair_block_id src_block,
    const unsigned char *available,
    xair_block_id target,
    const xair_value_id *args,
    size_t arg_count,
    xair_error *error) {
    const xair_block_rec *target_block;
    size_t i;

    if (!valid_block(module, target)) {
        return set_error(error, src_block, XAIR_INVALID_ID, "terminator target is invalid");
    }
    target_block = &module->blocks[target];
    if (target_block->param_count != arg_count) {
        return set_error(error, src_block, XAIR_INVALID_ID, "terminator argument count does not match target parameters");
    }
    for (i = 0; i < arg_count; ++i) {
        xair_value_id arg = args[i];
        xair_value_id param = target_block->params[i];
        if (!value_is_available(module, available, arg)) {
            return set_error(error, src_block, arg, "terminator argument is not available in source block");
        }
        if (!xair_type_equal(module->values[arg].type, module->values[param].type)) {
            return set_error(error, src_block, arg,
                "terminator argument %u type %u/%u/%u does not match parameter %u type %u/%u/%u",
                (unsigned)arg, (unsigned)module->values[arg].type.kind, (unsigned)module->values[arg].type.bits,
                (unsigned)module->values[arg].type.aux, (unsigned)param, (unsigned)module->values[param].type.kind,
                (unsigned)module->values[param].type.bits, (unsigned)module->values[param].type.aux);
        }
    }
    return XAIR_OK;
}

static xair_status verify_term(
    const xair_module *module,
    xair_block_id block_id,
    const unsigned char *available,
    xair_error *error) {
    const xair_block_rec *block = &module->blocks[block_id];
    size_t i;

    if (!span_fits(block->term.source_offset, block->term.source_count, module->op_source_count) ||
        !span_fits(block->term.true_arg_offset, block->term.true_arg_count, module->term_arg_count) ||
        !span_fits(block->term.false_arg_offset, block->term.false_arg_count, module->term_arg_count)) {
        return set_error(error, block_id, XAIR_INVALID_ID, "terminator span is out of bounds");
    }
    for (i = 0; i < block->term.source_count; ++i) {
        if (module->op_sources[block->term.source_offset + i] >= module->source_count) {
            return set_error(error, block_id, XAIR_INVALID_ID, "terminator source id is invalid");
        }
    }
    switch (block->term.kind) {
    case XAIR_TERM_NONE:
        return set_error(error, block_id, XAIR_INVALID_ID, "block has no terminator");
    case XAIR_TERM_JUMP:
        return verify_target_args(
            module,
            block_id,
            available,
            block->term.true_target,
            term_args_const(module, &block->term, 0),
            block->term.true_arg_count,
            error);
    case XAIR_TERM_CBRANCH:
        if (!value_is_available(module, available, block->term.condition) ||
            !is_i1(module->values[block->term.condition].type)) {
            return set_error(error, block_id, block->term.condition, "conditional branch requires available i1 condition");
        }
        if (verify_target_args(
            module,
            block_id,
            available,
            block->term.true_target,
            term_args_const(module, &block->term, 0),
            block->term.true_arg_count,
            error) != XAIR_OK) {
            return XAIR_ERR_VERIFY;
        }
        return verify_target_args(
            module,
            block_id,
            available,
            block->term.false_target,
            term_args_const(module, &block->term, 1),
            block->term.false_arg_count,
            error);
    case XAIR_TERM_RETURN:
        for (i = 0; i < block->term.true_arg_count; ++i) {
            xair_value_id value = term_args_const(module, &block->term, 0)[i];
            if (!value_is_available(module, available, value)) {
                return set_error(error, block_id, value, "return value is not available in source block");
            }
        }
        return XAIR_OK;
    case XAIR_TERM_TRAP:
    case XAIR_TERM_FAULT:
        return XAIR_OK;
    default:
        return set_error(error, block_id, XAIR_INVALID_ID, "invalid terminator kind");
    }
}

xair_status xair_verify_module(const xair_module *module, xair_error *error) {
    size_t block_id;
    size_t op_i;
    size_t value_i;

    if (error != NULL) {
        memset(error, 0, sizeof(*error));
        error->status = XAIR_OK;
        error->block = XAIR_INVALID_ID;
        error->value = XAIR_INVALID_ID;
    }
    if (module == NULL) {
        return set_error(error, XAIR_INVALID_ID, XAIR_INVALID_ID, "module is null");
    }
    for (op_i = 0; op_i < module->op_count; ++op_i) {
        const xair_op_rec *op = &module->ops[op_i];
        size_t i;

        if (op->src_count > 3 ||
            !span_fits(op->input_offset, op->input_count, module->op_input_count) ||
            !span_fits(op->result_offset, op->result_count, module->op_result_count) ||
            !span_fits(op->source_offset, op->source_count, module->op_source_count) ||
            (op->attribute_offset != XAIR_INVALID_ATTRIBUTE_ID &&
             op->attribute_offset >= module->attribute_count)) {
            return set_error(error, XAIR_INVALID_ID, XAIR_INVALID_ID,
                "operation span is out of bounds");
        }
        for (i = 0; i < op->input_count; ++i) {
            xair_value_id input = module->op_inputs[op->input_offset + i];
            if (!valid_value(module, input)) {
                return set_error(error, XAIR_INVALID_ID, input,
                    "operation input id is invalid");
            }
        }
        for (i = 0; i < op->result_count; ++i) {
            xair_value_id result = module->op_results[op->result_offset + i];
            if (!valid_value(module, result) || module->values[result].op != op_i) {
                return set_error(error, XAIR_INVALID_ID, result,
                    "operation result backreference is invalid");
            }
        }
        for (i = 0; i < op->source_count; ++i) {
            if (module->op_sources[op->source_offset + i] >= module->source_count) {
                return set_error(error, XAIR_INVALID_ID, XAIR_INVALID_ID,
                    "operation source id is invalid");
            }
        }
    }
    for (value_i = 0; value_i < module->value_count; ++value_i) {
        xair_op_id op_id = module->values[value_i].op;
        size_t result_i;
        int found = 0;

        if (op_id == XAIR_INVALID_ID) {
            continue;
        }
        if (op_id >= module->op_count ||
            !span_fits(module->ops[op_id].result_offset,
                module->ops[op_id].result_count,
                module->op_result_count)) {
            return set_error(error, XAIR_INVALID_ID, (xair_value_id)value_i,
                "value producer operation is invalid");
        }
        for (result_i = 0; result_i < module->ops[op_id].result_count; ++result_i) {
            if (module->op_results[module->ops[op_id].result_offset + result_i] == value_i) {
                found = 1;
                break;
            }
        }
        if (!found) {
            return set_error(error, XAIR_INVALID_ID, (xair_value_id)value_i,
                "value is not listed by its producer operation");
        }
    }
    for (block_id = 0; block_id < module->block_count; ++block_id) {
        const xair_block_rec *block = &module->blocks[block_id];
        unsigned char *available = (unsigned char *)calloc(module->value_count ? module->value_count : 1, sizeof(*available));
        size_t i;

        if (available == NULL) {
            return XAIR_ERR_OOM;
        }
        for (i = 0; i < block->param_count; ++i) {
            xair_value_id value = block->params[i];
            if (!valid_value(module, value) || module->values[value].block != block_id || !is_value_type(module->values[value].type)) {
                free(available);
                return set_error(error, (xair_block_id)block_id, value, "block parameter is invalid");
            }
            available[value] = 1;
        }
        for (i = 0; i < block->op_count; ++i) {
            xair_op_id op_id = block->ops[i];
            const xair_op_rec *op;
            size_t src_i;

            if (op_id >= module->op_count) {
                free(available);
                return set_error(error, (xair_block_id)block_id, XAIR_INVALID_ID, "block operation id is invalid");
            }
            op = &module->ops[op_id];
            if (!span_fits(op->input_offset, op->input_count, module->op_input_count)) {
                free(available);
                return set_error(error, (xair_block_id)block_id, XAIR_INVALID_ID,
                    "operation input span is out of bounds");
            }
            for (src_i = 0; src_i < op->input_count; ++src_i) {
                xair_value_id src = module->op_inputs[op->input_offset + src_i];
                if (!value_is_available(module, available, src)) {
                    free(available);
                    return set_error(error, (xair_block_id)block_id, src, "operation source is not available in block");
                }
            }
            if (verify_op(module, op, (xair_block_id)block_id, error) != XAIR_OK) {
                free(available);
                return XAIR_ERR_VERIFY;
            }
            for (src_i = 0; src_i < op->result_count; ++src_i) {
                xair_value_id result = module->op_results[op->result_offset + src_i];
                if (!valid_value(module, result) || module->values[result].block != block_id ||
                    module->values[result].op != op_id) {
                    free(available);
                    return set_error(error, (xair_block_id)block_id, result,
                        "operation result is inconsistent");
                }
                available[result] = 1;
            }
        }
        if (verify_term(module, (xair_block_id)block_id, available, error) != XAIR_OK) {
            free(available);
            return XAIR_ERR_VERIFY;
        }
        free(available);
    }
    return XAIR_OK;
}

xair_status xair_get_module_metrics(const xair_module *module, xair_module_metrics *out_metrics) {
    size_t i;

    if (module == NULL || out_metrics == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(out_metrics, 0, sizeof(*out_metrics));
    out_metrics->blocks = module->block_count;
    out_metrics->values = module->value_count;
    out_metrics->operations = module->op_count;

    for (i = 0; i < module->block_count; ++i) {
        const xair_block_rec *block = &module->blocks[i];
        out_metrics->block_parameters += block->param_count;
        switch (block->term.kind) {
        case XAIR_TERM_JUMP:
        case XAIR_TERM_RETURN:
            out_metrics->terminator_arguments += block->term.true_arg_count;
            break;
        case XAIR_TERM_CBRANCH:
            out_metrics->terminator_arguments += block->term.true_arg_count + block->term.false_arg_count + 1;
            break;
        default:
            break;
        }
    }
    return XAIR_OK;
}

xair_status xair_get_value_numbering_stats(
    const xair_module *module,
    xair_value_numbering_stats *out_stats) {
    if (module == NULL || out_stats == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    *out_stats = module->value_number_stats;
    out_stats->entries = module->value_number_count;
    return XAIR_OK;
}

xair_status xair_value_definition(const xair_module *module, xair_value_id value, xair_op_id *out_op) {
    if (!valid_value(module, value) || out_op == NULL) return XAIR_ERR_BAD_ARG;
    *out_op = module->values[value].op;
    return XAIR_OK;
}

xair_status xair_value_uses(const xair_module *module, xair_value_id value,
    xair_op_id *out_ops, size_t capacity, size_t *out_count) {
    size_t i, count = 0;
    if (!valid_value(module, value) || out_count == NULL || (capacity != 0 && out_ops == NULL)) return XAIR_ERR_BAD_ARG;
    for (i = 0; i < module->op_count; ++i) {
        const xair_op_rec *op = &module->ops[i];
        size_t j;
        for (j = 0; j < op->input_count; ++j) {
            if (module->op_inputs[op->input_offset + j] == value) {
                if (count < capacity) out_ops[count] = (xair_op_id)i;
                ++count;
                break;
            }
        }
    }
    *out_count = count;
    return count > capacity ? XAIR_ERR_RANGE : XAIR_OK;
}

xair_status xair_block_successors(const xair_module *module, xair_block_id block,
    xair_block_id *out_blocks, size_t capacity, size_t *out_count) {
    const xair_term_rec *term;
    size_t count = 0;
    if (!valid_block(module, block) || out_count == NULL || (capacity != 0 && out_blocks == NULL)) return XAIR_ERR_BAD_ARG;
    term = &module->blocks[block].term;
    if (term->kind == XAIR_TERM_JUMP || term->kind == XAIR_TERM_CBRANCH) {
        if (count < capacity) out_blocks[count] = term->true_target;
        ++count;
    }
    if (term->kind == XAIR_TERM_CBRANCH && term->false_target != term->true_target) {
        if (count < capacity) out_blocks[count] = term->false_target;
        ++count;
    }
    *out_count = count;
    return count > capacity ? XAIR_ERR_RANGE : XAIR_OK;
}

xair_status xair_block_predecessors(const xair_module *module, xair_block_id block,
    xair_block_id *out_blocks, size_t capacity, size_t *out_count) {
    size_t i, count = 0;
    if (!valid_block(module, block) || out_count == NULL || (capacity != 0 && out_blocks == NULL)) return XAIR_ERR_BAD_ARG;
    for (i = 0; i < module->block_count; ++i) {
        const xair_term_rec *term = &module->blocks[i].term;
        if ((term->kind == XAIR_TERM_JUMP && term->true_target == block) ||
            (term->kind == XAIR_TERM_CBRANCH && (term->true_target == block || term->false_target == block))) {
            if (count < capacity) out_blocks[count] = (xair_block_id)i;
            ++count;
        }
    }
    *out_count = count;
    return count > capacity ? XAIR_ERR_RANGE : XAIR_OK;
}

static xair_status replace_string(char **target, const char *value) {
    char *copy = copy_string(value == NULL ? "" : value);
    if (copy == NULL) return XAIR_ERR_OOM;
    free(*target); *target = copy; return XAIR_OK;
}

xair_status xair_module_set_target(xair_module *module, const char *architecture, const char *abi) {
    xair_status status;
    if (module == NULL || module->frozen || architecture == NULL || abi == NULL) return XAIR_ERR_BAD_ARG;
    status = replace_string(&module->target_architecture, architecture);
    if (status != XAIR_OK) return status;
    return replace_string(&module->target_abi, abi);
}

xair_status xair_module_get_target(const xair_module *module,
    const char **out_architecture, const char **out_abi) {
    if (module == NULL || out_architecture == NULL || out_abi == NULL) return XAIR_ERR_BAD_ARG;
    *out_architecture = module->target_architecture == NULL ? "unknown" : module->target_architecture;
    *out_abi = module->target_abi == NULL ? "unknown" : module->target_abi;
    return XAIR_OK;
}

xair_status xair_module_set_analysis_fingerprint(xair_module *module, const char *fingerprint) {
    if (module == NULL || module->frozen || fingerprint == NULL) return XAIR_ERR_BAD_ARG;
    return replace_string(&module->analysis_fingerprint, fingerprint);
}

const char *xair_module_analysis_fingerprint(const xair_module *module) {
    return module == NULL || module->analysis_fingerprint == NULL ? "" : module->analysis_fingerprint;
}

static uint64_t fingerprint_mix_type(uint64_t hash, xair_type type) {
    hash = hash_mix_u64(hash, (uint64_t)type.kind);
    hash = hash_mix_u64(hash, (uint64_t)type.bits);
    return hash_mix_u64(hash, (uint64_t)type.aux);
}

static uint64_t fingerprint_mix_string(uint64_t hash, const char *text) {
    if (text == NULL) return hash_mix_u64(hash, 0u);
    while (*text != '\0') hash = hash_mix_u64(hash, (unsigned char)*text++);
    return hash_mix_u64(hash, UINT64_C(0xff));
}

xair_status xair_module_fingerprint(const xair_module *module, uint64_t *out_hash) {
    uint64_t hash = UINT64_C(0x584149525f76305f);
    size_t i;

    if (module == NULL || out_hash == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    hash = hash_mix_u64(hash, (uint64_t)module->block_count);
    hash = hash_mix_u64(hash, (uint64_t)module->value_count);
    hash = hash_mix_u64(hash, (uint64_t)module->op_count);
    for (i = 0; i < module->value_count; ++i) {
        const xair_value_rec *value = &module->values[i];
        hash = hash_mix_u64(hash, (uint64_t)i);
        hash = fingerprint_mix_type(hash, value->type);
        hash = hash_mix_u64(hash, (uint64_t)value->block);
        hash = hash_mix_u64(hash, (uint64_t)value->op);
    }
    for (i = 0; i < module->op_count; ++i) {
        const xair_op_rec *op = &module->ops[i];
        size_t src_i;

        hash = hash_mix_u64(hash, (uint64_t)i);
        hash = hash_mix_u64(hash, (uint64_t)op->opcode);
        hash = hash_mix_u64(hash, (uint64_t)op->dst);
        hash = hash_mix_u64(hash, (uint64_t)op->input_count);
        for (src_i = 0; src_i < op->input_count; ++src_i) {
            hash = hash_mix_u64(hash, (uint64_t)module->op_inputs[op->input_offset + src_i]);
        }
        hash = hash_mix_u64(hash, (uint64_t)op->result_count);
        for (src_i = 0; src_i < op->result_count; ++src_i)
            hash = hash_mix_u64(hash, (uint64_t)module->op_results[op->result_offset + src_i]);
        hash = hash_mix_u64(hash, (uint64_t)op->endian);
        hash = hash_mix_u64(hash, op->imm);
        hash = hash_mix_u64(hash, op->imm_hi);
        for (src_i = 0; src_i < op->source_count; ++src_i)
            hash = hash_mix_u64(hash, module->op_sources[op->source_offset + src_i]);
    }
    for (i = 0; i < module->source_count; ++i) {
        const xair_source_record *source = &module->sources[i].view;
        hash = hash_mix_u64(hash, source->location.instruction_va);
        hash = hash_mix_u64(hash, source->location.instruction_length);
        hash = hash_mix_u64(hash, source->location.instruction_index);
        hash = hash_mix_u64(hash, source->location.micro_op_index);
        hash = hash_mix_u64(hash, source->location.section_id);
        hash = hash_mix_u64(hash, source->location.flags);
    }
    for (i = 0; i < module->block_count; ++i) {
        const xair_block_rec *block = &module->blocks[i];
        const xair_value_id *true_args = term_args_const(module, &block->term, 0);
        const xair_value_id *false_args = term_args_const(module, &block->term, 1);
        size_t j;

        hash = hash_mix_u64(hash, (uint64_t)i);
        hash = hash_mix_u64(hash, (uint64_t)block->param_count);
        for (j = 0; j < block->param_count; ++j) {
            hash = hash_mix_u64(hash, (uint64_t)block->params[j]);
        }
        hash = hash_mix_u64(hash, (uint64_t)block->op_count);
        for (j = 0; j < block->op_count; ++j) {
            hash = hash_mix_u64(hash, (uint64_t)block->ops[j]);
        }
        hash = hash_mix_u64(hash, (uint64_t)block->term.kind);
        hash = hash_mix_u64(hash, (uint64_t)block->term.condition);
        hash = hash_mix_u64(hash, (uint64_t)block->term.true_target);
        hash = hash_mix_u64(hash, (uint64_t)block->term.false_target);
        hash = hash_mix_u64(hash, (uint64_t)block->term.true_arg_count);
        for (j = 0; j < block->term.true_arg_count; ++j) {
            hash = hash_mix_u64(hash, (uint64_t)true_args[j]);
        }
        hash = hash_mix_u64(hash, (uint64_t)block->term.false_arg_count);
        for (j = 0; j < block->term.false_arg_count; ++j) {
            hash = hash_mix_u64(hash, (uint64_t)false_args[j]);
        }
        hash = hash_mix_u64(hash, (uint64_t)block->term.code);
    }
    hash = fingerprint_mix_string(hash, module->target_architecture);
    hash = fingerprint_mix_string(hash, module->target_abi);
    hash = fingerprint_mix_string(hash, module->analysis_fingerprint);
    for (i = 0; i < module->attribute_count; ++i) {
        const xair_op_attributes *attr = &module->attributes[i].view;
        hash = hash_mix_u64(hash, attr->kind);
        hash = hash_mix_u64(hash, attr->effects);
        hash = hash_mix_u64(hash, attr->width_bits);
        hash = hash_mix_u64(hash, attr->address_space);
        hash = hash_mix_u64(hash, attr->direct_target);
        hash = fingerprint_mix_string(hash, attr->semantic_id);
        hash = fingerprint_mix_string(hash, attr->import_module);
        hash = fingerprint_mix_string(hash, attr->import_name);
    }
    *out_hash = hash;
    return XAIR_OK;
}

xair_status xair_ops_per_instruction(
    const xair_module *module,
    size_t machine_instruction_count,
    double *out_ratio) {
    if (module == NULL || out_ratio == NULL || machine_instruction_count == 0) {
        return XAIR_ERR_BAD_ARG;
    }
    *out_ratio = (double)module->op_count / (double)machine_instruction_count;
    return XAIR_OK;
}

static uint64_t mask_for_bits(uint16_t bits) {
    if (bits >= 64) {
        return UINT64_MAX;
    }
    return (UINT64_C(1) << bits) - UINT64_C(1);
}

static uint64_t sign_bit_for_bits(uint16_t bits) {
    return bits == 64 ? (UINT64_C(1) << 63) : (UINT64_C(1) << (bits - 1));
}

static uint64_t truncate_to_type(uint64_t value, xair_type type) {
    if (type.kind != XAIR_TYPE_INT && type.kind != XAIR_TYPE_ADDR) {
        return value;
    }
    return value & mask_for_bits(type.bits);
}

static uint64_t bool_u64(int value) {
    return value ? UINT64_C(1) : UINT64_C(0);
}

static int const_u64_value(const xair_module *module, xair_value_id value, uint64_t *out_value) {
    xair_op_id op_id;
    const xair_op_rec *op;
    xair_type type;

    if (!valid_value(module, value)) {
        return 0;
    }
    type = module->values[value].type;
    if ((type.kind != XAIR_TYPE_INT && type.kind != XAIR_TYPE_ADDR) || type.bits > 64) {
        return 0;
    }
    op_id = module->values[value].op;
    if (op_id == XAIR_INVALID_ID || op_id >= module->op_count) {
        return 0;
    }
    op = &module->ops[op_id];
    if (op->opcode != XAIR_OP_CONST_U64) {
        return 0;
    }
    *out_value = truncate_to_type(op->imm, type);
    return 1;
}

static int signed_less_u64(uint64_t lhs, uint64_t rhs, uint16_t bits) {
    uint64_t sign = sign_bit_for_bits(bits);
    uint64_t mask = mask_for_bits(bits);
    int lhs_negative;
    int rhs_negative;

    lhs &= mask;
    rhs &= mask;
    lhs_negative = (lhs & sign) != 0;
    rhs_negative = (rhs & sign) != 0;
    if (lhs_negative != rhs_negative) {
        return lhs_negative;
    }
    return lhs < rhs;
}

static uint64_t bv_negate(uint64_t value, uint16_t bits) {
    return ((~value) + UINT64_C(1)) & mask_for_bits(bits);
}

static uint64_t bv_signed_divrem(
    uint64_t lhs,
    uint64_t rhs,
    uint16_t bits,
    int want_remainder) {
    uint64_t mask = mask_for_bits(bits);
    uint64_t sign = sign_bit_for_bits(bits);
    int lhs_negative;
    int rhs_negative;
    uint64_t lhs_magnitude;
    uint64_t rhs_magnitude;
    uint64_t result;

    lhs &= mask;
    rhs &= mask;
    lhs_negative = (lhs & sign) != 0;
    rhs_negative = (rhs & sign) != 0;
    if (rhs == 0) {
        if (want_remainder) {
            return lhs;
        }
        return lhs_negative ? UINT64_C(1) : mask;
    }
    lhs_magnitude = lhs_negative ? bv_negate(lhs, bits) : lhs;
    rhs_magnitude = rhs_negative ? bv_negate(rhs, bits) : rhs;
    result = want_remainder ? lhs_magnitude % rhs_magnitude : lhs_magnitude / rhs_magnitude;
    if (want_remainder ? lhs_negative : (lhs_negative != rhs_negative)) {
        result = bv_negate(result, bits);
    }
    return result & mask;
}

static uint64_t bv_rotate_left(uint64_t value, uint64_t amount, uint16_t bits) {
    uint64_t mask = mask_for_bits(bits);
    uint64_t shift = amount % bits;

    value &= mask;
    if (shift == 0) {
        return value;
    }
    return ((value << shift) | (value >> (bits - shift))) & mask;
}

static uint64_t bv_rotate_right(uint64_t value, uint64_t amount, uint16_t bits) {
    uint64_t mask = mask_for_bits(bits);
    uint64_t shift = amount % bits;

    value &= mask;
    if (shift == 0) {
        return value;
    }
    return ((value >> shift) | (value << (bits - shift))) & mask;
}

static int even_parity8(uint64_t value) {
    uint8_t byte = (uint8_t)(value & 0xffu);
    byte ^= (uint8_t)(byte >> 4u);
    byte &= 0x0fu;
    return ((0x6996u >> byte) & 1u) == 0;
}

static void fold_to_const(xair_op_rec *op, uint64_t value, xair_type type) {
    op->opcode = XAIR_OP_CONST_U64;
    op->src_count = 0;
    op->input_count = 0;
    op->src[0] = XAIR_INVALID_ID;
    op->src[1] = XAIR_INVALID_ID;
    op->src[2] = XAIR_INVALID_ID;
    op->endian = XAIR_ENDIAN_LE;
    op->imm = truncate_to_type(value, type);
}

static int compute_flag_extract(
    const xair_module *module,
    xair_opcode extract_opcode,
    xair_value_id flags_value,
    uint64_t *out_value) {
    xair_op_id flags_op_id;
    const xair_op_rec *flags_op;
    xair_type operand_type;
    uint16_t bits;
    uint64_t lhs;
    uint64_t rhs = 0;
    uint64_t result;
    uint64_t mask;
    uint64_t sign;
    int lhs_sign;
    int rhs_sign;
    int result_sign;

    if (!valid_value(module, flags_value)) {
        return 0;
    }
    flags_op_id = module->values[flags_value].op;
    if (flags_op_id == XAIR_INVALID_ID || flags_op_id >= module->op_count) {
        return 0;
    }
    flags_op = &module->ops[flags_op_id];
    if (flags_op->opcode != XAIR_OP_FLAGS_ADD &&
        flags_op->opcode != XAIR_OP_FLAGS_SUB &&
        flags_op->opcode != XAIR_OP_FLAGS_LOGIC &&
        flags_op->opcode != XAIR_OP_FLAGS_SHL) {
        return 0;
    }
    if ((flags_op->opcode == XAIR_OP_FLAGS_LOGIC && flags_op->src_count != 1) ||
        (flags_op->opcode != XAIR_OP_FLAGS_LOGIC &&
            flags_op->opcode != XAIR_OP_FLAGS_SHL && flags_op->src_count != 2) ||
        (flags_op->opcode == XAIR_OP_FLAGS_SHL && flags_op->src_count != 3) ||
        !valid_value(module, flags_op->src[0]) ||
        (flags_op->src_count > 1 && !valid_value(module, flags_op->src[1])) ||
        (flags_op->src_count > 2 && !valid_value(module, flags_op->src[2]))) {
        return 0;
    }
    if (!const_u64_value(module, flags_op->src[0], &lhs)) {
        return 0;
    }
    if (flags_op->opcode != XAIR_OP_FLAGS_LOGIC &&
        !const_u64_value(module, flags_op->src[1], &rhs)) {
        return 0;
    }

    operand_type = module->values[flags_op->src[0]].type;
    if (!is_int(operand_type) || operand_type.bits > 64) {
        return 0;
    }

    bits = operand_type.bits;
    mask = mask_for_bits(bits);
    sign = sign_bit_for_bits(bits);
    lhs &= mask;
    rhs &= mask;
    if (flags_op->opcode == XAIR_OP_FLAGS_ADD) {
        result = (lhs + rhs) & mask;
    } else if (flags_op->opcode == XAIR_OP_FLAGS_SUB) {
        result = (lhs - rhs) & mask;
    } else if (flags_op->opcode == XAIR_OP_FLAGS_SHL) {
        if (rhs == 0) {
            return compute_flag_extract(module, extract_opcode, flags_op->src[2], out_value);
        }
        if (rhs >= bits) {
            return 0;
        }
        result = (lhs << rhs) & mask;
    } else {
        result = lhs;
    }

    lhs_sign = (lhs & sign) != 0;
    rhs_sign = (rhs & sign) != 0;
    result_sign = (result & sign) != 0;

    switch (extract_opcode) {
    case XAIR_OP_FLAG_ZF:
        *out_value = bool_u64(result == 0);
        return 1;
    case XAIR_OP_FLAG_CF:
        if (flags_op->opcode == XAIR_OP_FLAGS_LOGIC) {
            *out_value = 0;
        } else if (flags_op->opcode == XAIR_OP_FLAGS_SHL) {
            *out_value = (lhs >> (bits - rhs)) & 1u;
        } else {
            *out_value = bool_u64(flags_op->opcode == XAIR_OP_FLAGS_ADD ? result < lhs : lhs < rhs);
        }
        return 1;
    case XAIR_OP_FLAG_OF:
        if (flags_op->opcode == XAIR_OP_FLAGS_LOGIC) {
            *out_value = 0;
        } else if (flags_op->opcode == XAIR_OP_FLAGS_SHL) {
            if (rhs != 1) {
                return 0;
            }
            *out_value = bool_u64(result_sign != (((lhs >> (bits - rhs)) & 1u) != 0));
        } else if (flags_op->opcode == XAIR_OP_FLAGS_ADD) {
            *out_value = bool_u64((lhs_sign == rhs_sign) && (result_sign != lhs_sign));
        } else {
            *out_value = bool_u64((lhs_sign != rhs_sign) && (result_sign != lhs_sign));
        }
        return 1;
    case XAIR_OP_FLAG_SF:
        *out_value = bool_u64(result_sign);
        return 1;
    case XAIR_OP_FLAG_PF:
        *out_value = bool_u64(even_parity8(result));
        return 1;
    case XAIR_OP_FLAG_AF:
        if (flags_op->opcode == XAIR_OP_FLAGS_LOGIC || flags_op->opcode == XAIR_OP_FLAGS_SHL) {
            return 0;
        } else {
            *out_value = bool_u64(((lhs ^ rhs ^ result) & 0x10u) != 0);
        }
        return 1;
    default:
        return 0;
    }
}

static int fold_result_is_valid(const xair_module *module, const xair_op_rec *op) {
    return module != NULL && op != NULL &&
        op->result_count == 1 &&
        valid_value(module, op->dst) &&
        span_fits(op->result_offset, op->result_count, module->op_result_count) &&
        module->op_results[op->result_offset] == op->dst;
}

static int fold_sources_are_valid(const xair_module *module, const xair_op_rec *op, uint8_t expected_count) {
    uint8_t i;

    if (module == NULL || op == NULL || op->src_count != expected_count) {
        return 0;
    }
    for (i = 0; i < expected_count; ++i) {
        if (!valid_value(module, op->src[i])) {
            return 0;
        }
    }
    return 1;
}

static int fold_constant_op(xair_module *module, xair_op_rec *op) {
    xair_type out;
    xair_type lhs_type;
    uint64_t lhs;
    uint64_t rhs;
    uint64_t folded;
    uint64_t shift;

    if (!fold_result_is_valid(module, op)) {
        return 0;
    }
    out = module->values[op->dst].type;
    switch (op->opcode) {
    case XAIR_OP_ADD:
    case XAIR_OP_SUB:
    case XAIR_OP_MUL:
    case XAIR_OP_UDIV:
    case XAIR_OP_SDIV:
    case XAIR_OP_UREM:
    case XAIR_OP_SREM:
    case XAIR_OP_AND:
    case XAIR_OP_OR:
    case XAIR_OP_XOR:
        if (!fold_sources_are_valid(module, op, 2) ||
            !is_int(out) || out.bits > 64 ||
            !const_u64_value(module, op->src[0], &lhs) ||
            !const_u64_value(module, op->src[1], &rhs)) {
            return 0;
        }
        switch (op->opcode) {
        case XAIR_OP_ADD: folded = lhs + rhs; break;
        case XAIR_OP_SUB: folded = lhs - rhs; break;
        case XAIR_OP_MUL: folded = lhs * rhs; break;
        case XAIR_OP_UDIV: folded = rhs == 0 ? mask_for_bits(out.bits) : lhs / rhs; break;
        case XAIR_OP_SDIV: folded = bv_signed_divrem(lhs, rhs, out.bits, 0); break;
        case XAIR_OP_UREM: folded = rhs == 0 ? lhs : lhs % rhs; break;
        case XAIR_OP_SREM: folded = bv_signed_divrem(lhs, rhs, out.bits, 1); break;
        case XAIR_OP_AND: folded = lhs & rhs; break;
        case XAIR_OP_OR: folded = lhs | rhs; break;
        default: folded = lhs ^ rhs; break;
        }
        fold_to_const(op, folded, out);
        return 1;

    case XAIR_OP_SHL:
    case XAIR_OP_LSHR:
    case XAIR_OP_ASHR:
    case XAIR_OP_ROL:
    case XAIR_OP_ROR:
        if (!fold_sources_are_valid(module, op, 2) ||
            !is_int(out) || out.bits > 64 ||
            !const_u64_value(module, op->src[0], &lhs) ||
            !const_u64_value(module, op->src[1], &rhs)) {
            return 0;
        }
        shift = rhs;
        lhs &= mask_for_bits(out.bits);
        if (op->opcode == XAIR_OP_SHL) {
            folded = shift >= out.bits ? 0 : lhs << shift;
        } else if (op->opcode == XAIR_OP_LSHR) {
            folded = shift >= out.bits ? 0 : lhs >> shift;
        } else if (op->opcode == XAIR_OP_ROL) {
            folded = bv_rotate_left(lhs, shift, out.bits);
        } else if (op->opcode == XAIR_OP_ROR) {
            folded = bv_rotate_right(lhs, shift, out.bits);
        } else if (shift >= out.bits) {
            folded = (lhs & sign_bit_for_bits(out.bits)) != 0 ? mask_for_bits(out.bits) : 0;
        } else if (shift == 0) {
            folded = lhs;
        } else if ((lhs & sign_bit_for_bits(out.bits)) != 0) {
            folded = (lhs >> shift) | (mask_for_bits(out.bits) << (out.bits - shift));
        } else {
            folded = lhs >> shift;
        }
        fold_to_const(op, folded, out);
        return 1;

    case XAIR_OP_EQ:
    case XAIR_OP_NE:
    case XAIR_OP_ULT:
    case XAIR_OP_ULE:
    case XAIR_OP_SLT:
    case XAIR_OP_SLE:
        if (!fold_sources_are_valid(module, op, 2) ||
            !const_u64_value(module, op->src[0], &lhs) ||
            !const_u64_value(module, op->src[1], &rhs)) {
            return 0;
        }
        lhs_type = module->values[op->src[0]].type;
        if (lhs_type.bits > 64) {
            return 0;
        }
        lhs &= mask_for_bits(lhs_type.bits);
        rhs &= mask_for_bits(lhs_type.bits);
        switch (op->opcode) {
        case XAIR_OP_EQ: folded = bool_u64(lhs == rhs); break;
        case XAIR_OP_NE: folded = bool_u64(lhs != rhs); break;
        case XAIR_OP_ULT: folded = bool_u64(lhs < rhs); break;
        case XAIR_OP_ULE: folded = bool_u64(lhs <= rhs); break;
        case XAIR_OP_SLT: folded = bool_u64(signed_less_u64(lhs, rhs, lhs_type.bits)); break;
        default: folded = bool_u64(signed_less_u64(lhs, rhs, lhs_type.bits) || lhs == rhs); break;
        }
        fold_to_const(op, folded, out);
        return 1;

    case XAIR_OP_ZEXT:
    case XAIR_OP_SEXT:
    case XAIR_OP_TRUNC:
        if (!fold_sources_are_valid(module, op, 1) ||
            !is_int(out) || out.bits > 64 || !const_u64_value(module, op->src[0], &lhs)) {
            return 0;
        }
        lhs_type = module->values[op->src[0]].type;
        if (op->opcode == XAIR_OP_SEXT && (lhs & sign_bit_for_bits(lhs_type.bits)) != 0) {
            folded = lhs | ~mask_for_bits(lhs_type.bits);
        } else {
            folded = lhs;
        }
        fold_to_const(op, folded, out);
        return 1;

    case XAIR_OP_EXTRACT:
        if (!fold_sources_are_valid(module, op, 1) ||
            !is_int(out) || out.bits > 64 || !const_u64_value(module, op->src[0], &lhs)) {
            return 0;
        }
        fold_to_const(op, lhs >> op->imm, out);
        return 1;

    case XAIR_OP_SELECT:
        if (!fold_sources_are_valid(module, op, 3) ||
            !const_u64_value(module, op->src[0], &lhs)) {
            return 0;
        }
        if (!const_u64_value(module, op->src[lhs != 0 ? 1 : 2], &folded)) {
            return 0;
        }
        fold_to_const(op, folded, out);
        return 1;

    case XAIR_OP_INT_TO_ADDR:
    case XAIR_OP_ADDR_TO_INT:
        if (!fold_sources_are_valid(module, op, 1) ||
            !(is_int(out) || is_addr(out)) || out.bits > 64 ||
            !const_u64_value(module, op->src[0], &lhs)) {
            return 0;
        }
        fold_to_const(op, lhs, out);
        return 1;

    case XAIR_OP_CONCAT:
        if (!fold_sources_are_valid(module, op, 2) ||
            !is_int(out) || out.bits > 64 ||
            !const_u64_value(module, op->src[0], &lhs) ||
            !const_u64_value(module, op->src[1], &rhs)) {
            return 0;
        }
        lhs_type = module->values[op->src[0]].type;
        folded = (lhs << module->values[op->src[1]].type.bits) | rhs;
        fold_to_const(op, folded, out);
        return 1;

    case XAIR_OP_ADDR_ADD:
    case XAIR_OP_ADDR_SUB:
        if (!fold_sources_are_valid(module, op, 2) ||
            !is_addr(out) || out.bits > 64 ||
            !const_u64_value(module, op->src[0], &lhs) ||
            !const_u64_value(module, op->src[1], &rhs)) {
            return 0;
        }
        folded = op->opcode == XAIR_OP_ADDR_ADD ? lhs + rhs : lhs - rhs;
        fold_to_const(op, folded, out);
        return 1;

    case XAIR_OP_FLAG_ZF:
    case XAIR_OP_FLAG_CF:
    case XAIR_OP_FLAG_OF:
    case XAIR_OP_FLAG_SF:
    case XAIR_OP_FLAG_PF:
    case XAIR_OP_FLAG_AF:
        if (!fold_sources_are_valid(module, op, 1) ||
            !compute_flag_extract(module, op->opcode, op->src[0], &folded)) {
            return 0;
        }
        fold_to_const(op, folded, out);
        return 1;

    default:
        return 0;
    }
}

static int op_is_commutative(xair_opcode opcode) {
    switch (opcode) {
    case XAIR_OP_ADD:
    case XAIR_OP_MUL:
    case XAIR_OP_AND:
    case XAIR_OP_OR:
    case XAIR_OP_XOR:
    case XAIR_OP_EQ:
    case XAIR_OP_NE:
    case XAIR_OP_FLAGS_ADD:
        return 1;
    default:
        return 0;
    }
}

static int compare_value_order(const xair_module *module, xair_value_id lhs, xair_value_id rhs) {
    uint64_t lhs_const;
    uint64_t rhs_const;
    int lhs_is_const;
    int rhs_is_const;
    xair_type lhs_type;
    xair_type rhs_type;
    int name_cmp;

    if (!valid_value(module, lhs) || !valid_value(module, rhs)) {
        if (lhs == rhs) {
            return 0;
        }
        return lhs < rhs ? -1 : 1;
    }
    lhs_is_const = const_u64_value(module, lhs, &lhs_const);
    rhs_is_const = const_u64_value(module, rhs, &rhs_const);
    if (lhs_is_const != rhs_is_const) {
        return lhs_is_const ? 1 : -1;
    }
    lhs_type = module->values[lhs].type;
    rhs_type = module->values[rhs].type;
    if (lhs_type.kind != rhs_type.kind) {
        return lhs_type.kind < rhs_type.kind ? -1 : 1;
    }
    if (lhs_type.bits != rhs_type.bits) {
        return lhs_type.bits < rhs_type.bits ? -1 : 1;
    }
    if (lhs_type.aux != rhs_type.aux) {
        return lhs_type.aux < rhs_type.aux ? -1 : 1;
    }
    if (lhs_is_const && lhs_const != rhs_const) {
        return lhs_const < rhs_const ? -1 : 1;
    }
    if (module->values[lhs].name != NULL || module->values[rhs].name != NULL) {
        if (module->values[lhs].name == NULL) {
            return -1;
        }
        if (module->values[rhs].name == NULL) {
            return 1;
        }
        name_cmp = strcmp(module->values[lhs].name, module->values[rhs].name);
        if (name_cmp != 0) {
            return name_cmp;
        }
    }
    if (lhs == rhs) {
        return 0;
    }
    return lhs < rhs ? -1 : 1;
}

static void canonicalize_local_ops(xair_module *module, xair_canonicalize_stats *stats) {
    size_t i;

    for (i = 0; i < module->op_count; ++i) {
        xair_op_rec *op = &module->ops[i];
        if (fold_constant_op(module, op)) {
            stats->constants_folded++;
        }
        if (op->src_count == 2 && op_is_commutative(op->opcode) &&
            span_fits(op->input_offset, 2u, module->op_input_count) &&
            compare_value_order(module, op->src[0], op->src[1]) > 0) {
            xair_value_id tmp = op->src[0];
            op->src[0] = op->src[1];
            op->src[1] = tmp;
            module->op_inputs[op->input_offset] = op->src[0];
            module->op_inputs[op->input_offset + 1u] = op->src[1];
            stats->operands_reordered++;
        }
    }
}

static xair_status mark_live_value(
    const xair_module *module,
    unsigned char *live,
    xair_value_id value,
    xair_error *error) {
    xair_op_id op_id;
    const xair_op_rec *op;
    size_t i;

    if (!valid_value(module, value) || live[value]) {
        return XAIR_OK;
    }
    live[value] = 1;
    op_id = module->values[value].op;
    if (op_id == XAIR_INVALID_ID || op_id >= module->op_count) {
        return XAIR_OK;
    }
    op = &module->ops[op_id];
    if (!span_fits(op->input_offset, op->input_count, module->op_input_count)) {
        return set_error(error, XAIR_INVALID_ID, value,
            "live value producer input span is out of bounds");
    }
    for (i = 0; i < op->input_count; ++i) {
        xair_status status = mark_live_value(
            module, live, module->op_inputs[op->input_offset + i], error);
        if (status != XAIR_OK) {
            return status;
        }
    }
    return XAIR_OK;
}

static xair_status mark_term_live_values(
    const xair_module *module,
    const xair_block_rec *block,
    unsigned char *live,
    xair_error *error) {
    size_t i;
    const xair_value_id *true_args = term_args_const(module, &block->term, 0);
    const xair_value_id *false_args = term_args_const(module, &block->term, 1);

    switch (block->term.kind) {
    case XAIR_TERM_JUMP:
    case XAIR_TERM_RETURN:
        for (i = 0; i < block->term.true_arg_count; ++i) {
            xair_status status = mark_live_value(module, live, true_args[i], error);
            if (status != XAIR_OK) {
                return status;
            }
        }
        break;
    case XAIR_TERM_CBRANCH:
        {
            xair_status status = mark_live_value(module, live, block->term.condition, error);
            if (status != XAIR_OK) {
                return status;
            }
        }
        for (i = 0; i < block->term.true_arg_count; ++i) {
            xair_status status = mark_live_value(module, live, true_args[i], error);
            if (status != XAIR_OK) {
                return status;
            }
        }
        for (i = 0; i < block->term.false_arg_count; ++i) {
            xair_status status = mark_live_value(module, live, false_args[i], error);
            if (status != XAIR_OK) {
                return status;
            }
        }
        break;
    default:
        break;
    }
    return XAIR_OK;
}

static void remap_args(const xair_value_id *value_map, xair_value_id *args, size_t arg_count) {
    size_t i;

    for (i = 0; i < arg_count; ++i) {
        args[i] = value_map[args[i]];
    }
}

static xair_status compact_live_values(
    xair_module *module,
    const unsigned char *live,
    xair_canonicalize_stats *stats) {
    xair_value_id *value_map;
    xair_op_id *op_map;
    xair_value_rec *new_values;
    xair_op_rec *new_ops;
    size_t old_value_count = module->value_count;
    size_t old_op_count = module->op_count;
    size_t new_value_count = 0;
    size_t new_op_count = 0;
    size_t block_i;
    size_t i;

    value_map = (xair_value_id *)malloc((old_value_count ? old_value_count : 1) * sizeof(*value_map));
    op_map = (xair_op_id *)malloc((old_op_count ? old_op_count : 1) * sizeof(*op_map));
    if (value_map == NULL || op_map == NULL) {
        free(value_map);
        free(op_map);
        return XAIR_ERR_OOM;
    }
    for (i = 0; i < old_value_count; ++i) {
        value_map[i] = XAIR_INVALID_ID;
    }
    for (i = 0; i < old_op_count; ++i) {
        op_map[i] = XAIR_INVALID_ID;
    }

    for (block_i = 0; block_i < module->block_count; ++block_i) {
        const xair_block_rec *block = &module->blocks[block_i];
        for (i = 0; i < block->param_count; ++i) {
            value_map[block->params[i]] = (xair_value_id)new_value_count++;
        }
        for (i = 0; i < block->op_count; ++i) {
            xair_op_id op_id = block->ops[i];
            const xair_op_rec *op = &module->ops[op_id];
            int keep = opcode_is_effectful(op->opcode,
                op->attribute_offset == XAIR_INVALID_ATTRIBUTE_ID ? NULL :
                &module->attributes[op->attribute_offset].view);
            size_t result_i;
            for (result_i = 0; result_i < op->result_count; ++result_i) {
                xair_value_id result = module->op_results[op->result_offset + result_i];
                if (live[result]) keep = 1;
            }
            if (keep) {
                for (result_i = 0; result_i < op->result_count; ++result_i) {
                    xair_value_id result = module->op_results[op->result_offset + result_i];
                    value_map[result] = (xair_value_id)new_value_count++;
                }
                op_map[op_id] = (xair_op_id)new_op_count++;
            }
        }
    }

    if (new_value_count == old_value_count && new_op_count == old_op_count) {
        free(value_map);
        free(op_map);
        return XAIR_OK;
    }

    new_values = (xair_value_rec *)calloc(new_value_count ? new_value_count : 1, sizeof(*new_values));
    new_ops = (xair_op_rec *)calloc(new_op_count ? new_op_count : 1, sizeof(*new_ops));
    if (new_values == NULL || new_ops == NULL) {
        free(value_map);
        free(op_map);
        free(new_values);
        free(new_ops);
        return XAIR_ERR_OOM;
    }

    for (i = 0; i < old_value_count; ++i) {
        if (value_map[i] != XAIR_INVALID_ID) {
            new_values[value_map[i]] = module->values[i];
            new_values[value_map[i]].op = XAIR_INVALID_ID;
        } else {
            free(module->values[i].name);
        }
    }

    for (block_i = 0; block_i < module->block_count; ++block_i) {
        xair_block_rec *block = &module->blocks[block_i];
        size_t kept_ops = 0;

        for (i = 0; i < block->param_count; ++i) {
            block->params[i] = value_map[block->params[i]];
        }
        for (i = 0; i < block->op_count; ++i) {
            xair_op_id old_op_id = block->ops[i];
            xair_op_id new_op_id = op_map[old_op_id];
            if (new_op_id != XAIR_INVALID_ID) {
                xair_op_rec new_op = module->ops[old_op_id];
                size_t src_i;

                if (new_op.dst != XAIR_INVALID_ID) new_op.dst = value_map[new_op.dst];
                for (src_i = 0; src_i < new_op.src_count; ++src_i) {
                    new_op.src[src_i] = value_map[new_op.src[src_i]];
                }
                for (src_i = 0; src_i < new_op.input_count; ++src_i) {
                    xair_value_id *input = &module->op_inputs[new_op.input_offset + src_i];
                    *input = value_map[*input];
                }
                for (src_i = 0; src_i < new_op.result_count; ++src_i) {
                    xair_value_id *result = &module->op_results[new_op.result_offset + src_i];
                    *result = value_map[*result];
                }
                new_ops[new_op_id] = new_op;
                for (src_i = 0; src_i < new_op.result_count; ++src_i) {
                    xair_value_id result = module->op_results[new_op.result_offset + src_i];
                    new_values[result].op = new_op_id;
                }
                block->ops[kept_ops++] = new_op_id;
            }
        }
        block->op_count = kept_ops;

        switch (block->term.kind) {
        case XAIR_TERM_JUMP:
        case XAIR_TERM_RETURN:
            remap_args(value_map, term_args_mut(module, &block->term, 0), block->term.true_arg_count);
            break;
        case XAIR_TERM_CBRANCH:
            block->term.condition = value_map[block->term.condition];
            remap_args(value_map, term_args_mut(module, &block->term, 0), block->term.true_arg_count);
            remap_args(value_map, term_args_mut(module, &block->term, 1), block->term.false_arg_count);
            break;
        default:
            break;
        }
    }

    stats->dead_values_removed += old_value_count - new_value_count;
    stats->dead_operations_removed += old_op_count - new_op_count;

    free(module->values);
    free(module->ops);
    module->values = new_values;
    module->value_count = new_value_count;
    module->value_cap = new_value_count;
    module->ops = new_ops;
    module->op_count = new_op_count;
    module->op_cap = new_op_count;

    free(value_map);
    free(op_map);
    return XAIR_OK;
}

static xair_status eliminate_dead_values(
    xair_module *module,
    xair_canonicalize_stats *stats,
    xair_error *error) {
    unsigned char *live;
    size_t block_i;
    size_t i;
    xair_status status;

    live = (unsigned char *)calloc(module->value_count ? module->value_count : 1, sizeof(*live));
    if (live == NULL) {
        return XAIR_ERR_OOM;
    }

    for (block_i = 0; block_i < module->block_count; ++block_i) {
        const xair_block_rec *block = &module->blocks[block_i];
        for (i = 0; i < block->param_count; ++i) {
            status = mark_live_value(module, live, block->params[i], error);
            if (status != XAIR_OK) {
                free(live);
                return status;
            }
        }
        status = mark_term_live_values(module, block, live, error);
        if (status != XAIR_OK) {
            free(live);
            return status;
        }
        for (i = 0; i < block->op_count; ++i) {
            const xair_op_rec *op = &module->ops[block->ops[i]];
            const xair_op_attributes *attributes = op->attribute_offset == XAIR_INVALID_ATTRIBUTE_ID ?
                NULL : &module->attributes[op->attribute_offset].view;
            if (opcode_is_effectful(op->opcode, attributes)) {
                size_t result_i;
                if (!span_fits(op->result_offset, op->result_count, module->op_result_count) ||
                    !span_fits(op->input_offset, op->input_count, module->op_input_count)) {
                    free(live);
                    return set_error(error, XAIR_INVALID_ID, XAIR_INVALID_ID,
                        "effectful operation span is out of bounds");
                }
                for (result_i = 0; result_i < op->result_count; ++result_i) {
                    status = mark_live_value(
                        module, live, module->op_results[op->result_offset + result_i], error);
                    if (status != XAIR_OK) {
                        free(live);
                        return status;
                    }
                }
                for (result_i = 0; result_i < op->input_count; ++result_i) {
                    status = mark_live_value(
                        module, live, module->op_inputs[op->input_offset + result_i], error);
                    if (status != XAIR_OK) {
                        free(live);
                        return status;
                    }
                }
            }
        }
    }

    status = compact_live_values(module, live, stats);
    free(live);
    return status;
}

xair_status xair_canonicalize_module(
    xair_module *module,
    xair_canonicalize_stats *out_stats,
    xair_error *error) {
    xair_canonicalize_stats stats;
    xair_status status;

    if (module == NULL || module->frozen) {
        return XAIR_ERR_BAD_ARG;
    }
    memset(&stats, 0, sizeof(stats));
    stats.values_before = module->value_count;
    stats.operations_before = module->op_count;
    stats.value_number_entries_before = module->value_number_count;

    status = xair_verify_module(module, error);
    if (status != XAIR_OK) {
        return status;
    }

    value_number_clear(module);
    canonicalize_local_ops(module, &stats);
    status = eliminate_dead_values(module, &stats, error);
    if (status != XAIR_OK) {
        return status;
    }

    status = xair_verify_module(module, error);
    if (status != XAIR_OK) {
        return status;
    }

    stats.values_after = module->value_count;
    stats.operations_after = module->op_count;
    stats.value_number_entries_after = module->value_number_count;
    if (out_stats != NULL) {
        *out_stats = stats;
    }
    return XAIR_OK;
}

static void print_append(xair_printer *printer, const char *fmt, ...) {
    va_list ap;
    int written;
    size_t left;

    if (printer->truncated || printer->size == 0) {
        return;
    }
    left = printer->size - printer->used;
    va_start(ap, fmt);
    written = vsnprintf(printer->data + printer->used, left, fmt, ap);
    va_end(ap);
    if (written < 0 || (size_t)written >= left) {
        printer->used = printer->size - 1;
        printer->data[printer->used] = '\0';
        printer->truncated = 1;
        return;
    }
    printer->used += (size_t)written;
}

static void print_type(xair_printer *printer, xair_type type) {
    switch (type.kind) {
    case XAIR_TYPE_VOID: print_append(printer, "void"); break;
    case XAIR_TYPE_INT: print_append(printer, "i%u", (unsigned)type.bits); break;
    case XAIR_TYPE_ADDR: print_append(printer, "addr%u", (unsigned)type.bits); break;
    case XAIR_TYPE_FLAGS: print_append(printer, "flags%u", (unsigned)type.bits); break;
    case XAIR_TYPE_MEM: print_append(printer, "mem<%u,%u>", (unsigned)type.aux, (unsigned)type.bits); break;
    case XAIR_TYPE_LABEL8: print_append(printer, "label8"); break;
    case XAIR_TYPE_LABELSET: print_append(printer, "labelset"); break;
    default: print_append(printer, "invalid"); break;
    }
}

static void print_value_ref(const xair_module *module, xair_printer *printer, xair_value_id value) {
    if (!valid_value(module, value)) {
        print_append(printer, "%%bad");
    } else {
        print_append(printer, "%%%s", module->values[value].name);
    }
}

static void print_block_ref(const xair_module *module, xair_printer *printer, xair_block_id block) {
    print_append(printer, "%s", valid_block(module, block) ? module->blocks[block].name : "bad_block");
}

static void print_args(const xair_module *module, xair_printer *printer, const xair_value_id *args, size_t arg_count) {
    size_t i;

    print_append(printer, "(");
    for (i = 0; i < arg_count; ++i) {
        if (i != 0) {
            print_append(printer, ", ");
        }
        print_value_ref(module, printer, args[i]);
    }
    print_append(printer, ")");
}

static void print_source_annotation(
    const xair_module *module, xair_printer *printer, uint32_t offset, uint16_t count) {
    size_t i;
    if (count == 0) { print_append(printer, "\n"); return; }
    print_append(printer, " ; source[");
    for (i = 0; i < count; ++i) {
        xair_source_id id = module->op_sources[offset + i];
        const xair_source_location *location = &module->sources[id].view.location;
        if (i != 0) print_append(printer, ",");
        print_append(printer, "0x%llx+%u", (unsigned long long)location->instruction_va,
            (unsigned)location->instruction_length);
    }
    print_append(printer, "]\n");
}

static void print_op(const xair_module *module, xair_printer *printer, const xair_op_rec *op) {
    xair_type dst_type = op->result_count == 0 ? xair_type_void() : module->values[op->dst].type;
    size_t i;

    print_append(printer, "  ");
    if (op->result_count != 0) {
        if (op->result_count > 1) print_append(printer, "(");
        for (i = 0; i < op->result_count; ++i) {
            xair_value_id result = module->op_results[op->result_offset + i];
            if (i != 0) print_append(printer, ", ");
            print_value_ref(module, printer, result); print_append(printer, ":");
            print_type(printer, module->values[result].type);
        }
        if (op->result_count > 1) print_append(printer, ")");
        print_append(printer, " = ");
    }

    if (op->opcode == XAIR_OP_CONST_U64) {
        print_append(printer, "const.");
        print_type(printer, dst_type);
        print_append(printer, " 0x%llx", (unsigned long long)op->imm);
        print_source_annotation(module, printer, op->source_offset, op->source_count);
        return;
    }
    if (op->opcode == XAIR_OP_CONST_WIDE) {
        print_append(printer, "const_wide."); print_type(printer, dst_type);
        print_append(printer, " 0x%llx%016llx", (unsigned long long)op->imm_hi,
            (unsigned long long)op->imm);
        print_source_annotation(module, printer, op->source_offset, op->source_count);
        return;
    }
    if (op->opcode == XAIR_OP_LOAD) {
        print_append(printer, "load.");
        print_type(printer, dst_type);
        print_append(printer, " %s ", op->endian == XAIR_ENDIAN_LE ? "le" : "be");
        print_value_ref(module, printer, op->src[0]);
        print_append(printer, ", ");
        print_value_ref(module, printer, op->src[1]);
        print_source_annotation(module, printer, op->source_offset, op->source_count);
        return;
    }
    if (op->opcode == XAIR_OP_STORE) {
        print_append(printer, "store %s ", op->endian == XAIR_ENDIAN_LE ? "le" : "be");
        print_value_ref(module, printer, op->src[0]);
        print_append(printer, ", ");
        print_value_ref(module, printer, op->src[1]);
        print_append(printer, ", ");
        print_value_ref(module, printer, op->src[2]);
        print_source_annotation(module, printer, op->source_offset, op->source_count);
        return;
    }

    print_append(printer, "%s", xair_opcode_name(op->opcode));
    if (op->input_count != 0) {
        print_append(printer, ".");
        print_type(printer, module->values[op->src[0]].type);
        print_append(printer, " ");
    }
    for (i = 0; i < op->input_count; ++i) {
        if (i != 0) print_append(printer, ", ");
        print_value_ref(module, printer, module->op_inputs[op->input_offset + i]);
    }
    if (op->opcode == XAIR_OP_EXTRACT) {
        print_append(printer, ", lsb %u", (unsigned)op->imm);
    }
    print_source_annotation(module, printer, op->source_offset, op->source_count);
}

static void print_term(const xair_module *module, xair_printer *printer, const xair_block_rec *block) {
    switch (block->term.kind) {
    case XAIR_TERM_JUMP:
        print_append(printer, "  jump ");
        print_block_ref(module, printer, block->term.true_target);
        print_args(module, printer, term_args_const(module, &block->term, 0), block->term.true_arg_count);
        print_source_annotation(module, printer, block->term.source_offset, block->term.source_count);
        break;
    case XAIR_TERM_CBRANCH:
        print_append(printer, "  cbranch ");
        print_value_ref(module, printer, block->term.condition);
        print_append(printer, ", ");
        print_block_ref(module, printer, block->term.true_target);
        print_args(module, printer, term_args_const(module, &block->term, 0), block->term.true_arg_count);
        print_append(printer, ", ");
        print_block_ref(module, printer, block->term.false_target);
        print_args(module, printer, term_args_const(module, &block->term, 1), block->term.false_arg_count);
        print_source_annotation(module, printer, block->term.source_offset, block->term.source_count);
        break;
    case XAIR_TERM_RETURN:
        print_append(printer, "  return");
        if (block->term.true_arg_count != 0) {
            print_append(printer, " ");
            print_args(module, printer, term_args_const(module, &block->term, 0), block->term.true_arg_count);
        }
        print_source_annotation(module, printer, block->term.source_offset, block->term.source_count);
        break;
    case XAIR_TERM_TRAP:
        print_append(printer, "  trap %u", (unsigned)block->term.code);
        print_source_annotation(module, printer, block->term.source_offset, block->term.source_count);
        break;
    case XAIR_TERM_FAULT:
        print_append(printer, "  fault %u", (unsigned)block->term.code);
        print_source_annotation(module, printer, block->term.source_offset, block->term.source_count);
        break;
    default:
        print_append(printer, "  <unterminated>\n");
        break;
    }
}

xair_status xair_format_module(const xair_module *module, char *buffer, size_t buffer_size) {
    xair_printer printer;
    size_t block_i;

    if (module == NULL || buffer == NULL || buffer_size == 0) {
        return XAIR_ERR_BAD_ARG;
    }
    printer.data = buffer;
    printer.size = buffer_size;
    printer.used = 0;
    printer.truncated = 0;
    buffer[0] = '\0';

    for (block_i = 0; block_i < module->block_count; ++block_i) {
        const xair_block_rec *block = &module->blocks[block_i];
        size_t i;

        print_append(&printer, "%s(", block->name);
        for (i = 0; i < block->param_count; ++i) {
            xair_value_id param = block->params[i];
            if (i != 0) {
                print_append(&printer, ", ");
            }
            print_value_ref(module, &printer, param);
            print_append(&printer, ":");
            print_type(&printer, module->values[param].type);
        }
        print_append(&printer, "):\n");

        for (i = 0; i < block->op_count; ++i) {
            print_op(module, &printer, &module->ops[block->ops[i]]);
        }
        print_term(module, &printer, block);
        print_append(&printer, "\n");
    }

    return printer.truncated ? XAIR_ERR_RANGE : XAIR_OK;
}

static void print_json_string(xair_printer *printer, const char *text) {
    const unsigned char *cursor = (const unsigned char *)(text == NULL ? "" : text);
    print_append(printer, "\"");
    while (*cursor != 0) {
        unsigned char ch = *cursor++;
        if (ch == '\"' || ch == '\\') print_append(printer, "\\%c", ch);
        else if (ch == '\n') print_append(printer, "\\n");
        else if (ch == '\r') print_append(printer, "\\r");
        else if (ch == '\t') print_append(printer, "\\t");
        else if (ch < 0x20u) print_append(printer, "\\u%04x", (unsigned)ch);
        else print_append(printer, "%c", ch);
    }
    print_append(printer, "\"");
}

xair_status xair_format_module_json(const xair_module *module, char *buffer, size_t buffer_size) {
    xair_printer printer;
    size_t i, j;
    if (module == NULL || buffer == NULL || buffer_size == 0) return XAIR_ERR_BAD_ARG;
    printer.data = buffer; printer.size = buffer_size; printer.used = 0; printer.truncated = 0; buffer[0] = '\0';
    print_append(&printer, "{\"schema\":3,\"ir_version\":\"%s\",\"target\":{\"architecture\":", XAIR_IR_VERSION_TEXT);
    print_json_string(&printer, module->target_architecture == NULL ? "unknown" : module->target_architecture);
    print_append(&printer, ",\"abi\":"); print_json_string(&printer, module->target_abi == NULL ? "unknown" : module->target_abi);
    print_append(&printer, "},\"analysis_fingerprint\":"); print_json_string(&printer, xair_module_analysis_fingerprint(module));
    print_append(&printer, ",\"sources\":[");
    for (i = 0; i < module->source_count; ++i) {
        const xair_source_record *source = &module->sources[i].view;
        if (i != 0) print_append(&printer, ",");
        print_append(&printer, "{\"id\":%u,\"va\":%llu,\"length\":%u,\"instruction_index\":%u,\"micro_op_index\":%u,\"section_id\":%u,\"flags\":%u,\"kind\":%u,\"confidence\":%u,\"decoder_id\":%u,\"decoder\":",
            (unsigned)i, (unsigned long long)source->location.instruction_va,
            (unsigned)source->location.instruction_length, (unsigned)source->location.instruction_index,
            (unsigned)source->location.micro_op_index, (unsigned)source->location.section_id,
            (unsigned)source->location.flags, (unsigned)source->kind, (unsigned)source->confidence,
            (unsigned)source->decoder_instruction_id);
        print_json_string(&printer, source->decoder_name); print_append(&printer, ",\"decoder_version\":");
        print_json_string(&printer, source->decoder_version); print_append(&printer, ",\"semantic_id\":");
        print_json_string(&printer, source->semantic_id); print_append(&printer, "}");
    }
    print_append(&printer, "],\"operations\":[");
    for (i = 0; i < module->op_count; ++i) {
        const xair_op_rec *op = &module->ops[i];
        if (i != 0) print_append(&printer, ",");
        print_append(&printer, "{\"id\":%u,\"opcode\":", (unsigned)i); print_json_string(&printer, xair_opcode_name(op->opcode));
        print_append(&printer, ",\"inputs\":[");
        for (j = 0; j < op->input_count; ++j) { if (j != 0) print_append(&printer, ","); print_append(&printer, "%u", (unsigned)module->op_inputs[op->input_offset + j]); }
        print_append(&printer, "],\"results\":[");
        for (j = 0; j < op->result_count; ++j) { if (j != 0) print_append(&printer, ","); print_append(&printer, "%u", (unsigned)module->op_results[op->result_offset + j]); }
        print_append(&printer, "],\"sources\":[");
        for (j = 0; j < op->source_count; ++j) { if (j != 0) print_append(&printer, ","); print_append(&printer, "%u", (unsigned)module->op_sources[op->source_offset + j]); }
        print_append(&printer, "],\"attribute\":%u}", (unsigned)op->attribute_offset);
    }
    print_append(&printer, "],\"blocks\":[");
    for (i = 0; i < module->block_count; ++i) {
        const xair_block_rec *block = &module->blocks[i];
        if (i != 0) print_append(&printer, ",");
        print_append(&printer, "{\"id\":%u,\"name\":", (unsigned)i); print_json_string(&printer, block->name);
        print_append(&printer, ",\"operations\":[");
        for (j = 0; j < block->op_count; ++j) { if (j != 0) print_append(&printer, ","); print_append(&printer, "%u", (unsigned)block->ops[j]); }
        print_append(&printer, "],\"terminator\":%u,\"source\":%u}",
            (unsigned)block->term.kind, block->term.source_count == 0 ? UINT32_MAX :
            (unsigned)module->op_sources[block->term.source_offset]);
    }
    print_append(&printer, "]}");
    return printer.truncated ? XAIR_ERR_RANGE : XAIR_OK;
}

xair_status xair_run_passes(xair_module *module, const xair_pass_options *passes,
    size_t pass_count, xair_pass_statistics *out_statistics, xair_error *error) {
    xair_pass_statistics stats;
    size_t i;
    if (module == NULL || module->frozen || (pass_count != 0 && passes == NULL)) return XAIR_ERR_BAD_ARG;
    memset(&stats, 0, sizeof(stats));
    for (i = 0; i < pass_count; ++i) {
        xair_status status;
        if (passes[i].verify_before && xair_verify_module(module, error) != XAIR_OK) {
            if (passes[i].debug_dump != NULL) passes[i].debug_dump(passes[i].name, module, passes[i].debug_user);
            return XAIR_ERR_VERIFY;
        }
        if (passes[i].name == NULL || strcmp(passes[i].name, "canonicalize") == 0 ||
            strcmp(passes[i].name, "dce") == 0) {
            xair_canonicalize_stats current;
            status = xair_canonicalize_module(module, &current, error);
            if (status == XAIR_OK && passes[i].collect_statistics) stats.canonicalize = current;
        } else if (strcmp(passes[i].name, "verify") == 0) status = xair_verify_module(module, error);
        else status = XAIR_ERR_BAD_ARG;
        if (status != XAIR_OK) {
            if (passes[i].debug_dump != NULL) passes[i].debug_dump(passes[i].name, module, passes[i].debug_user);
            return status;
        }
        if (passes[i].verify_after && xair_verify_module(module, error) != XAIR_OK) {
            if (passes[i].debug_dump != NULL) passes[i].debug_dump(passes[i].name, module, passes[i].debug_user);
            return XAIR_ERR_VERIFY;
        }
        ++stats.passes_run;
    }
    if (out_statistics != NULL) *out_statistics = stats;
    return XAIR_OK;
}

typedef struct { uint8_t *data; size_t used; size_t cap; } xair_blob_writer;
typedef struct { const uint8_t *data; size_t size; size_t offset; } xair_blob_reader;

static xair_status blob_write(xair_blob_writer *writer, const void *data, size_t size) {
    xair_status status;
    if (size > SIZE_MAX - writer->used) return XAIR_ERR_OOM;
    status = grow_array((void **)&writer->data, 1u, &writer->cap, writer->used + size);
    if (status != XAIR_OK) return status;
    if (size != 0) memcpy(writer->data + writer->used, data, size);
    writer->used += size; return XAIR_OK;
}
static xair_status blob_u8(xair_blob_writer *w, uint8_t v) { return blob_write(w, &v, 1u); }
static xair_status blob_u16(xair_blob_writer *w, uint16_t v) {
    uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8u)}; return blob_write(w, b, 2u);
}
static xair_status blob_u32(xair_blob_writer *w, uint32_t v) {
    uint8_t b[4] = {(uint8_t)v, (uint8_t)(v >> 8u), (uint8_t)(v >> 16u), (uint8_t)(v >> 24u)};
    return blob_write(w, b, 4u);
}
static xair_status blob_u64(xair_blob_writer *w, uint64_t v) {
    uint8_t b[8]; size_t i; for (i = 0; i < 8u; ++i) b[i] = (uint8_t)(v >> (i * 8u));
    return blob_write(w, b, 8u);
}
static xair_status blob_string(xair_blob_writer *w, const char *text) {
    size_t length;
    xair_status status;
    if (text == NULL) return blob_u32(w, UINT32_MAX);
    length = strlen(text);
    if (length > UINT32_MAX) return XAIR_ERR_RANGE;
    status = blob_u32(w, (uint32_t)length); if (status != XAIR_OK) return status;
    return blob_write(w, text, length);
}
static xair_status blob_type(xair_blob_writer *w, xair_type type) {
    xair_status s = blob_u32(w, (uint32_t)type.kind); if (s != XAIR_OK) return s;
    s = blob_u16(w, type.bits); return s == XAIR_OK ? blob_u16(w, type.aux) : s;
}
#define BW(call) do { status = (call); if (status != XAIR_OK) goto fail; } while (0)

xair_status xair_module_serialize(const xair_module *module, xair_blob *out_blob) {
    xair_blob_writer w = {0}; xair_status status; size_t i, j;
    if (module == NULL || out_blob == NULL) return XAIR_ERR_BAD_ARG;
    memset(out_blob, 0, sizeof(*out_blob));
    BW(blob_u32(&w, XAIR_SERIALIZATION_MAGIC)); BW(blob_u32(&w, XAIR_SERIALIZATION_SCHEMA));
    BW(blob_u32(&w, xair_ir_version_u32())); BW(blob_string(&w, module->target_architecture));
    BW(blob_string(&w, module->target_abi)); BW(blob_string(&w, module->analysis_fingerprint));
    BW(blob_u32(&w, (uint32_t)module->source_count));
    for (i = 0; i < module->source_count; ++i) {
        const xair_source_record *s = &module->sources[i].view;
        BW(blob_u64(&w, s->location.instruction_va)); BW(blob_u8(&w, s->location.instruction_length));
        BW(blob_u16(&w, s->location.instruction_index)); BW(blob_u16(&w, s->location.micro_op_index));
        BW(blob_u32(&w, s->location.section_id)); BW(blob_u32(&w, s->location.flags));
        BW(blob_u32(&w, (uint32_t)s->kind)); BW(blob_u32(&w, (uint32_t)s->confidence));
        BW(blob_u32(&w, s->decoder_instruction_id)); BW(blob_string(&w, s->decoder_name));
        BW(blob_string(&w, s->decoder_version)); BW(blob_string(&w, s->semantic_id));
    }
    BW(blob_u32(&w, (uint32_t)module->attribute_count));
    for (i = 0; i < module->attribute_count; ++i) {
        const xair_op_attributes *a = &module->attributes[i].view;
        BW(blob_u32(&w, a->kind)); BW(blob_u32(&w, a->effects)); BW(blob_u16(&w, a->width_bits));
        BW(blob_u16(&w, a->alignment)); BW(blob_u16(&w, a->address_space)); BW(blob_u32(&w, a->endian));
        BW(blob_u32(&w, a->access_category)); BW(blob_u32(&w, a->call_kind));
        BW(blob_u32(&w, a->calling_convention)); BW(blob_u32(&w, (uint32_t)a->stack_delta));
        BW(blob_u64(&w, a->direct_target)); BW(blob_u64(&w, a->register_reads));
        BW(blob_u64(&w, a->register_writes)); BW(blob_u64(&w, a->flag_reads));
        BW(blob_u64(&w, a->flag_writes)); BW(blob_u32(&w, a->confidence));
        BW(blob_string(&w, a->semantic_id)); BW(blob_string(&w, a->import_module));
        BW(blob_string(&w, a->import_name)); BW(blob_u32(&w, a->import_ordinal));
    }
    BW(blob_u32(&w, (uint32_t)module->value_count));
    for (i = 0; i < module->value_count; ++i) {
        BW(blob_type(&w, module->values[i].type)); BW(blob_u32(&w, module->values[i].block));
        BW(blob_u32(&w, module->values[i].op)); BW(blob_string(&w, module->values[i].name));
    }
#define WRITE_ID_POOL(pool,count) do { BW(blob_u32(&w, (uint32_t)(count))); \
    for (j = 0; j < (count); ++j) BW(blob_u32(&w, (pool)[j])); } while (0)
    WRITE_ID_POOL(module->op_inputs, module->op_input_count);
    WRITE_ID_POOL(module->op_results, module->op_result_count);
    WRITE_ID_POOL(module->op_sources, module->op_source_count);
    WRITE_ID_POOL(module->term_args, module->term_arg_count);
    BW(blob_u32(&w, (uint32_t)module->op_count));
    for (i = 0; i < module->op_count; ++i) {
        const xair_op_rec *op = &module->ops[i];
        BW(blob_u32(&w, op->opcode)); BW(blob_u32(&w, op->dst));
        for (j = 0; j < 3u; ++j) BW(blob_u32(&w, op->src[j]));
        BW(blob_u8(&w, op->src_count)); BW(blob_u8(&w, op->endian));
        BW(blob_u64(&w, op->imm)); BW(blob_u64(&w, op->imm_hi));
        BW(blob_u32(&w, op->input_offset)); BW(blob_u16(&w, op->input_count));
        BW(blob_u32(&w, op->result_offset)); BW(blob_u16(&w, op->result_count));
        BW(blob_u32(&w, op->attribute_offset)); BW(blob_u32(&w, op->source_offset));
        BW(blob_u16(&w, op->source_count));
    }
    BW(blob_u32(&w, (uint32_t)module->block_count));
    for (i = 0; i < module->block_count; ++i) {
        const xair_block_rec *b = &module->blocks[i]; const xair_term_rec *t = &b->term;
        BW(blob_string(&w, b->name)); BW(blob_u32(&w, (uint32_t)b->param_count));
        for (j = 0; j < b->param_count; ++j) BW(blob_u32(&w, b->params[j]));
        BW(blob_u32(&w, (uint32_t)b->op_count)); for (j = 0; j < b->op_count; ++j) BW(blob_u32(&w, b->ops[j]));
        BW(blob_u32(&w, t->kind)); BW(blob_u32(&w, t->condition)); BW(blob_u32(&w, t->true_target));
        BW(blob_u32(&w, t->false_target)); BW(blob_u64(&w, t->true_arg_offset));
        BW(blob_u64(&w, t->true_arg_count)); BW(blob_u64(&w, t->false_arg_offset));
        BW(blob_u64(&w, t->false_arg_count)); BW(blob_u32(&w, t->code));
        BW(blob_u32(&w, t->source_offset)); BW(blob_u16(&w, t->source_count));
    }
    BW(blob_u8(&w, module->frozen ? 1u : 0u));
    out_blob->data = w.data; out_blob->size = w.used; return XAIR_OK;
fail: free(w.data); return status;
}

static int read_bytes(xair_blob_reader *r, void *out, size_t size) {
    if (size > r->size - r->offset) return 0;
    if (size != 0) memcpy(out, r->data + r->offset, size);
    r->offset += size;
    return 1;
}
static int read_u8(xair_blob_reader *r, uint8_t *v) { return read_bytes(r, v, 1u); }
static int read_u16(xair_blob_reader *r, uint16_t *v) {
    uint8_t b[2]; if (!read_bytes(r, b, 2u)) return 0; *v = (uint16_t)(b[0] | ((uint16_t)b[1] << 8u)); return 1;
}
static int read_u32(xair_blob_reader *r, uint32_t *v) {
    uint8_t b[4]; if (!read_bytes(r, b, 4u)) return 0;
    *v = (uint32_t)b[0] | ((uint32_t)b[1] << 8u) | ((uint32_t)b[2] << 16u) | ((uint32_t)b[3] << 24u); return 1;
}
static int read_u64(xair_blob_reader *r, uint64_t *v) {
    uint8_t b[8]; size_t i; if (!read_bytes(r, b, 8u)) return 0; *v = 0;
    for (i = 0; i < 8u; ++i) *v |= (uint64_t)b[i] << (i * 8u);
    return 1;
}
static int read_string(xair_blob_reader *r, char **out) {
    uint32_t n; char *s; if (!read_u32(r, &n)) return 0;
    if (n == UINT32_MAX) { *out = NULL; return 1; }
    if (n > r->size - r->offset) return 0;
    s = (char *)malloc((size_t)n + 1u); if (s == NULL) return 0;
    if (!read_bytes(r, s, n)) { free(s); return 0; } s[n] = '\0'; *out = s; return 1;
}
static int read_type(xair_blob_reader *r, xair_type *type) {
    uint32_t kind; return read_u32(r, &kind) && (type->kind = (xair_type_kind)kind, 1) &&
        read_u16(r, &type->bits) && read_u16(r, &type->aux);
}
static int sane_count(xair_blob_reader *r, uint32_t count, size_t minimum) {
    return minimum == 0 ? count <= r->size - r->offset : count <= (r->size - r->offset) / minimum;
}
#define BR(call) do { if (!(call)) goto malformed; } while (0)

xair_status xair_module_deserialize(const uint8_t *data, size_t size,
    xair_module **out_module, xair_error *error) {
    xair_blob_reader r = {data, size, 0}; xair_module *m = NULL; uint32_t u, count, version;
    uint8_t byte; uint64_t u64; size_t i, j; xair_status status;
    if (data == NULL || out_module == NULL) return XAIR_ERR_BAD_ARG;
    *out_module = NULL;
    BR(read_u32(&r, &u)); if (u != XAIR_SERIALIZATION_MAGIC) goto malformed;
    BR(read_u32(&r, &u)); if (u != XAIR_SERIALIZATION_SCHEMA) return XAIR_ERR_SCHEMA_MISMATCH;
    BR(read_u32(&r, &version)); if (version != xair_ir_version_u32()) return XAIR_ERR_SCHEMA_MISMATCH;
    status = xair_module_create(&m); if (status != XAIR_OK) return status;
    BR(read_string(&r, &m->target_architecture)); BR(read_string(&r, &m->target_abi)); BR(read_string(&r, &m->analysis_fingerprint));
    BR(read_u32(&r, &count)); BR(sane_count(&r, count, 39u));
    if (count != 0) { m->sources = (xair_source_owned *)calloc(count, sizeof(*m->sources)); if (m->sources == NULL) goto oom; }
    m->source_count = m->source_cap = count;
    for (i = 0; i < count; ++i) {
        xair_source_owned *s = &m->sources[i];
        BR(read_u64(&r, &s->view.location.instruction_va)); BR(read_u8(&r, &s->view.location.instruction_length));
        BR(read_u16(&r, &s->view.location.instruction_index)); BR(read_u16(&r, &s->view.location.micro_op_index));
        BR(read_u32(&r, &s->view.location.section_id)); BR(read_u32(&r, &s->view.location.flags));
        BR(read_u32(&r, &u)); s->view.kind = (xair_source_kind)u; BR(read_u32(&r, &u)); s->view.confidence = (xair_confidence)u;
        BR(read_u32(&r, &s->view.decoder_instruction_id)); BR(read_string(&r, &s->decoder_name));
        BR(read_string(&r, &s->decoder_version)); BR(read_string(&r, &s->semantic_id));
        s->view.decoder_name = s->decoder_name; s->view.decoder_version = s->decoder_version; s->view.semantic_id = s->semantic_id;
    }
    BR(read_u32(&r, &count)); BR(sane_count(&r, count, 76u));
    if (count != 0) { m->attributes = (xair_attribute_owned *)calloc(count, sizeof(*m->attributes)); if (m->attributes == NULL) goto oom; }
    m->attribute_count = m->attribute_cap = count;
    for (i = 0; i < count; ++i) {
        xair_attribute_owned *o = &m->attributes[i]; xair_op_attributes *a = &o->view;
        BR(read_u32(&r, &u)); a->kind=(xair_attribute_kind)u; BR(read_u32(&r,&a->effects));
        BR(read_u16(&r,&a->width_bits)); BR(read_u16(&r,&a->alignment)); BR(read_u16(&r,&a->address_space));
        BR(read_u32(&r,&u)); a->endian=(xair_endian)u; BR(read_u32(&r,&u)); a->access_category=(xair_access_category)u;
        BR(read_u32(&r,&u)); a->call_kind=(xair_call_kind)u; BR(read_u32(&r,&u)); a->calling_convention=(xair_calling_convention)u;
        BR(read_u32(&r,&u)); a->stack_delta=(int32_t)u; BR(read_u64(&r,&a->direct_target));
        BR(read_u64(&r,&a->register_reads)); BR(read_u64(&r,&a->register_writes)); BR(read_u64(&r,&a->flag_reads)); BR(read_u64(&r,&a->flag_writes));
        BR(read_u32(&r,&u)); a->confidence=(xair_confidence)u; BR(read_string(&r,&o->semantic_id));
        BR(read_string(&r,&o->import_module)); BR(read_string(&r,&o->import_name)); BR(read_u32(&r,&a->import_ordinal));
        a->semantic_id=o->semantic_id; a->import_module=o->import_module; a->import_name=o->import_name;
    }
    BR(read_u32(&r,&count)); BR(sane_count(&r,count,20u));
    if (count != 0) { m->values=(xair_value_rec *)calloc(count,sizeof(*m->values)); if(m->values==NULL)goto oom; }
    m->value_count=m->value_cap=count;
    for(i=0;i<count;++i){BR(read_type(&r,&m->values[i].type));BR(read_u32(&r,&m->values[i].block));BR(read_u32(&r,&m->values[i].op));BR(read_string(&r,&m->values[i].name));}
#define READ_POOL(field,countfield,capfield,type) do { BR(read_u32(&r,&count)); BR(sane_count(&r,count,sizeof(type))); \
    if(count){m->field=(type*)malloc((size_t)count*sizeof(type));if(m->field==NULL)goto oom;} \
    m->countfield=m->capfield=count;for(j=0;j<count;++j){BR(read_u32(&r,&u));m->field[j]=(type)u;} } while(0)
    READ_POOL(op_inputs,op_input_count,op_input_cap,xair_value_id);
    READ_POOL(op_results,op_result_count,op_result_cap,xair_value_id);
    READ_POOL(op_sources,op_source_count,op_source_cap,xair_source_id);
    READ_POOL(term_args,term_arg_count,term_arg_cap,xair_value_id);
    BR(read_u32(&r,&count)); BR(sane_count(&r,count,62u));
    if(count){m->ops=(xair_op_rec*)calloc(count,sizeof(*m->ops));if(m->ops==NULL)goto oom;}m->op_count=m->op_cap=count;
    for(i=0;i<count;++i){xair_op_rec*o=&m->ops[i];BR(read_u32(&r,&u));o->opcode=(xair_opcode)u;BR(read_u32(&r,&o->dst));
        for(j=0;j<3u;++j) BR(read_u32(&r,&o->src[j]));
        BR(read_u8(&r,&o->src_count));BR(read_u8(&r,&o->endian));
        BR(read_u64(&r,&o->imm));BR(read_u64(&r,&o->imm_hi));BR(read_u32(&r,&o->input_offset));BR(read_u16(&r,&o->input_count));
        BR(read_u32(&r,&o->result_offset));BR(read_u16(&r,&o->result_count));BR(read_u32(&r,&o->attribute_offset));
        BR(read_u32(&r,&o->source_offset));BR(read_u16(&r,&o->source_count));}
    BR(read_u32(&r,&count)); BR(sane_count(&r,count,59u));
    if(count){m->blocks=(xair_block_rec*)calloc(count,sizeof(*m->blocks));if(m->blocks==NULL)goto oom;}m->block_count=m->block_cap=count;
    for(i=0;i<count;++i){xair_block_rec*b=&m->blocks[i];xair_term_rec*t=&b->term;uint32_t n;
        BR(read_string(&r,&b->name));BR(read_u32(&r,&n));BR(sane_count(&r,n,4u));if(n){b->params=(xair_value_id*)malloc((size_t)n*4u);if(!b->params)goto oom;}b->param_count=b->param_cap=n;for(j=0;j<n;++j)BR(read_u32(&r,&b->params[j]));
        BR(read_u32(&r,&n));BR(sane_count(&r,n,4u));if(n){b->ops=(xair_op_id*)malloc((size_t)n*4u);if(!b->ops)goto oom;}b->op_count=b->op_cap=n;for(j=0;j<n;++j)BR(read_u32(&r,&b->ops[j]));
        BR(read_u32(&r,&u));t->kind=(xair_term_kind)u;BR(read_u32(&r,&t->condition));BR(read_u32(&r,&t->true_target));BR(read_u32(&r,&t->false_target));
        BR(read_u64(&r,&u64));if(u64>SIZE_MAX)goto malformed;t->true_arg_offset=(size_t)u64;BR(read_u64(&r,&u64));if(u64>SIZE_MAX)goto malformed;t->true_arg_count=(size_t)u64;
        BR(read_u64(&r,&u64));if(u64>SIZE_MAX)goto malformed;t->false_arg_offset=(size_t)u64;BR(read_u64(&r,&u64));if(u64>SIZE_MAX)goto malformed;t->false_arg_count=(size_t)u64;
        BR(read_u32(&r,&t->code));BR(read_u32(&r,&t->source_offset));BR(read_u16(&r,&t->source_count));}
    BR(read_u8(&r,&byte)); if(r.offset!=r.size)goto malformed; m->frozen=byte?1:0;m->current_source=XAIR_INVALID_SOURCE_ID;
    if(xair_verify_module(m,error)!=XAIR_OK)goto malformed;
    *out_module=m;return XAIR_OK;
oom: xair_module_destroy(m); return XAIR_ERR_OOM;
malformed: xair_module_destroy(m); if(error!=NULL)set_error(error,XAIR_INVALID_ID,XAIR_INVALID_ID,"malformed XA IR v0.3 module"); return XAIR_ERR_MALFORMED_BINARY;
}

void xair_blob_destroy(xair_blob *blob) { if (blob == NULL) return; free(blob->data); blob->data = NULL; blob->size = 0; }

#undef BW
#undef BR
#undef WRITE_ID_POOL
#undef READ_POOL

#define XAIR_EXEC_PAGE_BITS 12
#define XAIR_EXEC_PAGE_SIZE ((size_t)1u << XAIR_EXEC_PAGE_BITS)
#define XAIR_EXEC_PAGE_MASK ((uint64_t)(XAIR_EXEC_PAGE_SIZE - 1u))
#define XAIR_EXEC_FLAG_ZF UINT64_C(1)
#define XAIR_EXEC_FLAG_CF UINT64_C(2)
#define XAIR_EXEC_FLAG_OF UINT64_C(4)
#define XAIR_EXEC_FLAG_SF UINT64_C(8)
#define XAIR_EXEC_FLAG_PF UINT64_C(16)
#define XAIR_EXEC_FLAG_AF UINT64_C(32)

typedef struct {
    uint16_t space;
    uint64_t number;
    uint8_t bytes[XAIR_EXEC_PAGE_SIZE];
    uint8_t defined[XAIR_EXEC_PAGE_SIZE];
} xair_exec_page;

struct xair_exec_state {
    const xair_module *module;
    xair_exec_value *values;
    uint8_t *defined;
    size_t value_count;
    xair_exec_page *pages;
    size_t page_count;
    size_t page_cap;
    uint64_t mem_generation;
};

static xair_exec_value exec_value_make(xair_type type, uint64_t lo, uint64_t hi) {
    xair_exec_value value;

    value.type = type;
    value.lo = type.bits <= 64 ? truncate_to_type(lo, type) : lo;
    value.hi = type.bits <= 64 ? 0 : hi & mask_for_bits((uint16_t)(type.bits - 64u));
    return value;
}

xair_exec_value xair_exec_i(uint16_t bits, uint64_t value) {
    return exec_value_make(xair_type_i(bits), value, 0);
}

xair_exec_value xair_exec_addr(uint16_t bits, uint64_t value) {
    return exec_value_make(xair_type_addr(bits), value, 0);
}

xair_exec_value xair_exec_mem(uint16_t space, uint16_t addr_bits) {
    return exec_value_make(xair_type_mem(space, addr_bits), 0, 0);
}

static int exec_scalar_u64_type(xair_type type) {
    return (is_int(type) || is_addr(type)) && type.bits <= 64;
}

static int exec_byte_sized_scalar(xair_type type, size_t *out_size) {
    if (!exec_scalar_u64_type(type) || type.bits == 1 || (type.bits % 8u) != 0u) {
        return 0;
    }
    *out_size = (size_t)(type.bits / 8u);
    return 1;
}

static xair_status exec_check_value_slot(const xair_exec_state *state, xair_value_id value) {
    if (state == NULL || value >= state->value_count || state->module == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    if (value >= state->module->value_count) {
        return XAIR_ERR_BAD_ARG;
    }
    return XAIR_OK;
}

static xair_status exec_define_value(
    xair_exec_state *state,
    xair_value_id value,
    xair_exec_value concrete) {
    xair_status status = exec_check_value_slot(state, value);
    xair_type expected;

    if (status != XAIR_OK) {
        return status;
    }
    expected = state->module->values[value].type;
    if (!xair_type_equal(expected, concrete.type)) {
        return XAIR_ERR_BAD_ARG;
    }
    state->values[value] = concrete;
    state->defined[value] = 1;
    return XAIR_OK;
}

static xair_status exec_read_value(
    const xair_exec_state *state,
    xair_value_id value,
    xair_exec_value *out_value) {
    xair_status status;

    if (out_value == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    status = exec_check_value_slot(state, value);
    if (status != XAIR_OK) {
        return status;
    }
    if (state->defined[value] == 2u) return XAIR_ERR_UNKNOWN_VALUE_REQUIRED;
    if (!state->defined[value]) {
        if (value_is_global_const(state->module, value)) {
            xair_op_id op_id = state->module->values[value].op;
            const xair_op_rec *op = &state->module->ops[op_id];

            *out_value = exec_value_make(state->module->values[value].type, op->imm, op->imm_hi);
            return XAIR_OK;
        }
        return XAIR_ERR_BAD_ARG;
    }
    *out_value = state->values[value];
    return XAIR_OK;
}

static xair_exec_page *exec_find_page_mut(xair_exec_state *state, uint16_t space, uint64_t number) {
    size_t i;

    for (i = 0; i < state->page_count; ++i) {
        xair_exec_page *page = &state->pages[i];
        if (page->space == space && page->number == number) {
            return page;
        }
    }
    return NULL;
}

static const xair_exec_page *exec_find_page_const(
    const xair_exec_state *state,
    uint16_t space,
    uint64_t number) {
    size_t i;

    for (i = 0; i < state->page_count; ++i) {
        const xair_exec_page *page = &state->pages[i];
        if (page->space == space && page->number == number) {
            return page;
        }
    }
    return NULL;
}

static xair_status exec_get_or_create_page(
    xair_exec_state *state,
    uint16_t space,
    uint64_t number,
    xair_exec_page **out_page) {
    xair_exec_page *page;
    xair_status status;

    page = exec_find_page_mut(state, space, number);
    if (page != NULL) {
        *out_page = page;
        return XAIR_OK;
    }
    status = grow_array(
        (void **)&state->pages,
        sizeof(*state->pages),
        &state->page_cap,
        state->page_count + 1);
    if (status != XAIR_OK) {
        return status;
    }
    page = &state->pages[state->page_count++];
    memset(page, 0, sizeof(*page));
    page->space = space;
    page->number = number;
    *out_page = page;
    return XAIR_OK;
}

static int exec_range_wraps(uint64_t address, size_t size) {
    return size != 0 && (uint64_t)(size - 1u) > UINT64_MAX - address;
}

xair_status xair_exec_store_bytes(
    xair_exec_state *state,
    uint16_t space,
    uint64_t address,
    const uint8_t *data,
    size_t size) {
    size_t i;

    if (state == NULL || (data == NULL && size != 0) || exec_range_wraps(address, size)) {
        return XAIR_ERR_BAD_ARG;
    }
    for (i = 0; i < size; ++i) {
        uint64_t current = address + (uint64_t)i;
        uint64_t page_number = current >> XAIR_EXEC_PAGE_BITS;
        size_t offset = (size_t)(current & XAIR_EXEC_PAGE_MASK);
        xair_exec_page *page;
        xair_status status = exec_get_or_create_page(state, space, page_number, &page);

        if (status != XAIR_OK) {
            return status;
        }
        page->bytes[offset] = data[i];
        page->defined[offset] = 1;
    }
    return XAIR_OK;
}

xair_status xair_exec_load_bytes(
    const xair_exec_state *state,
    uint16_t space,
    uint64_t address,
    uint8_t *out_data,
    size_t size) {
    size_t i;

    if (state == NULL || (out_data == NULL && size != 0) || exec_range_wraps(address, size)) {
        return XAIR_ERR_BAD_ARG;
    }
    for (i = 0; i < size; ++i) {
        uint64_t current = address + (uint64_t)i;
        uint64_t page_number = current >> XAIR_EXEC_PAGE_BITS;
        size_t offset = (size_t)(current & XAIR_EXEC_PAGE_MASK);
        const xair_exec_page *page = exec_find_page_const(state, space, page_number);

        if (page == NULL || !page->defined[offset]) {
            return XAIR_ERR_RANGE;
        }
        out_data[i] = page->bytes[offset];
    }
    return XAIR_OK;
}

static xair_status exec_store_u64(
    xair_exec_state *state,
    uint16_t space,
    uint64_t address,
    uint64_t value,
    size_t size,
    xair_endian endian) {
    uint8_t bytes[8];
    size_t i;

    if (size > sizeof(bytes)) {
        return XAIR_ERR_UNSUPPORTED;
    }
    for (i = 0; i < size; ++i) {
        size_t shift_index = endian == XAIR_ENDIAN_LE ? i : (size - 1u - i);
        bytes[i] = (uint8_t)((value >> (shift_index * 8u)) & 0xffu);
    }
    return xair_exec_store_bytes(state, space, address, bytes, size);
}

static xair_status exec_load_u64(
    const xair_exec_state *state,
    uint16_t space,
    uint64_t address,
    size_t size,
    xair_endian endian,
    uint64_t *out_value) {
    uint8_t bytes[8];
    size_t i;
    uint64_t value = 0;
    xair_status status;

    if (out_value == NULL || size > sizeof(bytes)) {
        return XAIR_ERR_BAD_ARG;
    }
    status = xair_exec_load_bytes(state, space, address, bytes, size);
    if (status != XAIR_OK) {
        return status;
    }
    for (i = 0; i < size; ++i) {
        size_t shift_index = endian == XAIR_ENDIAN_LE ? i : (size - 1u - i);
        value |= ((uint64_t)bytes[i]) << (shift_index * 8u);
    }
    *out_value = value;
    return XAIR_OK;
}

xair_status xair_exec_state_create(const xair_module *module, xair_exec_state **out_state) {
    xair_exec_state *state;
    xair_status status;

    if (module == NULL || out_state == NULL) {
        return XAIR_ERR_BAD_ARG;
    }
    status = xair_verify_module(module, NULL);
    if (status != XAIR_OK) {
        return status;
    }
    state = (xair_exec_state *)calloc(1, sizeof(*state));
    if (state == NULL) {
        return XAIR_ERR_OOM;
    }
    state->module = module;
    state->value_count = module->value_count;
    if (state->value_count != 0) {
        state->values = (xair_exec_value *)calloc(state->value_count, sizeof(*state->values));
        state->defined = (uint8_t *)calloc(state->value_count, sizeof(*state->defined));
        if (state->values == NULL || state->defined == NULL) {
            xair_exec_state_destroy(state);
            return XAIR_ERR_OOM;
        }
    }
    *out_state = state;
    return XAIR_OK;
}

void xair_exec_state_destroy(xair_exec_state *state) {
    if (state == NULL) {
        return;
    }
    free(state->values);
    free(state->defined);
    free(state->pages);
    free(state);
}

xair_status xair_exec_set_param(
    xair_exec_state *state,
    xair_value_id value,
    xair_exec_value concrete) {
    xair_status status;

    status = exec_check_value_slot(state, value);
    if (status != XAIR_OK) {
        return status;
    }
    if (state->module->values[value].op != XAIR_INVALID_ID) {
        return XAIR_ERR_BAD_ARG;
    }
    return exec_define_value(state, value, concrete);
}

xair_status xair_exec_get_value(
    const xair_exec_state *state,
    xair_value_id value,
    xair_exec_value *out_value) {
    return exec_read_value(state, value, out_value);
}

static uint64_t exec_logic_flags(uint64_t result, uint16_t bits) {
    uint64_t mask = mask_for_bits(bits);
    uint64_t packed = 0;

    result &= mask;
    if (result == 0) {
        packed |= XAIR_EXEC_FLAG_ZF;
    }
    if ((result & sign_bit_for_bits(bits)) != 0) {
        packed |= XAIR_EXEC_FLAG_SF;
    }
    if (even_parity8(result)) {
        packed |= XAIR_EXEC_FLAG_PF;
    }
    return packed;
}

static uint64_t exec_flags(xair_opcode opcode, uint64_t lhs, uint64_t rhs, uint16_t bits) {
    uint64_t mask = mask_for_bits(bits);
    uint64_t sign = sign_bit_for_bits(bits);
    uint64_t result;
    uint64_t packed = 0;
    int lhs_sign;
    int rhs_sign;
    int result_sign;

    lhs &= mask;
    rhs &= mask;
    result = opcode == XAIR_OP_FLAGS_ADD ? (lhs + rhs) & mask : (lhs - rhs) & mask;
    lhs_sign = (lhs & sign) != 0;
    rhs_sign = (rhs & sign) != 0;
    result_sign = (result & sign) != 0;

    if (result == 0) {
        packed |= XAIR_EXEC_FLAG_ZF;
    }
    if (opcode == XAIR_OP_FLAGS_ADD ? result < lhs : lhs < rhs) {
        packed |= XAIR_EXEC_FLAG_CF;
    }
    if (opcode == XAIR_OP_FLAGS_ADD) {
        if ((lhs_sign == rhs_sign) && (result_sign != lhs_sign)) {
            packed |= XAIR_EXEC_FLAG_OF;
        }
    } else if ((lhs_sign != rhs_sign) && (result_sign != lhs_sign)) {
        packed |= XAIR_EXEC_FLAG_OF;
    }
    if (result_sign) {
        packed |= XAIR_EXEC_FLAG_SF;
    }
    if (even_parity8(result)) {
        packed |= XAIR_EXEC_FLAG_PF;
    }
    if (((lhs ^ rhs ^ result) & 0x10u) != 0) {
        packed |= XAIR_EXEC_FLAG_AF;
    }
    return packed;
}

static uint64_t exec_shift_left_flags(uint64_t lhs, uint64_t shift, uint16_t bits) {
    uint64_t mask = mask_for_bits(bits);
    uint64_t result;
    uint64_t cf;
    uint64_t packed = 0;

    lhs &= mask;
    result = (lhs << shift) & mask;
    cf = (lhs >> (bits - shift)) & 1u;
    if (result == 0) {
        packed |= XAIR_EXEC_FLAG_ZF;
    }
    if ((result & sign_bit_for_bits(bits)) != 0) {
        packed |= XAIR_EXEC_FLAG_SF;
    }
    if (even_parity8(result)) {
        packed |= XAIR_EXEC_FLAG_PF;
    }
    if (cf) {
        packed |= XAIR_EXEC_FLAG_CF;
    }
    if (shift == 1 && (((result & sign_bit_for_bits(bits)) != 0) != (cf != 0))) {
        packed |= XAIR_EXEC_FLAG_OF;
    }
    return packed;
}

static xair_exec_value exec_wide_shift(xair_exec_value value, uint64_t shift, int right, int arithmetic) {
    uint64_t lo = 0, hi = 0;
    int negative = value.type.bits > 64 &&
        (value.hi & (UINT64_C(1) << (value.type.bits - 65u))) != 0;
    if (shift >= value.type.bits) {
        if (right && arithmetic && negative) { lo = UINT64_MAX; hi = UINT64_MAX; }
    } else if (shift == 0) { lo = value.lo; hi = value.hi; }
    else if (!right && shift < 64) {
        lo = value.lo << shift; hi = (value.hi << shift) | (value.lo >> (64u - shift));
    } else if (!right) { hi = value.lo << (shift - 64u); }
    else if (shift < 64) {
        lo = (value.lo >> shift) | (value.hi << (64u - shift));
        hi = value.hi >> shift;
        if (arithmetic && negative) hi |= UINT64_MAX << (64u - shift);
    } else {
        lo = value.hi >> (shift - 64u);
        if (arithmetic && negative) {
            lo |= UINT64_MAX << (128u - shift);
            hi = UINT64_MAX;
        }
    }
    return exec_value_make(value.type, lo, hi);
}

static xair_exec_value exec_wide_add(xair_type type, xair_exec_value lhs, xair_exec_value rhs, int subtract) {
    uint64_t lo, hi;
    if (!subtract) {
        lo = lhs.lo + rhs.lo;
        hi = lhs.hi + rhs.hi + (lo < lhs.lo);
    } else {
        lo = lhs.lo - rhs.lo;
        hi = lhs.hi - rhs.hi - (lhs.lo < rhs.lo);
    }
    return exec_value_make(type, lo, hi);
}

static int exec_wide_compare(xair_exec_value lhs, xair_exec_value rhs) {
    if (lhs.hi != rhs.hi) return lhs.hi < rhs.hi ? -1 : 1;
    if (lhs.lo != rhs.lo) return lhs.lo < rhs.lo ? -1 : 1;
    return 0;
}

static xair_exec_value exec_wide_negate(xair_exec_value value) {
    value.lo = ~value.lo + 1u;
    value.hi = ~value.hi + (value.lo == 0);
    return exec_value_make(value.type, value.lo, value.hi);
}

static uint64_t multiply_high_u64(uint64_t lhs, uint64_t rhs) {
    uint64_t a0 = (uint32_t)lhs, a1 = lhs >> 32u;
    uint64_t b0 = (uint32_t)rhs, b1 = rhs >> 32u;
    uint64_t p0 = a0 * b0, p1 = a0 * b1, p2 = a1 * b0, p3 = a1 * b1;
    uint64_t carry = (p0 >> 32u) + (uint32_t)p1 + (uint32_t)p2;
    return p3 + (p1 >> 32u) + (p2 >> 32u) + (carry >> 32u);
}

static xair_exec_value exec_wide_multiply(xair_type type, xair_exec_value lhs, xair_exec_value rhs) {
    uint64_t lo = lhs.lo * rhs.lo;
    uint64_t hi = multiply_high_u64(lhs.lo, rhs.lo) + lhs.lo * rhs.hi + lhs.hi * rhs.lo;
    return exec_value_make(type, lo, hi);
}

static void exec_wide_set_bit(xair_exec_value *value, uint16_t bit) {
    if (bit < 64u) value->lo |= UINT64_C(1) << bit;
    else value->hi |= UINT64_C(1) << (bit - 64u);
}

static int exec_wide_bit(xair_exec_value value, uint16_t bit) {
    return bit < 64u ? (int)((value.lo >> bit) & 1u) : (int)((value.hi >> (bit - 64u)) & 1u);
}

static void exec_wide_udivrem(xair_exec_value lhs, xair_exec_value rhs,
    xair_exec_value *quotient, xair_exec_value *remainder) {
    xair_exec_value q = exec_value_make(lhs.type, 0, 0);
    xair_exec_value r = exec_value_make(lhs.type, 0, 0);
    uint16_t bit = lhs.type.bits;
    if (rhs.lo == 0 && rhs.hi == 0) {
        *quotient = exec_value_make(lhs.type, UINT64_MAX, UINT64_MAX);
        *remainder = lhs; return;
    }
    while (bit-- != 0) {
        r = exec_wide_shift(r, 1u, 0, 0);
        if (exec_wide_bit(lhs, bit)) r.lo |= 1u;
        if (exec_wide_compare(r, rhs) >= 0) {
            r = exec_wide_add(lhs.type, r, rhs, 1);
            exec_wide_set_bit(&q, bit);
        }
    }
    *quotient = q; *remainder = r;
}

static int exec_value_is_zero(xair_exec_value value) {
    return value.lo == 0 && value.hi == 0;
}

static xair_status exec_x86_div_intrinsic(xair_exec_state *state, const xair_op_rec *op,
    const xair_op_attributes *attributes) {
    const int is_signed = strcmp(attributes->semantic_id, "x86.idiv") == 0;
    const uint16_t bits = attributes->width_bits;
    const uint16_t wide_bits = (uint16_t)(bits * 2u);
    const xair_value_id *inputs;
    xair_exec_value dividend, divisor, wide_divisor, quotient, remainder;
    xair_exec_value left_mag, right_mag;
    xair_type wide_type = xair_type_i(wide_bits), result_type = xair_type_i(bits);
    int dividend_negative = 0, divisor_negative = 0, overflow = 0;
    uint64_t sign;
    xair_status status;
    if (bits == 0 || bits > 64 || op->input_count != 2 || op->result_count != 2) return XAIR_ERR_BAD_ARG;
    inputs = &state->module->op_inputs[op->input_offset];
    status = exec_read_value(state, inputs[0], &dividend); if (status != XAIR_OK) return status;
    status = exec_read_value(state, inputs[1], &divisor); if (status != XAIR_OK) return status;
    if (exec_value_is_zero(divisor)) return XAIR_ERR_EXEC_FAULT;
    wide_divisor = exec_value_make(wide_type, divisor.lo, 0);
    if (is_signed) {
        uint64_t divisor_sign = sign_bit_for_bits(bits);
        if ((divisor.lo & divisor_sign) != 0) {
            wide_divisor.lo |= bits < 64 ? ~mask_for_bits(bits) : 0;
            if (wide_bits > 64) wide_divisor.hi = UINT64_MAX;
        }
        sign = wide_bits <= 64 ? sign_bit_for_bits(wide_bits) : UINT64_C(1) << (wide_bits - 65u);
        dividend_negative = wide_bits <= 64 ? (dividend.lo & sign) != 0 : (dividend.hi & sign) != 0;
        divisor_negative = wide_bits <= 64 ? (wide_divisor.lo & sign) != 0 : (wide_divisor.hi & sign) != 0;
    }
    left_mag = is_signed && dividend_negative ? exec_wide_negate(dividend) : dividend;
    right_mag = is_signed && divisor_negative ? exec_wide_negate(wide_divisor) : wide_divisor;
    exec_wide_udivrem(left_mag, right_mag, &quotient, &remainder);
    if (is_signed && dividend_negative != divisor_negative) quotient = exec_wide_negate(quotient);
    if (is_signed && dividend_negative) remainder = exec_wide_negate(remainder);
    if (!is_signed) {
        overflow = bits == 64 ? quotient.hi != 0 : (quotient.lo & ~mask_for_bits(bits)) != 0;
    } else {
        uint64_t truncated = quotient.lo & mask_for_bits(bits);
        uint64_t expected_lo = truncated;
        uint64_t expected_hi = 0;
        if ((truncated & sign_bit_for_bits(bits)) != 0) {
            if (bits < 64) expected_lo |= ~mask_for_bits(bits);
            if (wide_bits > 64) expected_hi = UINT64_MAX;
        }
        if (wide_bits <= 64) expected_lo &= mask_for_bits(wide_bits);
        overflow = quotient.lo != expected_lo || quotient.hi != expected_hi;
    }
    if (overflow) return XAIR_ERR_EXEC_FAULT;
    status = exec_define_value(state, state->module->op_results[op->result_offset],
        exec_value_make(result_type, quotient.lo, 0));
    if (status != XAIR_OK) return status;
    return exec_define_value(state, state->module->op_results[op->result_offset + 1u],
        exec_value_make(result_type, remainder.lo, 0));
}

static xair_status exec_wide_binary(
    xair_exec_state *state, const xair_op_rec *op, xair_type out,
    xair_exec_value lhs, xair_exec_value rhs) {
    xair_exec_value result = exec_value_make(out, 0, 0);
    uint64_t shift = rhs.lo;
    int comparison = 0;
    switch (op->opcode) {
    case XAIR_OP_ADD: result = exec_wide_add(out, lhs, rhs, 0); break;
    case XAIR_OP_SUB: result = exec_wide_add(out, lhs, rhs, 1); break;
    case XAIR_OP_MUL: result = exec_wide_multiply(out, lhs, rhs); break;
    case XAIR_OP_UDIV:
    case XAIR_OP_UREM: {
        xair_exec_value quotient, remainder;
        exec_wide_udivrem(lhs, rhs, &quotient, &remainder);
        result = op->opcode == XAIR_OP_UDIV ? quotient : remainder; break;
    }
    case XAIR_OP_SDIV:
    case XAIR_OP_SREM: {
        uint64_t sign = UINT64_C(1) << (lhs.type.bits - 65u);
        int lhs_negative = (lhs.hi & sign) != 0, rhs_negative = (rhs.hi & sign) != 0;
        xair_exec_value quotient, remainder, left_mag = lhs_negative ? exec_wide_negate(lhs) : lhs;
        xair_exec_value right_mag = rhs_negative ? exec_wide_negate(rhs) : rhs;
        if (rhs.lo == 0 && rhs.hi == 0) {
            result = op->opcode == XAIR_OP_SREM ? lhs :
                exec_value_make(out, lhs_negative ? 1u : UINT64_MAX, lhs_negative ? 0u : UINT64_MAX);
            break;
        }
        exec_wide_udivrem(left_mag, right_mag, &quotient, &remainder);
        if (lhs_negative != rhs_negative) quotient = exec_wide_negate(quotient);
        if (lhs_negative) remainder = exec_wide_negate(remainder);
        result = op->opcode == XAIR_OP_SDIV ? quotient : remainder; break;
    }
    case XAIR_OP_AND: result.lo = lhs.lo & rhs.lo; result.hi = lhs.hi & rhs.hi; break;
    case XAIR_OP_OR: result.lo = lhs.lo | rhs.lo; result.hi = lhs.hi | rhs.hi; break;
    case XAIR_OP_XOR: result.lo = lhs.lo ^ rhs.lo; result.hi = lhs.hi ^ rhs.hi; break;
    case XAIR_OP_SHL: result = exec_wide_shift(lhs, shift, 0, 0); break;
    case XAIR_OP_LSHR: result = exec_wide_shift(lhs, shift, 1, 0); break;
    case XAIR_OP_ASHR: result = exec_wide_shift(lhs, shift, 1, 1); break;
    case XAIR_OP_ROL:
    case XAIR_OP_ROR: {
        xair_exec_value a, b;
        shift %= lhs.type.bits;
        if (shift == 0) { result = lhs; break; }
        if (op->opcode == XAIR_OP_ROL) {
            a = exec_wide_shift(lhs, shift, 0, 0);
            b = exec_wide_shift(lhs, lhs.type.bits - shift, 1, 0);
        } else {
            a = exec_wide_shift(lhs, shift, 1, 0);
            b = exec_wide_shift(lhs, lhs.type.bits - shift, 0, 0);
        }
        result.lo = a.lo | b.lo; result.hi = a.hi | b.hi; break;
    }
    case XAIR_OP_EQ: comparison = lhs.lo == rhs.lo && lhs.hi == rhs.hi; goto make_bool;
    case XAIR_OP_NE: comparison = lhs.lo != rhs.lo || lhs.hi != rhs.hi; goto make_bool;
    case XAIR_OP_ULT: comparison = lhs.hi < rhs.hi || (lhs.hi == rhs.hi && lhs.lo < rhs.lo); goto make_bool;
    case XAIR_OP_ULE: comparison = lhs.hi < rhs.hi || (lhs.hi == rhs.hi && lhs.lo <= rhs.lo); goto make_bool;
    case XAIR_OP_SLT:
    case XAIR_OP_SLE: {
        uint64_t sign = UINT64_C(1) << (lhs.type.bits - 65u);
        int ln = (lhs.hi & sign) != 0, rn = (rhs.hi & sign) != 0;
        int less = ln != rn ? ln : (lhs.hi < rhs.hi || (lhs.hi == rhs.hi && lhs.lo < rhs.lo));
        comparison = less || (op->opcode == XAIR_OP_SLE && lhs.lo == rhs.lo && lhs.hi == rhs.hi);
        goto make_bool;
    }
    case XAIR_OP_CONCAT: {
        uint16_t rhs_bits = rhs.type.bits;
        result.lo = rhs.lo;
        result.hi = rhs.hi;
        if (rhs_bits < 64u) {
            result.lo |= lhs.lo << rhs_bits;
            result.hi |= (lhs.hi << rhs_bits) | (lhs.lo >> (64u - rhs_bits));
        } else if (rhs_bits == 64u) result.hi |= lhs.lo;
        else result.hi |= lhs.lo << (rhs_bits - 64u);
        break;
    }
    default: return XAIR_ERR_UNSUPPORTED;
    }
    return exec_define_value(state, op->dst, exec_value_make(out, result.lo, result.hi));
make_bool:
    return exec_define_value(state, op->dst, exec_value_make(out, bool_u64(comparison), 0));
}

static xair_status exec_binary_op(
    xair_exec_state *state,
    const xair_op_rec *op,
    xair_type out,
    xair_exec_value lhs,
    xair_exec_value rhs) {
    uint64_t mask;
    uint64_t result;
    uint64_t shift;

    if (lhs.type.bits > 64 || rhs.type.bits > 64 || out.bits > 64)
        return exec_wide_binary(state, op, out, lhs, rhs);
    if (!exec_scalar_u64_type(lhs.type)) return XAIR_ERR_UNSUPPORTED;
    mask = mask_for_bits(lhs.type.bits);
    lhs.lo &= mask;
    rhs.lo &= mask_for_bits(rhs.type.bits);

    switch (op->opcode) {
    case XAIR_OP_ADD:
        result = lhs.lo + rhs.lo;
        break;
    case XAIR_OP_SUB:
        result = lhs.lo - rhs.lo;
        break;
    case XAIR_OP_MUL:
        result = lhs.lo * rhs.lo;
        break;
    case XAIR_OP_UDIV:
        result = rhs.lo == 0 ? mask : lhs.lo / rhs.lo;
        break;
    case XAIR_OP_SDIV:
        result = bv_signed_divrem(lhs.lo, rhs.lo, lhs.type.bits, 0);
        break;
    case XAIR_OP_UREM:
        result = rhs.lo == 0 ? lhs.lo : lhs.lo % rhs.lo;
        break;
    case XAIR_OP_SREM:
        result = bv_signed_divrem(lhs.lo, rhs.lo, lhs.type.bits, 1);
        break;
    case XAIR_OP_AND:
        result = lhs.lo & rhs.lo;
        break;
    case XAIR_OP_OR:
        result = lhs.lo | rhs.lo;
        break;
    case XAIR_OP_XOR:
        result = lhs.lo ^ rhs.lo;
        break;
    case XAIR_OP_SHL:
        shift = rhs.lo;
        result = shift >= lhs.type.bits ? 0 : lhs.lo << shift;
        break;
    case XAIR_OP_LSHR:
        shift = rhs.lo;
        result = shift >= lhs.type.bits ? 0 : lhs.lo >> shift;
        break;
    case XAIR_OP_ASHR:
        shift = rhs.lo;
        if (shift >= lhs.type.bits) {
            result = (lhs.lo & sign_bit_for_bits(lhs.type.bits)) != 0 ? mask : 0;
        } else if (shift == 0) {
            result = lhs.lo;
        } else if ((lhs.lo & sign_bit_for_bits(lhs.type.bits)) != 0) {
            result = (lhs.lo >> shift) | (mask << (lhs.type.bits - shift));
        } else {
            result = lhs.lo >> shift;
        }
        break;
    case XAIR_OP_ROL:
        result = bv_rotate_left(lhs.lo, rhs.lo, lhs.type.bits);
        break;
    case XAIR_OP_ROR:
        result = bv_rotate_right(lhs.lo, rhs.lo, lhs.type.bits);
        break;
    case XAIR_OP_EQ:
        result = bool_u64(lhs.lo == rhs.lo);
        break;
    case XAIR_OP_NE:
        result = bool_u64(lhs.lo != rhs.lo);
        break;
    case XAIR_OP_ULT:
        result = bool_u64(lhs.lo < rhs.lo);
        break;
    case XAIR_OP_ULE:
        result = bool_u64(lhs.lo <= rhs.lo);
        break;
    case XAIR_OP_SLT:
        result = bool_u64(signed_less_u64(lhs.lo, rhs.lo, lhs.type.bits));
        break;
    case XAIR_OP_SLE:
        result = bool_u64(signed_less_u64(lhs.lo, rhs.lo, lhs.type.bits) || lhs.lo == rhs.lo);
        break;
    case XAIR_OP_CONCAT:
        if (!is_int(out) || out.bits > 64 || rhs.type.bits >= 64) {
            return XAIR_ERR_UNSUPPORTED;
        }
        result = (lhs.lo << rhs.type.bits) | rhs.lo;
        break;
    case XAIR_OP_ADDR_ADD:
        result = lhs.lo + rhs.lo;
        break;
    case XAIR_OP_ADDR_SUB:
        result = lhs.lo - rhs.lo;
        break;
    case XAIR_OP_FLAGS_ADD:
    case XAIR_OP_FLAGS_SUB:
        if (!is_int(lhs.type)) {
            return XAIR_ERR_UNSUPPORTED;
        }
        return exec_define_value(
            state,
            op->dst,
            exec_value_make(out, exec_flags(op->opcode, lhs.lo, rhs.lo, lhs.type.bits), 0));
    case XAIR_OP_FLAGS_SHL:
        if (!is_int(lhs.type) || !is_int(rhs.type) || rhs.lo == 0 || rhs.lo >= lhs.type.bits) {
            return XAIR_ERR_UNSUPPORTED;
        }
        return exec_define_value(
            state,
            op->dst,
            exec_value_make(out, exec_shift_left_flags(lhs.lo, rhs.lo, lhs.type.bits), 0));
    default:
        return XAIR_ERR_UNSUPPORTED;
    }
    return exec_define_value(state, op->dst, exec_value_make(out, result, 0));
}

static xair_status exec_unary_op(
    xair_exec_state *state,
    const xair_op_rec *op,
    xair_type out,
    xair_exec_value src) {
    uint64_t result;
    uint64_t flag;

    switch (op->opcode) {
    case XAIR_OP_ZEXT:
    case XAIR_OP_TRUNC:
    case XAIR_OP_INT_TO_ADDR:
    case XAIR_OP_ADDR_TO_INT:
        return exec_define_value(state, op->dst, exec_value_make(out, src.lo, src.hi));
    case XAIR_OP_EXTRACT:
        if (!is_int(out) || !is_int(src.type)) {
            return XAIR_ERR_UNSUPPORTED;
        }
        if (src.type.bits > 64) {
            xair_exec_value shifted = exec_wide_shift(src, op->imm, 1, 0);
            return exec_define_value(state, op->dst, exec_value_make(out, shifted.lo, shifted.hi));
        }
        result = src.lo >> op->imm; break;
    case XAIR_OP_FLAGS_LOGIC:
        if (!is_flags(out) || !is_int(src.type) || src.type.bits > 64) {
            return XAIR_ERR_UNSUPPORTED;
        }
        result = exec_logic_flags(src.lo, src.type.bits);
        break;
    case XAIR_OP_SEXT:
        if (!is_int(out) || !is_int(src.type)) return XAIR_ERR_UNSUPPORTED;
        if (src.type.bits <= 64) {
            uint64_t hi = 0;
            result = src.lo;
            if ((src.lo & sign_bit_for_bits(src.type.bits)) != 0) {
                result = src.lo | ~mask_for_bits(src.type.bits); hi = UINT64_MAX;
            }
            return exec_define_value(state, op->dst, exec_value_make(out, result, hi));
        } else {
            uint64_t sign = UINT64_C(1) << (src.type.bits - 65u);
            uint64_t hi = src.hi;
            if ((hi & sign) != 0 && src.type.bits < 128u) hi |= UINT64_MAX << (src.type.bits - 64u);
            return exec_define_value(state, op->dst, exec_value_make(out, src.lo, hi));
        }
    case XAIR_OP_FLAG_ZF:
        flag = XAIR_EXEC_FLAG_ZF;
        result = bool_u64((src.lo & flag) != 0);
        break;
    case XAIR_OP_FLAG_CF:
        flag = XAIR_EXEC_FLAG_CF;
        result = bool_u64((src.lo & flag) != 0);
        break;
    case XAIR_OP_FLAG_OF:
        flag = XAIR_EXEC_FLAG_OF;
        result = bool_u64((src.lo & flag) != 0);
        break;
    case XAIR_OP_FLAG_SF:
        flag = XAIR_EXEC_FLAG_SF;
        result = bool_u64((src.lo & flag) != 0);
        break;
    case XAIR_OP_FLAG_PF:
        flag = XAIR_EXEC_FLAG_PF;
        result = bool_u64((src.lo & flag) != 0);
        break;
    case XAIR_OP_FLAG_AF:
        {
            xair_op_id source_op_id = state->module->values[op->src[0]].op;
            if (source_op_id != XAIR_INVALID_ID && source_op_id < state->module->op_count) {
                const xair_op_rec *source_op = &state->module->ops[source_op_id];
                if (source_op->opcode == XAIR_OP_FLAGS_LOGIC ||
                    (source_op->opcode == XAIR_OP_FLAGS_SHL &&
                     state->values[source_op->src[1]].lo != 0)) {
                    state->defined[op->dst] = 2u;
                    return XAIR_OK;
                }
            }
        }
        flag = XAIR_EXEC_FLAG_AF;
        result = bool_u64((src.lo & flag) != 0);
        break;
    default:
        return XAIR_ERR_UNSUPPORTED;
    }
    return exec_define_value(state, op->dst, exec_value_make(out, result, 0));
}

static xair_status exec_memory_op(xair_exec_state *state, const xair_op_rec *op, xair_type out) {
    xair_exec_value memory;
    xair_exec_value address;
    xair_status status;
    size_t size;

    status = exec_read_value(state, op->src[0], &memory);
    if (status != XAIR_OK) {
        return status;
    }
    status = exec_read_value(state, op->src[1], &address);
    if (status != XAIR_OK) {
        return status;
    }
    if (!is_mem(memory.type) || !is_addr(address.type)) {
        return XAIR_ERR_BAD_ARG;
    }

    if (op->opcode == XAIR_OP_LOAD) {
        uint64_t loaded;

        if (is_int(out) && out.bits > 64 && out.bits <= 128 && out.bits % 8u == 0) {
            uint8_t bytes[16]; uint64_t lo = 0, hi = 0; size_t i;
            size = out.bits / 8u;
            status = xair_exec_load_bytes(state, memory.type.aux, address.lo, bytes, size);
            if (status != XAIR_OK) return status;
            for (i = 0; i < size; ++i) {
                size_t bit_byte = op->endian == XAIR_ENDIAN_LE ? i : size - 1u - i;
                if (bit_byte < 8u) lo |= (uint64_t)bytes[i] << (bit_byte * 8u);
                else hi |= (uint64_t)bytes[i] << ((bit_byte - 8u) * 8u);
            }
            return exec_define_value(state, op->dst, exec_value_make(out, lo, hi));
        }
        if (!exec_byte_sized_scalar(out, &size)) {
            return XAIR_ERR_UNSUPPORTED;
        }
        status = exec_load_u64(state, memory.type.aux, address.lo, size, (xair_endian)op->endian, &loaded);
        if (status != XAIR_OK) {
            return status;
        }
        return exec_define_value(state, op->dst, exec_value_make(out, loaded, 0));
    }
    if (op->opcode == XAIR_OP_STORE) {
        xair_exec_value data;

        status = exec_read_value(state, op->src[2], &data);
        if (status != XAIR_OK) {
            return status;
        }
        if (is_int(data.type) && data.type.bits > 64 && data.type.bits <= 128 && data.type.bits % 8u == 0) {
            uint8_t bytes[16]; size_t i;
            size = data.type.bits / 8u;
            for (i = 0; i < size; ++i) {
                size_t bit_byte = op->endian == XAIR_ENDIAN_LE ? i : size - 1u - i;
                bytes[i] = bit_byte < 8u ? (uint8_t)(data.lo >> (bit_byte * 8u)) :
                    (uint8_t)(data.hi >> ((bit_byte - 8u) * 8u));
            }
            status = xair_exec_store_bytes(state, memory.type.aux, address.lo, bytes, size);
            if (status != XAIR_OK) return status;
            ++state->mem_generation;
            return exec_define_value(state, op->dst, exec_value_make(out, state->mem_generation, 0));
        }
        if (!exec_byte_sized_scalar(data.type, &size)) {
            return XAIR_ERR_UNSUPPORTED;
        }
        status = exec_store_u64(state, memory.type.aux, address.lo, data.lo, size, (xair_endian)op->endian);
        if (status != XAIR_OK) {
            return status;
        }
        ++state->mem_generation;
        return exec_define_value(state, op->dst, exec_value_make(out, state->mem_generation, 0));
    }
    return XAIR_ERR_UNSUPPORTED;
}

static xair_status exec_op(xair_exec_state *state, const xair_op_rec *op) {
    xair_type out;
    xair_status status;
    size_t i;

    if (op->opcode == XAIR_OP_MEMORY_BARRIER) return XAIR_OK;
    if (op->opcode == XAIR_OP_INTRINSIC && op->attribute_offset != XAIR_INVALID_ATTRIBUTE_ID &&
        op->attribute_offset < state->module->attribute_count) {
        const xair_op_attributes *attributes = &state->module->attributes[op->attribute_offset].view;
        if (attributes->semantic_id != NULL &&
            (strcmp(attributes->semantic_id, "x86.div") == 0 || strcmp(attributes->semantic_id, "x86.idiv") == 0))
            return exec_x86_div_intrinsic(state, op, attributes);
    }
    if (op->opcode == XAIR_OP_UNKNOWN || op->opcode == XAIR_OP_UNDEF ||
        op->opcode == XAIR_OP_OPAQUE_PURE || op->opcode == XAIR_OP_OPAQUE_EFFECT ||
        op->opcode == XAIR_OP_CALL || op->opcode == XAIR_OP_INTRINSIC) {
        for (i = 0; i < op->result_count; ++i) {
            xair_value_id result = state->module->op_results[op->result_offset + i];
            state->defined[result] = 2u;
        }
        return XAIR_OK;
    }
    if (op->dst == XAIR_INVALID_ID) return XAIR_ERR_UNSUPPORTED;
    out = state->module->values[op->dst].type;

    if (op->opcode == XAIR_OP_CONST_U64 || op->opcode == XAIR_OP_CONST_WIDE) {
        return exec_define_value(state, op->dst, exec_value_make(out, op->imm, op->imm_hi));
    }
    if (op->opcode == XAIR_OP_LOAD || op->opcode == XAIR_OP_STORE) {
        return exec_memory_op(state, op, out);
    }
    if (op->opcode == XAIR_OP_SELECT) {
        xair_exec_value condition;
        xair_exec_value selected;
        xair_status select_status;

        select_status = exec_read_value(state, op->src[0], &condition);
        if (select_status != XAIR_OK) {
            return select_status;
        }
        select_status = exec_read_value(state, op->src[(condition.lo & 1u) != 0 ? 1 : 2], &selected);
        if (select_status == XAIR_ERR_UNKNOWN_VALUE_REQUIRED) {
            state->defined[op->dst] = 2u;
            return XAIR_OK;
        }
        if (select_status != XAIR_OK) {
            return select_status;
        }
        return exec_define_value(state, op->dst, selected);
    }
    if (op->src_count == 1) {
        xair_exec_value src;

        status = exec_read_value(state, op->src[0], &src);
        if (status != XAIR_OK) {
            return status;
        }
        return exec_unary_op(state, op, out, src);
    }
    if (op->opcode == XAIR_OP_FLAGS_SHL && op->src_count == 3) {
        xair_exec_value lhs;
        xair_exec_value rhs;
        xair_exec_value prior;

        status = exec_read_value(state, op->src[0], &lhs);
        if (status != XAIR_OK) return status;
        status = exec_read_value(state, op->src[1], &rhs);
        if (status != XAIR_OK) return status;
        status = exec_read_value(state, op->src[2], &prior);
        if (status != XAIR_OK) return status;
        if (rhs.lo == 0) return exec_define_value(state, op->dst, prior);
        return exec_binary_op(state, op, out, lhs, rhs);
    }
    if (op->src_count == 2) {
        xair_exec_value lhs;
        xair_exec_value rhs;

        status = exec_read_value(state, op->src[0], &lhs);
        if (status != XAIR_OK) {
            return status;
        }
        status = exec_read_value(state, op->src[1], &rhs);
        if (status != XAIR_OK) {
            return status;
        }
        return exec_binary_op(state, op, out, lhs, rhs);
    }
    return XAIR_ERR_UNSUPPORTED;
}

static xair_status exec_transfer_args(
    xair_exec_state *state,
    xair_block_id target,
    const xair_value_id *args,
    size_t arg_count) {
    const xair_block_rec *block;
    xair_exec_value *copies;
    size_t i;

    if (!valid_block(state->module, target)) {
        return XAIR_ERR_BAD_ARG;
    }
    block = &state->module->blocks[target];
    if (block->param_count != arg_count) {
        return XAIR_ERR_BAD_ARG;
    }
    if (arg_count == 0) {
        return XAIR_OK;
    }
    copies = (xair_exec_value *)malloc(arg_count * sizeof(*copies));
    if (copies == NULL) {
        return XAIR_ERR_OOM;
    }
    for (i = 0; i < arg_count; ++i) {
        xair_status status = exec_read_value(state, args[i], &copies[i]);
        if (status != XAIR_OK) {
            free(copies);
            return status;
        }
    }
    for (i = 0; i < arg_count; ++i) {
        xair_status status = exec_define_value(state, block->params[i], copies[i]);
        if (status != XAIR_OK) {
            free(copies);
            return status;
        }
    }
    free(copies);
    return XAIR_OK;
}

static void exec_set_result(
    xair_exec_result *result,
    xair_exec_halt_kind kind,
    xair_block_id block,
    uint32_t code) {
    if (result == NULL) {
        return;
    }
    memset(result, 0, sizeof(*result));
    result->kind = kind;
    result->block = block;
    result->code = code;
}

xair_status xair_exec_run(
    const xair_module *module,
    xair_block_id entry,
    xair_exec_state *state,
    size_t step_limit,
    xair_exec_result *out_result) {
    xair_block_id current = entry;
    size_t steps = 0;

    if (module == NULL || state == NULL || out_result == NULL || state->module != module ||
        state->value_count != module->value_count || !valid_block(module, entry)) {
        return XAIR_ERR_BAD_ARG;
    }

    for (;;) {
        const xair_block_rec *block;
        size_t i;
        xair_status status;

        if (steps >= step_limit) {
            exec_set_result(out_result, XAIR_EXEC_HALTED_STEP_LIMIT, current, 0);
            return XAIR_OK;
        }
        ++steps;

        block = &module->blocks[current];
        for (i = 0; i < block->op_count; ++i) {
            const xair_op_rec *op = &module->ops[block->ops[i]];

            status = exec_op(state, op);
            if (status == XAIR_ERR_UNSUPPORTED) {
                exec_set_result(out_result, XAIR_EXEC_HALTED_UNSUPPORTED, current, (uint32_t)op->opcode);
                return XAIR_OK;
            }
            if (status == XAIR_ERR_UNKNOWN_VALUE_REQUIRED) {
                exec_set_result(out_result, XAIR_EXEC_HALTED_UNKNOWN_VALUE_REQUIRED, current, (uint32_t)op->opcode);
                return XAIR_OK;
            }
            if (status == XAIR_ERR_EXEC_FAULT) {
                exec_set_result(out_result, XAIR_EXEC_HALTED_FAULT, current, 0u);
                return XAIR_OK;
            }
            if (status != XAIR_OK) {
                return status;
            }
        }

        switch (block->term.kind) {
        case XAIR_TERM_JUMP:
            status = exec_transfer_args(
                state,
                block->term.true_target,
                term_args_const(module, &block->term, 0),
                block->term.true_arg_count);
            if (status != XAIR_OK) {
                return status;
            }
            current = block->term.true_target;
            break;
        case XAIR_TERM_CBRANCH: {
            xair_exec_value condition;
            int take_true;

            status = exec_read_value(state, block->term.condition, &condition);
            if (status == XAIR_ERR_UNKNOWN_VALUE_REQUIRED) {
                exec_set_result(out_result, XAIR_EXEC_HALTED_UNKNOWN_VALUE_REQUIRED, current, 0);
                return XAIR_OK;
            }
            if (status != XAIR_OK) {
                return status;
            }
            if (!is_i1(condition.type)) {
                return XAIR_ERR_BAD_ARG;
            }
            take_true = (condition.lo & 1u) != 0;
            status = exec_transfer_args(
                state,
                take_true ? block->term.true_target : block->term.false_target,
                term_args_const(module, &block->term, take_true ? 0 : 1),
                take_true ? block->term.true_arg_count : block->term.false_arg_count);
            if (status != XAIR_OK) {
                return status;
            }
            current = take_true ? block->term.true_target : block->term.false_target;
            break;
        }
        case XAIR_TERM_RETURN:
            if (block->term.true_arg_count > XAIR_EXEC_MAX_RETURNS) {
                return XAIR_ERR_RANGE;
            }
            exec_set_result(out_result, XAIR_EXEC_HALTED_RETURN, current, 0);
            out_result->return_count = block->term.true_arg_count;
            for (i = 0; i < block->term.true_arg_count; ++i) {
                status = exec_read_value(
                    state,
                    term_args_const(module, &block->term, 0)[i],
                    &out_result->returns[i]);
                if (status == XAIR_ERR_UNKNOWN_VALUE_REQUIRED) {
                    exec_set_result(out_result, XAIR_EXEC_HALTED_UNKNOWN_VALUE_REQUIRED, current, 0);
                    return XAIR_OK;
                }
                if (status != XAIR_OK) {
                    return status;
                }
            }
            return XAIR_OK;
        case XAIR_TERM_TRAP:
            exec_set_result(out_result, XAIR_EXEC_HALTED_TRAP, current, block->term.code);
            return XAIR_OK;
        case XAIR_TERM_FAULT:
            exec_set_result(out_result, XAIR_EXEC_HALTED_FAULT, current, block->term.code);
            return XAIR_OK;
        default:
            return XAIR_ERR_BAD_ARG;
        }
    }
}
