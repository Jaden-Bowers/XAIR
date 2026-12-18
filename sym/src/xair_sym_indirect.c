#include "xair_sym/xair_sym_indirect.h"
#include "xair_sym_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static xair_sym_status choice_expression(xair_sym_context *context,
    xair_sym_state *state, uint16_t bits, const uint64_t *values,
    size_t count, const char *kind, uint64_t location,
    xair_sym_expr_id *out_expression) {
    xair_sym_expr_id symbol, disjunction = XAIR_SYM_INVALID_ID;
    xair_sym_status status;
    char name[112];
    size_t i;
    if (context == NULL || state == NULL || out_expression == NULL ||
        values == NULL || count == 0 || (bits != 32u && bits != 64u))
        return XAIR_SYM_ERR_BAD_ARG;
    for (i = 0; i < count; ++i)
        if (bits == 32u && values[i] > UINT32_MAX) return XAIR_SYM_ERR_BAD_ARG;
    if (count == 1u) return xair_sym_const(context, bits, values[0], out_expression);
    (void)snprintf(name, sizeof(name), "supplied_%s_%016" PRIx64 "_%zu",
        kind, location, context->expression_count);
    status = xair_sym_symbol(context, bits, name, &symbol);
    if (status != XAIR_SYM_OK) return status;
    for (i = 0; i < count; ++i) {
        xair_sym_expr_id constant, equal = XAIR_SYM_INVALID_ID;
        status = xair_sym_const(context, bits, values[i], &constant);
        if (status == XAIR_SYM_OK)
            status = xair_sym_binary(context, XAIR_OP_EQ, 1u,
                symbol, constant, &equal);
        if (status != XAIR_SYM_OK) return status;
        if (disjunction == XAIR_SYM_INVALID_ID) disjunction = equal;
        else {
            status = xair_sym_binary(context, XAIR_OP_OR, 1u,
                disjunction, equal, &disjunction);
            if (status != XAIR_SYM_OK) return status;
        }
    }
    status = xair_sym_state_assume(state, disjunction);
    if (status != XAIR_SYM_OK) return status;
    *out_expression = symbol;
    return XAIR_SYM_OK;
}

static int overlaps(const void *left, size_t left_size,
    const void *right, size_t right_size) {
    uintptr_t a = (uintptr_t)left, b = (uintptr_t)right;
    if (left_size == 0 || right_size == 0) return 0;
    return a <= b ? b - a < left_size : a - b < right_size;
}

static xair_sym_status bind_register(xair_sym_context *context,
    xair_sym_state *state, const xair_module *module, xair_block_id entry,
    const xair_sym_supplied_register *supplied) {
    size_t i;
    int found = 0;
    if (supplied->name == NULL || supplied->name[0] == 0 ||
        supplied->values == NULL || supplied->value_count == 0)
        return XAIR_SYM_ERR_BAD_ARG;
    for (i = 0; i < xair_block_param_count(module, entry); ++i) {
        xair_value_id parameter;
        xair_type type;
        xair_sym_expr_id expression;
        xair_sym_status status;
        const char *name;
        if (xair_block_param_value(module, entry, i, &parameter) != XAIR_OK)
            return XAIR_SYM_ERR_BAD_ARG;
        name = xair_value_name(module, parameter);
        if (name == NULL || strcmp(name, supplied->name) != 0) continue;
        type = xair_value_type(module, parameter);
        if ((type.kind != XAIR_TYPE_INT && type.kind != XAIR_TYPE_ADDR) ||
            (type.bits != 32u && type.bits != 64u)) return XAIR_SYM_ERR_UNSUPPORTED;
        status = choice_expression(context, state, type.bits,
            supplied->values, supplied->value_count, "reg", parameter,
            &expression);
        if (status == XAIR_SYM_OK) {
            xair_sym_expr_id existing;
            xair_sym_status existing_status =
                xair_sym_state_get_value(state, parameter, &existing);
            if (existing_status != XAIR_SYM_OK &&
                existing_status != XAIR_SYM_ERR_BAD_ARG) return existing_status;
            if (existing_status == XAIR_SYM_OK) {
                xair_sym_expr_id equal;
                xair_sym_sat sat = XAIR_SYM_UNKNOWN;
                status = xair_sym_binary(context, XAIR_OP_EQ, 1u,
                    existing, expression, &equal);
                if (status == XAIR_SYM_OK)
                    status = xair_sym_check_full(state, equal, &sat,
                        NULL, 0, NULL, NULL);
                if (status == XAIR_SYM_OK && sat == XAIR_SYM_UNSAT)
                    status = XAIR_SYM_ERR_INFEASIBLE;
                if (status == XAIR_SYM_OK)
                    status = xair_sym_state_assume(state, equal);
            }
        }
        if (status == XAIR_SYM_OK)
            status = xair_sym_state_set_value(state, parameter, expression);
        if (status != XAIR_SYM_OK) return status;
        found = 1;
    }
    return found ? XAIR_SYM_OK : XAIR_SYM_ERR_UNSUPPORTED;
}

xair_sym_status xair_sym_indirect_scenario_apply(
    xair_sym_context *context, xair_sym_state *state,
    const xair_module *module, xair_block_id entry,
    const xair_sym_indirect_scenario *scenario) {
    size_t i;
    if (context == NULL || state == NULL || module == NULL || scenario == NULL ||
        state->context != context || state->module != module || state->block != entry ||
        (scenario->object_count && scenario->objects == NULL) ||
        (scenario->register_count && scenario->registers == NULL) ||
        (scenario->pointer_count && scenario->pointers == NULL))
        return XAIR_SYM_ERR_BAD_ARG;
    for (i = 0; i < scenario->register_count; ++i) {
        size_t j;
        if (scenario->registers[i].name == NULL) return XAIR_SYM_ERR_BAD_ARG;
        for (j = i + 1; j < scenario->register_count; ++j)
            if (scenario->registers[j].name != NULL &&
                strcmp(scenario->registers[i].name,
                    scenario->registers[j].name) == 0)
                return XAIR_SYM_ERR_BAD_ARG;
    }
    for (i = 0; i < scenario->pointer_count; ++i) {
        size_t j;
        const xair_sym_supplied_pointer *pointer = &scenario->pointers[i];
        if (pointer->bits != 32u && pointer->bits != 64u)
            return XAIR_SYM_ERR_BAD_ARG;
        for (j = i + 1; j < scenario->pointer_count; ++j) {
            const xair_sym_supplied_pointer *next = &scenario->pointers[j];
            if (next->bits != 32u && next->bits != 64u)
                return XAIR_SYM_ERR_BAD_ARG;
            if (pointer->address <= next->address &&
                next->address - pointer->address < pointer->bits / 8u)
                return XAIR_SYM_ERR_BAD_ARG;
            if (next->address < pointer->address &&
                pointer->address - next->address < next->bits / 8u)
                return XAIR_SYM_ERR_BAD_ARG;
        }
    }
    for (i = 0; i < scenario->object_count; ++i) {
        const xair_sym_supplied_object *object = &scenario->objects[i];
        xair_sym_object_id ignored;
        xair_sym_status status;
        if (object->size == 0 || object->base > UINT64_MAX - object->size ||
            (object->permissions & ~3u) != 0 || object->permissions == 0)
            return XAIR_SYM_ERR_BAD_ARG;
        status = xair_sym_object_add(state, object->base, object->size,
            object->permissions, &ignored);
        if (status != XAIR_SYM_OK) return status;
    }
    for (i = 0; i < scenario->register_count; ++i) {
        xair_sym_status status = bind_register(context, state, module, entry,
            &scenario->registers[i]);
        if (status != XAIR_SYM_OK) return status;
    }
    for (i = 0; i < scenario->pointer_count; ++i) {
        const xair_sym_supplied_pointer *pointer = &scenario->pointers[i];
        xair_sym_expr_id expression;
        xair_sym_status status;
        size_t byte;
        if ((pointer->bits != 32u && pointer->bits != 64u) ||
            pointer->address > UINT64_MAX - (pointer->bits / 8u - 1u) ||
            pointer->values == NULL || pointer->value_count == 0)
            return XAIR_SYM_ERR_BAD_ARG;
        status = choice_expression(context, state, pointer->bits,
            pointer->values, pointer->value_count, "ptr", pointer->address,
            &expression);
        if (status != XAIR_SYM_OK) return status;
        for (byte = 0; byte < pointer->bits / 8u; ++byte) {
            xair_sym_expr_id part;
            status = xair_sym_unary(context, XAIR_OP_EXTRACT, 8u,
                expression, byte * 8u, &part);
            if (status == XAIR_SYM_OK)
                status = xair_sym_memory_initialize8(state,
                    pointer->address + byte, part);
            if (status != XAIR_SYM_OK) return status;
        }
    }
    return XAIR_SYM_OK;
}

typedef struct {
    const xair_cfg *cfg;
    size_t indirect_index;
    xair_block_id block;
    const uint64_t *candidates;
    size_t count;
    xair_sym_sat *aggregate;
    xair_sym_sat *scratch;
    xair_sym_sat other;
    size_t reached;
    size_t unavailable;
    uint8_t has_witness;
    uint64_t witness_target;
    xair_sym_terminal_cb previous;
    void *previous_user;
} indirect_visit;

static xair_sym_status observe_indirect(xair_sym_state *state, void *user) {
    indirect_visit *visit = (indirect_visit *)user;
    xair_sym_sat other = XAIR_SYM_UNKNOWN;
    xair_sym_status status;
    size_t i;
    if (visit->previous != NULL) {
        status = visit->previous(state, visit->previous_user);
        if (status != XAIR_SYM_OK) return status;
    }
    if (xair_sym_state_block(state) != visit->block ||
        state->terminate_requested) return XAIR_SYM_OK;
    ++visit->reached;
    if (!visit->has_witness) {
        const xair_indirect_resolution *resolution =
            xair_cfg_get_indirect(visit->cfg, visit->indirect_index);
        xair_sym_expr_id target;
        uint64_t witness = 0, high = 0;
        xair_sym_sat sat = XAIR_SYM_UNKNOWN;
        if (resolution != NULL && resolution->target_expr != XAIR_INVALID_ID &&
            xair_sym_state_get_value(state, resolution->target_expr,
                &target) == XAIR_SYM_OK &&
            xair_sym_check_full(state, XAIR_SYM_INVALID_ID, &sat,
                &target, 1u, &witness, &high) == XAIR_SYM_OK &&
            sat == XAIR_SYM_SAT && high == 0) {
            visit->witness_target = witness;
            visit->has_witness = 1;
        }
    }
    status = xair_sym_check_cfg_indirect_targets(state, visit->cfg,
        visit->indirect_index, visit->candidates, visit->count,
        visit->scratch, &other);
    if (status != XAIR_SYM_OK) {
        ++visit->unavailable;
        other = XAIR_SYM_UNKNOWN;
        for (i = 0; i < visit->count; ++i)
            visit->scratch[i] = XAIR_SYM_UNKNOWN;
    } else {
        int unknown = other == XAIR_SYM_UNKNOWN;
        for (i = 0; i < visit->count; ++i)
            unknown |= visit->scratch[i] == XAIR_SYM_UNKNOWN;
        if (unknown) ++visit->unavailable;
    }
    for (i = 0; i < visit->count; ++i) {
        if (visit->scratch[i] == XAIR_SYM_SAT)
            visit->aggregate[i] = XAIR_SYM_SAT;
        else if (visit->scratch[i] == XAIR_SYM_UNKNOWN &&
                 visit->aggregate[i] != XAIR_SYM_SAT)
            visit->aggregate[i] = XAIR_SYM_UNKNOWN;
    }
    if (other == XAIR_SYM_SAT) visit->other = XAIR_SYM_SAT;
    else if (other == XAIR_SYM_UNKNOWN && visit->other != XAIR_SYM_SAT)
        visit->other = XAIR_SYM_UNKNOWN;
    return XAIR_SYM_OK;
}

xair_sym_status xair_sym_verify_indirect_paths(
    xair_sym_state *initial, const xair_cfg *cfg, size_t indirect_index,
    const uint64_t *candidates, size_t count,
    const xair_sym_explore_options *options,
    xair_sym_sat *out_candidates, xair_sym_sat *out_other,
    xair_sym_indirect_path_result *out_result) {
    const xair_indirect_resolution *resolution;
    const xair_cfg_edge *edge;
    const xair_cfg_node *node;
    const xair_cfg_completeness *cfg_complete;
    xair_sym_explore_options run;
    xair_sym_sat *scratch = NULL;
    indirect_visit visit;
    xair_sym_status status;
    xair_sym_sat base_sat = XAIR_SYM_UNKNOWN;
    size_t i;
    if (initial == NULL || cfg == NULL || options == NULL || out_other == NULL ||
        out_result == NULL || (count && (candidates == NULL || out_candidates == NULL)) ||
        count > SIZE_MAX / sizeof(*scratch) ||
        count > SIZE_MAX / sizeof(*candidates) ||
        initial->module != xair_cfg_module(cfg)) return XAIR_SYM_ERR_BAD_ARG;
    if (count && (overlaps(out_candidates, count * sizeof(*out_candidates),
                         out_other, sizeof(*out_other)) ||
        overlaps(candidates, count * sizeof(*candidates),
                 out_candidates, count * sizeof(*out_candidates)) ||
        overlaps(candidates, count * sizeof(*candidates),
                 out_other, sizeof(*out_other)) ||
        overlaps(out_result, sizeof(*out_result),
                 out_candidates, count * sizeof(*out_candidates)) ||
        overlaps(out_result, sizeof(*out_result),
                 candidates, count * sizeof(*candidates))))
        return XAIR_SYM_ERR_BAD_ARG;
    if (overlaps(out_result, sizeof(*out_result), out_other,
                 sizeof(*out_other))) return XAIR_SYM_ERR_BAD_ARG;
    *out_other = XAIR_SYM_UNKNOWN;
    for (i = 0; i < count; ++i) out_candidates[i] = XAIR_SYM_UNKNOWN;
    memset(out_result, 0, sizeof(*out_result));
    status = xair_sym_check_full(initial, XAIR_SYM_INVALID_ID, &base_sat,
        NULL, 0, NULL, NULL);
    if (status != XAIR_SYM_OK) return status;
    if (base_sat == XAIR_SYM_UNSAT) return XAIR_SYM_ERR_INFEASIBLE;
    resolution = xair_cfg_get_indirect(cfg, indirect_index);
    edge = resolution ? xair_cfg_get_edge(cfg, resolution->edge) : NULL;
    node = edge ? xair_cfg_get_node(cfg, edge->src) : NULL;
    if (resolution == NULL || node == NULL || node->ir_block == XAIR_INVALID_ID)
        return XAIR_SYM_ERR_BAD_ARG;
    if (resolution->target_expr != XAIR_INVALID_ID) {
        xair_type type = xair_value_type(initial->module,
            resolution->target_expr);
        if (type.bits == 32u)
            for (i = 0; i < count; ++i)
                if (candidates[i] > UINT32_MAX) return XAIR_SYM_ERR_BAD_ARG;
    }
    scratch = count ? (xair_sym_sat *)malloc(count * sizeof(*scratch)) : NULL;
    if (count && scratch == NULL) return XAIR_SYM_ERR_OOM;
    memset(&visit, 0, sizeof(visit));
    visit.cfg = cfg;
    visit.indirect_index = indirect_index;
    visit.block = node->ir_block;
    visit.candidates = candidates;
    visit.count = count;
    visit.aggregate = out_candidates;
    visit.scratch = scratch;
    visit.other = XAIR_SYM_UNSAT;
    visit.previous = options->visit_block_exit;
    visit.previous_user = options->visit_exit_user;
    for (i = 0; i < count; ++i) out_candidates[i] = XAIR_SYM_UNSAT;
    run = *options;
    run.visit_block_exit = observe_indirect;
    run.visit_exit_user = &visit;
    status = xair_sym_explore_detailed(initial, &run, NULL, NULL,
        &out_result->exploration, NULL);
    free(scratch);
    if (status != XAIR_SYM_OK && status != XAIR_SYM_ERR_RESOURCE_LIMIT &&
        status != XAIR_SYM_ERR_CANCELED) {
        for (i = 0; i < count; ++i) out_candidates[i] = XAIR_SYM_UNKNOWN;
        *out_other = XAIR_SYM_UNKNOWN;
        return status;
    }
    out_result->reached_states = visit.reached;
    out_result->unavailable_states = visit.unavailable;
    out_result->has_witness = visit.has_witness;
    out_result->witness_target = visit.witness_target;
    out_result->model_complete = status == XAIR_SYM_OK &&
        base_sat == XAIR_SYM_SAT &&
        out_result->exploration.completion_reason == XAIR_SYM_COMPLETED &&
        visit.reached != 0 && visit.unavailable == 0;
    cfg_complete = xair_cfg_completeness_summary(cfg);
    out_result->graph_complete = cfg_complete != NULL && cfg_complete->complete;
    *out_other = visit.other;
    if (!out_result->model_complete || !out_result->graph_complete) {
        for (i = 0; i < count; ++i)
            if (out_candidates[i] == XAIR_SYM_UNSAT)
                out_candidates[i] = XAIR_SYM_UNKNOWN;
        if (*out_other == XAIR_SYM_UNSAT) *out_other = XAIR_SYM_UNKNOWN;
    }
    return XAIR_SYM_OK;
}
