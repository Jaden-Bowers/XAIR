#include "xair_sym_internal.h"

#include <string.h>

xair_sym_status xair_sym_context_incremental_stats(
    const xair_sym_context *context, xair_sym_incremental_stats *out_stats) {
    if (context == NULL || out_stats == NULL) return XAIR_SYM_ERR_BAD_ARG;
    *out_stats = context->incremental_stats;
    return XAIR_SYM_OK;
}

static int ranges_overlap(const void *a, size_t a_size, const void *b, size_t b_size) {
    uintptr_t left = (uintptr_t)a, right = (uintptr_t)b;
    return left <= right ? right - left < a_size : left - right < b_size;
}

xair_sym_status xair_sym_check_full(
    xair_sym_state *state, xair_sym_expr_id extra_condition, xair_sym_sat *out_sat,
    const xair_sym_expr_id *expressions, size_t count, uint64_t *out_lo, uint64_t *out_hi) {
    xair_sym_status status;
    xair_sym_sat result = XAIR_SYM_UNKNOWN;
    size_t bytes;
    if (out_sat != NULL) *out_sat = XAIR_SYM_UNKNOWN;
    if (count > SIZE_MAX / sizeof(*out_lo)) return XAIR_SYM_ERR_BAD_ARG;
    bytes = count * sizeof(*out_lo);
    if (count != 0) {
        if (out_lo == NULL || out_hi == NULL || ranges_overlap(out_lo, bytes, out_hi, bytes))
            return XAIR_SYM_ERR_BAD_ARG;
        if (out_sat != NULL &&
            (ranges_overlap(out_sat, sizeof(*out_sat), out_lo, bytes) ||
             ranges_overlap(out_sat, sizeof(*out_sat), out_hi, bytes)))
            return XAIR_SYM_ERR_BAD_ARG;
        if (expressions != NULL &&
            (ranges_overlap(expressions, count * sizeof(*expressions), out_lo, bytes) ||
             ranges_overlap(expressions, count * sizeof(*expressions), out_hi, bytes)))
            return XAIR_SYM_ERR_BAD_ARG;
        memset(out_lo, 0, bytes);
        memset(out_hi, 0, bytes);
    }
    if (state == NULL || out_sat == NULL || (count != 0 && expressions == NULL))
        return XAIR_SYM_ERR_BAD_ARG;
    if (extra_condition != XAIR_SYM_INVALID_ID &&
        (extra_condition >= state->context->expression_count ||
         state->context->expressions[extra_condition]->bits != 1))
        return XAIR_SYM_ERR_BAD_ARG;

    status = xair_sym_solver_full_query(state, extra_condition, &result,
        expressions, count, out_lo, out_hi);
    /* Accounting, cancellation or model evaluation can fail after Z3's
     * decision. Never publish that decision or a partial assignment. */
    if (status != XAIR_SYM_OK) {
        if (count != 0) {
            memset(out_lo, 0, bytes);
            memset(out_hi, 0, bytes);
        }
        return status;
    }
    *out_sat = result;
    return XAIR_SYM_OK;
}

xair_sym_status xair_sym_check_target_set(
    xair_sym_state *state, xair_sym_expr_id target,
    const uint64_t *candidates, size_t count,
    xair_sym_sat *out_candidates, xair_sym_sat *out_other) {
    xair_sym_expr_id other;
    xair_sym_status status;
    uint16_t bits;
    size_t i;
    if (state == NULL || out_other == NULL ||
        (count != 0 && (candidates == NULL || out_candidates == NULL)) ||
        target >= state->context->expression_count ||
        count > SIZE_MAX / sizeof(*out_candidates) ||
        count > SIZE_MAX / sizeof(*candidates)) return XAIR_SYM_ERR_BAD_ARG;
    if (count != 0 &&
        (ranges_overlap(out_candidates, count * sizeof(*out_candidates),
                        out_other, sizeof(*out_other)) ||
         ranges_overlap(candidates, count * sizeof(*candidates),
                        out_candidates, count * sizeof(*out_candidates)) ||
         ranges_overlap(candidates, count * sizeof(*candidates),
                        out_other, sizeof(*out_other)))) return XAIR_SYM_ERR_BAD_ARG;
    *out_other = XAIR_SYM_UNKNOWN;
    for (i = 0; i < count; ++i) out_candidates[i] = XAIR_SYM_UNKNOWN;
    bits = state->context->expressions[target]->bits;
    if (bits != 32u && bits != 64u) return XAIR_SYM_ERR_BAD_ARG;
    for (i = 0; i < count; ++i)
        if (bits == 32u && candidates[i] > UINT32_MAX) return XAIR_SYM_ERR_BAD_ARG;
    status = xair_sym_const(state->context, 1, 1u, &other);
    if (status != XAIR_SYM_OK) return status;
    for (i = 0; i < count; ++i) {
        xair_sym_expr_id candidate = XAIR_SYM_INVALID_ID;
        xair_sym_expr_id equal = XAIR_SYM_INVALID_ID;
        xair_sym_expr_id unequal = XAIR_SYM_INVALID_ID;
        xair_sym_expr_id next = XAIR_SYM_INVALID_ID;
        status = xair_sym_const(state->context, bits, candidates[i], &candidate);
        if (status == XAIR_SYM_OK)
            status = xair_sym_binary(state->context, XAIR_OP_EQ, 1,
                target, candidate, &equal);
        if (status == XAIR_SYM_OK)
            status = xair_sym_check_full(state, equal, &out_candidates[i],
                NULL, 0, NULL, NULL);
        if (status == XAIR_SYM_OK)
            status = xair_sym_binary(state->context, XAIR_OP_NE, 1,
                target, candidate, &unequal);
        if (status == XAIR_SYM_OK)
            status = xair_sym_binary(state->context, XAIR_OP_AND, 1,
                other, unequal, &next);
        if (status != XAIR_SYM_OK) {
            size_t reset;
            for (reset = 0; reset < count; ++reset)
                out_candidates[reset] = XAIR_SYM_UNKNOWN;
            return status;
        }
        other = next;
    }
    status = xair_sym_check_full(state, other, out_other, NULL, 0, NULL, NULL);
    if (status != XAIR_SYM_OK) {
        for (i = 0; i < count; ++i) out_candidates[i] = XAIR_SYM_UNKNOWN;
        *out_other = XAIR_SYM_UNKNOWN;
    }
    return status;
}

xair_sym_status xair_sym_check_cfg_indirect_targets(
    xair_sym_state *state, const xair_cfg *cfg, size_t indirect_index,
    const uint64_t *candidates, size_t count,
    xair_sym_sat *out_candidates, xair_sym_sat *out_other) {
    const xair_indirect_resolution *resolution;
    xair_sym_expr_id target = XAIR_SYM_INVALID_ID;
    xair_sym_status status;
    size_t i;
    if (state == NULL || cfg == NULL || out_other == NULL ||
        (count != 0 && (candidates == NULL || out_candidates == NULL)) ||
        count > SIZE_MAX / sizeof(*out_candidates) ||
        count > SIZE_MAX / sizeof(*candidates) ||
        state->module != xair_cfg_module(cfg)) return XAIR_SYM_ERR_BAD_ARG;
    if (count != 0 &&
        (ranges_overlap(out_candidates, count * sizeof(*out_candidates),
                        out_other, sizeof(*out_other)) ||
         ranges_overlap(candidates, count * sizeof(*candidates),
                        out_candidates, count * sizeof(*out_candidates)) ||
         ranges_overlap(candidates, count * sizeof(*candidates),
                        out_other, sizeof(*out_other)))) return XAIR_SYM_ERR_BAD_ARG;
    *out_other = XAIR_SYM_UNKNOWN;
    for (i = 0; i < count; ++i) out_candidates[i] = XAIR_SYM_UNKNOWN;
    resolution = xair_cfg_get_indirect(cfg, indirect_index);
    if (resolution == NULL)
        return XAIR_SYM_ERR_BAD_ARG;
    if (resolution->target_expr == XAIR_INVALID_ID)
        return XAIR_SYM_ERR_UNSUPPORTED;
    status = xair_sym_state_get_value(state, resolution->target_expr, &target);
    if (status == XAIR_SYM_ERR_BAD_ARG) return XAIR_SYM_ERR_UNSUPPORTED;
    if (status != XAIR_SYM_OK) return status;
    return xair_sym_check_target_set(state, target, candidates, count,
                                     out_candidates, out_other);
}
