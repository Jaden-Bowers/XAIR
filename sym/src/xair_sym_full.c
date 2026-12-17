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
