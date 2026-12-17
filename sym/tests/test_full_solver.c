#include "xair_sym/xair_sym.h"

#include <assert.h>
#include <stdint.h>

typedef struct {
    xair_module *module;
    xair_sym_context *ctx;
    xair_sym_state *state;
    xair_sym_expr_id x, y;
} fixture;

static void setup(fixture *f) {
    xair_block_id entry;
    assert(xair_module_create(&f->module) == XAIR_OK);
    assert(xair_block_create(f->module, "entry", &entry) == XAIR_OK);
    assert(xair_set_return(f->module, entry, NULL, 0) == XAIR_OK);
    assert(xair_sym_context_create(&f->ctx) == XAIR_SYM_OK);
    assert(xair_sym_state_create(f->ctx, f->module, entry, &f->state) == XAIR_SYM_OK);
    assert(xair_sym_symbol(f->ctx, 8, "x", &f->x) == XAIR_SYM_OK);
    assert(xair_sym_symbol(f->ctx, 8, "y", &f->y) == XAIR_SYM_OK);
}

static void teardown(fixture *f) {
    xair_sym_state_destroy(f->state);
    xair_sym_context_destroy(f->ctx);
    xair_module_destroy(f->module);
}

static xair_sym_expr_id equals8(fixture *f, xair_sym_expr_id term, uint8_t value) {
    xair_sym_expr_id constant, predicate;
    assert(xair_sym_const(f->ctx, 8, value, &constant) == XAIR_SYM_OK);
    assert(xair_sym_binary(f->ctx, XAIR_OP_EQ, 1, term, constant, &predicate) == XAIR_SYM_OK);
    return predicate;
}

static void expect(xair_sym_state *s, xair_sym_expr_id extra, xair_sym_sat expected) {
    xair_sym_sat sat = XAIR_SYM_UNKNOWN;
    assert(xair_sym_check_full(s, extra, &sat, NULL, 0, NULL, NULL) == XAIR_SYM_OK);
    assert(sat == expected);
}

static void test_independent_contradiction(void) {
    fixture f;
    xair_sym_expr_id target;
    xair_sym_sat sat;
    uint64_t lo = 1, hi = 1;
    setup(&f);
    target = equals8(&f, f.x, 0);
    assert(xair_sym_state_assume(f.state, equals8(&f, f.y, 0)) == XAIR_SYM_OK);
    expect(f.state, target, XAIR_SYM_SAT);
    assert(xair_sym_state_assume(f.state, equals8(&f, f.y, 1)) == XAIR_SYM_OK);
    /* Warm the ordinary dependency-filtered cache with the same target. */
    assert(xair_sym_check(f.state, target, &sat) == XAIR_SYM_OK);
    expect(f.state, target, XAIR_SYM_UNSAT);
    expect(f.state, target, XAIR_SYM_UNSAT);
    assert(xair_sym_check_full(f.state, target, &sat, &f.x, 1, &lo, &hi) == XAIR_SYM_OK);
    assert(sat == XAIR_SYM_UNSAT && lo == 0 && hi == 0);
    expect(f.state, XAIR_SYM_INVALID_ID, XAIR_SYM_UNSAT);
    teardown(&f);
}

static void test_joint_model_and_ephemeral_target(void) {
    fixture f;
    xair_sym_expr_id sum, wide, constant, eq, terms[4];
    xair_sym_sat sat;
    xair_sym_stats stats;
    uint64_t lo[4], hi[4];
    setup(&f);
    assert(xair_sym_binary(f.ctx, XAIR_OP_ADD, 8, f.x, f.y, &sum) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(f.state, equals8(&f, sum, 3)) == XAIR_SYM_OK);
    assert(xair_sym_symbol(f.ctx, 128, "wide", &wide) == XAIR_SYM_OK);
    assert(xair_sym_const_wide(f.ctx, 128, 11, 19, &constant) == XAIR_SYM_OK);
    assert(xair_sym_binary(f.ctx, XAIR_OP_EQ, 1, wide, constant, &eq) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(f.state, eq) == XAIR_SYM_OK);
    terms[0] = f.x;
    terms[1] = f.y;
    terms[2] = sum;
    terms[3] = wide;
    assert(xair_sym_check_full(f.state, equals8(&f, f.x, 255), &sat, terms, 4, lo, hi) == XAIR_SYM_OK);
    assert(sat == XAIR_SYM_SAT && lo[0] == 255 && lo[1] == 4 && lo[2] == 3 && lo[3] == 11);
    assert(hi[0] == 0 && hi[1] == 0 && hi[2] == 0 && hi[3] == 19);
    xair_sym_context_stats(f.ctx, &stats);
    assert(stats.solver_queries == 1);
    /* Neither the previous target nor its assignment may constrain this check. */
    assert(xair_sym_check_full(f.state, equals8(&f, f.x, 0), &sat, terms, 4, lo, hi) == XAIR_SYM_OK);
    assert(sat == XAIR_SYM_SAT && lo[0] == 0 && lo[1] == 3);
    expect(f.state, equals8(&f, sum, 4), XAIR_SYM_UNSAT);
    expect(f.state, XAIR_SYM_INVALID_ID, XAIR_SYM_SAT);
    teardown(&f);
}

static void test_shared_prefix(void) {
    fixture f;
    xair_sym_state *left, *right;
    xair_sym_incremental_stats stats;
    xair_sym_expr_id x0, x1, y0, y1;
    setup(&f);
    x0 = equals8(&f, f.x, 0);
    x1 = equals8(&f, f.x, 1);
    y0 = equals8(&f, f.y, 0);
    y1 = equals8(&f, f.y, 1);
    assert(xair_sym_state_assume(f.state, y0) == XAIR_SYM_OK);
    expect(f.state, x0, XAIR_SYM_SAT);
    assert(xair_sym_state_clone(f.state, &left) == XAIR_SYM_OK);
    assert(xair_sym_state_clone(f.state, &right) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(left, x0) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(right, x1) == XAIR_SYM_OK);
    expect(left, x1, XAIR_SYM_UNSAT);
    expect(left, y0, XAIR_SYM_SAT);
    expect(right, x1, XAIR_SYM_SAT);
    expect(right, y1, XAIR_SYM_UNSAT);
    expect(left, x0, XAIR_SYM_SAT);
    xair_sym_state_destroy(left);
    xair_sym_state_destroy(right);
    expect(f.state, x1, XAIR_SYM_SAT);
    assert(xair_sym_context_incremental_stats(f.ctx, &stats) == XAIR_SYM_OK);
    assert(stats.shared_constraints > 0 && stats.asserted_constraints > 0);
    teardown(&f);
}

static void test_deep_sibling_paths(void) {
    fixture f;
    xair_sym_state *left, *right;
    xair_sym_expr_id x0, x1, y0;
    xair_sym_sat sat;
    size_t i;
    setup(&f);
    x0 = equals8(&f, f.x, 0);
    x1 = equals8(&f, f.x, 1);
    y0 = equals8(&f, f.y, 0);
    assert(xair_sym_state_clone(f.state, &left) == XAIR_SYM_OK);
    assert(xair_sym_state_clone(f.state, &right) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(left, x0) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(right, x1) == XAIR_SYM_OK);
    /* Identical suffixes extend past the bounded stack of solver scopes.
     * Sibling switches must still replace the differing base constraint. */
    for (i = 0; i < 144; ++i) {
        assert(xair_sym_state_assume(left, y0) == XAIR_SYM_OK);
        assert(xair_sym_state_assume(right, y0) == XAIR_SYM_OK);
    }
    expect(left, x0, XAIR_SYM_SAT);
    expect(right, x0, XAIR_SYM_UNSAT);
    expect(right, x1, XAIR_SYM_SAT);
    expect(left, x1, XAIR_SYM_UNSAT);
    /* A legacy check can also replace the active assertion set. */
    assert(xair_sym_check(f.state, x1, &sat) == XAIR_SYM_OK && sat == XAIR_SYM_SAT);
    expect(left, equals8(&f, f.x, 2), XAIR_SYM_UNSAT);
    expect(f.state, x0, XAIR_SYM_SAT);
    xair_sym_state_destroy(left);
    xair_sym_state_destroy(right);
    teardown(&f);
}

static void test_argument_errors(void) {
    fixture f;
    xair_sym_sat sat = XAIR_SYM_SAT;
    uint64_t lo[2] = {1, 1}, hi[2] = {1, 1};
    xair_sym_expr_id terms[2];
    setup(&f);
    terms[0] = f.x;
    terms[1] = XAIR_SYM_INVALID_ID;
    assert(xair_sym_check_full(f.state, f.x, &sat, NULL, 0, NULL, NULL) == XAIR_SYM_ERR_BAD_ARG);
    assert(sat == XAIR_SYM_UNKNOWN);
    assert(xair_sym_check_full(f.state, XAIR_SYM_INVALID_ID, &sat, terms, 2, lo, hi) == XAIR_SYM_ERR_BAD_ARG);
    assert(sat == XAIR_SYM_UNKNOWN && lo[0] == 0 && hi[0] == 0 && lo[1] == 0 && hi[1] == 0);
    assert(xair_sym_check_full(f.state, XAIR_SYM_INVALID_ID, &sat, NULL, 1, lo, hi) == XAIR_SYM_ERR_BAD_ARG);
    assert(xair_sym_check_full(f.state, XAIR_SYM_INVALID_ID, &sat, terms, 1, lo, NULL) == XAIR_SYM_ERR_BAD_ARG);
    assert(xair_sym_check_full(f.state, XAIR_SYM_INVALID_ID, &sat, terms, 1, NULL, hi) == XAIR_SYM_ERR_BAD_ARG);
    assert(xair_sym_check_full(f.state, XAIR_SYM_INVALID_ID, &sat, terms, 1, lo, lo) == XAIR_SYM_ERR_BAD_ARG);
    assert(xair_sym_check_full(f.state, XAIR_SYM_INVALID_ID, &sat, terms, SIZE_MAX, lo, hi) == XAIR_SYM_ERR_BAD_ARG);
    assert(xair_sym_check_full(f.state, XAIR_SYM_INVALID_ID, NULL, NULL, 0, NULL, NULL) == XAIR_SYM_ERR_BAD_ARG);
    assert(xair_sym_check_full(NULL, XAIR_SYM_INVALID_ID, &sat, NULL, 0, NULL, NULL) == XAIR_SYM_ERR_BAD_ARG);
    teardown(&f);
}

static void test_partial_model_discarded(void) {
    fixture f;
    xair_sym_sat sat = XAIR_SYM_SAT;
    xair_sym_expr_id terms[2];
    uint64_t lo[2] = {1, 1}, hi[2] = {1, 1};
    setup(&f);
    terms[0] = f.x;
    /* Individual flags are translatable, the packed intermediate is not. */
    assert(xair_sym_binary(f.ctx, XAIR_OP_FLAGS_ADD, 6, f.x, f.y, &terms[1]) == XAIR_SYM_OK);
    assert(xair_sym_check_full(f.state, equals8(&f, f.x, 17), &sat, terms, 2, lo, hi)
           == XAIR_SYM_ERR_UNSUPPORTED);
    assert(sat == XAIR_SYM_UNKNOWN && lo[0] == 0 && hi[0] == 0 && lo[1] == 0 && hi[1] == 0);
    expect(f.state, equals8(&f, f.x, 18), XAIR_SYM_SAT);
    teardown(&f);
}

static void test_limits_and_cancellation(void) {
    fixture f;
    xair_sym_cancel_token *token;
    xair_analysis_options options;
    xair_sym_expr_id target;
    xair_sym_sat sat = XAIR_SYM_SAT;
    uint64_t lo = 1, hi = 1;
    setup(&f);
    target = equals8(&f, f.x, 17);
    xair_analysis_options_init(&options);
    options.max_memory = 1;
    xair_sym_context_set_analysis_options(f.ctx, &options);
    assert(xair_sym_check_full(f.state, target, &sat, &f.x, 1, &lo, &hi) == XAIR_SYM_ERR_RESOURCE_LIMIT);
    assert(sat == XAIR_SYM_UNKNOWN && lo == 0 && hi == 0);
    xair_analysis_options_init(&options);
    assert(xair_sym_cancel_token_create(&token) == XAIR_SYM_OK);
    options.cancel_token = token;
    xair_sym_context_set_analysis_options(f.ctx, &options);
    expect(f.state, target, XAIR_SYM_SAT);
    xair_sym_cancel_token_request(token);
    /* Cancellation takes precedence even when a result may be cached. */
    assert(xair_sym_check_full(f.state, target, &sat, NULL, 0, NULL, NULL) == XAIR_SYM_ERR_CANCELED);
    assert(sat == XAIR_SYM_UNKNOWN);
    lo = hi = 1;
    assert(xair_sym_check_full(f.state, target, &sat, &f.x, 1, &lo, &hi) == XAIR_SYM_ERR_CANCELED);
    assert(sat == XAIR_SYM_UNKNOWN && lo == 0 && hi == 0);
    xair_sym_cancel_token_reset(token);
    assert(xair_sym_check_full(f.state, target, &sat, &f.x, 1, &lo, &hi) == XAIR_SYM_OK);
    assert(sat == XAIR_SYM_SAT && lo == 17 && hi == 0);
    teardown(&f);
    xair_sym_cancel_token_destroy(token);
}

/* Enumerate the source relation using C byte conversions, independently
 * of the solver. Replay every returned witness, including wraparound. */
static void test_finite_oracle(void) {
    fixture f;
    xair_sym_expr_id k, next, relation, sum, terms[3];
    uint64_t lo[3], hi[3];
    unsigned x, target;
    unsigned char reachable[256] = {0};
    setup(&f);
    for (x = 0; x < 256; ++x) {
        uint8_t y = (uint8_t)(x + 37u);
        reachable[(uint8_t)(x + y)] = 1;
    }
    assert(xair_sym_const(f.ctx, 8, 37, &k) == XAIR_SYM_OK);
    assert(xair_sym_binary(f.ctx, XAIR_OP_ADD, 8, f.x, k, &next) == XAIR_SYM_OK);
    assert(xair_sym_binary(f.ctx, XAIR_OP_EQ, 1, f.y, next, &relation) == XAIR_SYM_OK);
    assert(xair_sym_state_assume(f.state, relation) == XAIR_SYM_OK);
    assert(xair_sym_binary(f.ctx, XAIR_OP_ADD, 8, f.x, f.y, &sum) == XAIR_SYM_OK);
    terms[0] = f.x;
    terms[1] = f.y;
    terms[2] = sum;
    for (target = 0; target < 256; ++target) {
        xair_sym_sat sat;
        xair_sym_expr_id goal = equals8(&f, sum, (uint8_t)target);
        assert(xair_sym_check_full(f.state, goal, &sat, terms, 3, lo, hi) == XAIR_SYM_OK);
        assert(sat == (reachable[target] ? XAIR_SYM_SAT : XAIR_SYM_UNSAT));
        if (sat == XAIR_SYM_SAT) {
            assert(lo[0] < 256 && lo[1] == (uint8_t)(lo[0] + 37));
            assert(lo[2] == target && (uint8_t)(lo[0] + lo[1]) == target);
        }
    }
    teardown(&f);
}

static void test_indirect_target_set_with_unknown_remainder(void) {
    fixture f;
    xair_sym_expr_id choice, first, second, target;
    xair_sym_sat results[3], other;
    uint64_t candidates[3] = {UINT64_C(0x140001000),
                              UINT64_C(0x140002000),
                              UINT64_C(0x140003000)};
    setup(&f);
    assert(xair_sym_symbol(f.ctx, 1, "target_choice", &choice) == XAIR_SYM_OK);
    assert(xair_sym_const(f.ctx, 64, candidates[0], &first) == XAIR_SYM_OK);
    assert(xair_sym_const(f.ctx, 64, candidates[1], &second) == XAIR_SYM_OK);
    assert(xair_sym_select(f.ctx, choice, first, second, &target) == XAIR_SYM_OK);
    assert(xair_sym_check_target_set(f.state, target, candidates, 3,
        results, &other) == XAIR_SYM_OK);
    assert(results[0] == XAIR_SYM_SAT && results[1] == XAIR_SYM_SAT &&
        results[2] == XAIR_SYM_UNSAT && other == XAIR_SYM_UNSAT);
    assert(xair_sym_check_target_set(f.state, target, candidates, 1,
        results, &other) == XAIR_SYM_OK);
    assert(results[0] == XAIR_SYM_SAT && other == XAIR_SYM_SAT);
    assert(xair_sym_check_target_set(f.state, target, NULL, 0,
        NULL, &other) == XAIR_SYM_OK && other == XAIR_SYM_SAT);
    teardown(&f);
}

int main(void) {
    test_finite_oracle();
    test_independent_contradiction();
    test_joint_model_and_ephemeral_target();
    test_shared_prefix();
    test_deep_sibling_paths();
    test_argument_errors();
    test_partial_model_discarded();
    test_limits_and_cancellation();
    test_indirect_target_set_with_unknown_remainder();
    return 0;
}
