/* Compare solver sessions on the same 256 distinct byte predicates.
 * All assumptions depend on x, so filtering never changes the baseline. */
#include "xair_sym/xair_sym.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void require(int condition) {
    if (!condition) {
        fputs("full solver benchmark failed\n", stderr);
        exit(EXIT_FAILURE);
    }
}

static void run(int incremental) {
    xair_module *module = NULL;
    xair_block_id entry;
    xair_sym_context *ctx = NULL;
    xair_sym_state *s = NULL;
    xair_sym_expr_id x, constants[256], targets[256], assumption;
    unsigned i;
    xair_sym_stats stats;
    xair_sym_incremental_stats reuse;
    clock_t start, end;
    require(xair_module_create(&module) == XAIR_OK);
    require(xair_block_create(module, "entry", &entry) == XAIR_OK);
    require(xair_set_return(module, entry, NULL, 0) == XAIR_OK);
    require(xair_sym_context_create(&ctx) == XAIR_SYM_OK);
    require(xair_sym_state_create(ctx, module, entry, &s) == XAIR_SYM_OK);
    require(xair_sym_symbol(ctx, 8, "x", &x) == XAIR_SYM_OK);
    for (i = 0; i < 256; ++i) {
        require(xair_sym_const(ctx, 8, i, &constants[i]) == XAIR_SYM_OK);
        require(xair_sym_binary(ctx, XAIR_OP_EQ, 1, x, constants[i], &targets[i]) == XAIR_SYM_OK);
    }
    for (i = 0; i < 192; ++i) {
        require(xair_sym_binary(ctx, XAIR_OP_NE, 1, x, constants[i], &assumption) == XAIR_SYM_OK);
        require(xair_sym_state_assume(s, assumption) == XAIR_SYM_OK);
    }
    start = clock();
    for (i = 0; i < 256; ++i) {
        unsigned value = (i * 73u) % 256u;
        xair_sym_sat sat;
        xair_sym_status status = incremental ?
            xair_sym_check_full(s, targets[value], &sat, NULL, 0, NULL, NULL) :
            xair_sym_check(s, targets[value], &sat);
        require(status == XAIR_SYM_OK);
        require(sat == (value < 192 ? XAIR_SYM_UNSAT : XAIR_SYM_SAT));
    }
    end = clock();
    xair_sym_context_stats(ctx, &stats);
    require(xair_sym_context_incremental_stats(ctx, &reuse) == XAIR_SYM_OK);
    require(stats.constraints_sliced == 0 && stats.solver_sat == 64 && stats.solver_unsat == 192);
    if (incremental) {
        require(reuse.full_queries == 256 && reuse.shared_constraints > 0);
        require(reuse.asserted_constraints < 192u * 256u);
    }
    printf("%s cpu_ms=%.2f submitted=%zu reused=%" PRIu64 " resets=%" PRIu64 "\n",
        incremental ? "full" : "legacy", 1000.0 * (double)(end - start) / CLOCKS_PER_SEC,
        stats.constraints_submitted, reuse.shared_constraints, reuse.resets);
    xair_sym_state_destroy(s);
    xair_sym_context_destroy(ctx);
    xair_module_destroy(module);
}

int main(int argc, char **argv) {
    if (argc == 1) {
        run(0);
        run(1);
    } else if (argc == 2 && strcmp(argv[1], "legacy") == 0) run(0);
    else if (argc == 2 && strcmp(argv[1], "full") == 0) run(1);
    else return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
