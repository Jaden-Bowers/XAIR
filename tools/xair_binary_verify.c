/* Bounded binary return-state query. Only complete paths yield a verdict. */
#include "xair/xair_binary.h"
#include "xair_cfg/xair_cfg.h"
#include "xair_sym/xair_sym.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    xair_sym_context *context;
    xair_value_id value_id;
    uint64_t memory_address;
    int memory_query;
    uint64_t value;
    size_t matches;
    size_t unknowns;
    size_t terminals;
} query;

static xair_sym_status check_terminal(xair_sym_state *state, void *user) {
    query *q = (query *)user;
    xair_sym_expr_id expression = XAIR_SYM_INVALID_ID;
    xair_sym_expr_id constant, equal;
    xair_sym_expr_view view;
    xair_sym_sat sat = XAIR_SYM_UNKNOWN;
    ++q->terminals;
    if (q->memory_query) {
        xair_sym_status memory_status =
            xair_sym_memory_load8(state, q->memory_address, &expression);
        if (memory_status != XAIR_SYM_OK) {
            fprintf(stderr, "memory query unavailable: %s\n",
                    xair_sym_status_name(memory_status));
            expression = XAIR_SYM_INVALID_ID;
        }
    } else if (q->value_id != XAIR_INVALID_ID)
        (void)xair_sym_state_get_value(state, q->value_id, &expression);
    if (expression == XAIR_SYM_INVALID_ID) {
        fprintf(stderr, "query value unavailable at terminal\n");
        ++q->unknowns;
        return XAIR_SYM_OK;
    }
    if (xair_sym_expr_get(q->context, expression, &view) != XAIR_SYM_OK ||
        view.bits == 0 || view.bits > 64 ||
        xair_sym_const(q->context, view.bits, q->value, &constant) != XAIR_SYM_OK ||
        xair_sym_binary(q->context, XAIR_OP_EQ, 1, expression, constant, &equal) != XAIR_SYM_OK ||
        xair_sym_check(state, equal, &sat) != XAIR_SYM_OK) {
        fprintf(stderr, "query feasibility unavailable at terminal\n");
        ++q->unknowns;
        return XAIR_SYM_OK;
    }
    if (sat == XAIR_SYM_SAT) ++q->matches;
    if (sat == XAIR_SYM_UNKNOWN) ++q->unknowns;
    return XAIR_SYM_OK;
}

int main(int argc, char **argv) {
    xair_binary_view binary = {0};
    xair_cfg_options cfg_options;
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_cfg_stats stats = {0};
    xair_error error = {0};
    xair_sym_context *context = NULL;
    xair_sym_environment *environment = NULL;
    xair_sym_state *state = NULL;
    xair_sym_process_options process;
    xair_sym_explore_options explore;
    xair_sym_explore_result result = {0};
    xair_diagnostic diagnostic = {0};
    const xair_cfg_completeness *complete;
    xair_status status;
    xair_sym_status sym_status = XAIR_SYM_ERR_BAD_ARG;
    query q = {0};
    char *end;
    unsigned long long number;
    size_t max_states = 128, max_steps = 256;
    uint64_t max_time = 10000;
    uint64_t entry_override = 0;
    int has_entry_override = 0;
    int arg_i;
    uint64_t graph_hash = 0;
    const char *verdict = "unknown";
    const char *phase = "load";
    int graph_complete = 0;
    int exit_code = 2;
    if (argc < 5 || strcmp(argv[3], "eq") != 0) {
        fprintf(stderr, "usage: xair_binary_verify BINARY VALUE_NAME|#VALUE_ID|mem:VA eq UNSIGNED_VALUE [--entry VA] [--states N] [--steps N] [--timeout MS]\n");
        return 2;
    }
    errno = 0;
    number = strtoull(argv[4], &end, 0);
    if (errno || argv[4][0] == '-' || argv[4][0] == 0 || *end) {
        fprintf(stderr, "invalid value\n");
        return 2;
    }
    q.value = (uint64_t)number;
    for (arg_i = 5; arg_i + 1 < argc; arg_i += 2) {
        unsigned long long limit;
        errno = 0;
        limit = strtoull(argv[arg_i + 1], &end,
                         strcmp(argv[arg_i], "--entry") == 0 ? 0 : 10);
        if (errno || argv[arg_i + 1][0] == '-' || *end || limit == 0) return 2;
        if (strcmp(argv[arg_i], "--states") == 0) max_states = (size_t)limit;
        else if (strcmp(argv[arg_i], "--steps") == 0) max_steps = (size_t)limit;
        else if (strcmp(argv[arg_i], "--timeout") == 0) max_time = (uint64_t)limit;
        else if (strcmp(argv[arg_i], "--entry") == 0) {
            entry_override = (uint64_t)limit;
            has_entry_override = 1;
        }
        else return 2;
        if ((strcmp(argv[arg_i], "--states") == 0 && max_states != limit) ||
            (strcmp(argv[arg_i], "--steps") == 0 && max_steps != limit)) return 2;
    }
    if (arg_i != argc) return 2;
    status = xair_binary_view_load_path(argv[1], &binary);
    if (status != XAIR_OK) goto done;
    if (has_entry_override) binary.entry = entry_override;
    phase = "cfg";
    xair_cfg_options_init(&cfg_options, XAIR_CFG_PROFILE_BALANCED);
    cfg_options.arch = binary.arch;
    cfg_options.entry = binary.entry;
    status = xair_cfg_builder_create(&binary, &cfg_options, &builder);
    if (status != XAIR_OK) goto done;
    status = xair_cfg_build(builder, &cfg, &stats, &error);
    if (status != XAIR_OK) goto done;
    graph_hash = xair_cfg_binary_hash(cfg);
    complete = xair_cfg_completeness_summary(cfg);
    graph_complete = complete != NULL && complete->complete;
    phase = "context";
    sym_status = xair_sym_context_create(&context);
    if (sym_status != XAIR_SYM_OK) goto done;
    phase = "process";
    xair_sym_process_options_init(&process, binary.arch);
    sym_status = xair_sym_process_create(context, cfg, &binary, &process,
                                        &environment, &state);
    if (sym_status != XAIR_SYM_OK) goto done;
    phase = "explore";
    q.context = context;
    q.value_id = XAIR_INVALID_ID;
    if (strncmp(argv[2], "mem:", 4) == 0) {
        unsigned long long address = strtoull(argv[2] + 4, &end, 0);
        if (end != argv[2] + 4 && *end == 0) {
            q.memory_query = 1;
            q.memory_address = (uint64_t)address;
        }
    } else if (argv[2][0] == '#') {
        unsigned long long index = strtoull(argv[2] + 1, &end, 10);
        if (end != argv[2] + 1 && *end == 0 &&
            index < xair_module_value_count(xair_cfg_module(cfg)))
            q.value_id = (xair_value_id)index;
    } else {
        size_t matches = 0;
        size_t value_i;
        for (value_i = 0; value_i < xair_module_value_count(xair_cfg_module(cfg)); ++value_i) {
            const char *name = xair_value_name(xair_cfg_module(cfg), (xair_value_id)value_i);
            if (name != NULL && strcmp(name, argv[2]) == 0) {
                q.value_id = (xair_value_id)value_i;
                ++matches;
            }
        }
        if (matches != 1) q.value_id = XAIR_INVALID_ID;
    }
    xair_sym_explore_options_init(&explore);
    explore.max_states = max_states;
    explore.max_block_steps = max_steps;
    explore.analysis.max_wall_time = max_time;
    sym_status = xair_sym_explore_detailed(state, &explore, check_terminal, &q,
                                            &result, &diagnostic);
    if (sym_status != XAIR_SYM_OK && diagnostic.message != NULL)
        fprintf(stderr, "symbolic exploration: %s (block %u, op %u)\n",
                diagnostic.message, (unsigned)diagnostic.block, (unsigned)diagnostic.op);
    if (sym_status == XAIR_SYM_OK && complete != NULL && complete->complete &&
        result.completion_reason == XAIR_SYM_COMPLETED &&
        result.unresolved_operations == 0 && q.unknowns == 0 && q.terminals != 0) {
        verdict = q.matches ? "possible" : "impossible";
        exit_code = 0;
    }
    if (exit_code == 0) phase = "complete";
done:
    printf("{\"verdict\":\"%s\",\"binary_hash\":\"%016llx\",\"entry\":\"%016llx\",\"terminal_states\":%llu,"
           "\"matching_states\":%llu,\"unknown_states\":%llu,"
           "\"states_processed\":%llu,\"states_queued\":%llu,\"forks\":%llu,"
           "\"limits_reached\":%llu,\"peak_memory_bytes\":null,"
           "\"unresolved_operations\":%llu,\"completion_reason\":%u,"
           "\"graph_complete\":%s,\"phase\":\"%s\",\"sym_status\":\"%s\"}\n",
           verdict, (unsigned long long)graph_hash, (unsigned long long)binary.entry,
           (unsigned long long)q.terminals,
           (unsigned long long)q.matches,
           (unsigned long long)q.unknowns,
           (unsigned long long)result.states_processed,
           (unsigned long long)result.states_queued,
           (unsigned long long)result.forks,
           (unsigned long long)result.limits_reached,
           (unsigned long long)result.unresolved_operations,
           (unsigned)result.completion_reason, graph_complete ? "true" : "false",
           phase, xair_sym_status_name(sym_status));
    xair_sym_state_destroy(state);
    xair_sym_environment_destroy(environment);
    xair_sym_context_destroy(context);
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
    xair_binary_view_destroy(&binary);
    return exit_code;
}
