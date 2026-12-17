/* Bounded binary return-state query. Only complete paths yield a verdict. */
#include "xair/xair_binary.h"
#include "xair_cfg/xair_cfg.h"
#include "xair_sym/xair_sym.h"
#include "xair_sym/xair_sym_wdm.h"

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
    size_t query_states;
    xair_block_id at_block;
    int at_query;
} query;

static xair_sym_status check_predicate(xair_sym_state *state, query *q) {
    xair_sym_expr_id expression = XAIR_SYM_INVALID_ID;
    xair_sym_expr_id constant, equal;
    xair_sym_expr_view view;
    xair_sym_sat sat = XAIR_SYM_UNKNOWN;
    ++q->query_states;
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
        view.bits == 0 || view.bits > 64) {
        fprintf(stderr, "query feasibility unavailable at terminal\n");
        ++q->unknowns;
        return XAIR_SYM_OK;
    }
    /* Reject integers outside the queried bit width before constructing a
     * bitvector constant, which would otherwise silently truncate them. */
    if (view.bits < 64 && (q->value >> view.bits) != 0)
        return XAIR_SYM_OK;
    if (
        xair_sym_const(q->context, view.bits, q->value, &constant) != XAIR_SYM_OK ||
        xair_sym_binary(q->context, XAIR_OP_EQ, 1, expression, constant, &equal) != XAIR_SYM_OK ||
        xair_sym_check_full(state, equal, &sat, NULL, 0, NULL, NULL) != XAIR_SYM_OK) {
        fprintf(stderr, "query feasibility unavailable at terminal\n");
        ++q->unknowns;
        return XAIR_SYM_OK;
    }
    if (sat == XAIR_SYM_SAT) ++q->matches;
    if (sat == XAIR_SYM_UNKNOWN) ++q->unknowns;
    return XAIR_SYM_OK;
}

static xair_sym_status check_terminal(xair_sym_state *state, void *user) {
    query *q = (query *)user;
    ++q->terminals;
    return q->at_query ? XAIR_SYM_OK : check_predicate(state, q);
}

static xair_sym_status check_block_entry(xair_sym_state *state, void *user) {
    query *q = (query *)user;
    return xair_sym_state_block(state) == q->at_block ?
        check_predicate(state, q) : XAIR_SYM_OK;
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
    xair_sym_wdm_request_options wdm_options;
    xair_sym_wdm_request wdm_request;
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
    uint64_t at_address = 0;
    int has_entry_override = 0;
    int has_at_address = 0;
    int wdm_layout = 0, wdm_ioctl = 0, wdm_input = 0, wdm_output = 0;
    int arg_i;
    uint64_t graph_hash = 0;
    const char *verdict = "unknown";
    const char *model_verdict = "unknown";
    const char *phase = "load";
    int graph_complete = 0;
    int exit_code = 2;
    if (argc < 5 || strcmp(argv[3], "eq") != 0) {
        fprintf(stderr, "usage: xair_binary_verify BINARY VALUE_NAME|#VALUE_ID|mem:VA eq UNSIGNED_VALUE [--entry VA] [--at BLOCK_VA] [--states N] [--steps N] [--timeout MS] [--wdm-layout x64-28000 --wdm-ioctl CODE --wdm-in N --wdm-out N]\n");
        return 2;
    }
    xair_sym_wdm_request_options_init(&wdm_options);
    errno = 0;
    number = strtoull(argv[4], &end, 0);
    if (errno || argv[4][0] == '-' || argv[4][0] == 0 || *end) {
        fprintf(stderr, "invalid value\n");
        return 2;
    }
    q.value = (uint64_t)number;
    for (arg_i = 5; arg_i + 1 < argc; arg_i += 2) {
        unsigned long long limit;
        if (strcmp(argv[arg_i], "--wdm-layout") == 0) {
            if (strcmp(argv[arg_i + 1], "x64-28000") != 0) return 2;
            wdm_options.layout = XAIR_SYM_WDM_LAYOUT_X64_28000;
            wdm_layout = 1;
            continue;
        }
        errno = 0;
        limit = strtoull(argv[arg_i + 1], &end,
                         strcmp(argv[arg_i], "--entry") == 0 ||
                         strcmp(argv[arg_i], "--at") == 0 ||
                         strcmp(argv[arg_i], "--wdm-ioctl") == 0 ? 0 : 10);
        if (errno || argv[arg_i + 1][0] == '-' ||
            end == argv[arg_i + 1] || *end ||
            (limit == 0 && strcmp(argv[arg_i], "--wdm-in") != 0 &&
             strcmp(argv[arg_i], "--wdm-out") != 0 &&
             strcmp(argv[arg_i], "--wdm-ioctl") != 0)) return 2;
        if (strcmp(argv[arg_i], "--states") == 0) max_states = (size_t)limit;
        else if (strcmp(argv[arg_i], "--steps") == 0) max_steps = (size_t)limit;
        else if (strcmp(argv[arg_i], "--timeout") == 0) max_time = (uint64_t)limit;
        else if (strcmp(argv[arg_i], "--entry") == 0) {
            entry_override = (uint64_t)limit;
            has_entry_override = 1;
        }
        else if (strcmp(argv[arg_i], "--at") == 0) {
            at_address = (uint64_t)limit;
            has_at_address = 1;
        }
        else if (strcmp(argv[arg_i], "--wdm-ioctl") == 0) {
            if (limit > UINT32_MAX) return 2;
            wdm_options.ioctl_code = (uint32_t)limit;
            wdm_ioctl = 1;
        }
        else if (strcmp(argv[arg_i], "--wdm-in") == 0) {
            if (limit > UINT32_MAX) return 2;
            wdm_options.input_length = (uint32_t)limit;
            wdm_input = 1;
        }
        else if (strcmp(argv[arg_i], "--wdm-out") == 0) {
            if (limit > UINT32_MAX) return 2;
            wdm_options.output_length = (uint32_t)limit;
            wdm_output = 1;
        }
        else return 2;
        if ((strcmp(argv[arg_i], "--states") == 0 && max_states != limit) ||
            (strcmp(argv[arg_i], "--steps") == 0 && max_steps != limit)) return 2;
    }
    if (arg_i != argc) return 2;
    if ((wdm_layout || wdm_ioctl || wdm_input || wdm_output) &&
        (!wdm_layout || !wdm_ioctl || !wdm_input || !wdm_output || !has_entry_override))
        return 2;
    status = xair_binary_view_load_path(argv[1], &binary);
    if (status != XAIR_OK) goto done;
    if (wdm_layout && (binary.arch != XAIR_ARCH_X86_64 ||
        binary.format != XAIR_BINARY_FORMAT_PE)) {
        fprintf(stderr, "WDM x64 request model requires an x64 PE image\n");
        goto done;
    }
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
    if (has_at_address) {
        xair_cfg_node_id at_node = xair_cfg_find_node_start(cfg, at_address);
        const xair_cfg_node *node = xair_cfg_get_node(cfg, at_node);
        if (node == NULL || node->ir_block == XAIR_INVALID_ID) {
            fprintf(stderr, "--at must name a lifted block start\n");
            goto done;
        }
        q.at_block = node->ir_block;
        q.at_query = 1;
    }
    phase = "context";
    sym_status = xair_sym_context_create(&context);
    if (sym_status != XAIR_SYM_OK) goto done;
    phase = "process";
    if (wdm_layout) xair_sym_wdm_process_options_init(&process);
    else xair_sym_process_options_init(&process, binary.arch);
    sym_status = xair_sym_process_create(context, cfg, &binary, &process,
                                        &environment, &state);
    if (sym_status != XAIR_SYM_OK) goto done;
    if (wdm_layout) {
        sym_status = xair_sym_wdm_dispatch_initialize(context, state,
            xair_cfg_module(cfg), xair_sym_state_block(state),
            &wdm_options, &wdm_request);
        if (sym_status != XAIR_SYM_OK) goto done;
    }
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
    if (q.at_query) {
        explore.visit_block = check_block_entry;
        explore.visit_user = &q;
    }
    sym_status = xair_sym_explore_detailed(state, &explore, check_terminal, &q,
                                            &result, &diagnostic);
    if (sym_status != XAIR_SYM_OK && diagnostic.message != NULL)
        fprintf(stderr, "symbolic exploration: %s (block %u, op %u)\n",
                diagnostic.message, (unsigned)diagnostic.block, (unsigned)diagnostic.op);
    if (sym_status == XAIR_SYM_OK && complete != NULL && complete->complete &&
        result.completion_reason == XAIR_SYM_COMPLETED &&
        result.unresolved_operations == 0 && q.unknowns == 0 && q.terminals != 0) {
        model_verdict = q.matches ? "possible" : "impossible";
        if (!wdm_layout) {
            verdict = model_verdict;
            exit_code = 0;
        }
        phase = wdm_layout ? "conditional_complete" : "complete";
    }
done:
    printf("{\"verdict\":\"%s\",\"model_verdict\":\"%s\",\"binary_hash\":\"%016llx\",\"entry\":\"%016llx\",\"terminal_states\":%llu,"
           "\"matching_states\":%llu,\"unknown_states\":%llu,\"query_states\":%llu,"
           "\"states_processed\":%llu,\"states_queued\":%llu,\"forks\":%llu,"
           "\"limits_reached\":%llu,\"peak_memory_bytes\":null,"
           "\"unresolved_operations\":%llu,\"completion_reason\":%u,"
           "\"graph_complete\":%s,\"query_point\":\"%s\",\"request_model\":\"%s\","
           "\"phase\":\"%s\",\"sym_status\":\"%s\"}\n",
           verdict, model_verdict, (unsigned long long)graph_hash, (unsigned long long)binary.entry,
           (unsigned long long)q.terminals,
           (unsigned long long)q.matches,
           (unsigned long long)q.unknowns,
           (unsigned long long)q.query_states,
           (unsigned long long)result.states_processed,
           (unsigned long long)result.states_queued,
           (unsigned long long)result.forks,
           (unsigned long long)result.limits_reached,
           (unsigned long long)result.unresolved_operations,
           (unsigned)result.completion_reason, graph_complete ? "true" : "false",
           q.at_query ? "block_entry" : "terminal",
           wdm_layout ? "wdm_x64_28000_conditional" : "none",
           phase, xair_sym_status_name(sym_status));
    xair_sym_state_destroy(state);
    xair_sym_environment_destroy(environment);
    xair_sym_context_destroy(context);
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
    xair_binary_view_destroy(&binary);
    return exit_code;
}
