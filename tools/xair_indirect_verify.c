#include "xair/xair_binary.h"
#include "xair_cfg/xair_cfg.h"
#include "xair_flow/xair_flow.h"
#include "xair_sym/xair_sym_indirect.h"
#include "xair_sym/xair_sym_wdm.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INPUTS 64u
#define MAX_CHOICES 64u
#define MAX_TARGETS 256u

static int number(const char *text, uint64_t *out) {
    char *end;
    unsigned long long value;
    if (text == NULL || text[0] == 0 || text[0] == '-') return 0;
    errno = 0;
    value = strtoull(text, &end, 0);
    if (errno != 0 || end == text || *end != 0) return 0;
    *out = (uint64_t)value;
    return 1;
}

static int prefix_number(const char *text, char separator,
    uint64_t *out, const char **rest) {
    char buffer[64];
    const char *cut = strchr(text, separator);
    size_t length;
    if (cut == NULL || cut == text || cut[1] == 0) return 0;
    length = (size_t)(cut - text);
    if (length >= sizeof(buffer)) return 0;
    memcpy(buffer, text, length);
    buffer[length] = 0;
    if (!number(buffer, out)) return 0;
    *rest = cut + 1;
    return 1;
}

static int choices(const char *text, uint64_t *out, size_t *out_count) {
    size_t count = 0;
    const char *cursor = text;
    while (*cursor != 0) {
        char buffer[64];
        const char *end = strchr(cursor, ',');
        size_t length = end ? (size_t)(end - cursor) : strlen(cursor);
        if (count == MAX_CHOICES || length == 0 || length >= sizeof(buffer))
            return 0;
        memcpy(buffer, cursor, length);
        buffer[length] = 0;
        if (!number(buffer, &out[count++])) return 0;
        if (end == NULL) break;
        if (end[1] == 0) return 0;
        cursor = end + 1;
    }
    *out_count = count;
    return count != 0;
}

static const char *sat_name(xair_sym_sat sat) {
    return sat == XAIR_SYM_SAT ? "possible" :
        sat == XAIR_SYM_UNSAT ? "impossible" : "unknown";
}

static int append_target(uint64_t *values, size_t *count, uint64_t value) {
    size_t i;
    for (i = 0; i < *count; ++i)
        if (values[i] == value) return 1;
    if (*count == MAX_TARGETS) return 0;
    values[(*count)++] = value;
    return 1;
}

static void usage(void) {
    fprintf(stderr,
        "usage: xair_indirect_verify BINARY --entry VA --site END_VA "
        "[--candidate VA] [--reg NAME=VA[,VA...]] "
        "[--object BASE:SIZE] [--ptr ADDRESS=VA[,VA...]] "
        "[--wdm-layout x64-28000 --wdm-ioctl CODE --wdm-in N --wdm-out N] "
        "[--states N] [--steps N] [--timeout MS]\n");
}

int main(int argc, char **argv) {
    xair_sym_supplied_object objects[MAX_INPUTS];
    xair_sym_supplied_register registers[MAX_INPUTS];
    xair_sym_supplied_pointer pointers[MAX_INPUTS];
    uint64_t register_values[MAX_INPUTS][MAX_CHOICES];
    uint64_t pointer_values[MAX_INPUTS][MAX_CHOICES];
    char register_names[MAX_INPUTS][32];
    uint64_t targets[MAX_TARGETS];
    xair_sym_sat answers[MAX_TARGETS], other = XAIR_SYM_UNKNOWN;
    xair_sym_indirect_scenario scenario = {0};
    xair_sym_indirect_path_result result = {0};
    xair_binary_view binary = {0};
    xair_cfg_options cfg_options;
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_cfg_stats cfg_stats = {0};
    xair_error error = {0};
    xair_flow_analysis *flow = NULL;
    xair_sym_context *context = NULL;
    xair_sym_environment *environment = NULL;
    xair_sym_state *state = NULL;
    xair_sym_process_options process;
    xair_sym_wdm_request_options wdm;
    xair_sym_wdm_request request;
    xair_sym_explore_options explore;
    xair_sym_status sym_status;
    uint64_t entry = 0, site_va = 0;
    size_t object_count = 0, register_count = 0, pointer_count = 0;
    size_t target_count = 0, site_index = SIZE_MAX, i;
    int has_entry = 0, has_site = 0, wdm_layout = 0;
    int wdm_ioctl = 0, wdm_in = 0, wdm_out = 0, exit_code = 2;
    const char *phase = "arguments";
    if (argc < 6) { usage(); return 2; }
    memset(objects, 0, sizeof(objects));
    memset(registers, 0, sizeof(registers));
    memset(pointers, 0, sizeof(pointers));
    xair_sym_wdm_request_options_init(&wdm);
    xair_sym_explore_options_init(&explore);
    explore.max_states = 128;
    explore.max_block_steps = 256;
    explore.analysis.max_wall_time = 10000;
    for (i = 2; i + 1 < (size_t)argc; i += 2) {
        const char *option = argv[i], *value = argv[i + 1], *rest;
        uint64_t parsed;
        if (strcmp(option, "--entry") == 0) {
            if (!number(value, &entry)) goto done;
            has_entry = 1;
        } else if (strcmp(option, "--site") == 0) {
            if (!number(value, &site_va)) goto done;
            has_site = 1;
        } else if (strcmp(option, "--candidate") == 0) {
            if (!number(value, &parsed) ||
                !append_target(targets, &target_count, parsed)) goto done;
        } else if (strcmp(option, "--reg") == 0) {
            const char *equal = strchr(value, '=');
            size_t length;
            if (register_count == MAX_INPUTS || equal == NULL || equal == value)
                goto done;
            length = (size_t)(equal - value);
            if (length >= sizeof(register_names[0])) goto done;
            memcpy(register_names[register_count], value, length);
            register_names[register_count][length] = 0;
            registers[register_count].name = register_names[register_count];
            registers[register_count].values = register_values[register_count];
            if (!choices(equal + 1, register_values[register_count],
                &registers[register_count].value_count)) goto done;
            ++register_count;
        } else if (strcmp(option, "--object") == 0) {
            if (object_count == MAX_INPUTS ||
                !prefix_number(value, ':', &parsed, &rest)) goto done;
            objects[object_count].base = parsed;
            if (!number(rest, &parsed) || parsed == 0 || parsed > SIZE_MAX)
                goto done;
            objects[object_count].size = (size_t)parsed;
            objects[object_count].permissions = 3u;
            ++object_count;
        } else if (strcmp(option, "--ptr") == 0) {
            if (pointer_count == MAX_INPUTS ||
                !prefix_number(value, '=', &parsed, &rest)) goto done;
            pointers[pointer_count].address = parsed;
            pointers[pointer_count].values = pointer_values[pointer_count];
            if (!choices(rest, pointer_values[pointer_count],
                &pointers[pointer_count].value_count)) goto done;
            ++pointer_count;
        } else if (strcmp(option, "--states") == 0) {
            if (!number(value, &parsed) || parsed == 0 || parsed > SIZE_MAX)
                goto done;
            explore.max_states = (size_t)parsed;
        } else if (strcmp(option, "--steps") == 0) {
            if (!number(value, &parsed) || parsed == 0 || parsed > SIZE_MAX)
                goto done;
            explore.max_block_steps = (size_t)parsed;
        } else if (strcmp(option, "--timeout") == 0) {
            if (!number(value, &parsed) || parsed == 0) goto done;
            explore.analysis.max_wall_time = parsed;
        } else if (strcmp(option, "--wdm-layout") == 0) {
            if (strcmp(value, "x64-28000") != 0) goto done;
            wdm.layout = XAIR_SYM_WDM_LAYOUT_X64_28000;
            wdm_layout = 1;
        } else if (strcmp(option, "--wdm-ioctl") == 0) {
            if (!number(value, &parsed) || parsed > UINT32_MAX) goto done;
            wdm.ioctl_code = (uint32_t)parsed;
            wdm_ioctl = 1;
        } else if (strcmp(option, "--wdm-in") == 0) {
            if (!number(value, &parsed) || parsed > UINT32_MAX) goto done;
            wdm.input_length = (uint32_t)parsed;
            wdm_in = 1;
        } else if (strcmp(option, "--wdm-out") == 0) {
            if (!number(value, &parsed) || parsed > UINT32_MAX) goto done;
            wdm.output_length = (uint32_t)parsed;
            wdm_out = 1;
        } else goto done;
    }
    if (i != (size_t)argc || !has_entry || !has_site ||
        (wdm_layout + wdm_ioctl + wdm_in + wdm_out != 0 &&
         wdm_layout + wdm_ioctl + wdm_in + wdm_out != 4)) goto done;
    phase = "binary load";
    if (xair_binary_view_load_path(argv[1], &binary) != XAIR_OK) goto done;
    if (wdm_layout && (binary.arch != XAIR_ARCH_X86_64 ||
        binary.format != XAIR_BINARY_FORMAT_PE)) goto done;
    binary.entry = entry;
    phase = "CFG construction";
    xair_cfg_options_init(&cfg_options, XAIR_CFG_PROFILE_BALANCED);
    cfg_options.arch = binary.arch;
    cfg_options.entry = entry;
    if (xair_cfg_builder_create(&binary, &cfg_options, &builder) != XAIR_OK ||
        xair_cfg_build(builder, &cfg, &cfg_stats, &error) != XAIR_OK) goto done;
    for (i = 0; i < xair_cfg_indirect_count(cfg); ++i) {
        const xair_indirect_resolution *resolution = xair_cfg_get_indirect(cfg, i);
        const xair_cfg_edge *edge = resolution ?
            xair_cfg_get_edge(cfg, resolution->edge) : NULL;
        const xair_cfg_node *node = edge ? xair_cfg_get_node(cfg, edge->src) : NULL;
        if (node != NULL && node->end == site_va) {
            if (site_index != SIZE_MAX) goto done;
            site_index = i;
        }
    }
    if (site_index == SIZE_MAX) {
        fprintf(stderr, "no unique lifted indirect transfer ends at the supplied VA\n");
        goto done;
    }
    phase = "static candidate query";
    if (xair_flow_analysis_create(cfg, &binary, &flow) != XAIR_OK) goto done;
    {
        const xair_flow_result *static_result = NULL;
        if (xair_flow_query_indirect(flow, site_index, &static_result) != XAIR_OK)
            goto done;
        for (i = 0; i < static_result->candidate_count; ++i)
            if (!append_target(targets, &target_count,
                static_result->candidates[i])) goto done;
    }
    phase = "symbolic process setup";
    if (xair_sym_context_create(&context) != XAIR_SYM_OK) goto done;
    if (wdm_layout) xair_sym_wdm_process_options_init(&process);
    else xair_sym_process_options_init(&process, binary.arch);
    if (xair_sym_process_create(context, cfg, &binary, &process,
        &environment, &state) != XAIR_SYM_OK) goto done;
    if (wdm_layout && xair_sym_wdm_dispatch_initialize(context, state,
        xair_cfg_module(cfg), xair_sym_state_block(state),
        &wdm, &request) != XAIR_SYM_OK) goto done;
    for (i = 0; i < pointer_count; ++i)
        pointers[i].bits = binary.arch == XAIR_ARCH_X86_64 ? 64u : 32u;
    scenario.objects = objects;
    scenario.object_count = object_count;
    scenario.registers = registers;
    scenario.register_count = register_count;
    scenario.pointers = pointers;
    scenario.pointer_count = pointer_count;
    phase = "supplied state";
    if (xair_sym_indirect_scenario_apply(context, state,
        xair_cfg_module(cfg), xair_sym_state_block(state),
        &scenario) != XAIR_SYM_OK) goto done;
    phase = "path verification";
    sym_status = xair_sym_verify_indirect_paths(state, cfg, site_index,
        targets, target_count, &explore, answers, &other, &result);
    if (sym_status != XAIR_SYM_OK) goto done;
    printf("{\"entry\":\"0x%llx\",\"site_end\":\"0x%llx\","
           "\"scope\":\"supplied_state\",\"reached_states\":%zu,"
           "\"unavailable_states\":%zu,\"model_complete\":%s,"
           "\"graph_complete\":%s,\"completion_reason\":%u,"
           "\"witness_target\":",
        (unsigned long long)entry, (unsigned long long)site_va,
        result.reached_states, result.unavailable_states,
        result.model_complete ? "true" : "false",
        result.graph_complete ? "true" : "false",
        (unsigned)result.exploration.completion_reason);
    if (result.has_witness)
        printf("\"0x%llx\"", (unsigned long long)result.witness_target);
    else printf("null");
    printf(",\"candidates\":[");
    for (i = 0; i < target_count; ++i)
        printf("%s{\"address\":\"0x%llx\",\"result\":\"%s\"}",
            i ? "," : "", (unsigned long long)targets[i], sat_name(answers[i]));
    printf("],\"other\":\"%s\"}\n", sat_name(other));
    exit_code = 0;
done:
    if (exit_code != 0) {
        if (strcmp(phase, "arguments") == 0) usage();
        else fprintf(stderr, "indirect verification failed during %s\n", phase);
    }
    xair_sym_state_destroy(state);
    xair_sym_environment_destroy(environment);
    xair_sym_context_destroy(context);
    xair_flow_analysis_destroy(flow);
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
    xair_binary_view_destroy(&binary);
    return exit_code;
}
