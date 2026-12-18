#include "xair_sym/xair_sym_indirect.h"

#include <assert.h>
#include <string.h>

static void check_scenario(int object_table) {
    uint8_t code[0x100];
    xair_binary_segment segment;
    xair_binary_view binary;
    xair_cfg_options options;
    xair_cfg_builder *builder = NULL;
    xair_cfg *cfg = NULL;
    xair_cfg_stats stats = {0};
    xair_error error = {0};
    xair_sym_context *context = NULL;
    xair_sym_environment *environment = NULL;
    xair_sym_state *state = NULL;
    xair_sym_process_options process;
    xair_sym_explore_options explore;
    xair_sym_indirect_scenario scenario = {0};
    xair_sym_supplied_object object = {0};
    xair_sym_supplied_register reg = {0};
    xair_sym_supplied_pointer pointer = {0};
    xair_sym_indirect_path_result result = {0};
    uint64_t entry_value = 0x5000;
    uint64_t targets[] = {0x1080, 0x1090};
    uint64_t queries[] = {0x1080, 0x1090, 0x10a0};
    xair_sym_sat answers[3], other;
    memset(code, 0xcc, sizeof(code));
    if (object_table) {
        code[0] = 0xff;
        code[1] = 0x11; /* call [rcx] */
        object.base = 0x5000;
        object.size = 8;
        object.permissions = 3;
        reg.name = "rcx";
        reg.values = &entry_value;
        reg.value_count = 1;
        pointer.address = object.base;
        pointer.bits = 64;
        pointer.values = targets;
        pointer.value_count = 2;
        scenario.objects = &object;
        scenario.object_count = 1;
        scenario.pointers = &pointer;
        scenario.pointer_count = 1;
    } else {
        code[0] = 0xff;
        code[1] = 0xd1; /* call rcx */
        reg.name = "rcx";
        reg.values = targets;
        reg.value_count = 2;
    }
    scenario.registers = &reg;
    scenario.register_count = 1;
    code[2] = 0xc3;
    code[0x80] = 0xc3;
    code[0x90] = 0xc3;
    memset(&segment, 0, sizeof(segment));
    segment.va = 0x1000;
    segment.mem_size = sizeof(code);
    segment.file_size = sizeof(code);
    segment.perms = XAIR_BINARY_PERM_READ | XAIR_BINARY_PERM_EXEC;
    segment.bytes = code;
    memset(&binary, 0, sizeof(binary));
    binary.format = XAIR_BINARY_FORMAT_ELF;
    binary.arch = XAIR_ARCH_X86_64;
    binary.entry = segment.va;
    binary.segments = &segment;
    binary.segment_count = 1;
    xair_cfg_options_init(&options, XAIR_CFG_PROFILE_BALANCED);
    options.arch = binary.arch;
    options.entry = binary.entry;
    options.flags = XAIR_CFG_BUILD_FAST_DIRECT;
    assert(xair_cfg_builder_create(&binary, &options, &builder) == XAIR_OK);
    assert(xair_cfg_build(builder, &cfg, &stats, &error) == XAIR_OK);
    assert(xair_cfg_indirect_count(cfg) >= 1);
    assert(xair_sym_context_create(&context) == XAIR_SYM_OK);
    xair_sym_process_options_init(&process, binary.arch);
    assert(xair_sym_process_create(context, cfg, &binary, &process,
        &environment, &state) == XAIR_SYM_OK);
    assert(xair_sym_indirect_scenario_apply(context, state,
        xair_cfg_module(cfg), xair_sym_state_block(state),
        &scenario) == XAIR_SYM_OK);
    xair_sym_explore_options_init(&explore);
    explore.max_states = 32;
    explore.max_block_steps = 64;
    assert(xair_sym_verify_indirect_paths(state, cfg, 0, queries, 3,
        &explore, answers, &other, &result) == XAIR_SYM_OK);
    assert(result.reached_states > 0);
    assert(result.has_witness);
    assert(result.witness_target == targets[0] ||
        result.witness_target == targets[1]);
    assert(answers[0] == XAIR_SYM_SAT);
    assert(answers[1] == XAIR_SYM_SAT);
    assert(answers[2] == XAIR_SYM_UNKNOWN);
    assert(other == XAIR_SYM_UNKNOWN);
    {
        uint64_t conflicting_value = 0x4000;
        xair_sym_supplied_register conflicting = {
            "rcx", &conflicting_value, 1};
        xair_sym_indirect_scenario conflict = {0};
        conflict.registers = &conflicting;
        conflict.register_count = 1;
        assert(xair_sym_indirect_scenario_apply(context, state,
            xair_cfg_module(cfg), xair_sym_state_block(state),
            &conflict) == XAIR_SYM_ERR_INFEASIBLE);
    }
    xair_sym_state_destroy(state);
    xair_sym_environment_destroy(environment);
    xair_sym_context_destroy(context);
    xair_cfg_destroy(cfg);
    xair_cfg_builder_destroy(builder);
}

int main(void) {
    check_scenario(0);
    check_scenario(1);
    return 0;
}
