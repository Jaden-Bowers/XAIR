#include "xair/xair_binary.h"
#include "xair/xair_frontend.h"
#include "xair/xair_platform.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void require_ok(xair_status status) {
    if (status != XAIR_OK) {
        fprintf(stderr, "unexpected status: %s\n", xair_status_name(status));
        assert(status == XAIR_OK);
    }
}

static void put_le16(uint8_t *bytes, size_t offset, uint16_t value) {
    bytes[offset] = (uint8_t)(value & 0xffu);
    bytes[offset + 1u] = (uint8_t)(value >> 8u);
}

static void put_le32(uint8_t *bytes, size_t offset, uint32_t value) {
    bytes[offset] = (uint8_t)(value & 0xffu);
    bytes[offset + 1u] = (uint8_t)((value >> 8u) & 0xffu);
    bytes[offset + 2u] = (uint8_t)((value >> 16u) & 0xffu);
    bytes[offset + 3u] = (uint8_t)(value >> 24u);
}

static void put_le64(uint8_t *bytes, size_t offset, uint64_t value) {
    put_le32(bytes, offset, (uint32_t)(value & UINT32_C(0xffffffff)));
    put_le32(bytes, offset + 4u, (uint32_t)(value >> 32u));
}

static void write_fixture_file(const char *path, const uint8_t *bytes, size_t size) {
    FILE *file = fopen(path, "wb");

    assert(file != NULL);
    assert(fwrite(bytes, 1, size, file) == size);
    assert(fclose(file) == 0);
}

static const xair_binary_symbol *find_binary_symbol(const xair_binary_view *view, uint64_t va) {
    size_t i;

    for (i = 0; i < view->symbol_count; ++i) {
        if (view->symbols[i].va == va) {
            return &view->symbols[i];
        }
    }
    return NULL;
}

typedef struct { int iterations; int failures; } decoder_stress_argument;

static int decoder_stress_worker(void *opaque) {
    static const uint8_t bytes[] = {0x48, 0x89, 0xd8, 0xc3};
    decoder_stress_argument *argument = (decoder_stress_argument *)opaque;
    int i;
    for (i = 0; i < argument->iterations; ++i) {
        xair_module *module = NULL;
        xair_image image;
        xair_lift_options options;
        xair_lift_result result;
        memset(&options, 0, sizeof(options));
        options.arch = XAIR_ARCH_X86_64;
        options.address = UINT64_C(0x1000);
        options.max_instructions = 4;
        if (xair_module_create(&module) != XAIR_OK ||
            xair_image_init(&image, bytes, sizeof(bytes), UINT64_C(0x1000)) != XAIR_OK ||
            xair_lift_basic_block(module, &image, &options, &result) != XAIR_OK) argument->failures++;
        xair_module_destroy(module);
    }
    return argument->failures;
}

static void test_concurrent_decoder_initialization_and_diagnostics(void) {
    enum { THREAD_COUNT = 12 };
    xair_thread threads[THREAD_COUNT];
    decoder_stress_argument arguments[THREAD_COUNT];
    size_t i;
    for (i = 0; i < THREAD_COUNT; ++i) {
        arguments[i].iterations = 100;
        arguments[i].failures = 0;
        assert(xair_thread_create(&threads[i], decoder_stress_worker, &arguments[i]));
    }
    for (i = 0; i < THREAD_COUNT; ++i) {
        int result = -1;
        assert(xair_thread_join(&threads[i], &result));
        assert(result == 0);
        assert(arguments[i].failures == 0);
    }
    {
        static const uint8_t bytes[] = {0xc3};
        xair_module *module = NULL;
        xair_image image;
        xair_lift_options options;
        xair_lift_result lift;
        xair_analysis_result analysis;
        xair_diagnostic diagnostic;
        xair_cancel_token *token = NULL;
        memset(&options, 0, sizeof(options));
        require_ok(xair_cancel_token_create(&token));
        xair_cancel_token_request(token);
        options.analysis.cancel_token = token;
        options.arch = XAIR_ARCH_X86_64;
        options.address = UINT64_C(0x2000);
        require_ok(xair_module_create(&module));
        require_ok(xair_image_init(&image, bytes, sizeof(bytes), options.address));
        assert(xair_lift_basic_block_ex(module, &image, &options, &lift, &analysis, &diagnostic) == XAIR_ERR_CANCELED);
        assert(analysis.state == XAIR_ANALYSIS_CANCELED);
        assert(diagnostic.status == XAIR_ERR_CANCELED);
        assert(diagnostic.stage == XAIR_STAGE_LIFT);
        assert(diagnostic.address == options.address);
        {
            static const uint8_t binary_bytes[] = {0x7f, 'E', 'L', 'F'};
            const char *path = "xair_canceled_loader_test.bin";
            xair_binary_load_options load_options;
            xair_binary_view view;
            write_fixture_file(path, binary_bytes, sizeof(binary_bytes));
            xair_binary_load_options_init(&load_options);
            load_options.analysis.cancel_token = token;
            assert(xair_binary_view_load_path_ex(path, &load_options, &view,
                &analysis, &diagnostic) == XAIR_ERR_CANCELED);
            assert(analysis.state == XAIR_ANALYSIS_CANCELED);
            assert(diagnostic.status == XAIR_ERR_CANCELED);
            assert(diagnostic.stage == XAIR_STAGE_LOADER);
            xair_cancel_token_reset(token);
            load_options.analysis.max_bytes = 1;
            assert(xair_binary_view_load_path_ex(path, &load_options, &view,
                &analysis, &diagnostic) == XAIR_ERR_RESOURCE_LIMIT);
            assert(analysis.state == XAIR_ANALYSIS_LIMITED);
            assert(diagnostic.status == XAIR_ERR_RESOURCE_LIMIT);
            assert(diagnostic.stage == XAIR_STAGE_LOADER);
            remove(path);
        }
        xair_cancel_token_destroy(token);
        xair_module_destroy(module);
    }
}

static size_t return_index_for_value(const xair_lift_result *result, xair_value_id value) {
    size_t i;

    for (i = 0; i < result->return_count; ++i) {
        if (result->return_values[i] == value) {
            return i;
        }
    }
    assert(0 && "return value not found");
    return 0;
}

static xair_value_id output_reg_value(const xair_lift_result *result, xair_x86_reg reg) {
    size_t i;

    for (i = 0; i < result->output_reg_count; ++i) {
        if (result->output_regs[i].reg == reg) {
            return result->output_regs[i].value;
        }
    }
    assert(0 && "output register not found");
    return XAIR_INVALID_ID;
}

static xair_value_id input_reg_value(const xair_lift_result *result, xair_x86_reg reg) {
    size_t i;

    for (i = 0; i < result->input_reg_count; ++i) {
        if (result->input_regs[i].reg == reg) {
            return result->input_regs[i].value;
        }
    }
    assert(0 && "input register not found");
    return XAIR_INVALID_ID;
}

static const char *expected_default_decoder_name(void) {
#if XAIR_HAVE_ZYDIS
    return "zydis";
#else
    return "x86_stub";
#endif
}

static void test_lift_mov_add_ret_executes(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xbb, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x01, 0xd8,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id rax;
    size_t rax_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x1000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x1000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    options.decoder = xair_x86_default_decoder();
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(strcmp(xair_x86_decoder_name(options.decoder), expected_default_decoder_name()) == 0);
    assert(strcmp(lift.decoder_name, expected_default_decoder_name()) == 0);
    assert(lift.instructions == 4);
    assert(lift.bytes_read == sizeof(bytes));
    rax = output_reg_value(&lift, XAIR_X86_RAX);
    rax_index = return_index_for_value(&lift, rax);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.return_count == lift.return_count);
    assert(exec.returns[rax_index].lo == 42);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_zydis_decoder_explicit_if_available(void) {
#if XAIR_HAVE_ZYDIS
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x8000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x8000;
    options.max_instructions = 4;
    options.decoder = xair_x86_zydis_decoder();

    assert(options.decoder != NULL);
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(strcmp(lift.decoder_name, "zydis") == 0);
    assert(lift.instructions == 2);
    xair_module_destroy(module);
#else
    assert(xair_x86_zydis_decoder() == NULL);
#endif
}

static void test_lift_jz_metadata_and_condition(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x85, 0xc0,
        0x74, 0x05,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    size_t condition_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x1000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x1000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
    assert(lift.fallthrough == 0x100f);
    assert(lift.target == 0x1014);
    assert(lift.branch_condition != XAIR_INVALID_ID);
    condition_index = return_index_for_value(&lift, lift.branch_condition);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[condition_index].lo == 1);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_rip_relative_load_executes(void) {
    static const uint8_t bytes[] = {
        0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00,
        0xc3
    };
    static const uint8_t memory_value[] = {
        0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id rax;
    size_t rax_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x2000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x2000;
    options.max_instructions = 4;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.memory_in != XAIR_INVALID_ID);
    rax = output_reg_value(&lift, XAIR_X86_RAX);
    rax_index = return_index_for_value(&lift, rax);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, lift.memory_in, xair_exec_mem(0, 64)));
    require_ok(xair_exec_store_bytes(state, 0, 0x2007, memory_value, sizeof(memory_value)));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rax_index].lo == 0x1122334455667788ULL);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_direct_jump_metadata(void) {
    static const uint8_t bytes[] = {0xeb, 0xfe};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x4000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x4000;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_JUMP);
    assert(lift.next == 0x4002);
    assert(lift.target == 0x4000);
    require_ok(xair_verify_module(module, &error));

    xair_module_destroy(module);
}

static void test_lift_logic_immediate_branch_executes(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xe0, 0x0f,
        0x48, 0x83, 0xf8, 0x0f,
        0x74, 0x03,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    size_t condition_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x6000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x6000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
    assert(lift.branch_condition != XAIR_INVALID_ID);
    condition_index = return_index_for_value(&lift, lift.branch_condition);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 16, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[condition_index].lo == 1);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_supported_alu_and_jnz_execute(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xbb, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x09, 0xd8,
        0x48, 0x31, 0xd8,
        0x48, 0x29, 0xd8,
        0x90,
        0x48, 0x85, 0xc0,
        0x75, 0x02,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id rax;
    size_t rax_index;
    size_t condition_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0xa000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0xa000;
    options.max_instructions = 16;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_DIRECT_CBRANCH);
    assert(lift.instructions == 8);
    rax = output_reg_value(&lift, XAIR_X86_RAX);
    rax_index = return_index_for_value(&lift, rax);
    condition_index = return_index_for_value(&lift, lift.branch_condition);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 16, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rax_index].lo == 0xe1);
    assert(exec.returns[condition_index].lo == 1);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_stack_frame_memory_executes(void) {
    static const uint8_t bytes[] = {
        0x55,
        0x48, 0x89, 0xe5,
        0x48, 0x83, 0xec, 0x20,
        0x48, 0x8d, 0x45, 0xf0,
        0x48, 0x89, 0x45, 0xf8,
        0x48, 0x8b, 0x5d, 0xf8,
        0x48, 0x83, 0xc4, 0x20,
        0x5d,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id mem;
    xair_value_id rsp_in;
    xair_value_id rbp_in;
    xair_value_id rax_out;
    xair_value_id rbx_out;
    xair_value_id rsp_out;
    xair_value_id rbp_out;
    size_t rax_index;
    size_t rbx_index;
    size_t rsp_index;
    size_t rbp_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x7000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x7000;
    options.max_instructions = 16;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.memory_in != XAIR_INVALID_ID);
    assert(lift.memory_out != XAIR_INVALID_ID);

    mem = lift.memory_in;
    rsp_in = input_reg_value(&lift, XAIR_X86_RSP);
    rbp_in = input_reg_value(&lift, XAIR_X86_RBP);
    rax_out = output_reg_value(&lift, XAIR_X86_RAX);
    rbx_out = output_reg_value(&lift, XAIR_X86_RBX);
    rsp_out = output_reg_value(&lift, XAIR_X86_RSP);
    rbp_out = output_reg_value(&lift, XAIR_X86_RBP);
    rax_index = return_index_for_value(&lift, rax_out);
    rbx_index = return_index_for_value(&lift, rbx_out);
    rsp_index = return_index_for_value(&lift, rsp_out);
    rbp_index = return_index_for_value(&lift, rbp_out);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_set_param(state, mem, xair_exec_mem(0, 64)));
    require_ok(xair_exec_set_param(state, rsp_in, xair_exec_i(64, 0x8000)));
    require_ok(xair_exec_set_param(state, rbp_in, xair_exec_i(64, 0x9000)));
    require_ok(xair_exec_run(module, lift.block, state, 64, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[rax_index].lo == 0x7fe8);
    assert(exec.returns[rbx_index].lo == 0x7fe8);
    assert(exec.returns[rsp_index].lo == 0x8000);
    assert(exec.returns[rbp_index].lo == 0x9000);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_unsupported_is_explicit(void) {
    static const uint8_t bytes[] = {0x0f, 0xa2};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;
    xair_op_view_v3 op;
    const xair_source_id *sources;
    size_t source_count;
    xair_source_record source;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x3000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x3000;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_FALLTHROUGH);
    assert(lift.instructions == 1);
    assert(xair_module_op_count(module) == 1);
    require_ok(xair_module_get_op_v3(module, 0, &op));
    assert(op.opcode == XAIR_OP_OPAQUE_EFFECT);
    require_ok(xair_op_sources(module, 0, &sources, &source_count));
    assert(source_count == 1);
    require_ok(xair_module_get_source(module, sources[0], &source));
    assert(source.location.instruction_va == 0x3000);
    require_ok(xair_verify_module(module, &error));

    xair_module_destroy(module);
}

static void test_lift_non_rex64_form_is_unsupported(void) {
    static const uint8_t bytes[] = {0xb8, 0x01, 0x00, 0x00, 0x00};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x5000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x5000;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_FALLTHROUGH);
    assert(xair_module_op_count(module) == 1);
    require_ok(xair_verify_module(module, &error));

    xair_module_destroy(module);
}

static void test_lift_x86_32_mov_add_ret_executes(void) {
    static const uint8_t bytes[] = {
        0xb8, 0x28, 0x00, 0x00, 0x00,
        0xbb, 0x02, 0x00, 0x00, 0x00,
        0x01, 0xd8,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_exec_state *state = NULL;
    xair_exec_result exec;
    xair_value_id eax;
    size_t eax_index;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x1000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_32;
    options.address = 0x1000;
    options.max_instructions = 8;

    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.instructions == 4);
    assert(lift.bytes_read == sizeof(bytes));
    eax = output_reg_value(&lift, XAIR_X86_RAX);
    assert(xair_value_type(module, eax).bits == 32);
    eax_index = return_index_for_value(&lift, eax);

    require_ok(xair_exec_state_create(module, &state));
    require_ok(xair_exec_run(module, lift.block, state, 8, &exec));
    assert(exec.kind == XAIR_EXEC_HALTED_RETURN);
    assert(exec.returns[eax_index].type.bits == 32);
    assert(exec.returns[eax_index].lo == 42);

    xair_exec_state_destroy(state);
    xair_module_destroy(module);
}

static void test_lift_block_body_into_existing_block(void) {
    static const uint8_t bytes[] = {
        0x48, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc3
    };
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_error error;
    xair_module *module = NULL;
    xair_block_id block;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x9000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = 0x9000;
    options.max_instructions = 4;

    require_ok(xair_module_create(&module));
    require_ok(xair_block_create(module, "cfg_owned_block", &block));
    require_ok(xair_lift_block_body_into(module, &image, &options, block, &lift));
    assert(lift.block == block);
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(lift.return_count == 1);
    require_ok(xair_set_return(module, block, lift.return_values, lift.return_count));
    require_ok(xair_verify_module(module, &error));

    xair_module_destroy(module);
}

static void test_binary_loader_reads_elf_dynamic_init_metadata(void) {
    uint8_t bytes[0x420];
    const char *path = "xair_dynamic_metadata_test.bin";
    xair_binary_view view;
    const xair_binary_symbol *dt_init;
    const xair_binary_symbol *init_array;
    const xair_binary_symbol *dt_fini;
    uint32_t expected_flags = XAIR_BINARY_SYMBOL_FUNCTION |
        XAIR_BINARY_SYMBOL_INIT |
        XAIR_BINARY_SYMBOL_DYNAMIC;
    size_t ph0 = 0x40;
    size_t ph1 = ph0 + 56u;
    size_t ph2 = ph1 + 56u;
    size_t dyn = 0x300;

    memset(bytes, 0, sizeof(bytes));
    bytes[0] = 0x7f;
    bytes[1] = 'E';
    bytes[2] = 'L';
    bytes[3] = 'F';
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_le16(bytes, 16, 2);
    put_le16(bytes, 18, 62);
    put_le32(bytes, 20, 1);
    put_le64(bytes, 24, 0x401000);
    put_le64(bytes, 32, 0x40);
    put_le16(bytes, 52, 64);
    put_le16(bytes, 54, 56);
    put_le16(bytes, 56, 3);

    put_le32(bytes, ph0, 1);
    put_le32(bytes, ph0 + 4u, 5);
    put_le64(bytes, ph0 + 8u, 0x100);
    put_le64(bytes, ph0 + 16u, 0x401000);
    put_le64(bytes, ph0 + 32u, 0x20);
    put_le64(bytes, ph0 + 40u, 0x20);
    put_le64(bytes, ph0 + 48u, 0x1000);

    put_le32(bytes, ph1, 1);
    put_le32(bytes, ph1 + 4u, 6);
    put_le64(bytes, ph1 + 8u, 0x300);
    put_le64(bytes, ph1 + 16u, 0x403000);
    put_le64(bytes, ph1 + 32u, 0x100);
    put_le64(bytes, ph1 + 40u, 0x100);
    put_le64(bytes, ph1 + 48u, 0x1000);

    put_le32(bytes, ph2, 2);
    put_le32(bytes, ph2 + 4u, 6);
    put_le64(bytes, ph2 + 8u, 0x300);
    put_le64(bytes, ph2 + 16u, 0x403000);
    put_le64(bytes, ph2 + 32u, 0x80);
    put_le64(bytes, ph2 + 40u, 0x80);
    put_le64(bytes, ph2 + 48u, 8);

    bytes[0x100] = 0xc3;
    bytes[0x108] = 0xc3;
    bytes[0x110] = 0xc3;
    bytes[0x118] = 0xc3;

    put_le64(bytes, dyn + 0u, 12);
    put_le64(bytes, dyn + 8u, 0x401008);
    put_le64(bytes, dyn + 16u, 13);
    put_le64(bytes, dyn + 24u, 0x401018);
    put_le64(bytes, dyn + 32u, 25);
    put_le64(bytes, dyn + 40u, 0x403080);
    put_le64(bytes, dyn + 48u, 27);
    put_le64(bytes, dyn + 56u, 8);
    put_le64(bytes, dyn + 64u, 26);
    put_le64(bytes, dyn + 72u, 0x403088);
    put_le64(bytes, dyn + 80u, 28);
    put_le64(bytes, dyn + 88u, 8);
    put_le64(bytes, dyn + 96u, 0);
    put_le64(bytes, dyn + 104u, 0);
    put_le64(bytes, 0x380, 0x401010);
    put_le64(bytes, 0x388, 0x401018);

    memset(&view, 0, sizeof(view));
    remove(path);
    write_fixture_file(path, bytes, sizeof(bytes));
    require_ok(xair_binary_view_load_path(path, &view));
    remove(path);

    assert(view.format == XAIR_BINARY_FORMAT_ELF);
    assert(view.arch == XAIR_ARCH_X86_64);
    dt_init = find_binary_symbol(&view, 0x401008);
    init_array = find_binary_symbol(&view, 0x401010);
    dt_fini = find_binary_symbol(&view, 0x401018);
    assert(dt_init != NULL);
    assert(init_array != NULL);
    assert(dt_fini != NULL);
    assert((dt_init->flags & expected_flags) == expected_flags);
    assert((init_array->flags & expected_flags) == expected_flags);
    assert((dt_fini->flags & expected_flags) == expected_flags);

    xair_binary_view_destroy(&view);
}

static void test_lift_win64_call_is_first_class_and_provenanced(void) {
    static const uint8_t bytes[] = {0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3};
    xair_image image;
    xair_lift_options options;
    xair_lift_result lift;
    xair_module *module = NULL;
    xair_op_view_v3 call;
    xair_op_attributes attributes;
    const xair_source_id *sources;
    size_t source_count;
    xair_source_record source;

    require_ok(xair_image_init(&image, bytes, sizeof(bytes), 0x140001000));
    memset(&options, 0, sizeof(options));
    options.arch = XAIR_ARCH_X86_64;
    options.address = image.base;
    require_ok(xair_module_create(&module));
    require_ok(xair_lift_basic_block(module, &image, &options, &lift));
    assert(lift.end_kind == XAIR_LIFT_END_RETURN);
    assert(xair_module_op_count(module) == 1);
    require_ok(xair_module_get_op_v3(module, 0, &call));
    assert(call.opcode == XAIR_OP_CALL);
    assert(call.input_count == 5 && call.result_count == 8);
    require_ok(xair_op_attributes_get(module, 0, &attributes));
    assert(attributes.kind == XAIR_ATTR_CALL);
    assert(attributes.calling_convention == XAIR_CC_WIN64);
    assert(attributes.direct_target == 0x140001015);
    assert((attributes.effects & XAIR_EFFECT_WRITE_MEMORY) != 0);
    require_ok(xair_op_sources(module, 0, &sources, &source_count));
    assert(source_count == 1);
    require_ok(xair_module_get_source(module, sources[0], &source));
    assert(source.location.instruction_va == image.base);
    assert(source.location.instruction_length == 5);
    require_ok(xair_verify_module(module, NULL));
    xair_module_destroy(module);
}

int main(void) {
    test_concurrent_decoder_initialization_and_diagnostics();
    test_lift_mov_add_ret_executes();
    test_lift_zydis_decoder_explicit_if_available();
    test_lift_jz_metadata_and_condition();
    test_lift_rip_relative_load_executes();
    test_lift_direct_jump_metadata();
    test_lift_logic_immediate_branch_executes();
    test_lift_supported_alu_and_jnz_execute();
    test_lift_stack_frame_memory_executes();
    test_lift_unsupported_is_explicit();
    test_lift_non_rex64_form_is_unsupported();
    test_lift_x86_32_mov_add_ret_executes();
    test_lift_block_body_into_existing_block();
    test_lift_win64_call_is_first_class_and_provenanced();
    test_binary_loader_reads_elf_dynamic_init_metadata();
    return 0;
}
